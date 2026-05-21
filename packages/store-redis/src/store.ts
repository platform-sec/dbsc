import type {
  ActiveSession,
  PendingRegistration,
  PromoteResult,
  PutResult,
  SessionStore,
  Versioned,
} from "@platform-sec/dbsc";
import type { RedisClient } from "./client.js";
import { PROMOTE, PUT_CAS, SWEEP_ONE } from "./scripts.js";

export interface RedisStoreOptions {
  client: RedisClient;
  /**
   * Key namespace, defaults to `"dbsc"`. Final keys look like
   * `<prefix>:p:{<id>}` and `<prefix>:a:{<id>}`. The `{<id>}` hash tag keeps
   * the pending and active rows for one session on the same Redis Cluster
   * slot, so `promote` remains a single-slot script.
   */
  keyPrefix?: string;
}

const DEFAULT_PREFIX = "dbsc";
const SCAN_PAGE = 200;

/**
 * Compare-and-swap session store backed by Redis.
 *
 * Each record is stored as a Redis hash with two fields, `v` (version) and
 * `r` (JSON record). Versions are monotonically incrementing integers and
 * are compared inside Lua so the read/write window is atomic.
 *
 * Redis TTL (`PEXPIREAT`) is set on every write from the record's own
 * `expiresAt`, which means Redis sweeps expired records automatically.
 * `deleteExpired` is a defensive SCAN+DEL over any records whose embedded
 * `expiresAt` has passed — useful for clock skew or legacy rows written
 * without TTL. In healthy operation it returns 0. Against a Redis Cluster
 * client SCAN only iterates one node; that's safe (Redis still evicts via
 * TTL on every node), but the integrator-driven sweep won't be exhaustive.
 */
export class RedisStore<TMeta = unknown> implements SessionStore<TMeta> {
  private readonly client: RedisClient;
  private readonly prefix: string;

  constructor(opts: RedisStoreOptions) {
    this.client = opts.client;
    this.prefix = opts.keyPrefix ?? DEFAULT_PREFIX;
  }

  async getPending(
    id: string,
  ): Promise<Versioned<PendingRegistration<TMeta>> | null> {
    return this.read<PendingRegistration<TMeta>>(this.pendingKey(id));
  }

  async putPending(input: {
    record: PendingRegistration<TMeta>;
    expectedVersion?: string;
  }): Promise<PutResult> {
    return this.cas(this.pendingKey(input.record.id), input.record, input.expectedVersion);
  }

  async getActive(
    id: string,
  ): Promise<Versioned<ActiveSession<TMeta>> | null> {
    return this.read<ActiveSession<TMeta>>(this.activeKey(id));
  }

  async putActive(input: {
    record: ActiveSession<TMeta>;
    expectedVersion?: string;
  }): Promise<PutResult> {
    return this.cas(this.activeKey(input.record.id), input.record, input.expectedVersion);
  }

  async promote(input: {
    id: string;
    expectedPendingVersion: string;
    active: ActiveSession<TMeta>;
  }): Promise<PromoteResult> {
    const pKey = this.pendingKey(input.id);
    const aKey = this.activeKey(input.id);
    const newVersion = "1";
    const pexpireat = pexpireAtMs(input.active.expiresAt);
    const result = await this.client.eval(
      PROMOTE,
      [pKey, aKey],
      [
        input.expectedPendingVersion,
        newVersion,
        JSON.stringify(input.active),
        String(pexpireat),
      ],
    );
    if (result === "ok") return { ok: true, version: newVersion };
    if (result === "active_exists") return { ok: false, reason: "active_exists" };
    return { ok: false, reason: "pending_changed" };
  }

  async delete(id: string): Promise<void> {
    await this.client.del([this.pendingKey(id), this.activeKey(id)]);
  }

  async deleteExpired(now: number): Promise<number> {
    let removed = 0;
    removed += await this.sweep(this.pattern("p"), now);
    removed += await this.sweep(this.pattern("a"), now);
    return removed;
  }

  private pendingKey(id: string): string {
    return `${this.prefix}:p:{${id}}`;
  }

  private activeKey(id: string): string {
    return `${this.prefix}:a:{${id}}`;
  }

  private pattern(kind: "p" | "a"): string {
    return `${this.prefix}:${kind}:{*}`;
  }

  private async read<T>(key: string): Promise<Versioned<T> | null> {
    const hash = await this.client.hgetall(key);
    if (!hash) return null;
    const v = hash["v"];
    const r = hash["r"];
    if (v === undefined || r === undefined) return null;
    const parsed = JSON.parse(r) as T;
    return { record: parsed, version: v };
  }

  private async cas<T extends PendingRegistration<TMeta> | ActiveSession<TMeta>>(
    key: string,
    record: T,
    expectedVersion: string | undefined,
  ): Promise<PutResult> {
    const newVersion =
      expectedVersion === undefined ? "1" : nextVersion(expectedVersion);
    const pexpireat = pexpireAtMs(record.expiresAt);
    const result = await this.client.eval(
      PUT_CAS,
      [key],
      [
        expectedVersion ?? "",
        newVersion,
        JSON.stringify(record),
        String(pexpireat),
      ],
    );
    if (isLuaTrue(result)) return { ok: true, version: newVersion };
    return { ok: false };
  }

  // Defensive sweep. Healthy operation relies on the per-write PEXPIREAT
  // for eviction; this method exists for clock-skew recovery and for legacy
  // rows written without TTL. It is intentionally one EVAL per key (rather
  // than a batched DEL) because each session uses its own hash tag, so
  // multi-key Lua across sessions would violate cluster-slot routing. The
  // per-key SWEEP_ONE script atomicizes read + expiry-check + delete so
  // there is no window for a concurrent writer to refresh a record between
  // our read and our delete.
  private async sweep(pattern: string, nowSec: number): Promise<number> {
    let cursor = "0";
    let removed = 0;
    const nowArg = String(nowSec);
    do {
      const page = await this.client.scan(cursor, pattern, SCAN_PAGE);
      cursor = page.cursor;
      for (const key of page.keys) {
        const result = await this.client.eval(SWEEP_ONE, [key], [nowArg]);
        if (result === 1 || result === "1") removed++;
      }
    } while (cursor !== "0");
    return removed;
  }
}

function nextVersion(prev: string): string {
  const n = Number.parseInt(prev, 10);
  // Versions are produced exclusively by this function (or the constant
  // "1" path on first write), so a non-numeric or negative `prev` here
  // indicates a corrupted store entry, not a normal control-flow case.
  // Throwing is more honest than silently re-creating the row at v=1,
  // which would mask the corruption and defeat CAS for the session.
  if (!Number.isFinite(n) || n < 0) {
    throw new Error(
      `dbsc-store-redis: corrupted version field, expected non-negative integer, got ${JSON.stringify(prev)}`,
    );
  }
  return String(n + 1);
}

/**
 * Lua `return 1` decodes to a JS number under ioredis and node-redis. Some
 * third-party clients (and Redis-protocol bridges over HTTP, e.g. Upstash)
 * deliver Lua integer replies as strings instead. Accept both — the protocol
 * itself is integer-typed, so this only normalizes adapter variance.
 */
function isLuaTrue(result: string | number | null): boolean {
  return result === 1 || result === "1";
}

function pexpireAtMs(expiresAtSec: number): number {
  if (!Number.isFinite(expiresAtSec) || expiresAtSec <= 0) return 0;
  return Math.floor(expiresAtSec * 1000);
}
