/**
 * Exportable conformance suite for `SessionStore` implementations.
 *
 * Import from `@platform-sec/dbsc/conformance/store` inside a `vitest` test
 * file and call `runStoreConformance({ createStore })`. The suite verifies the
 * CAS contract documented in `src/store/index.ts`: a non-conformant store
 * cannot pass without violating the same invariants `MemoryStore` and
 * `RedisStore` rely on.
 *
 * `vitest` is a peer dependency of this subpath. Importing it from a runtime
 * that lacks vitest will fail at module evaluation; that is intentional —
 * conformance is a test-time concern only.
 */

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type {
  ActiveSession,
  BoundCredential,
  PendingRegistration,
  SessionScope,
} from "../types.js";
import type { SessionStore } from "../store/index.js";

export interface StoreConformanceContext {
  /**
   * Returns a store handle to exercise. Called once before the suite runs.
   * The store may be shared across tests — the suite uses unique ids per
   * test so isolation is on the caller only for cleanup, not correctness.
   */
  createStore: () => Promise<SessionStore> | SessionStore;
  /** Optional cleanup hook invoked after the suite completes. */
  cleanup?: () => Promise<void> | void;
  /** Optional label appended to the top-level `describe` block. */
  label?: string;
}

const SCOPE: SessionScope = {
  origin: "https://app.example.test",
  includeSite: false,
  rules: [{ type: "include", domain: "app.example.test", path: "/app" }],
};

const CRED: BoundCredential = {
  type: "cookie",
  name: "sid",
  value: "opaque-token",
  attributes: {},
};

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function pending(id: string, expiresAt: number): PendingRegistration {
  return {
    state: "pending",
    id,
    scope: SCOPE,
    credentials: [CRED],
    challenge: "challenge-value",
    createdAt: nowSec(),
    expiresAt,
  };
}

function active(id: string, expiresAt: number): ActiveSession {
  return {
    state: "active",
    id,
    publicKeyJwk: { kty: "EC", crv: "P-256", x: "x", y: "y" },
    algorithm: "ES256",
    scope: SCOPE,
    credentials: [CRED],
    pendingChallenge: null,
    createdAt: nowSec(),
    expiresAt,
    lastRefreshedAt: null,
    refreshCount: 0,
  };
}

export function runStoreConformance(ctx: StoreConformanceContext): void {
  const label = ctx.label ? `SessionStore conformance — ${ctx.label}` : "SessionStore conformance";
  const idPrefix = `cf${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}_`;
  let counter = 0;
  const nextId = (): string => `${idPrefix}${++counter}`;

  describe(label, () => {
    let store: SessionStore;

    beforeAll(async () => {
      store = await ctx.createStore();
    });

    afterAll(async () => {
      if (ctx.cleanup) await ctx.cleanup();
    });

    describe("put / get round-trip", () => {
      it("creates a pending row and reads it back with version 1", async () => {
        const id = nextId();
        const rec = pending(id, nowSec() + 60);

        const put = await store.putPending({ record: rec });
        expect(put.ok).toBe(true);
        if (!put.ok) return;
        expect(put.version).toBe("1");

        const got = await store.getPending(id);
        expect(got).not.toBeNull();
        expect(got?.version).toBe("1");
        expect(got?.record.id).toBe(id);
        expect(got?.record.challenge).toBe("challenge-value");
      });

      it("getPending returns null for unknown id", async () => {
        expect(await store.getPending(nextId())).toBeNull();
      });

      it("creates and reads an active row", async () => {
        const id = nextId();
        const put = await store.putActive({
          record: active(id, nowSec() + 60),
        });
        expect(put.ok).toBe(true);

        const got = await store.getActive(id);
        expect(got?.record.algorithm).toBe("ES256");
        expect(got?.record.refreshCount).toBe(0);
      });

      it("getActive returns null for unknown id", async () => {
        expect(await store.getActive(nextId())).toBeNull();
      });
    });

    describe("CAS semantics", () => {
      it("rejects create-only when a row already exists at that id", async () => {
        const id = nextId();
        const rec = pending(id, nowSec() + 60);
        expect((await store.putPending({ record: rec })).ok).toBe(true);
        expect((await store.putPending({ record: rec })).ok).toBe(false);
      });

      it("rejects update when expectedVersion does not match", async () => {
        const id = nextId();
        const rec = pending(id, nowSec() + 60);
        const first = await store.putPending({ record: rec });
        expect(first.ok).toBe(true);
        if (!first.ok) return;

        const stale = await store.putPending({
          record: { ...rec, challenge: "new" },
          expectedVersion: "99",
        });
        expect(stale.ok).toBe(false);

        const fresh = await store.putPending({
          record: { ...rec, challenge: "new" },
          expectedVersion: first.version,
        });
        expect(fresh.ok).toBe(true);
        if (!fresh.ok) return;
        expect(fresh.version).not.toBe(first.version);

        const got = await store.getPending(id);
        expect(got?.record.challenge).toBe("new");
        expect(got?.version).toBe(fresh.version);
      });

      it("rejects update when no row exists", async () => {
        const result = await store.putPending({
          record: pending(nextId(), nowSec() + 60),
          expectedVersion: "1",
        });
        expect(result.ok).toBe(false);
      });

      it("active rows use a CAS lane independent of pending rows", async () => {
        const id = nextId();
        const exp = nowSec() + 60;
        const a = await store.putActive({ record: active(id, exp) });
        expect(a.ok).toBe(true);
        if (!a.ok) return;

        // Pending CAS lane must not see the active row.
        const p = await store.putPending({ record: pending(id, exp) });
        expect(p.ok).toBe(true);
      });
    });

    describe("promote", () => {
      it("transitions pending → active atomically", async () => {
        const id = nextId();
        const exp = nowSec() + 60;

        const putPend = await store.putPending({ record: pending(id, exp) });
        expect(putPend.ok).toBe(true);
        if (!putPend.ok) return;

        const promoted = await store.promote({
          id,
          expectedPendingVersion: putPend.version,
          active: active(id, exp),
        });
        expect(promoted.ok).toBe(true);

        expect(await store.getPending(id)).toBeNull();
        const got = await store.getActive(id);
        expect(got?.record.state).toBe("active");
      });

      it("fails with pending_changed when expectedPendingVersion is wrong", async () => {
        const id = nextId();
        const exp = nowSec() + 60;
        const putPend = await store.putPending({ record: pending(id, exp) });
        expect(putPend.ok).toBe(true);

        const result = await store.promote({
          id,
          expectedPendingVersion: "99",
          active: active(id, exp),
        });
        expect(result.ok).toBe(false);
        if (result.ok) return;
        expect(result.reason).toBe("pending_changed");

        // Pending row untouched; no active row created.
        expect(await store.getPending(id)).not.toBeNull();
        expect(await store.getActive(id)).toBeNull();
      });

      it("fails with pending_changed when pending row is missing", async () => {
        const id = nextId();
        const exp = nowSec() + 60;
        const result = await store.promote({
          id,
          expectedPendingVersion: "1",
          active: active(id, exp),
        });
        expect(result.ok).toBe(false);
        if (result.ok) return;
        expect(result.reason).toBe("pending_changed");
      });

      it("fails with active_exists when an active row already exists for the id", async () => {
        const id = nextId();
        const exp = nowSec() + 60;

        expect((await store.putActive({ record: active(id, exp) })).ok).toBe(true);
        const putPend = await store.putPending({ record: pending(id, exp) });
        expect(putPend.ok).toBe(true);
        if (!putPend.ok) return;

        const result = await store.promote({
          id,
          expectedPendingVersion: putPend.version,
          active: active(id, exp),
        });
        expect(result.ok).toBe(false);
        if (result.ok) return;
        expect(result.reason).toBe("active_exists");

        // Neither lane is mutated on rejection.
        expect(await store.getPending(id)).not.toBeNull();
        expect(await store.getActive(id)).not.toBeNull();
      });
    });

    describe("delete", () => {
      it("removes both pending and active rows for an id", async () => {
        const id = nextId();
        const exp = nowSec() + 60;
        await store.putPending({ record: pending(id, exp) });
        await store.putActive({ record: active(id, exp) });

        await store.delete(id);
        expect(await store.getPending(id)).toBeNull();
        expect(await store.getActive(id)).toBeNull();
      });

      it("is a no-op when neither row exists", async () => {
        await expect(store.delete(nextId())).resolves.not.toThrow();
      });
    });

    describe("deleteExpired", () => {
      // The contract is a POST-condition ("no expired rows remain after the
      // call"), not a guarantee about which mechanism cleaned them up.
      // TTL-based stores (Redis) may evict on write; in-memory stores rely
      // entirely on this sweep. Both must satisfy the post-condition; the
      // returned count is implementation-defined.
      it("leaves no rows whose embedded expiresAt is at or before `now`", async () => {
        const stale = nextId();
        const fresh = nextId();
        const now = nowSec();

        await store.putPending({ record: pending(stale, now - 60) });
        await store.putActive({ record: active(fresh, now + 60) });

        const removed = await store.deleteExpired(now);
        expect(removed).toBeGreaterThanOrEqual(0);
        expect(await store.getPending(stale)).toBeNull();
        expect(await store.getActive(fresh)).not.toBeNull();
      });

      it("returns 0 when no rows are expired", async () => {
        const id = nextId();
        const now = nowSec();
        await store.putActive({ record: active(id, now + 3600) });
        const removed = await store.deleteExpired(now);
        expect(removed).toBe(0);
        expect(await store.getActive(id)).not.toBeNull();
      });
    });
  });
}
