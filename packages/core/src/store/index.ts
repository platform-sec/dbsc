import type {
  ActiveSession,
  PendingRegistration,
} from "../types.js";

/**
 * Compare-and-swap result. Stores must honor `expectedVersion`:
 *  - `undefined` ⇒ create-only; fails if a record exists at this id
 *  - string      ⇒ update; fails if the stored version differs
 *
 * Implementations that cannot provide this guarantee (eventually-consistent
 * KVs without atomic primitives, e.g. Cloudflare KV) MUST NOT claim to
 * implement `SessionStore`. They may be used as read-through caches around a
 * real store.
 */
export interface Versioned<T> {
  record: T;
  version: string;
}

export type PutResult =
  | { ok: true; version: string }
  | { ok: false };

export type PromoteResult =
  | { ok: true; version: string }
  | { ok: false; reason: "pending_changed" | "active_exists" };

export interface SessionStore<TMeta = unknown> {
  getPending(id: string): Promise<Versioned<PendingRegistration<TMeta>> | null>;
  putPending(input: {
    record: PendingRegistration<TMeta>;
    expectedVersion?: string;
  }): Promise<PutResult>;

  getActive(id: string): Promise<Versioned<ActiveSession<TMeta>> | null>;
  putActive(input: {
    record: ActiveSession<TMeta>;
    expectedVersion?: string;
  }): Promise<PutResult>;

  /**
   * Atomic state transition: pending → active. The pending row at
   * `expectedPendingVersion` is deleted; the active row is created. If either
   * step's precondition fails, neither is applied.
   */
  promote(input: {
    id: string;
    expectedPendingVersion: string;
    active: ActiveSession<TMeta>;
  }): Promise<PromoteResult>;

  delete(id: string): Promise<void>;

  /** Returns the number of records removed. */
  deleteExpired(now: number): Promise<number>;
}
