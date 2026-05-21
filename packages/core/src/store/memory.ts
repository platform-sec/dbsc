import type {
  ActiveSession,
  PendingRegistration,
} from "../types.js";
import type {
  PromoteResult,
  PutResult,
  SessionStore,
  Versioned,
} from "./index.js";

interface Slot<T> {
  record: T;
  version: number;
}

/**
 * In-process CAS store. Suitable for tests, single-instance dev servers,
 * and unit-test fixtures. Not suitable for multi-process deployments
 * (every worker has its own state).
 *
 * The store keeps pending and active records in separate maps so that the
 * `promote` operation can be implemented as a single critical section
 * without races against concurrent `getPending` / `putActive` calls.
 */
export class MemoryStore<TMeta = unknown> implements SessionStore<TMeta> {
  private readonly pending = new Map<string, Slot<PendingRegistration<TMeta>>>();
  private readonly active = new Map<string, Slot<ActiveSession<TMeta>>>();

  async getPending(id: string): Promise<Versioned<PendingRegistration<TMeta>> | null> {
    const slot = this.pending.get(id);
    return slot ? { record: slot.record, version: String(slot.version) } : null;
  }

  async putPending(input: {
    record: PendingRegistration<TMeta>;
    expectedVersion?: string;
  }): Promise<PutResult> {
    const existing = this.pending.get(input.record.id);
    if (input.expectedVersion === undefined) {
      if (existing) return { ok: false };
      const slot = { record: input.record, version: 1 };
      this.pending.set(input.record.id, slot);
      return { ok: true, version: String(slot.version) };
    }
    if (!existing) return { ok: false };
    if (String(existing.version) !== input.expectedVersion) return { ok: false };
    const next: Slot<PendingRegistration<TMeta>> = {
      record: input.record,
      version: existing.version + 1,
    };
    this.pending.set(input.record.id, next);
    return { ok: true, version: String(next.version) };
  }

  async getActive(id: string): Promise<Versioned<ActiveSession<TMeta>> | null> {
    const slot = this.active.get(id);
    return slot ? { record: slot.record, version: String(slot.version) } : null;
  }

  async putActive(input: {
    record: ActiveSession<TMeta>;
    expectedVersion?: string;
  }): Promise<PutResult> {
    const existing = this.active.get(input.record.id);
    if (input.expectedVersion === undefined) {
      if (existing) return { ok: false };
      const slot = { record: input.record, version: 1 };
      this.active.set(input.record.id, slot);
      return { ok: true, version: String(slot.version) };
    }
    if (!existing) return { ok: false };
    if (String(existing.version) !== input.expectedVersion) return { ok: false };
    const next: Slot<ActiveSession<TMeta>> = {
      record: input.record,
      version: existing.version + 1,
    };
    this.active.set(input.record.id, next);
    return { ok: true, version: String(next.version) };
  }

  async promote(input: {
    id: string;
    expectedPendingVersion: string;
    active: ActiveSession<TMeta>;
  }): Promise<PromoteResult> {
    const pending = this.pending.get(input.id);
    if (!pending || String(pending.version) !== input.expectedPendingVersion) {
      return { ok: false, reason: "pending_changed" };
    }
    if (this.active.has(input.id)) {
      return { ok: false, reason: "active_exists" };
    }
    this.pending.delete(input.id);
    const slot = { record: input.active, version: 1 };
    this.active.set(input.id, slot);
    return { ok: true, version: String(slot.version) };
  }

  async delete(id: string): Promise<void> {
    this.pending.delete(id);
    this.active.delete(id);
  }

  async deleteExpired(now: number): Promise<number> {
    let removed = 0;
    for (const [id, slot] of this.pending) {
      if (slot.record.expiresAt <= now) {
        this.pending.delete(id);
        removed++;
      }
    }
    for (const [id, slot] of this.active) {
      if (slot.record.expiresAt <= now) {
        this.active.delete(id);
        removed++;
      }
    }
    return removed;
  }

  /** Test-only: drop everything. */
  clear(): void {
    this.pending.clear();
    this.active.clear();
  }
}
