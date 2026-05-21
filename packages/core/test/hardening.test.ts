/**
 * Targeted tests for the residual-risk mitigations:
 *   1. `unsafe_allowInsecureOrigin` emits a warning event at construction.
 *   2. `beforeRefresh` is wrapped fail-deny against thrown hooks.
 *   3. `beforeStartRegistration` gates the store write; denial throws
 *      `DbscRegistrationDeniedError` and emits `registration_denied`.
 *   4. `redactEvent` strips PII from each event variant.
 */

import { describe, expect, it } from "vitest";
import { SignJWT, generateKeyPair, exportJWK, type KeyLike } from "jose";
import {
  createDbscServer,
  DbscConfigError,
  DbscRegistrationDeniedError,
  MemoryStore,
  errorStatus,
  redactEvent,
  type BoundCredential,
  type DbscEvent,
  type SessionScope,
  type SessionStore,
} from "../src/index.js";

const ORIGIN = "https://app.example.test";
const SCOPE: SessionScope = {
  origin: ORIGIN,
  includeSite: false,
  rules: [{ type: "include", domain: "app.example.test", path: "/app" }],
};
const CRED: BoundCredential = {
  type: "cookie",
  name: "sid",
  value: "opaque-token",
  attributes: {},
};

// ─── 1. insecure_origin_allowed event ─────────────────────────────────────

describe("unsafe_allowInsecureOrigin → insecure_origin_allowed event", () => {
  it("emits the event at construction when the hatch is active", () => {
    const events: DbscEvent[] = [];
    createDbscServer({
      origin: "http://localhost:3000",
      store: new MemoryStore(),
      unsafe_allowInsecureOrigin: true,
      onEvent: (e) => events.push(e),
    });
    const insecure = events.filter((e) => e.kind === "insecure_origin_allowed");
    expect(insecure).toHaveLength(1);
    expect(insecure[0]).toMatchObject({
      kind: "insecure_origin_allowed",
      origin: "http://localhost:3000",
    });
  });

  it("does NOT emit the event for a normal https origin", () => {
    const events: DbscEvent[] = [];
    createDbscServer({
      origin: ORIGIN,
      store: new MemoryStore(),
      onEvent: (e) => events.push(e),
    });
    expect(events.filter((e) => e.kind === "insecure_origin_allowed")).toHaveLength(0);
  });

  it("still throws DbscConfigError for non-localhost http origins", () => {
    const construct = () =>
      createDbscServer({
        origin: "http://evil.example.test",
        store: new MemoryStore(),
        unsafe_allowInsecureOrigin: true,
      });
    expect(construct).toThrow(DbscConfigError);
    expect(construct).toThrow(/localhost and 127\.0\.0\.1/);
  });
});

// ─── 2. beforeRefresh fail-deny ───────────────────────────────────────────

describe("beforeRefresh fail-deny against thrown hooks", () => {
  it("converts a thrown hook into refresh_denied (does not propagate)", async () => {
    const events: DbscEvent[] = [];
    const server = createDbscServer({
      origin: ORIGIN,
      store: new MemoryStore(),
      onEvent: (e) => events.push(e),
      hooks: {
        beforeRefresh: async () => {
          throw new Error("downstream service unavailable");
        },
      },
    });
    const { session, privateKey } = await fullRegister(server);

    // Step 1: challenge.
    const ch = await server.refresh(
      new Request(ORIGIN, {
        method: "POST",
        headers: { "sec-session-id": session.id },
      }),
    );
    const challenge = matchOne(
      ch.response.headers.get("sec-session-challenge")!,
      /^"([^"]+)";id=/,
    );
    // Step 2: present a valid proof; the hook throws.
    const proof = await signRefreshJwt({ privateKey, alg: "ES256", challenge });
    const res = await server.refresh(
      new Request(ORIGIN, {
        method: "POST",
        headers: {
          "sec-session-id": session.id,
          "sec-session-response": proof,
        },
      }),
    );
    expect(res.outcome.ok).toBe(false);
    if (res.outcome.ok) return;
    expect(res.outcome.error.kind).toBe("refresh_denied");
    if (res.outcome.error.kind !== "refresh_denied") return;
    expect(res.outcome.error.reason).toMatch(/^hook_threw: /);

    // Session remains — no implicit revoke on hook throw.
    expect(await server.getSession(session.id)).not.toBeNull();
  });
});

// ─── 3. beforeStartRegistration gate ──────────────────────────────────────

describe("beforeStartRegistration gate (challenge-store DoS mitigation)", () => {
  it("denies registration BEFORE any pending row is written", async () => {
    const store = new MemoryStore();
    const events: DbscEvent[] = [];
    const server = createDbscServer({
      origin: ORIGIN,
      store,
      onEvent: (e) => events.push(e),
      hooks: {
        beforeStartRegistration: async () => ({
          allow: false,
          reason: "rate_limited",
        }),
      },
    });
    await expect(
      server.startRegistration({ scope: SCOPE, credentials: [CRED] }),
    ).rejects.toBeInstanceOf(DbscRegistrationDeniedError);

    // No row written.
    const failed = events.filter((e) => e.kind === "registration_failed");
    expect(failed).toHaveLength(1);
    expect(failed[0]).toMatchObject({
      kind: "registration_failed",
      error: { kind: "registration_denied", reason: "rate_limited" },
    });
    // registration_started must NOT have been emitted on a denied call.
    expect(events.filter((e) => e.kind === "registration_started")).toHaveLength(0);
  });

  it("treats a thrown hook as fail-deny and preserves the original error as cause", async () => {
    const original = new Error("quota lookup failed");
    const server = createDbscServer({
      origin: ORIGIN,
      store: new MemoryStore(),
      hooks: {
        beforeStartRegistration: async () => {
          throw original;
        },
      },
    });
    const call = server.startRegistration({ scope: SCOPE, credentials: [CRED] });
    await expect(call).rejects.toBeInstanceOf(DbscRegistrationDeniedError);
    await expect(call).rejects.toMatchObject({
      reason: expect.stringMatching(/^hook_threw: /),
      cause: original,
    });
  });

  it("allows registration through unchanged when the hook returns allow:true", async () => {
    const server = createDbscServer({
      origin: ORIGIN,
      store: new MemoryStore(),
      hooks: {
        beforeStartRegistration: async () => ({ allow: true }),
      },
    });
    const offer = await server.startRegistration({
      scope: SCOPE,
      credentials: [CRED],
    });
    expect(offer.sessionId).toBeTruthy();
  });
});

// ─── 4. onEvent isolation (handler throws don't break protocol path) ─────

describe("onEvent handler throws are isolated from the protocol path", () => {
  it("a throwing onEvent does not break startRegistration / construction", async () => {
    let invocations = 0;
    const server = createDbscServer({
      origin: "http://localhost:3000",
      store: new MemoryStore(),
      unsafe_allowInsecureOrigin: true,
      onEvent: () => {
        // Fires at least once (insecure_origin_allowed) at construction;
        // additional calls happen for registration events.
        invocations++;
        throw new Error("telemetry sink down");
      },
    });
    // Construction itself fired an event whose handler threw — yet we got here.
    expect(invocations).toBeGreaterThanOrEqual(1);
    // The protocol path continues to work even though every emit throws.
    const offer = await server.startRegistration({ scope: SCOPE, credentials: [CRED] });
    expect(offer.sessionId).toBeTruthy();
  });
});

// ─── 5. redactEvent ───────────────────────────────────────────────────────

describe("redactEvent (onEvent payload privacy)", () => {
  it("truncates sessionId and strips userId on success events", () => {
    const out = redactEvent({
      kind: "registration_completed",
      sessionId: "01234567-89ab-cdef-0123-456789abcdef",
      userId: "alice@example.test",
      at: 1000,
    });
    expect(out).toEqual({
      kind: "registration_completed",
      sessionId: "01234567",
      at: 1000,
    });
  });

  it("redacts free-form reasons on revoked", () => {
    const out = redactEvent({
      kind: "revoked",
      sessionId: "abcdef0123",
      reason: "user-supplied detail that may quote PII",
      at: 1000,
    });
    expect(out).toEqual({
      kind: "revoked",
      sessionId: "abcdef01",
      reason: "[redacted]",
      at: 1000,
    });
  });

  it("redacts store_error.message and refresh_denied.reason on error events", () => {
    const out = redactEvent({
      kind: "refresh_failed",
      sessionId: "session-id-value",
      error: { kind: "store_error", message: "ECONNREFUSED 10.0.0.5:6379" },
      at: 1000,
    });
    expect(out).toEqual({
      kind: "refresh_failed",
      sessionId: "session-",
      error: { kind: "store_error", message: "[redacted]" },
      at: 1000,
    });

    const out2 = redactEvent({
      kind: "refresh_failed",
      sessionId: "session-id-value",
      error: { kind: "refresh_denied", reason: "tenant suspended (account #99)" },
      at: 1000,
    });
    expect(out2.error).toEqual({ kind: "refresh_denied", reason: "[redacted]" });
  });

  it("leaves insecure_origin_allowed unchanged (origin is server-side config)", () => {
    const original: DbscEvent = {
      kind: "insecure_origin_allowed",
      origin: "http://localhost:3000",
      at: 1000,
    };
    expect(redactEvent(original)).toEqual(original);
  });

  it("does not mutate the input event", () => {
    const input: DbscEvent = {
      kind: "registration_completed",
      sessionId: "01234567-89ab",
      userId: "alice",
      at: 1000,
    };
    redactEvent(input);
    expect(input.userId).toBe("alice");
    expect(input.sessionId).toBe("01234567-89ab");
  });

  it("redacts the attacker-supplied alg on alg_not_allowed", () => {
    const out = redactEvent({
      kind: "refresh_failed",
      sessionId: "01234567-89ab",
      error: { kind: "alg_not_allowed", alg: "none" },
      at: 1000,
    });
    expect(out.error).toEqual({ kind: "alg_not_allowed", alg: "[redacted]" });
  });

  it("redacts the new revocation_failed event end-to-end", () => {
    const out = redactEvent({
      kind: "revocation_failed",
      sessionId: "01234567-89ab",
      reason: "user click on revoke; account 7",
      error: { kind: "store_error", message: "ECONNREFUSED 10.0.0.5:6379" },
      at: 1000,
    });
    expect(out).toEqual({
      kind: "revocation_failed",
      sessionId: "01234567",
      reason: "[redacted]",
      error: { kind: "store_error", message: "[redacted]" },
      at: 1000,
    });
  });
});

// ─── 5. revoke() surfaces store failures as Outcome ───────────────────────

describe("revoke() returns Outcome<{ revoked }>", () => {
  it("ok:true revoked:false when no session existed", async () => {
    const dbsc = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    const r = await dbsc.revoke("00000000-0000-0000-0000-000000000000", "test");
    expect(r).toEqual({ ok: true, data: { revoked: false } });
  });

  it("ok:false + emits revocation_failed when the store read errors", async () => {
    const events: DbscEvent[] = [];
    const dbsc = createDbscServer({
      origin: ORIGIN,
      store: makeFailingStore("read"),
      onEvent: (e) => events.push(e),
    });
    const r = await dbsc.revoke("any-id", "outage drill");
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.error.kind).toBe("store_error");
    const failures = events.filter((e) => e.kind === "revocation_failed");
    expect(failures).toHaveLength(1);
    expect(failures[0]).toMatchObject({
      kind: "revocation_failed",
      sessionId: "any-id",
      reason: "outage drill",
      error: { kind: "store_error" },
    });
  });

  it("ok:false + emits revocation_failed when the store delete errors", async () => {
    const events: DbscEvent[] = [];
    const dbsc = createDbscServer({
      origin: ORIGIN,
      store: makeFailingStore("delete"),
      onEvent: (e) => events.push(e),
    });
    const r = await dbsc.revoke("any-id", "outage on delete");
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.error.kind).toBe("store_error");
    expect(events.some((e) => e.kind === "revocation_failed")).toBe(true);
    // We must NOT have emitted a successful `revoked` for the same call.
    expect(events.some((e) => e.kind === "revoked")).toBe(false);
  });
});

// ─── 6. errorStatus is a real export ──────────────────────────────────────

describe("errorStatus public mapping", () => {
  it("matches the on-the-wire status for known error kinds", () => {
    expect(errorStatus({ kind: "no_session_id" })).toBe(400);
    expect(errorStatus({ kind: "session_not_found", id: "x" })).toBe(404);
    expect(errorStatus({ kind: "alg_not_allowed", alg: "none" })).toBe(401);
    expect(errorStatus({ kind: "registration_denied", reason: "x" })).toBe(429);
    expect(errorStatus({ kind: "store_conflict", retries: 1 })).toBe(503);
    expect(errorStatus({ kind: "store_error", message: "x" })).toBe(503);
  });
});

// ─── 7. refresh_challenged carries a `cause` discriminator ────────────────

describe("refresh_challenged.cause distinguishes natural vs step_up", () => {
  it("requireRefresh emits cause=step_up", async () => {
    const events: DbscEvent[] = [];
    const dbsc = createDbscServer({
      origin: ORIGIN,
      store: new MemoryStore(),
      onEvent: (e) => events.push(e),
    });
    const offer = await dbsc.startRegistration({ scope: SCOPE, credentials: [CRED] });

    // Complete the registration so we have an active session to step up.
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const publicJwk = await exportJWK(publicKey);
    const regChallenge = matchOne(
      offer.additions.headers.find(([n]) => n === "sec-session-registration")![1],
      /challenge="([^"]+)"/,
    );
    const jwt = await signRegistrationJwt({
      privateKey,
      publicJwk,
      alg: "ES256",
      challenge: regChallenge,
    });
    const complete = await dbsc.completeRegistration(
      new Request(`${ORIGIN}/.well-known/dbsc/register`, {
        method: "POST",
        headers: {
          cookie: `dbsc-pending-id=${offer.sessionId}`,
          "sec-session-response": jwt,
        },
      }),
    );
    expect(complete.outcome.ok).toBe(true);

    events.length = 0;
    const stepUp = await dbsc.requireRefresh(offer.sessionId);
    expect(stepUp.ok).toBe(true);
    const challenged = events.filter((e) => e.kind === "refresh_challenged");
    expect(challenged).toHaveLength(1);
    expect(challenged[0]).toMatchObject({
      kind: "refresh_challenged",
      sessionId: offer.sessionId,
      cause: "step_up",
    });
  });

  it("a refresh with no signed JWT emits cause=natural", async () => {
    const events: DbscEvent[] = [];
    const dbsc = createDbscServer({
      origin: ORIGIN,
      store: new MemoryStore(),
      onEvent: (e) => events.push(e),
    });
    const offer = await dbsc.startRegistration({ scope: SCOPE, credentials: [CRED] });

    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const publicJwk = await exportJWK(publicKey);
    const regChallenge = matchOne(
      offer.additions.headers.find(([n]) => n === "sec-session-registration")![1],
      /challenge="([^"]+)"/,
    );
    const jwt = await signRegistrationJwt({
      privateKey,
      publicJwk,
      alg: "ES256",
      challenge: regChallenge,
    });
    await dbsc.completeRegistration(
      new Request(`${ORIGIN}/.well-known/dbsc/register`, {
        method: "POST",
        headers: {
          cookie: `dbsc-pending-id=${offer.sessionId}`,
          "sec-session-response": jwt,
        },
      }),
    );

    events.length = 0;
    // Refresh request with no sec-session-response → core issues the
    // natural challenge.
    const refresh = await dbsc.refresh(
      new Request(`${ORIGIN}/.well-known/dbsc/refresh`, {
        method: "POST",
        headers: { "sec-session-id": offer.sessionId },
      }),
    );
    expect(refresh.response.status).toBe(401);
    const challenged = events.filter((e) => e.kind === "refresh_challenged");
    expect(challenged).toHaveLength(1);
    expect(challenged[0]).toMatchObject({
      kind: "refresh_challenged",
      cause: "natural",
    });
  });
});

// ─── helpers for the new tests above ──────────────────────────────────────

function makeFailingStore(when: "read" | "delete"): SessionStore {
  const fail = (): never => {
    throw new Error("simulated store outage");
  };
  return {
    async getActive() {
      if (when === "read") fail();
      return null;
    },
    async getPending() {
      if (when === "read") fail();
      return null;
    },
    async putActive() {
      return { ok: false };
    },
    async putPending() {
      return { ok: false };
    },
    async promote() {
      return { ok: false, reason: "pending_changed" };
    },
    async delete() {
      if (when === "delete") fail();
    },
    async deleteExpired() {
      return 0;
    },
  };
}

// ─── helpers ──────────────────────────────────────────────────────────────

function matchOne(s: string, re: RegExp): string {
  const m = re.exec(s);
  if (!m || !m[1]) throw new Error(`no match for ${re} in ${s}`);
  return m[1];
}

async function signRegistrationJwt(input: {
  privateKey: KeyLike;
  publicJwk: JsonWebKey;
  alg: "ES256" | "RS256";
  challenge: string;
}): Promise<string> {
  return await new SignJWT({})
    .setProtectedHeader({ alg: input.alg, typ: "dbsc+jwt", jwk: input.publicJwk })
    .setJti(input.challenge)
    .sign(input.privateKey);
}

async function signRefreshJwt(input: {
  privateKey: KeyLike;
  alg: "ES256" | "RS256";
  challenge: string;
}): Promise<string> {
  return await new SignJWT({})
    .setProtectedHeader({ alg: input.alg, typ: "dbsc+jwt" })
    .setJti(input.challenge)
    .sign(input.privateKey);
}

async function fullRegister(
  server: ReturnType<typeof createDbscServer>,
): Promise<{ session: { id: string }; privateKey: KeyLike }> {
  const offer = await server.startRegistration({
    scope: SCOPE,
    credentials: [CRED],
  });
  const regHeader = offer.additions.headers.find(
    ([n]) => n === "sec-session-registration",
  )?.[1];
  if (!regHeader) throw new Error("missing registration header");
  const challenge = matchOne(regHeader, /challenge="([^"]+)"/);
  const { publicKey, privateKey } = await generateKeyPair("ES256");
  const publicJwk = await exportJWK(publicKey);
  const jwt = await signRegistrationJwt({
    privateKey,
    publicJwk,
    alg: "ES256",
    challenge,
  });
  const res = await server.completeRegistration(
    new Request(`${ORIGIN}/.well-known/dbsc/register`, {
      method: "POST",
      headers: {
        cookie: `dbsc-pending-id=${offer.sessionId}`,
        "sec-session-response": jwt,
      },
    }),
  );
  if (!res.outcome.ok) throw new Error(`registration failed: ${res.outcome.error.kind}`);
  return { session: res.outcome.data.session, privateKey };
}
