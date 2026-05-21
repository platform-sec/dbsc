import { describe, expect, it, vi } from "vitest";
import {
  SignJWT,
  generateKeyPair,
  exportJWK,
  type KeyLike,
} from "jose";
import {
  applyTo,
  createDbscServer,
  MemoryStore,
  type ActiveSession,
  type BoundCredential,
  type DbscEvent,
  type Outcome,
  type SessionScope,
} from "../src/index.js";

const ORIGIN = "https://app.example.test";

const SCOPE: SessionScope = {
  origin: ORIGIN,
  includeSite: false,
  rules: [{ type: "include", domain: "app.example.test", path: "/app" }],
};

function bound(name = "sid", value = "opaque-token-abc"): BoundCredential {
  return { type: "cookie", name, value, attributes: {} };
}

// ─── Happy paths ────────────────────────────────────────────────────────

describe("happy path", () => {
  it("ES256: registers + refreshes; bound cookie carries app-supplied value", async () => {
    const events: DbscEvent[] = [];
    const server = createDbscServer({
      origin: ORIGIN,
      store: new MemoryStore(),
      onEvent: (e) => events.push(e),
    });

    const offer = await server.startRegistration({
      scope: SCOPE,
      credentials: [bound("sid", "session-token-xyz")],
      userId: "user-42",
    });

    const regHeader = headerVal(offer.additions.headers, "sec-session-registration");
    const challenge = matchOne(regHeader, /challenge="([^"]+)"/);

    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const publicJwk = await exportJWK(publicKey);
    const regJwt = await signRegistrationJwt({
      privateKey,
      publicJwk,
      alg: "ES256",
      challenge,
    });

    const completeRes = await server.completeRegistration(
      new Request(`${ORIGIN}/.well-known/dbsc/register`, {
        method: "POST",
        headers: {
          cookie: `dbsc-pending-id=${offer.sessionId}`,
          "sec-session-response": regJwt,
        },
      }),
    );
    expectOk(completeRes.outcome);
    expect(completeRes.outcome.data.session.algorithm).toBe("ES256");

    // The Set-Cookie on the success response carries the app-supplied value.
    const setCookies = completeRes.response.headers.getSetCookie();
    expect(setCookies.some((c) => c.startsWith("sid=session-token-xyz"))).toBe(true);
    expect(setCookies.some((c) => /; Secure(?:;|$)/.test(c))).toBe(true);
    expect(setCookies.some((c) => /; HttpOnly(?:;|$)/.test(c))).toBe(true);
    expect(setCookies.some((c) => /; SameSite=Strict(?:;|$)/.test(c))).toBe(true);

    // Refresh roundtrip: first call gets challenge, second succeeds.
    const challResp = await server.refresh(
      new Request(`${ORIGIN}/.well-known/dbsc/refresh`, {
        method: "POST",
        headers: { "sec-session-id": offer.sessionId },
      }),
    );
    expect(challResp.response.status).toBe(401);
    expect(challResp.outcome.ok).toBe(false);
    if (!challResp.outcome.ok) {
      expect(challResp.outcome.error.kind).toBe("challenge_issued");
    }
    const refreshChallenge = matchOne(
      challResp.response.headers.get("sec-session-challenge")!,
      /^"([^"]+)";id=/,
    );

    const refreshJwt = await signRefreshJwt({
      privateKey,
      alg: "ES256",
      challenge: refreshChallenge,
    });
    const refreshRes = await server.refresh(
      new Request(`${ORIGIN}/.well-known/dbsc/refresh`, {
        method: "POST",
        headers: {
          "sec-session-id": offer.sessionId,
          "sec-session-response": refreshJwt,
        },
      }),
    );
    expectOk(refreshRes.outcome);
    expect(refreshRes.outcome.data.session.refreshCount).toBe(1);

    // The same app-supplied cookie value is re-issued on refresh.
    const refreshCookies = refreshRes.response.headers.getSetCookie();
    expect(refreshCookies.some((c) => c.startsWith("sid=session-token-xyz"))).toBe(true);

    // Events emitted in protocol order.
    const kinds = events.map((e) => e.kind);
    expect(kinds).toEqual([
      "registration_started",
      "registration_completed",
      "refresh_challenged",
      "refresh_succeeded",
    ]);
  });

  it("RS256: register + refresh roundtrip", async () => {
    const server = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    const offer = await server.startRegistration({
      scope: SCOPE,
      credentials: [bound()],
    });
    const challenge = matchOne(
      headerVal(offer.additions.headers, "sec-session-registration"),
      /challenge="([^"]+)"/,
    );
    const { publicKey, privateKey } = await generateKeyPair("RS256");
    const publicJwk = await exportJWK(publicKey);
    const jwt = await signRegistrationJwt({
      privateKey,
      publicJwk,
      alg: "RS256",
      challenge,
    });
    const res = await server.completeRegistration(
      new Request(ORIGIN, {
        method: "POST",
        headers: {
          cookie: `dbsc-pending-id=${offer.sessionId}`,
          "sec-session-response": jwt,
        },
      }),
    );
    expectOk(res.outcome);
    expect(res.outcome.data.session.algorithm).toBe("RS256");
  });

  it("getSession returns redacted public view", async () => {
    const server = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    const offer = await server.startRegistration({
      scope: SCOPE,
      credentials: [bound()],
      userId: "alice",
    });
    // No active session yet — getSession returns null.
    expect(await server.getSession(offer.sessionId)).toBeNull();

    const session = await registerAndGetSession(server, offer);
    const view = await server.getSession(session.id);
    expect(view).not.toBeNull();
    expect(view!.userId).toBe("alice");
    expect("publicKeyJwk" in (view as object)).toBe(false);
    expect("pendingChallenge" in (view as object)).toBe(false);
  });
});

// ─── Pre-flight validation ──────────────────────────────────────────────

describe("pre-flight config validation", () => {
  it("startRegistration rejects empty credentials list", async () => {
    const server = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    await expect(
      server.startRegistration({ scope: SCOPE, credentials: [] }),
    ).rejects.toThrow(/at least one credential/);
  });

  it("startRegistration rejects credential with empty value", async () => {
    const server = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    await expect(
      server.startRegistration({
        scope: SCOPE,
        credentials: [{ type: "cookie", name: "sid", value: "", attributes: {} }],
      }),
    ).rejects.toThrow(/value must be a non-empty string/);
  });

  it("startRegistration rejects credential with bad cookie name", async () => {
    const server = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    await expect(
      server.startRegistration({
        scope: SCOPE,
        credentials: [{ type: "cookie", name: "bad name", value: "v", attributes: {} }],
      }),
    ).rejects.toThrow(/invalid cookie name/);
  });

  it("startRegistration rejects secure:false without unsafe_allowInsecureOrigin", async () => {
    const server = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    await expect(
      server.startRegistration({
        scope: SCOPE,
        credentials: [
          { type: "cookie", name: "sid", value: "v", attributes: { secure: false } },
        ],
      }),
    ).rejects.toThrow(/secure=false/);
  });

  it("refuses http:// origin without unsafe_allowInsecureOrigin", () => {
    expect(() =>
      createDbscServer({ origin: "http://app.example.test", store: new MemoryStore() }),
    ).toThrow(/unsafe_allowInsecureOrigin/);
  });

  it("allows http://localhost with unsafe_allowInsecureOrigin", () => {
    expect(() =>
      createDbscServer({
        origin: "http://localhost:3000",
        store: new MemoryStore(),
        unsafe_allowInsecureOrigin: true,
      }),
    ).not.toThrow();
  });

  it("refuses unsafe_allowInsecureOrigin for non-localhost", () => {
    expect(() =>
      createDbscServer({
        origin: "http://evil.example.test",
        store: new MemoryStore(),
        unsafe_allowInsecureOrigin: true,
      }),
    ).toThrow(/localhost/);
  });
});

// ─── Security: strict claims ────────────────────────────────────────────

describe("strict claim verification", () => {
  it("rejects replayed registration JWT (challenge_mismatch)", async () => {
    const server = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    const offer = await server.startRegistration({
      scope: SCOPE,
      credentials: [bound()],
    });
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const publicJwk = await exportJWK(publicKey);
    const jwt = await signRegistrationJwt({
      privateKey,
      publicJwk,
      alg: "ES256",
      challenge: "wrong",
    });
    const res = await server.completeRegistration(reqRegister(offer.sessionId, jwt));
    expectErr(res.outcome, "challenge_mismatch");
    expect(res.response.status).toBe(401);
  });

  it("accepts a JWT with no aud and no iat (spec-conformant real-Chrome shape)", async () => {
    const server = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    const offer = await server.startRegistration({
      scope: SCOPE,
      credentials: [bound()],
    });
    const challenge = matchOne(
      headerVal(offer.additions.headers, "sec-session-registration"),
      /challenge="([^"]+)"/,
    );
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const publicJwk = await exportJWK(publicKey);
    const jwt = await new SignJWT({})
      .setProtectedHeader({ alg: "ES256", typ: "dbsc+jwt", jwk: publicJwk })
      .setJti(challenge)
      .sign(privateKey);
    const res = await server.completeRegistration(reqRegister(offer.sessionId, jwt));
    expectOk(res.outcome);
  });

  it("rejects a JWT with the wrong typ", async () => {
    const server = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    const offer = await server.startRegistration({
      scope: SCOPE,
      credentials: [bound()],
    });
    const challenge = matchOne(
      headerVal(offer.additions.headers, "sec-session-registration"),
      /challenge="([^"]+)"/,
    );
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const publicJwk = await exportJWK(publicKey);
    const jwt = await new SignJWT({})
      .setProtectedHeader({ alg: "ES256", typ: "jwt", jwk: publicJwk })
      .setJti(challenge)
      .sign(privateKey);
    const res = await server.completeRegistration(reqRegister(offer.sessionId, jwt));
    expectErr(res.outcome, "typ_invalid");
  });

  it("rejects bad authorization claim", async () => {
    const server = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    const offer = await server.startRegistration({
      scope: SCOPE,
      credentials: [bound()],
      authorization: "auth-code-123",
    });
    const challenge = matchOne(
      headerVal(offer.additions.headers, "sec-session-registration"),
      /challenge="([^"]+)"/,
    );
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const publicJwk = await exportJWK(publicKey);
    const jwt = await new SignJWT({ authorization: "wrong-code" })
      .setProtectedHeader({ alg: "ES256", typ: "dbsc+jwt", jwk: publicJwk })
      .setIssuedAt()
      .setAudience(ORIGIN)
      .setJti(challenge)
      .sign(privateKey);
    const res = await server.completeRegistration(reqRegister(offer.sessionId, jwt));
    expectErr(res.outcome, "authorization_mismatch");
  });

  it("rejects JWK carrying private material (d)", async () => {
    const server = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    const offer = await server.startRegistration({
      scope: SCOPE,
      credentials: [bound()],
    });
    const challenge = matchOne(
      headerVal(offer.additions.headers, "sec-session-registration"),
      /challenge="([^"]+)"/,
    );
    const { privateKey } = await generateKeyPair("ES256");
    const privateJwk = await exportJWK(privateKey); // contains "d"
    expect("d" in privateJwk).toBe(true);
    const jwt = await new SignJWT({})
      .setProtectedHeader({ alg: "ES256", typ: "dbsc+jwt", jwk: privateJwk })
      .setIssuedAt()
      .setAudience(ORIGIN)
      .setJti(challenge)
      .sign(privateKey);
    const res = await server.completeRegistration(reqRegister(offer.sessionId, jwt));
    expectErr(res.outcome, "missing_jwk_header");
  });

  it("rejects missing pending cookie", async () => {
    const server = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    const res = await server.completeRegistration(
      new Request(ORIGIN, {
        method: "POST",
        headers: { "sec-session-response": "irrelevant" },
      }),
    );
    expectErr(res.outcome, "no_session_id");
  });

  it("rejects refresh without session-id header", async () => {
    const server = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    const res = await server.refresh(new Request(ORIGIN, { method: "POST" }));
    expectErr(res.outcome, "no_session_id");
  });

  it("rejects expired pending registration", async () => {
    let t = 1_700_000_000;
    const server = createDbscServer({
      origin: ORIGIN,
      store: new MemoryStore(),
      pendingTtlSec: 10,
      now: () => t,
    });
    const offer = await server.startRegistration({
      scope: SCOPE,
      credentials: [bound()],
    });
    const challenge = matchOne(
      headerVal(offer.additions.headers, "sec-session-registration"),
      /challenge="([^"]+)"/,
    );
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const publicJwk = await exportJWK(publicKey);
    t += 3600; // far past pending TTL
    const jwt = await new SignJWT({})
      .setProtectedHeader({ alg: "ES256", typ: "dbsc+jwt", jwk: publicJwk })
      .setJti(challenge)
      .sign(privateKey);
    const res = await server.completeRegistration(reqRegister(offer.sessionId, jwt));
    expectErr(res.outcome, "pending_expired");
  });
});

// ─── Hooks ──────────────────────────────────────────────────────────────

describe("hooks", () => {
  it("validateClaims hook can deny", async () => {
    const hook = vi.fn(async () => ({
      ok: false as const,
      error: { kind: "validate_claims_failed" as const, reason: "tenant mismatch" },
    }));
    const server = createDbscServer({
      origin: ORIGIN,
      store: new MemoryStore(),
      hooks: { validateClaims: hook },
    });
    const offer = await server.startRegistration({
      scope: SCOPE,
      credentials: [bound()],
    });
    const challenge = matchOne(
      headerVal(offer.additions.headers, "sec-session-registration"),
      /challenge="([^"]+)"/,
    );
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const publicJwk = await exportJWK(publicKey);
    const jwt = await signRegistrationJwt({
      privateKey,
      publicJwk,
      alg: "ES256",
      challenge,
    });
    const res = await server.completeRegistration(reqRegister(offer.sessionId, jwt));
    expectErr(res.outcome, "validate_claims_failed");
    expect(hook).toHaveBeenCalledOnce();
  });

  it("beforeRefresh hook can deny and revoke", async () => {
    const events: DbscEvent[] = [];
    const server = createDbscServer({
      origin: ORIGIN,
      store: new MemoryStore(),
      onEvent: (e) => events.push(e),
      hooks: {
        beforeRefresh: async () => ({
          allow: false,
          reason: "user_locked",
          revoke: true,
        }),
      },
    });
    const { session, privateKey } = await fullRegister(server);

    // First call gets a challenge…
    const ch = await server.refresh(
      new Request(ORIGIN, {
        method: "POST",
        headers: { "sec-session-id": session.id },
      }),
    );
    const refreshChallenge = matchOne(
      ch.response.headers.get("sec-session-challenge")!,
      /^"([^"]+)";id=/,
    );
    // …then the proof is denied by the hook.
    const refreshJwt = await signRefreshJwt({
      privateKey,
      alg: "ES256",
      challenge: refreshChallenge,
    });
    const res = await server.refresh(
      new Request(ORIGIN, {
        method: "POST",
        headers: {
          "sec-session-id": session.id,
          "sec-session-response": refreshJwt,
        },
      }),
    );
    expectErr(res.outcome, "refresh_denied");

    // Session is gone post-revoke.
    expect(await server.getSession(session.id)).toBeNull();
  });
});

// ─── requireRefresh (server-initiated step-up) ─────────────────────────

describe("requireRefresh", () => {
  it("forces a refresh round-trip on the next sensitive request", async () => {
    const events: DbscEvent[] = [];
    const server = createDbscServer({
      origin: ORIGIN,
      store: new MemoryStore(),
      onEvent: (e) => events.push(e),
    });
    const { session, privateKey } = await fullRegister(server);

    // Integrator calls requireRefresh and applies the additions to a 401.
    const stepUp = await server.requireRefresh(session.id);
    expectOk(stepUp);
    const sensitiveResponse = applyTo(
      new Response("", { status: 401 }),
      stepUp.data,
    );
    const challengeHeader = sensitiveResponse.headers.get("sec-session-challenge");
    expect(challengeHeader).toMatch(/^"[^"]+";id="[^"]+"$/);
    const refreshChallenge = matchOne(challengeHeader!, /^"([^"]+)";id=/);

    // Browser sees the header, drives a refresh with proof of possession.
    const refreshJwt = await signRefreshJwt({
      privateKey,
      alg: "ES256",
      challenge: refreshChallenge,
    });
    const refreshRes = await server.refresh(
      new Request(`${ORIGIN}/.well-known/dbsc/refresh`, {
        method: "POST",
        headers: {
          "sec-session-id": session.id,
          "sec-session-response": refreshJwt,
        },
      }),
    );
    expectOk(refreshRes.outcome);
    expect(refreshRes.outcome.data.session.refreshCount).toBe(1);

    // Telemetry: step-up surfaces as the same protocol event the refresh path uses.
    expect(events.map((e) => e.kind)).toEqual([
      "registration_started",
      "registration_completed",
      "refresh_challenged",
      "refresh_succeeded",
    ]);
  });

  it("returns session_not_found for an unknown id", async () => {
    const server = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    const out = await server.requireRefresh("does-not-exist");
    expectErr(out, "session_not_found");
  });
});

// ─── sweep ──────────────────────────────────────────────────────────────

describe("sweep", () => {
  it("removes expired pending and active sessions", async () => {
    // Anchor server clock to wall-clock so JWT iat checks pass during setup,
    // then advance the clock past all TTLs before sweeping.
    let t = Math.floor(Date.now() / 1000);
    const store = new MemoryStore();
    const server = createDbscServer({
      origin: ORIGIN,
      store,
      now: () => t,
      pendingTtlSec: 10,
      sessionTtlSec: 60,
    });
    // One pending that will expire.
    await server.startRegistration({ scope: SCOPE, credentials: [bound("a", "v1")] });
    // One active that will expire.
    await fullRegister(server, "b", "v2");
    t += 3600;
    const removed = await server.sweep();
    expect(removed).toBe(2);
  });
});

// ─── applyTo ────────────────────────────────────────────────────────────

describe("applyTo", () => {
  it("merges additions without clobbering Set-Cookie", () => {
    const original = new Response("body", {
      status: 200,
      headers: { "set-cookie": "existing=1" },
    });
    const merged = applyTo(original, {
      headers: [
        ["set-cookie", "added=2"],
        ["x-custom", "v"],
      ],
    });
    const cookies = merged.headers.getSetCookie();
    expect(cookies).toContain("existing=1");
    expect(cookies).toContain("added=2");
    expect(merged.headers.get("x-custom")).toBe("v");
  });
});

// ─── helpers ────────────────────────────────────────────────────────────

function expectOk<T>(o: Outcome<T>): asserts o is { ok: true; data: T } {
  if (!o.ok) throw new Error(`expected ok, got error: ${o.error.kind}`);
}

function expectErr<T>(
  o: Outcome<T>,
  kind: string,
): asserts o is { ok: false; error: { kind: string } } {
  expect(o.ok).toBe(false);
  if (o.ok) throw new Error("unreachable");
  expect(o.error.kind).toBe(kind);
}

function headerVal(
  headers: ReadonlyArray<readonly [string, string]>,
  name: string,
): string {
  const entry = headers.find(([n]) => n === name);
  if (!entry) throw new Error(`header ${name} not found`);
  return entry[1];
}

function matchOne(s: string, re: RegExp): string {
  const m = re.exec(s);
  if (!m || !m[1]) throw new Error(`no match for ${re} in ${s}`);
  return m[1];
}

function reqRegister(sessionId: string, jwt: string): Request {
  return new Request(`${ORIGIN}/.well-known/dbsc/register`, {
    method: "POST",
    headers: {
      cookie: `dbsc-pending-id=${sessionId}`,
      "sec-session-response": jwt,
    },
  });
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

async function registerAndGetSession<TMeta>(
  server: ReturnType<typeof createDbscServer<TMeta>>,
  offer: { sessionId: string; additions: { headers: ReadonlyArray<readonly [string, string]> } },
): Promise<ActiveSession<TMeta>> {
  const challenge = matchOne(
    headerVal(offer.additions.headers, "sec-session-registration"),
    /challenge="([^"]+)"/,
  );
  const { publicKey, privateKey } = await generateKeyPair("ES256");
  const publicJwk = await exportJWK(publicKey);
  const jwt = await signRegistrationJwt({
    privateKey,
    publicJwk,
    alg: "ES256",
    challenge,
  });
  const res = await server.completeRegistration(reqRegister(offer.sessionId, jwt));
  expectOk(res.outcome);
  return res.outcome.data.session;
}

async function fullRegister(
  server: ReturnType<typeof createDbscServer>,
  name = "sid",
  value = "session-token-xyz",
): Promise<{ session: ActiveSession; privateKey: KeyLike }> {
  const offer = await server.startRegistration({
    scope: SCOPE,
    credentials: [bound(name, value)],
  });
  const challenge = matchOne(
    headerVal(offer.additions.headers, "sec-session-registration"),
    /challenge="([^"]+)"/,
  );
  const { publicKey, privateKey } = await generateKeyPair("ES256");
  const publicJwk = await exportJWK(publicKey);
  const jwt = await signRegistrationJwt({
    privateKey,
    publicJwk,
    alg: "ES256",
    challenge,
  });
  const res = await server.completeRegistration(reqRegister(offer.sessionId, jwt));
  expectOk(res.outcome);
  return { session: res.outcome.data.session, privateKey };
}
