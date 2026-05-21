import { describe, expect, it } from "vitest";
import { Hono } from "hono";
import {
  SignJWT,
  exportJWK,
  generateKeyPair,
  type KeyLike,
} from "jose";
import {
  MemoryStore,
  applyTo,
  createDbscServer,
  type BoundCredential,
  type RegistrationOffer,
  type SessionScope,
} from "@platform-sec/dbsc";
import { attachRegistrationOffer, dbscRouter } from "../src/index.js";

const ORIGIN = "https://app.example.test";

const SCOPE: SessionScope = {
  origin: ORIGIN,
  includeSite: false,
  rules: [{ type: "include", domain: "app.example.test", path: "/app" }],
};

function bound(name = "sid", value = "session-token-xyz"): BoundCredential {
  return { type: "cookie", name, value, attributes: {} };
}

function buildApp() {
  const dbsc = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
  const app = new Hono();

  app.post("/login", async (c) => {
    const offer = await dbsc.startRegistration({
      scope: SCOPE,
      credentials: [bound("sid", "session-token-xyz")],
      userId: "user-42",
    });
    attachRegistrationOffer(c, offer);
    c.header("set-cookie", "app_session=login-1; Path=/; HttpOnly", { append: true });
    return c.json({ ok: true, sessionId: offer.sessionId });
  });

  app.route("/", dbscRouter(dbsc));

  return { app, dbsc };
}

describe("@platform-sec/dbsc-hono", () => {
  it("end-to-end: login attaches offer, browser completes registration, refresh roundtrips", async () => {
    const { app } = buildApp();

    // 1) Login: app handler emits Sec-Session-Registration + pending cookie alongside its own Set-Cookie.
    const loginRes = await app.request("/login", { method: "POST" });
    expect(loginRes.status).toBe(200);
    const regHeader = loginRes.headers.get("sec-session-registration");
    expect(regHeader).not.toBeNull();
    const challenge = matchOne(regHeader!, /challenge="([^"]+)"/);

    const setCookies = loginRes.headers.getSetCookie();
    // App-supplied cookie is preserved alongside the pending cookie.
    expect(setCookies.some((c) => c.startsWith("app_session=login-1"))).toBe(true);
    const pendingCookie = setCookies.find((c) => c.startsWith("dbsc-pending-id="));
    expect(pendingCookie).toBeDefined();
    const sessionId = matchOne(pendingCookie!, /^dbsc-pending-id=([^;]+)/);

    // 2) Complete registration via the mounted router.
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const publicJwk = await exportJWK(publicKey);
    const regJwt = await signRegistrationJwt({
      privateKey,
      publicJwk,
      alg: "ES256",
      challenge,
    });
    const completeRes = await app.request("/.well-known/dbsc/register", {
      method: "POST",
      headers: {
        cookie: `dbsc-pending-id=${sessionId}`,
        "sec-session-response": regJwt,
      },
    });
    expect(completeRes.status).toBe(200);
    const completeCookies = completeRes.headers.getSetCookie();
    expect(completeCookies.some((c) => c.startsWith("sid=session-token-xyz"))).toBe(true);

    // 3) Refresh round 1: no proof → 401 with Sec-Session-Challenge.
    const challRes = await app.request("/.well-known/dbsc/refresh", {
      method: "POST",
      headers: { "sec-session-id": sessionId },
    });
    expect(challRes.status).toBe(401);
    const refreshChallenge = matchOne(
      challRes.headers.get("sec-session-challenge")!,
      /^"([^"]+)";id=/,
    );

    // 4) Refresh round 2: signed JWT → 200 + reissued bound cookie.
    const refreshJwt = await signRefreshJwt({
      privateKey,
      alg: "ES256",
      challenge: refreshChallenge,
    });
    const refreshRes = await app.request("/.well-known/dbsc/refresh", {
      method: "POST",
      headers: {
        "sec-session-id": sessionId,
        "sec-session-response": refreshJwt,
      },
    });
    expect(refreshRes.status).toBe(200);
    expect(
      refreshRes.headers.getSetCookie().some((c) => c.startsWith("sid=session-token-xyz")),
    ).toBe(true);
  });

  it("registration without a pending cookie returns the core's typed error response", async () => {
    const { app } = buildApp();
    const res = await app.request("/.well-known/dbsc/register", {
      method: "POST",
      headers: { "sec-session-response": "irrelevant" },
    });
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("no_session_id");
  });

  it("refresh without sec-session-id returns the core's typed error response", async () => {
    const { app } = buildApp();
    const res = await app.request("/.well-known/dbsc/refresh", { method: "POST" });
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("no_session_id");
  });

  it("router takes its paths from the server — one source of truth", async () => {
    const dbsc = createDbscServer({
      origin: ORIGIN,
      store: new MemoryStore(),
      registrationPath: "/auth/dbsc/register",
      refreshPath: "/auth/dbsc/refresh",
    });
    expect(dbsc.registrationPath).toBe("/auth/dbsc/register");
    expect(dbsc.refreshPath).toBe("/auth/dbsc/refresh");

    const app = new Hono();
    app.route("/", dbscRouter(dbsc));

    const offer: RegistrationOffer = await dbsc.startRegistration({
      scope: SCOPE,
      credentials: [bound()],
    });
    const regHeaderEntry = offer.additions.headers.find(
      ([name]) => name === "sec-session-registration",
    );
    expect(regHeaderEntry).toBeDefined();
    expect(regHeaderEntry![1]).toContain('path="/auth/dbsc/register"');

    // Default paths must not be mounted.
    const defaultPathRes = await app.request("/.well-known/dbsc/refresh", { method: "POST" });
    expect(defaultPathRes.status).toBe(404);

    // The custom path the server advertises is the one the router mounts.
    const customRes = await app.request(dbsc.refreshPath, { method: "POST" });
    expect(customRes.status).toBe(400); // no_session_id from core
  });

  it("server-initiated step-up via requireRefresh + applyTo: 401 carries the challenge, refresh round-trips through dbscRouter", async () => {
    // Wire an app that exposes a sensitive route gated by requireRefresh.
    // The handler returns a 401 with the Sec-Session-Challenge header
    // merged in via applyTo; the browser is then expected to drive a
    // refresh through the mounted dbscRouter and retry the original
    // request. We assert all three legs end-to-end.
    const dbsc = createDbscServer({ origin: ORIGIN, store: new MemoryStore() });
    const app = new Hono();

    app.post("/login", async (c) => {
      const offer = await dbsc.startRegistration({
        scope: SCOPE,
        credentials: [bound("sid", "session-token-xyz")],
        userId: "user-step-up",
      });
      attachRegistrationOffer(c, offer);
      return c.json({ ok: true, sessionId: offer.sessionId });
    });

    // Sensitive route: requires the integrator to perform a fresh
    // refresh handshake before honoring the request.
    app.post("/transfer", async (c) => {
      const sessionId = c.req.header("sec-session-id");
      if (!sessionId) return c.text("missing session", 401);
      const stepUp = await dbsc.requireRefresh(sessionId);
      if (!stepUp.ok) return c.text("session unknown", 401);
      return applyTo(
        new Response("step-up required", { status: 401 }),
        stepUp.data,
      );
    });

    app.route("/", dbscRouter(dbsc));

    // 1) Login → registration handshake → active session.
    const loginRes = await app.request("/login", { method: "POST" });
    const setCookies = loginRes.headers.getSetCookie();
    const pendingCookie = setCookies.find((c) => c.startsWith("dbsc-pending-id="));
    expect(pendingCookie).toBeDefined();
    const sessionId = matchOne(pendingCookie!, /^dbsc-pending-id=([^;]+)/);
    const regHeader = loginRes.headers.get("sec-session-registration")!;
    const regChallenge = matchOne(regHeader, /challenge="([^"]+)"/);

    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const publicJwk = await exportJWK(publicKey);
    const regJwt = await signRegistrationJwt({
      privateKey,
      publicJwk,
      alg: "ES256",
      challenge: regChallenge,
    });
    const completeRes = await app.request("/.well-known/dbsc/register", {
      method: "POST",
      headers: {
        cookie: `dbsc-pending-id=${sessionId}`,
        "sec-session-response": regJwt,
      },
    });
    expect(completeRes.status).toBe(200);

    // 2) Hit the sensitive route. requireRefresh stamps a pending
    // challenge on the session and the handler emits 401 +
    // Sec-Session-Challenge via applyTo.
    const transferRes = await app.request("/transfer", {
      method: "POST",
      headers: { "sec-session-id": sessionId },
    });
    expect(transferRes.status).toBe(401);
    const challengeHeader = transferRes.headers.get("sec-session-challenge");
    expect(challengeHeader).not.toBeNull();
    const stepUpChallenge = matchOne(challengeHeader!, /^"([^"]+)";id=/);
    const challengeSessionId = matchOne(challengeHeader!, /;id="([^"]+)"$/);
    expect(challengeSessionId).toBe(sessionId);

    // 3) Browser refreshes against the bound key; dbscRouter handles it.
    // After this round-trip the session can serve the original request.
    const refreshJwt = await signRefreshJwt({
      privateKey,
      alg: "ES256",
      challenge: stepUpChallenge,
    });
    const refreshRes = await app.request("/.well-known/dbsc/refresh", {
      method: "POST",
      headers: {
        "sec-session-id": sessionId,
        "sec-session-response": refreshJwt,
      },
    });
    expect(refreshRes.status).toBe(200);
    expect(
      refreshRes.headers.getSetCookie().some((c) => c.startsWith("sid=session-token-xyz")),
    ).toBe(true);

    // After the step-up the session has consumed the challenge — issuing
    // the request again would queue a new step-up, not silently succeed.
    // We don't replay it here because the integrator's policy may differ
    // (e.g. mark a short-lived "fresh-proof" window). The protocol
    // contract we verify is: 401-with-challenge → refresh → success.
  });

  it("attachRegistrationOffer appends Set-Cookie without clobbering existing cookies", async () => {
    const app = new Hono();
    app.get("/x", (c) => {
      attachRegistrationOffer(c, {
        sessionId: "irrelevant",
        additions: {
          headers: [
            ["set-cookie", "added=1"],
            ["sec-session-registration", '("ES256");path="/r";challenge="abc"'],
          ],
        },
      });
      c.header("set-cookie", "existing=1", { append: true });
      return c.text("ok");
    });
    const res = await app.request("/x");
    const cookies = res.headers.getSetCookie();
    expect(cookies).toContain("added=1");
    expect(cookies).toContain("existing=1");
    expect(res.headers.get("sec-session-registration")).toContain("ES256");
  });
});

// ─── helpers ────────────────────────────────────────────────────────────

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
