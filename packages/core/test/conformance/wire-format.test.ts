/**
 * Wire-format conformance snapshots.
 *
 * Each test produces a stable byte-level representation of what the library
 * emits in a specific protocol step and compares it to a file snapshot.
 * Regressions and spec-drift surface as snapshot diffs.
 *
 * Determinism is achieved by injecting `now`, `random`, and
 * `sessionIdGenerator` — these are the only sources of run-to-run variance
 * in the protocol path.
 *
 * To update snapshots after a deliberate change:
 *   npx vitest run --update test/conformance/wire-format.test.ts
 *
 * Snapshots live in `test/conformance/snapshots/` and SHOULD be reviewed in
 * code review — every diff is a wire-format change.
 */

import { describe, expect, it } from "vitest";
import {
  SignJWT,
  exportJWK,
  generateKeyPair,
  type KeyLike,
} from "jose";
import {
  createDbscServer,
  MemoryStore,
  type BoundCredential,
  type SessionScope,
} from "../../src/index.js";
import {
  fixedClock,
  fixedRandom,
  fixedSessionIdGenerator,
  snapshotAdditions,
  snapshotResponse,
} from "./deterministic.js";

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

function buildServer(overrides: { protocolEra?: "ot-2024" | "wd-2025" } = {}) {
  return createDbscServer({
    origin: ORIGIN,
    store: new MemoryStore(),
    now: fixedClock,
    random: fixedRandom(),
    sessionIdGenerator: fixedSessionIdGenerator(),
    ...overrides,
  });
}

// ─── Registration offer (wd-2025) ───────────────────────────────────────

describe("registration offer", () => {
  it("emits stable wd-2025 wire format", async () => {
    const server = buildServer();
    const offer = await server.startRegistration({
      scope: SCOPE,
      credentials: [CRED],
      userId: "user-42",
    });
    await expect(
      snapshotAdditions(offer.additions.headers),
    ).toMatchFileSnapshot("./snapshots/registration-offer-wd-2025.txt");
  });

  it("emits stable ot-2024 wire format", async () => {
    const server = buildServer({ protocolEra: "ot-2024" });
    const offer = await server.startRegistration({
      scope: SCOPE,
      credentials: [CRED],
      userId: "user-42",
    });
    await expect(
      snapshotAdditions(offer.additions.headers),
    ).toMatchFileSnapshot("./snapshots/registration-offer-ot-2024.txt");
  });

  it("emits stable wire format with authorization code", async () => {
    const server = buildServer();
    const offer = await server.startRegistration({
      scope: SCOPE,
      credentials: [CRED],
      authorization: "auth-code-xyz",
    });
    await expect(
      snapshotAdditions(offer.additions.headers),
    ).toMatchFileSnapshot("./snapshots/registration-offer-with-auth.txt");
  });
});

// ─── Successful registration response ───────────────────────────────────

describe("completeRegistration success response", () => {
  it("emits stable session-config JSON + bound cookie", async () => {
    const server = buildServer();
    const { sessionId, jwt } = await primeRegistration(server);
    const res = await server.completeRegistration(
      new Request(`${ORIGIN}/.well-known/dbsc/register`, {
        method: "POST",
        headers: {
          cookie: `dbsc-pending-id=${sessionId}`,
          "sec-session-response": jwt,
        },
      }),
    );
    await expect(
      await snapshotResponse(res.response),
    ).toMatchFileSnapshot("./snapshots/complete-registration-success.txt");
  });
});

// ─── Refresh challenge round ────────────────────────────────────────────

describe("refresh handshake", () => {
  it("emits stable 401 challenge response", async () => {
    const server = buildServer();
    const { sessionId } = await primeActive(server);
    const res = await server.refresh(
      new Request(`${ORIGIN}/.well-known/dbsc/refresh`, {
        method: "POST",
        headers: { "sec-session-id": sessionId },
      }),
    );
    await expect(
      await snapshotResponse(res.response),
    ).toMatchFileSnapshot("./snapshots/refresh-challenge.txt");
  });
});

// ─── Error responses ────────────────────────────────────────────────────

describe("error responses", () => {
  it("rejects replayed challenge with stable 401 body", async () => {
    const server = buildServer();
    const { sessionId } = await primeRegistration(server);
    // Hand the server a JWT signed against the WRONG challenge.
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const publicJwk = await exportJWK(publicKey);
    const bogus = await new SignJWT({})
      .setProtectedHeader({ alg: "ES256", typ: "dbsc+jwt", jwk: publicJwk })
      .setJti("never-issued-this")
      .sign(privateKey);
    const res = await server.completeRegistration(
      new Request(`${ORIGIN}/.well-known/dbsc/register`, {
        method: "POST",
        headers: {
          cookie: `dbsc-pending-id=${sessionId}`,
          "sec-session-response": bogus,
        },
      }),
    );
    await expect(
      await snapshotResponse(res.response),
    ).toMatchFileSnapshot("./snapshots/error-challenge-mismatch.txt");
  });

  it("rejects missing pending cookie with stable 400 body", async () => {
    const server = buildServer();
    const res = await server.completeRegistration(
      new Request(`${ORIGIN}/.well-known/dbsc/register`, {
        method: "POST",
        headers: { "sec-session-response": "irrelevant" },
      }),
    );
    await expect(
      await snapshotResponse(res.response),
    ).toMatchFileSnapshot("./snapshots/error-no-session-id.txt");
  });
});

// ─── helpers ────────────────────────────────────────────────────────────

async function primeRegistration(
  server: ReturnType<typeof buildServer>,
): Promise<{ sessionId: string; jwt: string; privateKey: KeyLike }> {
  const offer = await server.startRegistration({
    scope: SCOPE,
    credentials: [CRED],
    userId: "user-42",
  });
  const challenge = matchOne(
    headerValue(offer.additions.headers, "sec-session-registration"),
    /challenge="([^"]+)"/,
  );
  const { publicKey, privateKey } = await generateKeyPair("ES256");
  const publicJwk = await exportJWK(publicKey);
  const jwt = await new SignJWT({})
    .setProtectedHeader({ alg: "ES256", typ: "dbsc+jwt", jwk: publicJwk })
    .setJti(challenge)
    .sign(privateKey);
  return { sessionId: offer.sessionId, jwt, privateKey };
}

async function primeActive(
  server: ReturnType<typeof buildServer>,
): Promise<{ sessionId: string; privateKey: KeyLike }> {
  const { sessionId, jwt, privateKey } = await primeRegistration(server);
  const res = await server.completeRegistration(
    new Request(`${ORIGIN}/.well-known/dbsc/register`, {
      method: "POST",
      headers: {
        cookie: `dbsc-pending-id=${sessionId}`,
        "sec-session-response": jwt,
      },
    }),
  );
  if (!res.outcome.ok) throw new Error("priming failed");
  return { sessionId, privateKey };
}

function headerValue(
  headers: ReadonlyArray<readonly [string, string]>,
  name: string,
): string {
  const found = headers.find(([n]) => n === name);
  if (!found) throw new Error(`header ${name} not present`);
  return found[1];
}

function matchOne(s: string, re: RegExp): string {
  const m = re.exec(s);
  if (!m || m[1] === undefined) throw new Error(`no match for ${re}`);
  return m[1];
}
