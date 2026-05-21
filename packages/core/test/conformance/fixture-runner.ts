/**
 * Conformance-fixture replay runner.
 *
 * A fixture is a JSON file under `test/conformance/fixtures/` describing a
 * full registration handshake: server configuration, the offer inputs, the
 * JWT presented by the browser, and the expected response shape.
 *
 * Two fixture modes:
 *
 *   1. `synthesize` mode — the runner generates a fresh keypair at test
 *      time and signs the JWT according to the fixture's parameters. Use
 *      this for spec-derived scenarios where we control exactly what the
 *      browser would send (correct or maliciously-crafted).
 *
 *   2. `captured` mode — the fixture carries a verbatim JWT captured from
 *      a real Chrome session (e.g. via `chrome://net-export`). The runner
 *      replays it byte-for-byte. Use this to lock down compatibility with
 *      real Chrome traffic. Requires the corresponding public JWK to also
 *      be in the fixture (since the captured JWT references it).
 *
 * Adding a real-Chrome fixture (workflow):
 *   1. Run a DBSC-enabled Chrome against a test server.
 *   2. Open `chrome://net-export` → "Start Logging to Disk".
 *   3. Reproduce the protocol step (e.g. registration).
 *   4. Stop logging; extract the `Sec-Session-Response` header value
 *      and the issued challenge from the captured HAR-like JSON.
 *   5. Build a fixture JSON; set `captured` mode; include the JWT plus
 *      the JWK that was advertised in the JWT header.
 *   6. Drop the file in `fixtures/`; `fixtures.test.ts` picks it up
 *      automatically.
 */

import { expect } from "vitest";
import { SignJWT, exportJWK, generateKeyPair, type KeyLike } from "jose";
import {
  createDbscServer,
  MemoryStore,
  type ActiveSession,
  type Algorithm,
  type BoundCredential,
  type PendingRegistration,
  type ProtocolEra,
  type SessionScope,
} from "../../src/index.js";
import { fixedRandom } from "./deterministic.js";

export interface RegistrationFixture {
  /** Discriminator. Optional for backwards compat — defaults to "registration". */
  kind?: "registration";
  name: string;
  description: string;
  config: {
    origin: string;
    protocolEra?: ProtocolEra;
    algorithms?: Algorithm[];
    pendingCookieName?: string;
    registrationPath?: string;
    refreshPath?: string;
    now: number;
    randomSeed: number;
    sessionId: string;
  };
  registration: {
    scope: SessionScope;
    credentials: BoundCredential[];
    authorization?: string;
    userId?: string;
  };
  jwt:
    | {
        mode: "synthesize";
        alg: Algorithm;
        /** Override `typ` in the JWT protected header (default: "dbsc+jwt"). */
        typOverride?: string;
        /** Override the challenge in the JWT (default: use issued challenge). */
        challengeOverride?: string;
        /** Override the authorization claim (default: registration's authorization). */
        authorizationOverride?: string;
        /** Emit a JWK in the header that includes private material. */
        smugglePrivateMaterial?: boolean;
      }
    | {
        mode: "captured";
        /** Verbatim JWT as captured from a real browser session. */
        token: string;
        /** Public JWK the captured JWT references in its header. */
        jwk: JsonWebKey;
        /** Algorithm that signed the captured JWT. */
        alg: Algorithm;
        /** Challenge that was issued at capture time. The runner forces this. */
        challenge: string;
      };
  expect: {
    status: number;
    outcomeOk: boolean;
    errorKind?: string;
  };
}

/**
 * Replay of a refresh round-trip against a pre-seeded active session.
 *
 * Captured-mode only for now: the runner seeds the store with an active
 * session carrying the pinned public key and the issued pending challenge,
 * then sends the captured proof JWT to the refresh endpoint.
 */
export interface RefreshFixture {
  kind: "refresh";
  name: string;
  description: string;
  config: {
    origin: string;
    protocolEra?: ProtocolEra;
    algorithms?: Algorithm[];
    refreshPath?: string;
    now: number;
    sessionId: string;
  };
  session: {
    scope: SessionScope;
    credentials: BoundCredential[];
    publicKeyJwk: JsonWebKey;
    algorithm: Algorithm;
    userId?: string;
    /** Issued-at on the session record (Unix seconds). */
    createdAt: number;
    /** Expiry on the session record (Unix seconds). */
    expiresAt: number;
    /** When the pending challenge was issued (Unix seconds). */
    challengeIssuedAt: number;
  };
  jwt: {
    mode: "captured";
    token: string;
    /** Challenge value that was outstanding when the JWT was signed. */
    challenge: string;
  };
  expect: {
    status: number;
    outcomeOk: boolean;
    errorKind?: string;
  };
}

export type Fixture = RegistrationFixture | RefreshFixture;

export async function runFixture(fx: Fixture): Promise<void> {
  if (fx.kind === "refresh") {
    return await runRefreshFixture(fx);
  }
  return await runRegistrationFixture(fx);
}

export async function runRegistrationFixture(fx: RegistrationFixture): Promise<void> {
  if (fx.jwt.mode === "captured") {
    return await runCapturedFixture(fx);
  }
  return await runSynthesizedFixture(fx);
}

async function runCapturedFixture(fx: RegistrationFixture): Promise<void> {
  if (fx.jwt.mode !== "captured") throw new Error("unreachable");
  const era = fx.config.protocolEra ?? "wd-2025";
  const pendingCookieName = fx.config.pendingCookieName ?? "dbsc-pending-id";

  // Captured mode bypasses startRegistration entirely. The captured challenge
  // may not be in our challenge format (drubery uses random letters, we use
  // hex), so we pre-seed the store with a pending record carrying it.
  const store = new MemoryStore();
  const server = buildServerForFixture(fx, store);

  const pending: PendingRegistration = {
    state: "pending",
    id: fx.config.sessionId,
    scope: fx.registration.scope,
    credentials: fx.registration.credentials,
    ...(fx.registration.authorization !== undefined
      ? { authorization: fx.registration.authorization }
      : {}),
    challenge: fx.jwt.challenge,
    ...(fx.registration.userId !== undefined ? { userId: fx.registration.userId } : {}),
    createdAt: fx.config.now,
    expiresAt: fx.config.now + 3600,
  };
  const put = await store.putPending({ record: pending });
  if (!put.ok) throw new Error("could not seed pending record");

  const result = await server.completeRegistration(
    new Request(
      `${fx.config.origin}${fx.config.registrationPath ?? "/.well-known/dbsc/register"}`,
      {
        method: "POST",
        headers: {
          cookie: `${pendingCookieName}=${fx.config.sessionId}`,
          [era === "ot-2024" ? "secure-session-response" : "sec-session-response"]: fx.jwt.token,
        },
      },
    ),
  );

  expect(result.response.status).toBe(fx.expect.status);
  expect(result.outcome.ok).toBe(fx.expect.outcomeOk);
  if (!fx.expect.outcomeOk && fx.expect.errorKind) {
    if (result.outcome.ok) throw new Error(`expected error ${fx.expect.errorKind}, got ok`);
    expect(result.outcome.error.kind).toBe(fx.expect.errorKind);
  }
}

async function runRefreshFixture(fx: RefreshFixture): Promise<void> {
  const era = fx.config.protocolEra ?? "wd-2025";
  const store = new MemoryStore();
  const server = createDbscServer({
    origin: fx.config.origin,
    store,
    ...(fx.config.protocolEra !== undefined ? { protocolEra: fx.config.protocolEra } : {}),
    ...(fx.config.algorithms !== undefined ? { algorithms: fx.config.algorithms } : {}),
    ...(fx.config.refreshPath !== undefined ? { refreshPath: fx.config.refreshPath } : {}),
    now: () => fx.config.now,
    sessionIdGenerator: () => fx.config.sessionId,
  });

  const active: ActiveSession = {
    state: "active",
    id: fx.config.sessionId,
    publicKeyJwk: fx.session.publicKeyJwk,
    algorithm: fx.session.algorithm,
    scope: fx.session.scope,
    credentials: fx.session.credentials,
    pendingChallenge: { value: fx.jwt.challenge, issuedAt: fx.session.challengeIssuedAt },
    ...(fx.session.userId !== undefined ? { userId: fx.session.userId } : {}),
    createdAt: fx.session.createdAt,
    expiresAt: fx.session.expiresAt,
    lastRefreshedAt: null,
    refreshCount: 0,
  };
  const put = await store.putActive({ record: active });
  if (!put.ok) throw new Error("could not seed active session");

  // `sec-session-id` is the request header in both eras; only the
  // response-side prefix changed between OT-2024 and WD-2025.
  const sessionIdHeader = "sec-session-id";
  const responseHeader = era === "ot-2024" ? "secure-session-response" : "sec-session-response";

  const result = await server.refresh(
    new Request(`${fx.config.origin}${fx.config.refreshPath ?? "/.well-known/dbsc/refresh"}`, {
      method: "POST",
      headers: {
        [sessionIdHeader]: fx.config.sessionId,
        [responseHeader]: fx.jwt.token,
      },
    }),
  );

  expect(result.response.status).toBe(fx.expect.status);
  expect(result.outcome.ok).toBe(fx.expect.outcomeOk);
  if (!fx.expect.outcomeOk && fx.expect.errorKind) {
    if (result.outcome.ok) throw new Error(`expected error ${fx.expect.errorKind}, got ok`);
    expect(result.outcome.error.kind).toBe(fx.expect.errorKind);
  }
}

async function runSynthesizedFixture(fx: RegistrationFixture): Promise<void> {
  if (fx.jwt.mode !== "synthesize") throw new Error("unreachable");
  const era = fx.config.protocolEra ?? "wd-2025";
  const pendingCookieName = fx.config.pendingCookieName ?? "dbsc-pending-id";

  const server = buildServerForFixture(fx, new MemoryStore(), fixedRandom(fx.config.randomSeed));

  const offer = await server.startRegistration(fx.registration);

  const regHeaderName =
    era === "ot-2024" ? "secure-session-registration" : "sec-session-registration";
  const regHeader = headerValue(offer.additions.headers, regHeaderName);
  const issuedChallenge = matchOne(regHeader, /challenge="([^"]+)"/);

  const jwt = await synthesize(fx, issuedChallenge);

  const result = await server.completeRegistration(
    new Request(
      `${fx.config.origin}${fx.config.registrationPath ?? "/.well-known/dbsc/register"}`,
      {
        method: "POST",
        headers: {
          cookie: `${pendingCookieName}=${fx.config.sessionId}`,
          [era === "ot-2024" ? "secure-session-response" : "sec-session-response"]: jwt,
        },
      },
    ),
  );

  expect(result.response.status).toBe(fx.expect.status);
  expect(result.outcome.ok).toBe(fx.expect.outcomeOk);
  if (!fx.expect.outcomeOk && fx.expect.errorKind) {
    if (result.outcome.ok) throw new Error(`expected error ${fx.expect.errorKind}, got ok`);
    expect(result.outcome.error.kind).toBe(fx.expect.errorKind);
  }
}

function buildServerForFixture(
  fx: RegistrationFixture,
  store: MemoryStore,
  random?: (n: number) => Uint8Array,
) {
  return createDbscServer({
    origin: fx.config.origin,
    store,
    ...(fx.config.protocolEra !== undefined ? { protocolEra: fx.config.protocolEra } : {}),
    ...(fx.config.algorithms !== undefined ? { algorithms: fx.config.algorithms } : {}),
    ...(fx.config.pendingCookieName !== undefined
      ? { pendingCookieName: fx.config.pendingCookieName }
      : {}),
    ...(fx.config.registrationPath !== undefined
      ? { registrationPath: fx.config.registrationPath }
      : {}),
    ...(fx.config.refreshPath !== undefined ? { refreshPath: fx.config.refreshPath } : {}),
    now: () => fx.config.now,
    ...(random !== undefined ? { random } : {}),
    sessionIdGenerator: () => fx.config.sessionId,
  });
}

async function synthesize(
  fx: RegistrationFixture,
  issuedChallenge: string,
): Promise<string> {
  if (fx.jwt.mode !== "synthesize") throw new Error("unreachable");
  const s = fx.jwt;
  const { publicKey, privateKey } = await generateKeyPair(s.alg);
  const publicJwk = await exportJWK(publicKey);

  const jwk = s.smugglePrivateMaterial
    ? { ...publicJwk, d: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" } // dummy private
    : publicJwk;

  const jti = s.challengeOverride ?? issuedChallenge;
  const auth = s.authorizationOverride ?? fx.registration.authorization;

  // Match the spec-required payload shape: jti, plus authorization if set.
  // No aud, no iat — Chrome doesn't send them and the spec doesn't require them.
  const fullPayload: Record<string, unknown> = {
    jti,
    ...(auth !== undefined ? { authorization: auth } : {}),
  };
  return await new SignJWT(fullPayload)
    .setProtectedHeader({ alg: s.alg, typ: s.typOverride ?? "dbsc+jwt", jwk })
    .sign(privateKey);
}

// ─── helpers ────────────────────────────────────────────────────────────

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

// Silence unused-var lint (KeyLike is used transitively via jose return types).
export type _KeyLikeUsed = KeyLike;
