import {
  jwtVerify,
  importJWK,
  decodeProtectedHeader,
  errors as joseErrors,
  type JWK,
  type JWTPayload,
  type KeyLike,
} from "jose";
import type { Algorithm } from "./types.js";
import type { DbscError } from "./errors.js";

/**
 * Strict verification of a DBSC JWT.
 *
 * Two entry points keep the return types narrow:
 *  - `verifyRegistrationJwt` extracts the JWK from the JWT's `jwk` header,
 *    imports it, verifies the signature, and returns the JWK for the caller
 *    to pin on the active session.
 *  - `verifyRefreshJwt` re-imports the stored JWK and verifies the signature
 *    against it.
 *
 * Checks (matching W3C DBSC § 9.10 — no more, no less):
 *  - header `typ` MUST equal "dbsc+jwt"
 *  - header `alg` ∈ configured `algorithms` whitelist (excludes "none")
 *  - signature verifies under the chosen key
 *  - payload `jti` equals `expectedChallenge`
 *  - payload `authorization` equals `expectedAuthorization` if the latter is
 *    set (i.e. the registration request advertised an authorization code)
 *
 * Notably NOT checked: `aud`, `iat`, `nonce`. The spec doesn't require them
 * and the single-use challenge nonce is the load-bearing replay defense.
 * Integrators with stricter threat models can layer the `validateClaims`
 * hook on top.
 */
export interface VerifyInputBase {
  jwt: string;
  algorithms: ReadonlyArray<Algorithm>;
  expectedChallenge: string;
  expectedAuthorization?: string;
}

export type VerifyRegistrationInput = VerifyInputBase;

export interface VerifyRefreshInput extends VerifyInputBase {
  key: JsonWebKey;
  algorithm: Algorithm;
}

export interface VerifyRegistrationOk {
  ok: true;
  payload: JWTPayload;
  registeredJwk: JsonWebKey;
  algorithm: Algorithm;
}

export interface VerifyRefreshOk {
  ok: true;
  payload: JWTPayload;
  algorithm: Algorithm;
}

export interface VerifyErr {
  ok: false;
  error: DbscError;
}

export async function verifyRegistrationJwt(
  input: VerifyRegistrationInput,
): Promise<VerifyRegistrationOk | VerifyErr> {
  const header = safeDecodeHeader(input.jwt);
  if (!header) return err({ kind: "jwt_invalid_signature" });

  const typCheck = checkTyp(header.typ);
  if (typCheck) return err(typCheck);

  const algCheck = pinAlgorithm(header.alg, input.algorithms);
  if (!algCheck.ok) return algCheck;
  const pinnedAlg = algCheck.alg;

  const jwk = header.jwk;
  if (!jwk || typeof jwk !== "object" || typeof (jwk as JWK).kty !== "string") {
    return err({ kind: "missing_jwk_header" });
  }
  if ("d" in jwk) {
    return err({ kind: "missing_jwk_header" });
  }

  let key: KeyLike | Uint8Array;
  try {
    key = await importJWK(jwk as JWK, pinnedAlg);
  } catch {
    return err({ kind: "missing_jwk_header" });
  }

  const verified = await runJwtVerify(input.jwt, key, pinnedAlg);
  if (!verified.ok) return verified;

  const claimErr = checkClaims(verified.payload, input);
  if (claimErr) return err(claimErr);

  return {
    ok: true,
    payload: verified.payload,
    registeredJwk: jwk,
    algorithm: pinnedAlg,
  };
}

export async function verifyRefreshJwt(
  input: VerifyRefreshInput,
): Promise<VerifyRefreshOk | VerifyErr> {
  const header = safeDecodeHeader(input.jwt);
  if (!header) return err({ kind: "jwt_invalid_signature" });

  const typCheck = checkTyp(header.typ);
  if (typCheck) return err(typCheck);

  const algCheck = pinAlgorithm(header.alg, input.algorithms);
  if (!algCheck.ok) return algCheck;
  const pinnedAlg = algCheck.alg;

  if (pinnedAlg !== input.algorithm) {
    return err({ kind: "alg_not_allowed", alg: pinnedAlg });
  }

  const storedJwk = input.key as JWK;
  if (typeof storedJwk.kty !== "string") {
    return err({ kind: "jwt_invalid_signature" });
  }

  let key: KeyLike | Uint8Array;
  try {
    key = await importJWK(storedJwk, pinnedAlg);
  } catch {
    return err({ kind: "jwt_invalid_signature" });
  }

  const verified = await runJwtVerify(input.jwt, key, pinnedAlg);
  if (!verified.ok) return verified;

  const claimErr = checkClaims(verified.payload, input);
  if (claimErr) return err(claimErr);

  return { ok: true, payload: verified.payload, algorithm: pinnedAlg };
}

// ─── helpers ─────────────────────────────────────────────────────────────

function safeDecodeHeader(jwt: string): ReturnType<typeof decodeProtectedHeader> | null {
  try {
    return decodeProtectedHeader(jwt);
  } catch {
    return null;
  }
}

function checkTyp(typ: unknown): DbscError | null {
  if (typ === "dbsc+jwt") return null;
  return { kind: "typ_invalid", got: typeof typ === "string" ? typ : undefined };
}

function pinAlgorithm(
  alg: unknown,
  allowed: ReadonlyArray<Algorithm>,
): { ok: true; alg: Algorithm } | VerifyErr {
  if (typeof alg !== "string" || !(allowed as ReadonlyArray<string>).includes(alg)) {
    return { ok: false, error: { kind: "alg_not_allowed", alg: String(alg) } };
  }
  return { ok: true, alg: alg as Algorithm };
}

async function runJwtVerify(
  jwt: string,
  key: KeyLike | Uint8Array,
  alg: Algorithm,
): Promise<{ ok: true; payload: JWTPayload } | VerifyErr> {
  try {
    // The `algorithms: [alg]` whitelist is REQUIRED here and enforced by the
    // local ESLint rule `dbsc/no-unrestricted-jwt-verify`. Do not lift this
    // into a variable — keeping it inline is the audit signal.
    const verified = await jwtVerify(jwt, key, { algorithms: [alg] });
    return { ok: true, payload: verified.payload };
  } catch (e) {
    if (e instanceof joseErrors.JWTExpired) return err({ kind: "jwt_expired" });
    return err({ kind: "jwt_invalid_signature" });
  }
}

function checkClaims(payload: JWTPayload, input: VerifyInputBase): DbscError | null {
  if (payload.jti !== input.expectedChallenge) {
    return { kind: "challenge_mismatch" };
  }
  if (input.expectedAuthorization !== undefined) {
    const tokenAuth = (payload as Record<string, unknown>)["authorization"];
    if (tokenAuth !== input.expectedAuthorization) {
      return { kind: "authorization_mismatch" };
    }
  }
  return null;
}

function err(error: DbscError): VerifyErr {
  return { ok: false, error };
}
