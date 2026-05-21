/**
 * Discriminated union of all errors core can produce.
 *
 * Errors are never thrown across the public API — they appear as
 * `Outcome<T>.error` from verifier calls or as part of `DbscEvent`.
 * Internal failures that indicate misuse (e.g. options validation) throw
 * `DbscConfigError` at server construction time only.
 */
export type DbscError =
  | { kind: "no_session_id" }
  | { kind: "session_not_found"; id: string }
  | {
      kind: "session_in_wrong_state";
      id: string;
      expected: "pending" | "active";
      actual: "pending" | "active";
    }
  | { kind: "missing_jwt" }
  | { kind: "missing_jwk_header" }
  | { kind: "alg_not_allowed"; alg: string }
  | { kind: "typ_invalid"; got: string | undefined }
  | { kind: "jwt_invalid_signature" }
  /** A JWT carrying an `exp` claim that's in the past. DBSC JWTs typically don't carry `exp`. */
  | { kind: "jwt_expired" }
  /** The pending registration record's TTL elapsed before the browser completed registration. */
  | { kind: "pending_expired" }
  | { kind: "challenge_mismatch" }
  | { kind: "authorization_mismatch" }
  /**
   * Not a failure: emitted by `refresh()` when the browser hasn't yet
   * presented a signed JWT for the current refresh round. The accompanying
   * `Response` carries the 401 + `Sec-Session-Challenge` header that drives
   * the browser to retry with a signed response. Callers MUST forward this
   * `Response` and treat it as expected protocol traffic, not an error.
   */
  | { kind: "challenge_issued" }
  | { kind: "store_conflict"; retries: number }
  | { kind: "store_error"; message: string }
  | { kind: "refresh_denied"; reason: string }
  | { kind: "validate_claims_failed"; reason: string }
  /**
   * The integrator's `beforeStartRegistration` hook denied the request.
   * Surfaces as a thrown `DbscRegistrationDeniedError` from
   * `startRegistration` and as a `registration_failed` event payload.
   */
  | { kind: "registration_denied"; reason: string };

/** Thrown synchronously from `createDbscServer` for invalid options. */
export class DbscConfigError extends Error {
  override readonly name = "DbscConfigError";
  constructor(message: string) {
    super(message);
  }
}

/**
 * Thrown from `startRegistration` when the integrator's
 * `beforeStartRegistration` hook returns `{ allow: false }`. Catch this in
 * the integrator's registration handler to translate denial into the
 * appropriate HTTP response (typically `429 Too Many Requests` for
 * rate-limit denials).
 *
 * Carries `reason` (free-form integrator text — DO NOT echo back to
 * untrusted clients verbatim).
 */
export class DbscRegistrationDeniedError extends Error {
  override readonly name = "DbscRegistrationDeniedError";
  constructor(readonly reason: string, options?: { cause?: unknown }) {
    super(
      `registration denied: ${reason}`,
      options?.cause !== undefined ? { cause: options.cause } : undefined,
    );
  }
}
