import type { DbscEvent } from "./events.js";
import type { DbscError } from "./errors.js";

/**
 * Returns a copy of `event` safe to forward to logging tiers that aren't
 * fully integrator-owned. Two transforms:
 *
 *  1. `sessionId` is truncated to its first 8 characters. The result is
 *     still useful for correlating events within a single session inside
 *     one log window, but doesn't directly disclose the cookie value the
 *     browser sends.
 *  2. `userId` is stripped entirely.
 *  3. Free-form fields that may quote integrator-supplied text or
 *     store-layer detail (`revoked.reason`, `store_error.message`) are
 *     replaced with the literal string `"[redacted]"`.
 *
 * `redactEvent` is intended for use inside an `onEvent` handler that
 * publishes to a downstream sink:
 *
 *     onEvent: (e) => publicLogger.log(redactEvent(e))
 *
 * If your `onEvent` sink is fully within the integrator's trust boundary
 * (private metrics service, internal trace store), this helper is
 * unnecessary — pass the raw event.
 */
export function redactEvent(event: DbscEvent): DbscEvent {
  switch (event.kind) {
    case "registration_started":
    case "registration_completed":
    case "refresh_succeeded": {
      const out = { ...event, sessionId: truncateId(event.sessionId) };
      delete out.userId;
      return out;
    }
    case "registration_failed":
    case "refresh_failed": {
      const out: DbscEvent = {
        ...event,
        error: redactError(event.error),
      };
      if (out.sessionId !== undefined) {
        out.sessionId = truncateId(out.sessionId);
      }
      return out;
    }
    case "refresh_challenged":
      return { ...event, sessionId: truncateId(event.sessionId) };
    case "revoked":
      return {
        ...event,
        sessionId: truncateId(event.sessionId),
        reason: "[redacted]",
      };
    case "revocation_failed":
      return {
        ...event,
        sessionId: truncateId(event.sessionId),
        reason: "[redacted]",
        error: redactError(event.error),
      };
    case "insecure_origin_allowed":
      // origin is configured server-side, not user input — safe to forward.
      return event;
  }
}

function truncateId(id: string): string {
  return id.length <= 8 ? id : id.slice(0, 8);
}

function redactError(err: DbscError): DbscError {
  if (err.kind === "store_error") {
    return { kind: "store_error", message: "[redacted]" };
  }
  if (err.kind === "session_not_found") {
    return { kind: "session_not_found", id: truncateId(err.id) };
  }
  if (err.kind === "session_in_wrong_state") {
    return { ...err, id: truncateId(err.id) };
  }
  if (err.kind === "refresh_denied") {
    return { kind: "refresh_denied", reason: "[redacted]" };
  }
  if (err.kind === "validate_claims_failed") {
    return { kind: "validate_claims_failed", reason: "[redacted]" };
  }
  if (err.kind === "registration_denied") {
    return { kind: "registration_denied", reason: "[redacted]" };
  }
  if (err.kind === "alg_not_allowed") {
    // The carried `alg` is attacker-supplied JWT-header content. The
    // server already vets it against a small allowlist before we error,
    // and the wire response only echoes the kind, not the value — so the
    // public-logging risk here is low. We redact anyway for consistency
    // with the other "free-form-from-the-client" fields above.
    return { kind: "alg_not_allowed", alg: "[redacted]" };
  }
  return err;
}
