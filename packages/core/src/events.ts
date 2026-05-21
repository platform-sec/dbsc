import type { DbscError } from "./errors.js";

export type DbscEvent =
  | { kind: "registration_started"; sessionId: string; userId?: string; at: number }
  | { kind: "registration_completed"; sessionId: string; userId?: string; at: number }
  | { kind: "registration_failed"; sessionId?: string; error: DbscError; at: number }
  /**
   * A refresh handshake step issuing a fresh challenge.
   *
   * `cause` distinguishes the two paths that emit this event:
   * - `"natural"` — the browser hit the refresh endpoint without a
   *    signed JWT (or with no outstanding pending challenge), so the
   *    library responded with 401 + `Sec-Session-Challenge` to drive the
   *    handshake. This is normal protocol traffic.
   * - `"step_up"` — the integrator called `requireRefresh(sessionId)` to
   *    force a proof-of-possession round-trip before honoring a
   *    sensitive request. Alerting on this kind of challenge gives
   *    visibility into how often sensitive routes invoke step-up.
   */
  | {
      kind: "refresh_challenged";
      sessionId: string;
      cause: "natural" | "step_up";
      at: number;
    }
  | { kind: "refresh_succeeded"; sessionId: string; userId?: string; at: number }
  | { kind: "refresh_failed"; sessionId?: string; error: DbscError; at: number }
  | { kind: "revoked"; sessionId: string; reason: string; at: number }
  /**
   * Revocation could not be completed because the store rejected either
   * the precondition read or the delete itself. The session may still
   * exist; integrators should retry or escalate. The carried `error`
   * is always `store_error`; `reason` is the integrator-supplied free-form
   * justification passed to `revoke()`.
   */
  | {
      kind: "revocation_failed";
      sessionId: string;
      reason: string;
      error: DbscError;
      at: number;
    }
  /**
   * Emitted once at `createDbscServer()` when `unsafe_allowInsecureOrigin`
   * is set, REGARDLESS of whether the origin is `http://` or `https://`.
   *
   * The flag has effects beyond transport — it also weakens `Secure`-cookie
   * defaults (`secure: false` becomes accepted on `BoundCredential`
   * attributes). Any setting of the flag is therefore alert-worthy, even if
   * the configured origin happens to be `https://` and no insecure transport
   * is in play. Treat this as a HIGH-severity log line — production
   * deployments should never see it. Wire your alerting to fire on this
   * event kind.
   *
   * The carried `origin` is the parsed `URL.origin` form of the configured
   * origin, useful for spotting the deployment.
   */
  | { kind: "insecure_origin_allowed"; origin: string; at: number };

/**
 * Receives every protocol event.
 *
 * **PRIVACY WARNING.** `DbscEvent` payloads can carry session ids (cookie
 * correlators), `userId` strings supplied by the integrator, and error
 * messages that may quote store-layer detail. Do NOT send these events to
 * a public sink, a customer-visible dashboard, or any logging tier the
 * integrator does not own end-to-end. If you need to forward events to a
 * broader audience, route them through `redactEvent()` (exported from
 * the package root) first.
 *
 * Handler exceptions are caught and discarded — the protocol path never
 * blocks on telemetry. Don't rely on this; throw inside `onEvent` is a
 * bug in your handler, not a feature of ours.
 */
export type DbscEventHandler = (event: DbscEvent) => void;
