/**
 * Public type surface for @platform-sec/dbsc.
 *
 * Sessions are modeled as a discriminated union over `state`. The pending state
 * exists only between server-initiated registration and the browser's first
 * signed response; once promoted to active, the public key is pinned and
 * non-nullable. This lets the type system catch state misuse at compile time.
 */

export type Algorithm = "ES256" | "RS256";

/**
 * Spec era for header naming.
 * - `ot-2024`: Chrome origin-trial era, uses `Secure-Session-*` headers.
 * - `wd-2025`: W3C Working Draft, uses `Sec-Session-*` headers.
 */
export type ProtocolEra = "ot-2024" | "wd-2025";

export interface SessionScope {
  origin: string;
  includeSite: boolean;
  rules: ReadonlyArray<ScopeRule>;
}

export interface ScopeRule {
  type: "include" | "exclude";
  domain: string;
  path: string;
}

/**
 * Cookie attributes for a bound credential.
 *
 * All boolean fields default to safe values:
 *   - `secure`: true
 *   - `httpOnly`: true
 *   - `sameSite`: "Strict"
 *
 * `secure: false` is rejected at runtime unless `unsafe_allowInsecureOrigin`
 * is set on the server.
 */
export interface CookieAttributes {
  domain?: string;
  path?: string;
  secure?: boolean;
  httpOnly?: boolean;
  sameSite?: "Strict" | "Lax" | "None";
  maxAge?: number;
}

/**
 * A cookie credential bound to the session.
 *
 * `value` is the opaque session token the host application chose. The library
 * stores it verbatim on the session record and re-issues it as the cookie
 * value on every successful registration and refresh. The host application
 * is responsible for looking up this value on subsequent requests and
 * authenticating the user from it. Rotation requires revoke + re-register.
 */
export interface BoundCredential {
  type: "cookie";
  name: string;
  value: string;
  attributes: CookieAttributes;
}

export interface PendingRegistration<TMeta = unknown> {
  state: "pending";
  id: string;
  scope: SessionScope;
  credentials: ReadonlyArray<BoundCredential>;
  authorization?: string;
  challenge: string;
  userId?: string;
  metadata?: TMeta;
  createdAt: number;
  expiresAt: number;
}

export interface ActiveSession<TMeta = unknown> {
  state: "active";
  id: string;
  publicKeyJwk: JsonWebKey;
  algorithm: Algorithm;
  scope: SessionScope;
  credentials: ReadonlyArray<BoundCredential>;
  pendingChallenge: PendingChallenge | null;
  userId?: string;
  metadata?: TMeta;
  createdAt: number;
  expiresAt: number;
  lastRefreshedAt: number | null;
  refreshCount: number;
}

export interface PendingChallenge {
  value: string;
  issuedAt: number;
}

export type SessionRecord<TMeta = unknown> =
  | PendingRegistration<TMeta>
  | ActiveSession<TMeta>;

/** App-facing redacted view; never includes the public key or live challenge. */
export interface PublicSession<TMeta = unknown> {
  id: string;
  userId?: string;
  scope: SessionScope;
  metadata?: TMeta;
  createdAt: number;
  expiresAt: number;
  lastRefreshedAt: number | null;
  refreshCount: number;
}

/**
 * Additive response headers produced by `startRegistration`.
 *
 * Use `applyTo(response, additions)` to merge into an existing Response —
 * direct `Headers.set` will clobber `Set-Cookie`.
 */
export interface ResponseAdditions {
  headers: ReadonlyArray<readonly [string, string]>;
}

export interface RegistrationOffer {
  sessionId: string;
  additions: ResponseAdditions;
}

/** Discriminated outcome of a verifier call. */
export type Outcome<T> =
  | { ok: true; data: T }
  | { ok: false; error: import("./errors.js").DbscError };

export interface DbscResponse<T> {
  response: Response;
  outcome: Outcome<T>;
}

export type RefreshDecision =
  | { allow: true }
  | { allow: false; reason: string; revoke?: boolean };
