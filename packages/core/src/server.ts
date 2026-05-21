import type { JWTPayload } from "jose";
import type {
  ActiveSession,
  Algorithm,
  BoundCredential,
  DbscResponse,
  Outcome,
  PendingRegistration,
  ProtocolEra,
  PublicSession,
  RefreshDecision,
  RegistrationOffer,
  ResponseAdditions,
  SessionScope,
} from "./types.js";
import {
  DbscConfigError,
  DbscRegistrationDeniedError,
  type DbscError,
} from "./errors.js";
import type { DbscEvent, DbscEventHandler } from "./events.js";
import type { SessionStore, Versioned } from "./store/index.js";
import { generateChallenge, defaultRandom, type RandomSource } from "./challenge.js";
import {
  buildChallengeHeader,
  buildRegistrationHeader,
} from "./headers.js";
import {
  parseCookieHeader,
  serializeSetCookie,
  validateAttributes,
  validateCookieName,
} from "./cookies.js";
import { verifyRefreshJwt, verifyRegistrationJwt } from "./jwt.js";
import {
  CAS_MAX_RETRIES,
  DEFAULT_ALGORITHMS,
  DEFAULT_CHALLENGE_BYTES,
  DEFAULT_PENDING_COOKIE_NAME,
  DEFAULT_PENDING_TTL_SEC,
  DEFAULT_REFRESH_PATH,
  DEFAULT_REGISTRATION_PATH,
  DEFAULT_SESSION_TTL_SEC,
  HEADERS,
} from "./constants.js";

// ─── Options ────────────────────────────────────────────────────────────

export interface DbscServerOptions<TMeta = unknown> {
  origin: string;
  store: SessionStore<TMeta>;
  algorithms?: ReadonlyArray<Algorithm>;
  challengeBytes?: number;
  pendingTtlSec?: number;
  sessionTtlSec?: number;
  protocolEra?: ProtocolEra;
  pendingCookieName?: string;
  registrationPath?: string;
  refreshPath?: string;
  hooks?: {
    beforeRefresh?: (session: ActiveSession<TMeta>) => Promise<RefreshDecision>;
    validateClaims?: (input: {
      claims: JWTPayload;
      session: ActiveSession<TMeta> | PendingRegistration<TMeta>;
    }) => Promise<Outcome<void>>;
    /**
     * Gate called BEFORE any state is written to the store on
     * `startRegistration`. The intended use is rate-limiting and abuse
     * mitigation: this is the choke point that protects the pending-row
     * store from a hostile client flooding `Sec-Session-Registration`
     * issuance.
     *
     * Returning `{ allow: false; reason }` (or throwing) causes
     * `startRegistration` to throw `DbscRegistrationDeniedError` and emit
     * a `registration_failed` event with kind `registration_denied`. The
     * library never writes a pending row when the hook denies.
     *
     * Fail-deny: any throw from this hook is treated as a denial.
     */
    beforeStartRegistration?: (
      input: StartRegistrationInput<TMeta>,
    ) => Promise<{ allow: true } | { allow: false; reason: string }>;
  };
  onEvent?: DbscEventHandler;
  now?: () => number;
  random?: RandomSource;
  /**
   * Override session ID generation. Defaults to `globalThis.crypto.randomUUID()`.
   * The function MUST return a string that is unique across all sessions ever
   * issued by this server; uniqueness is the only correctness requirement.
   * Tests inject deterministic generators; production deployments rarely touch
   * this.
   */
  sessionIdGenerator?: () => string;
  /**
   * Allow `http://` origins. Only safe for `http://localhost` and
   * `http://127.0.0.1` development. Bound cookies will lack `Secure`;
   * production deployments MUST leave this `false`.
   */
  unsafe_allowInsecureOrigin?: boolean;
}

export interface DbscServer<TMeta = unknown> {
  /**
   * Resolved path the registration completion handler must be served on.
   * This is the path the browser will POST the registration JWT to (it is
   * also the `path` advertised in `Sec-Session-Registration`). Adapters use
   * this to wire their HTTP framework's route — keeping the configuration in
   * one place avoids server/adapter drift.
   */
  readonly registrationPath: string;
  /** Resolved path the refresh handler must be served on. See `registrationPath`. */
  readonly refreshPath: string;
  startRegistration(input: StartRegistrationInput<TMeta>): Promise<RegistrationOffer>;
  completeRegistration(req: Request): Promise<DbscResponse<{ session: ActiveSession<TMeta> }>>;
  refresh(req: Request): Promise<DbscResponse<{ session: ActiveSession<TMeta> }>>;
  /**
   * Force a refresh round-trip before honoring a sensitive request. Generates
   * a fresh challenge, stores it on the session, and returns the
   * `Sec-Session-Challenge` header for the integrator to apply to a 401
   * response from their sensitive route. The browser will perform a refresh
   * (proof signed by the bound key) and retry the original request.
   *
   * This is the spec-blessed step-up mechanism — symmetric with
   * `startRegistration` returning `additions`. Use `applyTo` to merge the
   * returned additions into the 401 response.
   *
   * Overwrites any outstanding `pendingChallenge` on the session.
   */
  requireRefresh(sessionId: string): Promise<Outcome<ResponseAdditions>>;
  revoke(sessionId: string, reason: string): Promise<Outcome<{ revoked: boolean }>>;
  getSession(id: string): Promise<PublicSession<TMeta> | null>;
  /**
   * Delete expired pending registrations and active sessions. Returns the
   * number of records removed. Call periodically — typical cadence is once
   * per minute. The library does not start a background timer; serverless
   * runtimes wouldn't tolerate one anyway.
   */
  sweep(): Promise<number>;
}

export interface StartRegistrationInput<TMeta = unknown> {
  scope: SessionScope;
  credentials: ReadonlyArray<BoundCredential>;
  authorization?: string;
  userId?: string;
  metadata?: TMeta;
}

// ─── Public factory ─────────────────────────────────────────────────────

export function createDbscServer<TMeta = unknown>(
  opts: DbscServerOptions<TMeta>,
): DbscServer<TMeta> {
  const resolved = resolveOptions(opts);
  if (resolved.allowInsecure) {
    // Emitted once per server. Alerting on this kind catches the common
    // accident: a flag set in dev that leaked into a prod config.
    resolved.emit({
      kind: "insecure_origin_allowed",
      origin: resolved.origin,
      at: resolved.now(),
    });
  }
  return new DbscServerImpl<TMeta>(resolved);
}

/** Merge `ResponseAdditions` into an existing Response without clobbering Set-Cookie. */
export function applyTo(response: Response, additions: ResponseAdditions): Response {
  const headers = new Headers(response.headers);
  for (const [name, value] of additions.headers) {
    if (name.toLowerCase() === "set-cookie") headers.append(name, value);
    else headers.set(name, value);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

// ─── Internal: resolved option bag ──────────────────────────────────────

interface Resolved<TMeta> {
  originUrl: URL;
  origin: string;
  store: SessionStore<TMeta>;
  algorithms: ReadonlyArray<Algorithm>;
  challengeBytes: number;
  pendingTtlSec: number;
  sessionTtlSec: number;
  era: ProtocolEra;
  headerNames: (typeof HEADERS)[ProtocolEra];
  pendingCookieName: string;
  registrationPath: string;
  refreshPath: string;
  hooks: NonNullable<DbscServerOptions<TMeta>["hooks"]>;
  emit: (event: DbscEvent) => void;
  now: () => number;
  random: RandomSource;
  sessionIdGenerator: () => string;
  allowInsecure: boolean;
}

function resolveOptions<TMeta>(opts: DbscServerOptions<TMeta>): Resolved<TMeta> {
  let originUrl: URL;
  try {
    originUrl = new URL(opts.origin);
  } catch {
    throw new DbscConfigError(`origin is not a valid URL: ${opts.origin}`);
  }

  if (originUrl.protocol !== "https:" && originUrl.protocol !== "http:") {
    throw new DbscConfigError(`origin must be http(s): got ${originUrl.protocol}`);
  }
  if (originUrl.protocol === "http:") {
    if (!opts.unsafe_allowInsecureOrigin) {
      throw new DbscConfigError(
        "origin uses http:; set unsafe_allowInsecureOrigin to enable localhost dev",
      );
    }
    if (originUrl.hostname !== "localhost" && originUrl.hostname !== "127.0.0.1") {
      throw new DbscConfigError(
        "unsafe_allowInsecureOrigin only permits localhost and 127.0.0.1",
      );
    }
  }

  const algorithms = opts.algorithms ?? DEFAULT_ALGORITHMS;
  if (algorithms.length === 0) {
    throw new DbscConfigError("algorithms must not be empty");
  }

  const era: ProtocolEra = opts.protocolEra ?? "wd-2025";
  const emit = wrapHandler(opts.onEvent);

  return {
    originUrl,
    origin: originUrl.origin,
    store: opts.store,
    algorithms,
    challengeBytes: opts.challengeBytes ?? DEFAULT_CHALLENGE_BYTES,
    pendingTtlSec: opts.pendingTtlSec ?? DEFAULT_PENDING_TTL_SEC,
    sessionTtlSec: opts.sessionTtlSec ?? DEFAULT_SESSION_TTL_SEC,
    era,
    headerNames: HEADERS[era],
    pendingCookieName: opts.pendingCookieName ?? DEFAULT_PENDING_COOKIE_NAME,
    registrationPath: opts.registrationPath ?? DEFAULT_REGISTRATION_PATH,
    refreshPath: opts.refreshPath ?? DEFAULT_REFRESH_PATH,
    hooks: opts.hooks ?? {},
    emit,
    now: opts.now ?? (() => Math.floor(Date.now() / 1000)),
    random: opts.random ?? defaultRandom,
    sessionIdGenerator: opts.sessionIdGenerator ?? (() => globalThis.crypto.randomUUID()),
    allowInsecure: opts.unsafe_allowInsecureOrigin === true,
  };
}

function wrapHandler(h: DbscEventHandler | undefined): (event: DbscEvent) => void {
  if (!h) return () => {};
  return (event) => {
    try {
      h(event);
    } catch {
      // Telemetry handler errors must never break the protocol path.
    }
  };
}

// ─── Implementation ─────────────────────────────────────────────────────

class DbscServerImpl<TMeta> implements DbscServer<TMeta> {
  readonly registrationPath: string;
  readonly refreshPath: string;

  constructor(private readonly cfg: Resolved<TMeta>) {
    this.registrationPath = cfg.registrationPath;
    this.refreshPath = cfg.refreshPath;
  }

  async startRegistration(
    input: StartRegistrationInput<TMeta>,
  ): Promise<RegistrationOffer> {
    // Pre-flight: surface any bad credential shape synchronously, before
    // anything reaches the store.
    if (input.credentials.length === 0) {
      throw new DbscConfigError("at least one credential is required");
    }
    for (const cred of input.credentials) {
      validateCookieName(cred.name);
      validateAttributes(cred.attributes, this.cfg.allowInsecure);
      if (typeof cred.value !== "string" || cred.value.length === 0) {
        throw new DbscConfigError(`credential ${cred.name}: value must be a non-empty string`);
      }
    }

    // Integrator gate (rate-limit, abuse mitigation, tenant quota). Runs
    // BEFORE the store write so a denial costs no pending-row slot.
    if (this.cfg.hooks.beforeStartRegistration) {
      let decision: { allow: true } | { allow: false; reason: string };
      try {
        decision = await this.cfg.hooks.beforeStartRegistration(input);
      } catch (e) {
        // Fail-deny: any throw from the hook is treated as a refusal.
        const reason = `hook_threw: ${errMsg(e)}`;
        this.cfg.emit({
          kind: "registration_failed",
          error: { kind: "registration_denied", reason },
          at: this.cfg.now(),
        });
        throw new DbscRegistrationDeniedError(reason, { cause: e });
      }
      if (!decision.allow) {
        this.cfg.emit({
          kind: "registration_failed",
          error: { kind: "registration_denied", reason: decision.reason },
          at: this.cfg.now(),
        });
        throw new DbscRegistrationDeniedError(decision.reason);
      }
    }

    const id = this.cfg.sessionIdGenerator();
    const challenge = generateChallenge(this.cfg.challengeBytes, this.cfg.random);
    const now = this.cfg.now();

    const pending: PendingRegistration<TMeta> = {
      state: "pending",
      id,
      scope: input.scope,
      credentials: input.credentials,
      ...(input.authorization !== undefined ? { authorization: input.authorization } : {}),
      challenge,
      ...(input.userId !== undefined ? { userId: input.userId } : {}),
      ...(input.metadata !== undefined ? { metadata: input.metadata } : {}),
      createdAt: now,
      expiresAt: now + this.cfg.pendingTtlSec,
    };

    let put;
    try {
      put = await this.cfg.store.putPending({ record: pending });
    } catch (e) {
      throw new Error(`store error during startRegistration: ${errMsg(e)}`, { cause: e });
    }
    if (!put.ok) {
      // UUID collision is astronomically unlikely; treat as fatal config drift.
      throw new Error("session id collision");
    }

    const regHeader = buildRegistrationHeader({
      algorithms: this.cfg.algorithms,
      path: this.cfg.registrationPath,
      challenge,
      ...(input.authorization !== undefined ? { authorization: input.authorization } : {}),
    });
    const pendingCookie = serializeSetCookie(this.cfg.pendingCookieName, id, {
      attrs: {
        domain: this.cfg.originUrl.hostname,
        path: "/",
        maxAge: this.cfg.pendingTtlSec,
        secure: !this.cfg.allowInsecure,
        httpOnly: true,
        sameSite: "Strict",
      },
      allowInsecure: this.cfg.allowInsecure,
    });

    this.cfg.emit({
      kind: "registration_started",
      sessionId: id,
      ...(input.userId !== undefined ? { userId: input.userId } : {}),
      at: now,
    });

    return {
      sessionId: id,
      additions: {
        headers: [
          [this.cfg.headerNames.registration, regHeader],
          ["set-cookie", pendingCookie],
        ],
      },
    };
  }

  async completeRegistration(
    req: Request,
  ): Promise<DbscResponse<{ session: ActiveSession<TMeta> }>> {
    const cookies = parseCookieHeader(req.headers.get("cookie"));
    const sessionId = cookies.get(this.cfg.pendingCookieName);
    if (!sessionId) {
      return this.failRegistration({ kind: "no_session_id" });
    }

    const jwt = req.headers.get(this.cfg.headerNames.response);
    if (!jwt) {
      return this.failRegistration({ kind: "missing_jwt" }, sessionId);
    }

    let pending: Versioned<PendingRegistration<TMeta>> | null;
    try {
      pending = await this.cfg.store.getPending(sessionId);
    } catch (e) {
      return this.failRegistration({ kind: "store_error", message: errMsg(e) }, sessionId);
    }
    if (!pending) {
      let active: Versioned<ActiveSession<TMeta>> | null;
      try {
        active = await this.cfg.store.getActive(sessionId);
      } catch (e) {
        return this.failRegistration({ kind: "store_error", message: errMsg(e) }, sessionId);
      }
      if (active) {
        return this.failRegistration(
          {
            kind: "session_in_wrong_state",
            id: sessionId,
            expected: "pending",
            actual: "active",
          },
          sessionId,
        );
      }
      return this.failRegistration({ kind: "session_not_found", id: sessionId }, sessionId);
    }
    if (pending.record.expiresAt <= this.cfg.now()) {
      try {
        await this.cfg.store.delete(sessionId);
      } catch {
        // best-effort cleanup
      }
      return this.failRegistration({ kind: "pending_expired" }, sessionId);
    }

    const result = await verifyRegistrationJwt({
      jwt,
      algorithms: this.cfg.algorithms,
      expectedChallenge: pending.record.challenge,
      ...(pending.record.authorization !== undefined
        ? { expectedAuthorization: pending.record.authorization }
        : {}),
    });

    if (!result.ok) {
      return this.failRegistration(result.error, sessionId);
    }

    const hookOutcome = await runValidateClaimsHook(
      this.cfg.hooks.validateClaims,
      result.payload,
      pending.record,
    );
    if (!hookOutcome.ok) {
      return this.failRegistration(hookOutcome.error, sessionId);
    }

    const active: ActiveSession<TMeta> = {
      state: "active",
      id: pending.record.id,
      publicKeyJwk: result.registeredJwk,
      algorithm: result.algorithm,
      scope: pending.record.scope,
      credentials: pending.record.credentials,
      pendingChallenge: null,
      ...(pending.record.userId !== undefined ? { userId: pending.record.userId } : {}),
      ...(pending.record.metadata !== undefined ? { metadata: pending.record.metadata } : {}),
      createdAt: pending.record.createdAt,
      expiresAt: this.cfg.now() + this.cfg.sessionTtlSec,
      lastRefreshedAt: null,
      refreshCount: 0,
    };

    let promoted;
    try {
      promoted = await this.cfg.store.promote({
        id: pending.record.id,
        expectedPendingVersion: pending.version,
        active,
      });
    } catch (e) {
      return this.failRegistration({ kind: "store_error", message: errMsg(e) }, sessionId);
    }
    if (!promoted.ok) {
      return this.failRegistration({ kind: "store_conflict", retries: 0 }, sessionId);
    }

    this.cfg.emit({
      kind: "registration_completed",
      sessionId: active.id,
      ...(active.userId !== undefined ? { userId: active.userId } : {}),
      at: this.cfg.now(),
    });

    const response = this.buildSuccessResponse(active);
    return { response, outcome: { ok: true, data: { session: active } } };
  }

  async refresh(req: Request): Promise<DbscResponse<{ session: ActiveSession<TMeta> }>> {
    const sessionId = req.headers.get(this.cfg.headerNames.sessionId);
    if (!sessionId) {
      return this.failRefresh({ kind: "no_session_id" });
    }

    let found: Versioned<ActiveSession<TMeta>> | null;
    try {
      found = await this.cfg.store.getActive(sessionId);
    } catch (e) {
      return this.failRefresh({ kind: "store_error", message: errMsg(e) }, sessionId);
    }
    if (!found) {
      return this.failRefresh({ kind: "session_not_found", id: sessionId }, sessionId);
    }

    const jwt = req.headers.get(this.cfg.headerNames.response);
    if (!jwt || !found.record.pendingChallenge) {
      // Either no proof presented, or we don't have an outstanding challenge
      // to verify against. Drive the browser into the challenge round.
      return await this.issueRefreshChallenge(found);
    }

    const result = await verifyRefreshJwt({
      jwt,
      algorithms: this.cfg.algorithms,
      expectedChallenge: found.record.pendingChallenge.value,
      key: found.record.publicKeyJwk,
      algorithm: found.record.algorithm,
    });

    if (!result.ok) {
      return this.failRefresh(result.error, sessionId);
    }

    const hookOutcome = await runValidateClaimsHook(
      this.cfg.hooks.validateClaims,
      result.payload,
      found.record,
    );
    if (!hookOutcome.ok) {
      return this.failRefresh(hookOutcome.error, sessionId);
    }

    if (this.cfg.hooks.beforeRefresh) {
      let decision: RefreshDecision;
      try {
        decision = await this.cfg.hooks.beforeRefresh(found.record);
      } catch (e) {
        // Fail-deny: any throw from the hook is treated as a refusal. The
        // session is left intact (no implicit revoke) so the integrator can
        // diagnose the hook bug without losing user state.
        return this.failRefresh(
          { kind: "refresh_denied", reason: `hook_threw: ${errMsg(e)}` },
          sessionId,
        );
      }
      if (!decision.allow) {
        if (decision.revoke) {
          try {
            await this.cfg.store.delete(sessionId);
          } catch {
            // best-effort
          }
        }
        return this.failRefresh({ kind: "refresh_denied", reason: decision.reason }, sessionId);
      }
    }

    const updated = await casUpdate(
      this.cfg.store,
      sessionId,
      (current) => ({
        ...current,
        pendingChallenge: null,
        lastRefreshedAt: this.cfg.now(),
        refreshCount: current.refreshCount + 1,
        expiresAt: this.cfg.now() + this.cfg.sessionTtlSec,
      }),
      this.cfg.random,
    );

    if (!updated.ok) {
      return this.failRefresh(updated.error, sessionId);
    }

    this.cfg.emit({
      kind: "refresh_succeeded",
      sessionId,
      ...(updated.session.userId !== undefined ? { userId: updated.session.userId } : {}),
      at: this.cfg.now(),
    });

    const response = this.buildSuccessResponse(updated.session);
    return { response, outcome: { ok: true, data: { session: updated.session } } };
  }

  async requireRefresh(sessionId: string): Promise<Outcome<ResponseAdditions>> {
    let found: Versioned<ActiveSession<TMeta>> | null;
    try {
      found = await this.cfg.store.getActive(sessionId);
    } catch (e) {
      return { ok: false, error: { kind: "store_error", message: errMsg(e) } };
    }
    if (!found) {
      return { ok: false, error: { kind: "session_not_found", id: sessionId } };
    }
    const challenge = generateChallenge(this.cfg.challengeBytes, this.cfg.random);
    const issuedAt = this.cfg.now();
    const updated = await casUpdate(
      this.cfg.store,
      found.record.id,
      (curr) => ({
        ...curr,
        pendingChallenge: { value: challenge, issuedAt },
      }),
      this.cfg.random,
    );
    if (!updated.ok) {
      return { ok: false, error: updated.error };
    }
    this.cfg.emit({
      kind: "refresh_challenged",
      sessionId: found.record.id,
      cause: "step_up",
      at: issuedAt,
    });
    return {
      ok: true,
      data: {
        headers: [[this.cfg.headerNames.challenge, buildChallengeHeader(challenge, found.record.id)]],
      },
    };
  }

  async revoke(
    sessionId: string,
    reason: string,
  ): Promise<Outcome<{ revoked: boolean }>> {
    // Each store call is reported separately so a failure on the read
    // pre-check vs. on the delete itself surface distinct, debuggable
    // signals. The caller gets a typed Outcome — they can no longer
    // confuse "no session existed" with "store outage" the way the old
    // best-effort signature allowed.
    let existed: boolean;
    try {
      existed =
        (await this.cfg.store.getActive(sessionId)) !== null ||
        (await this.cfg.store.getPending(sessionId)) !== null;
    } catch (e) {
      const error: DbscError = { kind: "store_error", message: errMsg(e) };
      this.cfg.emit({
        kind: "revocation_failed",
        sessionId,
        reason,
        error,
        at: this.cfg.now(),
      });
      return { ok: false, error };
    }

    try {
      await this.cfg.store.delete(sessionId);
    } catch (e) {
      const error: DbscError = { kind: "store_error", message: errMsg(e) };
      this.cfg.emit({
        kind: "revocation_failed",
        sessionId,
        reason,
        error,
        at: this.cfg.now(),
      });
      return { ok: false, error };
    }

    if (existed) {
      this.cfg.emit({
        kind: "revoked",
        sessionId,
        reason,
        at: this.cfg.now(),
      });
    }
    return { ok: true, data: { revoked: existed } };
  }

  async getSession(id: string): Promise<PublicSession<TMeta> | null> {
    let active: Versioned<ActiveSession<TMeta>> | null;
    try {
      active = await this.cfg.store.getActive(id);
    } catch {
      return null;
    }
    if (!active) return null;
    const r = active.record;
    const view: PublicSession<TMeta> = {
      id: r.id,
      scope: r.scope,
      createdAt: r.createdAt,
      expiresAt: r.expiresAt,
      lastRefreshedAt: r.lastRefreshedAt,
      refreshCount: r.refreshCount,
    };
    if (r.userId !== undefined) view.userId = r.userId;
    if (r.metadata !== undefined) view.metadata = r.metadata;
    return view;
  }

  async sweep(): Promise<number> {
    try {
      return await this.cfg.store.deleteExpired(this.cfg.now());
    } catch {
      return 0;
    }
  }

  // ─── private helpers ──────────────────────────────────────────────

  private async issueRefreshChallenge(
    found: Versioned<ActiveSession<TMeta>>,
  ): Promise<DbscResponse<{ session: ActiveSession<TMeta> }>> {
    const challenge = generateChallenge(this.cfg.challengeBytes, this.cfg.random);
    const issuedAt = this.cfg.now();
    const updated = await casUpdate(
      this.cfg.store,
      found.record.id,
      (curr) => ({
        ...curr,
        pendingChallenge: { value: challenge, issuedAt },
      }),
      this.cfg.random,
    );
    if (!updated.ok) {
      return this.failRefresh(updated.error, found.record.id);
    }
    const headerVal = buildChallengeHeader(challenge, found.record.id);
    const response = new Response("", {
      status: 401,
      headers: { [this.cfg.headerNames.challenge]: headerVal },
    });
    this.cfg.emit({
      kind: "refresh_challenged",
      sessionId: found.record.id,
      cause: "natural",
      at: issuedAt,
    });
    return {
      response,
      outcome: { ok: false, error: { kind: "challenge_issued" } },
    };
  }

  private buildSuccessResponse(session: ActiveSession<TMeta>): Response {
    const headers = new Headers();
    headers.set("content-type", "application/json");
    for (const cred of session.credentials) {
      const cookie = serializeSetCookie(cred.name, cred.value, {
        attrs: {
          domain: cred.attributes.domain ?? this.cfg.originUrl.hostname,
          ...cred.attributes,
        },
        allowInsecure: this.cfg.allowInsecure,
      });
      headers.append("set-cookie", cookie);
    }
    const sessionConfig = {
      session_identifier: session.id,
      refresh_url: this.cfg.refreshPath,
      scope: {
        origin: session.scope.origin,
        include_site: session.scope.includeSite,
        scope_specification: session.scope.rules.map((r) => ({
          type: r.type,
          domain: r.domain,
          path: r.path,
        })),
      },
      credentials: session.credentials.map((c) => ({
        type: c.type,
        name: c.name,
        attributes: serializeAttrsForConfig(c, this.cfg.originUrl.hostname),
      })),
    };
    return new Response(JSON.stringify(sessionConfig), {
      status: 200,
      headers,
    });
  }

  private failRegistration(
    error: DbscError,
    sessionId?: string,
  ): DbscResponse<{ session: ActiveSession<TMeta> }> {
    this.cfg.emit({
      kind: "registration_failed",
      ...(sessionId !== undefined ? { sessionId } : {}),
      error,
      at: this.cfg.now(),
    });
    return {
      response: errorResponse(error),
      outcome: { ok: false, error },
    };
  }

  private failRefresh(
    error: DbscError,
    sessionId?: string,
  ): DbscResponse<{ session: ActiveSession<TMeta> }> {
    this.cfg.emit({
      kind: "refresh_failed",
      ...(sessionId !== undefined ? { sessionId } : {}),
      error,
      at: this.cfg.now(),
    });
    return {
      response: errorResponse(error),
      outcome: { ok: false, error },
    };
  }
}

// ─── CAS helpers ─────────────────────────────────────────────────────────

async function casUpdate<TMeta>(
  store: SessionStore<TMeta>,
  id: string,
  mutate: (curr: ActiveSession<TMeta>) => ActiveSession<TMeta>,
  random: RandomSource,
): Promise<
  | { ok: true; session: ActiveSession<TMeta> }
  | { ok: false; error: DbscError }
> {
  let lastErr: DbscError = { kind: "store_conflict", retries: 0 };
  for (let attempt = 0; attempt <= CAS_MAX_RETRIES; attempt++) {
    let current: Versioned<ActiveSession<TMeta>> | null;
    try {
      current = await store.getActive(id);
    } catch (e) {
      return { ok: false, error: { kind: "store_error", message: errMsg(e) } };
    }
    if (!current) {
      return { ok: false, error: { kind: "session_not_found", id } };
    }
    const next = mutate(current.record);
    let put;
    try {
      put = await store.putActive({
        record: next,
        expectedVersion: current.version,
      });
    } catch (e) {
      return { ok: false, error: { kind: "store_error", message: errMsg(e) } };
    }
    if (put.ok) return { ok: true, session: next };
    lastErr = { kind: "store_conflict", retries: attempt + 1 };
    if (attempt < CAS_MAX_RETRIES) {
      await sleep(backoffMs(attempt, random));
    }
  }
  return { ok: false, error: lastErr };
}

async function runValidateClaimsHook<TMeta>(
  hook:
    | ((input: {
        claims: JWTPayload;
        session: ActiveSession<TMeta> | PendingRegistration<TMeta>;
      }) => Promise<Outcome<void>>)
    | undefined,
  claims: JWTPayload,
  session: ActiveSession<TMeta> | PendingRegistration<TMeta>,
): Promise<Outcome<void>> {
  if (!hook) return { ok: true, data: undefined };
  try {
    return await hook({ claims, session });
  } catch (e) {
    return {
      ok: false,
      error: {
        kind: "validate_claims_failed",
        reason: errMsg(e),
      },
    };
  }
}

function errorResponse(error: DbscError): Response {
  const status = errorStatus(error);
  return new Response(JSON.stringify({ error: error.kind }), {
    status,
    headers: { "content-type": "application/json" },
  });
}

/**
 * Map a {@link DbscError} to the HTTP status the library would use on the
 * wire. The mapping is the same one driving `errorResponse`; exposing it
 * lets integrators handling typed `Outcome.error` values from
 * `requireRefresh`, `revoke`, etc. emit consistent statuses without
 * re-deriving the table. The mapping is exhaustive over `DbscError.kind`,
 * so a future error kind is a TypeScript-checkable change.
 */
export function errorStatus(error: DbscError): number {
  switch (error.kind) {
    case "no_session_id":
    case "missing_jwt":
    case "missing_jwk_header":
      return 400;
    case "session_not_found":
    case "session_in_wrong_state":
      return 404;
    case "alg_not_allowed":
    case "typ_invalid":
    case "jwt_invalid_signature":
    case "jwt_expired":
    case "pending_expired":
    case "challenge_mismatch":
    case "challenge_issued":
    case "authorization_mismatch":
    case "refresh_denied":
    case "validate_claims_failed":
      return 401;
    case "store_conflict":
    case "store_error":
      return 503;
    case "registration_denied":
      return 429;
  }
}

function serializeAttrsForConfig(cred: BoundCredential, defaultDomain: string): string {
  const a = cred.attributes;
  const parts: string[] = [];
  parts.push(`Domain=${a.domain ?? defaultDomain}`);
  parts.push(`Path=${a.path ?? "/"}`);
  if (a.secure ?? true) parts.push("Secure");
  if (a.httpOnly ?? true) parts.push("HttpOnly");
  parts.push(`SameSite=${a.sameSite ?? "Strict"}`);
  return parts.join("; ") + ";";
}

function backoffMs(attempt: number, random: RandomSource): number {
  const base = 5;
  const exp = base * Math.pow(2, attempt);
  const jitterByte = random(1)[0] ?? 0;
  const jitter = (jitterByte / 255) * 10;
  return exp + jitter;
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
