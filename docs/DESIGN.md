# dbsc-toolkit — Design Document

This document captures the requirements, architecture, implementation
decisions, and explicit trade-offs of `dbsc-toolkit`, a framework-agnostic
TypeScript implementation of [Device Bound Session Credentials][spec]
(DBSC).

[spec]: https://w3c.github.io/webappsec-dbsc/

## 1. Problem statement

Session cookies are bearer tokens. Anyone in possession of a cookie can
impersonate the user it identifies. Modern infostealer malware
(VoidStealer, LummaC2, Stealc, Vidar, EDDIESTEALER, etc.) exfiltrates
browser cookie databases and replays sessions from attacker-controlled
infrastructure. Even Chrome's App-Bound Encryption is now routinely
bypassed via debugger-attached memory reads.

DBSC is the W3C/IETF response: cookies become proof-of-possession
credentials. The browser generates a TPM/Secure-Enclave–backed keypair at
session creation; every refresh round signs a fresh server challenge with
that key. A stolen cookie alone is useless without the device-bound
private key, which is non-exportable by hardware design.

Chrome shipped DBSC on Windows in v145 (April 2026). The
client side exists; the server side requires per-application
implementation. There is no portable Node/Bun/Workers library that
implements the spec correctly. **This toolkit fills that gap.**

## 2. Goals and non-goals

### Goals

- Implement the DBSC protocol correctly per the W3C Working Draft.
- Run on any modern JS runtime: Node 20+, Bun, Deno, Cloudflare Workers,
  Vercel Edge.
- Provide a type-safe API where invalid protocol states are unrepresentable.
- Reject misuse loudly: bad cookie attributes, weak algorithms,
  missing claims, expired tokens — all caught with typed errors.
- Stay small and dependency-light: one runtime dep (`jose`), no
  framework coupling.
- Maintain a clean separation between protocol core and storage / framework
  adapters so each can evolve independently.

### Non-goals

- Not an identity provider. We never own user state; the integrator's
  application provides `userId` and `value` strings, opaque to us.
- Not a cookie library. We serialize Set-Cookie for the bound credential
  only; everything else is the host app's job.
- Not a logger. We emit structured events; the integrator wires them to
  their observability stack.
- Not a one-stop session manager. DBSC is one layer of defense; phishing
  resistance, MFA, and authentication itself remain the integrator's
  concern.

## 3. Functional requirements

### F1. Registration handshake

1. The server initiates registration after its normal login flow succeeds.
2. The library generates a session id, a challenge nonce, and a
   "pending" session record. It returns response additions: a
   `Sec-Session-Registration` header naming the algorithm whitelist and
   challenge, plus a short-lived `dbsc-pending-id` cookie.
3. The browser generates a hardware-backed keypair, signs a JWT carrying
   the challenge plus its public JWK in the header, and POSTs to the
   registration URL.
4. The library verifies the JWT (signature, algorithm, audience, iat
   skew, jti = challenge, optional authorization code), pins the public
   key, and promotes the pending record to an active session via an
   atomic compare-and-swap.
5. The library returns the session-config JSON the spec mandates, plus a
   `Set-Cookie` for the bound credential.

### F2. Refresh handshake

1. The browser detects its bound cookie is near expiry and hits the
   refresh URL.
2. If no signed JWT is present, the library issues a fresh challenge:
   401 + `Sec-Session-Challenge` header.
3. The browser re-signs and re-submits.
4. The library verifies against the pinned key, rotates the challenge,
   increments the refresh counter, and reissues the bound cookie.

### F3. Revocation

The application can call `revoke(sessionId, reason)` to drop a session.
Hooks can also revoke at refresh time (e.g. "user logged out from
another device"). Browser-driven revocation (`Sec-Session-Revocation`)
is on the spec roadmap but not implemented in any browser yet — deferred.

### F4. Cleanup

Expired pending registrations and active sessions must not accumulate.
The library exposes `dbsc.sweep()`; the integrator invokes it on a
schedule appropriate for their runtime (cron, setInterval, scheduled
event).

## 4. Non-functional requirements

### N1. Run-anywhere

- Web Fetch API (`Request`, `Response`, `Headers`) as the lingua franca.
- No Node-specific globals in `src/`. `globalThis.crypto` is the only
  required runtime primitive.
- ESM-only. Engines: Node ≥ 20.

### N2. Strict TypeScript

- `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`,
  `verbatimModuleSyntax` all enabled.
- Discriminated unions for state and outcomes; no untyped `any`.

### N3. Security defaults

- All cookie defaults are safe (`Secure`, `HttpOnly`, `SameSite=Strict`).
- Algorithm pinning is mandatory at JWT verification.
- The one escape hatch (`unsafe_allowInsecureOrigin`) is narrow,
  named with `unsafe_` prefix, and runtime-gated to `localhost`/`127.0.0.1`.
- No general-purpose "skip checks" flag; no `customAudienceMatcher`;
  no `customSignatureVerifier`.

### N4. Concurrency-safe

- The session store contract requires explicit compare-and-swap. Stores
  that cannot honor `expectedVersion` are not valid `SessionStore`
  implementations.
- Core wraps CAS conflicts in a bounded retry loop with exponential
  backoff and CSPRNG-sourced jitter.

### N5. Observable, not silent

- Every protocol transition emits a `DbscEvent`.
- Failures emit events too, with typed `DbscError` payloads.
- Telemetry-handler exceptions are swallowed so they cannot break the
  protocol path.

## 5. Architecture

### 5.1 Layered architecture

```mermaid
flowchart TB
    Browser["Browser DBSC client"]
    Host["Host application: login, auth, routing"]
    Adapters["Framework adapters: Express, Hono, ..."]
    Fetch["Web Fetch API: Request, Response, Headers"]
    Core["Protocol core: @platform-sec/dbsc"]
    StorePort["SessionStore port: CAS contract"]
    Stores["Storage adapters: memory, redis, postgres, cf-kv, ..."]

    Browser <--> Host
    Host <--> Adapters
    Adapters <--> Fetch
    Fetch <--> Core
    Core <--> StorePort
    StorePort <--> Stores
```

### 5.2 Registration sequence

```mermaid
sequenceDiagram
    participant Browser
    participant App as Host application
    participant Dbsc as @platform-sec/dbsc
    participant Store as SessionStore

    App->>Dbsc: startRegistration(input)
    Dbsc->>Dbsc: generate session id and challenge
    Dbsc->>Store: putPending(record)
    Store-->>Dbsc: version
    Dbsc-->>App: Sec-Session-Registration + dbsc-pending-id
    App-->>Browser: login response with registration offer

    Browser->>Browser: generate hardware-backed keypair
    Browser->>App: POST registration URL with signed JWT
    App->>Dbsc: completeRegistration(request)
    Dbsc->>Store: getPending(session id)
    Store-->>Dbsc: pending record + version
    Dbsc->>Dbsc: verify JWT, jti, alg, audience, iat
    Dbsc->>Store: promote to active via CAS
    Store-->>Dbsc: active version
    Dbsc-->>App: session-config JSON + bound Set-Cookie
    App-->>Browser: registration complete
```

### 5.3 Refresh sequence

```mermaid
sequenceDiagram
    participant Browser
    participant App as Host application
    participant Dbsc as @platform-sec/dbsc
    participant Store as SessionStore

    Browser->>App: GET refresh URL without JWT
    App->>Dbsc: refresh(request)
    Dbsc->>Store: getActive(session id)
    Store-->>Dbsc: active record + version
    Dbsc->>Dbsc: generate fresh challenge
    Dbsc->>Store: putActive(challenge, expectedVersion)
    Store-->>Dbsc: updated version
    Dbsc-->>App: 401 + Sec-Session-Challenge
    App-->>Browser: challenge response

    Browser->>Browser: sign challenge with bound key
    Browser->>App: GET refresh URL with signed JWT
    App->>Dbsc: refresh(request)
    Dbsc->>Store: getActive(session id)
    Store-->>Dbsc: active record + version
    Dbsc->>Dbsc: verify JWT against pinned public key
    Dbsc->>Store: rotate challenge and increment counter via CAS
    Store-->>Dbsc: updated version
    Dbsc-->>App: bound Set-Cookie + active session
    App-->>Browser: refreshed session
```

### 5.4 Module responsibilities

| Module | Owns | Does NOT own |
|---|---|---|
| `types.ts` | Public type surface; discriminated unions | Implementations |
| `errors.ts` | `DbscError` union, `DbscConfigError` | Throwing across public API |
| `events.ts` | `DbscEvent` union | Event dispatch policy |
| `constants.ts` | Header names, default values | |
| `challenge.ts` | CSPRNG nonce generation | Persistence |
| `cookies.ts` | `Set-Cookie` serialization, attribute validation | Parsing user-supplied serialized cookies |
| `headers.ts` | Sec-Session-Registration / Sec-Session-Challenge builders | Parsing arbitrary structured-fields |
| `jwt.ts` | Strict JWT verification, alg pinning | Token issuance |
| `store/` | Interface + memory implementation | Persistent backends |
| `server.ts` | Orchestration, CAS retry, hook dispatch, response building | Anything framework-specific |

### 5.5 Session state machine

```mermaid
stateDiagram-v2
    [*] --> NoRow
    NoRow: no row

    NoRow --> Pending: startRegistration
    Pending: pending, short TTL (default 5 min)

    Pending --> Active: completeRegistration, promote (CAS)

    state "active, long TTL (default 1 h, extended each refresh)" as Active {
        [*] --> NoPendingChallenge
        state "pendingChallenge = null" as NoPendingChallenge
        state "pendingChallenge = { value, iat }" as PendingChallenge

        NoPendingChallenge --> PendingChallenge: refresh (no JWT), issue challenge
        PendingChallenge --> NoPendingChallenge: refresh (good JWT), rotate + reissue
    }

    Pending --> Deleted: sweep / expiresAt
    Active --> Deleted: revoke / sweep / expiresAt
    Deleted: deleted
    Deleted --> [*]
```

The pending vs active distinction is encoded in the type system as a
discriminated union on `state`. A registration JWT can only ever
operate on a pending record; a refresh JWT can only ever operate on an
active record. Crossing those wires is a compile error.

## 6. Public API surface

The complete v0.0.2 surface, with the rationale for shape choices:

```ts
function createDbscServer<TMeta>(opts: DbscServerOptions<TMeta>): DbscServer<TMeta>;
function applyTo(response: Response, additions: ResponseAdditions): Response;
class MemoryStore<TMeta> implements SessionStore<TMeta>;

interface DbscServer<TMeta = unknown> {
  startRegistration(input: StartRegistrationInput<TMeta>): Promise<RegistrationOffer>;
  completeRegistration(req: Request): Promise<DbscResponse<{ session: ActiveSession<TMeta> }>>;
  refresh(req: Request): Promise<DbscResponse<{ session: ActiveSession<TMeta> }>>;
  revoke(sessionId: string, reason: string): Promise<{ revoked: boolean }>;
  getSession(id: string): Promise<PublicSession<TMeta> | null>;
  sweep(): Promise<number>;
}
```

The four design choices visible here:

1. **`Request`/`Response` as the I/O primitive.** The library doesn't
   know about Express, Hono, or Fastify. Adapters convert to/from those
   in ~30 lines each.
2. **`DbscResponse<T> = { response, outcome }`.** The wire response is
   always present and ready to send; the typed outcome lets host code
   know what happened without parsing the response.
3. **`startRegistration` returns `ResponseAdditions`, not a `Response`.**
   The host is in the middle of building a login response; they need to
   merge our headers and cookies into theirs. `applyTo` exists because
   `Set-Cookie` is the one header where `Headers.set` clobbers.
4. **`TMeta` generic** propagates the integrator's metadata type
   through all session shapes without any runtime cost.

## 7. Storage contract

The `SessionStore` interface is intentionally strict:

```ts
interface SessionStore<TMeta = unknown> {
  getPending(id): Promise<Versioned<PendingRegistration<TMeta>> | null>;
  putPending({ record, expectedVersion? }): Promise<{ ok: boolean; version?: string }>;
  getActive(id): Promise<Versioned<ActiveSession<TMeta>> | null>;
  putActive({ record, expectedVersion? }): Promise<{ ok: boolean; version?: string }>;
  promote({ id, expectedPendingVersion, active }): Promise<PromoteResult>;
  delete(id): Promise<void>;
  deleteExpired(now): Promise<number>;
}
```

**Why the split between pending and active:**

- Different TTLs (5 min vs 1 hour by default).
- Different access patterns (pending is single-use hot path; active is
  long-lived with frequent reads).
- Eliminates the ambiguity in single-row designs where `publicKeyJwk`
  is sometimes-null and code must guard.

**Why explicit `expectedVersion` rather than `update(fn)`:**

A naive `update(fn)` allows last-write-wins implementations that
silently corrupt under concurrency. With `expectedVersion`, the
implementer can't accidentally claim atomicity without delivering it.
Compare-and-swap is testable: spawn N concurrent updates, assert no
lost writes.

**Stores that can implement this correctly:** Redis (Lua-backed; see
T11 and `@platform-sec/dbsc-store-redis`), Postgres (row versioning),
SQLite (transactions), Deno KV (native versionstamp), DynamoDB
(conditional writes).

**Stores that cannot:** Cloudflare KV (eventually consistent, no CAS).
Such stores may be used as read-through caches around a real store,
but not as `SessionStore` themselves.

## 8. Trade-off log

### T1. Strict claims with no general-purpose escape hatch

**Decision:** No `permissive: true`, no `skipChecks: string[]`, no
`customAudienceMatcher`. Every legitimate variation has a typed config
field (`algorithms`); the only
non-config hatch is `unsafe_allowInsecureOrigin` for localhost dev.

**Why:** `jsonwebtoken` accumulated CVEs across a decade because its
default-permissive verification became the bug. Generic skip flags get
copy-pasted from Stack Overflow into prod. Narrow, named, runtime-gated
hatches do not.

**What we give up:** users with exotic needs must fork. We document
this explicitly as the supported path. Forks are auditable; silent
flag-flipping is not.

### T2. Discriminated union for session state, not a single row

**Decision:** `SessionRecord = PendingRegistration | ActiveSession`.

**Why:** The reference test server runs runtime guards everywhere
(`if (key == null) ...`). Encoding state in the type lets the compiler
do that work, and eliminates a class of bug where someone forgets the
guard on a new code path.

**What we give up:** double the store interface surface. Acceptable —
the operations are different anyway (TTLs, write patterns).

### T3. Web Fetch API everywhere, not Node `http.IncomingMessage`

**Decision:** Core takes `Request`, returns `Response`. Adapters
translate for legacy Node stack.

**Why:** Bun, Deno, Cloudflare Workers, Vercel Edge, and Hono all speak
Web Fetch natively. Node 20+ does too. Going Node-first would have
required adapters for every non-Node runtime; going Web-Fetch-first
needs an adapter only for Express-class frameworks.

**What we give up:** Express integration is slightly more code than
"middleware that mutates `req`/`res`." That's acceptable; the adapter
is ~50 lines once.

### T4. `jose` over `fast-jwt`

**Decision:** `jose` is the only runtime dependency for JWT.

**Why:** Cross-runtime, audited, ESM, accepts JWK directly. `fast-jwt`
is Node-only and its default-key handling (the bug that bit the
reference server) is the kind of thing we want to avoid in our
dependency tree.

**What we give up:** marginally larger bundle, marginally slower
verification. Worth it.

### T5. Application-provided cookie value

**Decision:** `BoundCredential.value: string` is required at
`startRegistration`. The library stores it and reissues verbatim on
every refresh. Rotation requires `revoke()` + `startRegistration()`.

**Why:** The first implementation generated random hex per refresh —
the application had no way to map the incoming cookie back to a
session. The cookie was structurally useless. The fix makes the host
application supply the opaque token it wants to validate.

**What we give up:** rotation on refresh isn't built in. Apps that
want it can wrap our API with their own rotate-then-revoke flow. May
add a `valueIssuer(session)` callback in v0.2 if pressed.

### T6. CAS in core, store implementers honor versions

**Decision:** `casUpdate` retry loop with exponential backoff and
CSPRNG-sourced jitter lives in `server.ts`. Stores expose
`expectedVersion` semantics and return `{ ok: false }` on conflict.

**Why:** One retry implementation is correct; per-store retry is N
chances to get it wrong. Stores remain simple — they implement
versioned put, nothing else.

**What we give up:** stores that have richer atomic primitives can't
exploit them through our interface. Acceptable for v0.

### T7. `challenge_issued` is a `DbscError` kind, not a separate Outcome state

**Decision:** When the refresh handshake is in its first round (no JWT
yet), the library returns `{ outcome: { ok: false, error: { kind:
"challenge_issued" } }, response: <401 with header> }`.

**Why:** Splitting Outcome into three variants (ok / failed /
challenged) would propagate complexity into every adapter. Using an
"error" kind that is documented as not-actually-a-failure keeps the
shape simple. The separate `refresh_challenged` event makes
observability sane.

**What we give up:** a tiny semantic awkwardness — `outcome.ok === false`
doesn't always mean failure. The JSDoc on `challenge_issued` calls this
out explicitly.

### T8. No browser-revocation support yet

**Decision:** Defer `Sec-Session-Revocation` until any browser ships
support.

**Why:** Implementing wire formats that no browser respects creates
maintenance debt. We track the spec and ship when there's a consumer.

**What we give up:** users who want to forcibly invalidate active
client-side sessions are limited to "delete the row; wait up to 10
minutes for the bound cookie to expire." Document this.

### T9. No bundled identity, logging, or rate limiting

**Decision:** The library does not know about user state, log levels,
or request limits.

**Why:** Each of those is a coupling point that locks integrators
into our choices. Events + outcomes give them everything they need to
wire their own.

**What we give up:** a "batteries included" feel. Worth it — every
batteries-included session library accretes config knobs faster than
it accretes correctness.

### T10. Strict TypeScript everywhere, including pending/active split

**Decision:** `exactOptionalPropertyTypes: true` forces conditional
spreads (`...(x !== undefined ? { x } : {})`) throughout `server.ts`.

**Why:** It catches a real class of bug where `obj.field = undefined`
isn't the same as `field` being absent. The cost is verbosity in a
few constructor sites.

**What we give up:** readability. A `omitUndefined()` helper could
clean this up — deferred to a refactor pass when the API is settled.

### T11. Lua scripts for CAS in `@platform-sec/dbsc-store-redis`

**Decision:** Compare-and-swap and the pending → active promotion are
implemented as `EVAL`'d Lua scripts, not as `WATCH`/`MULTI`/`EXEC`
transactions. Records live in Redis hashes with two fields, `v`
(version) and `r` (JSON record). The Lua script reads `v`, checks it
against the expected version, and writes both fields plus the new TTL
inside a single atomic execution.

**Why:** `WATCH`/`MULTI`/`EXEC` is optimistic — under contention you
get spurious failures the caller has to retry, and `WATCH` is per-key
so the promotion's two-key precondition needs careful ordering.
Lua executes server-side, holds the keyspace lock, returns a single
result, and lets us express "delete pending key AND create active key"
atomically. The version-in-hash layout means the script reads one
field (cheap) instead of parsing a JSON blob server-side via `cjson`.

**What we give up:** Lua scripts run on a single shard, so multi-key
operations require all keys to hash to the same slot — see T12. The
script source is shipped with each `EVAL` (we don't `EVALSHA`-cache);
that's a few kilobytes per call, which is fine compared to the
network round-trip it saves.

### T12. Hash-tag key layout for Redis Cluster co-location

**Decision:** Keys are `<prefix>:p:{<id>}` (pending) and
`<prefix>:a:{<id>}` (active). The `{<id>}` braces are a
[Redis Cluster hash tag][hashtag] — Redis routes by the tag content
alone, so pending and active rows for one session always land on the
same slot.

[hashtag]: https://redis.io/docs/reference/cluster-spec/#hash-tags

**Why:** `promote` is a single Lua script that touches both keys. In
Redis Cluster, multi-key commands fail with `CROSSSLOT` unless all
keys hash to one slot. Embedding the session id in a hash tag is the
standard pattern; we get cluster-safety with zero runtime branching.

**What we give up:** hot-spotting risk if a single session id sees
extreme write traffic (one slot gets all the load). For DBSC traffic
this is a non-issue: each session only sees one refresh at a time.
Also: `deleteExpired` uses `SCAN` which only iterates the node it's
issued against, so on a cluster the integrator sweep is not
exhaustive. Acceptable because Redis evicts via TTL on every node
independently — see T13.

### T13. TTL via `PEXPIREAT` on every write; `deleteExpired` is defensive

**Decision:** Every `putPending` / `putActive` / `promote` sets
`PEXPIREAT` on the key from the record's own `expiresAt`. The
`deleteExpired(now)` method scans for any records whose embedded
`expiresAt` has passed and removes them.

**Why:** Redis evicts expired keys natively, so we shouldn't reinvent
that loop. Pushing the TTL into the engine means we don't depend on
the integrator running a sweep, and the eviction happens lazily at
read time or eagerly via Redis's background expirer — both of which
are cheaper than our scan. `deleteExpired` stays in the implementation
to honor the `SessionStore` contract and to catch clock-skew cases or
legacy rows that were written without TTL.

**What we give up:** in healthy operation, `deleteExpired` returns 0
and the integrator may wonder if it "did anything." The class JSDoc
explains why. The defensive scan is also racy in a hypothetical "id
reused immediately after delete" scenario, but DBSC ids are UUIDs and
this is unreachable in practice (matches `MemoryStore` semantics).

### T14. Narrow `RedisClient` interface, no concrete client dependency

**Decision:** `@platform-sec/dbsc-store-redis` does not depend on
`ioredis`, `node-redis`, or any specific Redis client. It defines a
four-method structural interface (`hgetall`, `eval`, `del`, `scan`)
that the integrator implements as a ~20-line adapter around their
existing client.

**Why:** Locking a session store to one client forces a duplicate
connection pool (one for the app, one for DBSC), or forces the
integrator off their preferred client. The Redis Lua protocol is
small enough that a structural adapter is trivial. README ships
working adapters for both ioredis and node-redis; cluster clients,
sentinel clients, and Upstash's HTTP bridge all satisfy the same
interface.

For protocol-reply variance (e.g. some HTTP-over-Redis bridges
deliver Lua integer replies as JSON strings instead of numbers),
`store.ts` normalizes `1` and `"1"` to the same success signal — a
cheap defense against adapter differences we don't control.

**What we give up:** users must write the adapter. Twenty lines is
acceptable; locking the API to one client for the next decade is not.

## 9. Security posture

The library's threat model is "an attacker exfiltrates the bound
cookie and tries to replay it." The properties we maintain:

| Property | Mechanism |
|---|---|
| No replayable session | Challenge nonce is single-use; cleared on each successful verification. **This is the load-bearing replay defense.** |
| Stolen cookie alone insufficient | DBSC binds session validity to TPM/SE-signed JWT proofs; library never accepts a request without a fresh JWT against a fresh challenge |
| Algorithm confusion ruled out | JWT `alg` pinned at registration; explicit `algorithms` whitelist on every `jwtVerify` call; `alg: "none"` cannot be configured |
| Wrong JWT shape rejected | Protected header `typ` must equal `"dbsc+jwt"` (per W3C DBSC § 9.10) |
| Private-key smuggling rejected | JWKs containing `d` are refused at registration |
| Authorization-code reuse ruled out | When set at registration, the JWT's `authorization` claim must match exactly |
| Insecure transport ruled out in prod | `http://` origin rejected unless `unsafe_allowInsecureOrigin` + localhost |
| Cookie leakage minimized | Cookies are `Secure; HttpOnly; SameSite=Strict` by default; `Secure: false` requires the same hatch |

**Claims we deliberately do NOT enforce** (spec optional, redundant given
single-use challenges):

| Claim | Why not |
|---|---|
| `aud` | A captured JWT can only verify against a challenge from a session whose JWK was pinned to a specific origin at registration. Cross-origin replay would need a signature from the wrong key — fails before `aud` would matter. Spec lists `aud` as optional; real Chrome doesn't send it. |
| `iat` / clock skew | Single-use challenges are the freshness signal. A token cannot be "too old" because the challenge it signed against was cleared on first use. Spec optional; Chrome doesn't send. |

Integrators with stricter threat models (e.g. layered defense for
compliance) can enforce additional claims via the `validateClaims` hook,
which composes with `AND` over the core checks — strictly tightening,
never loosening.

### Hardened residual-risk surface

| Risk | Mitigation in the library |
|---|---|
| `unsafe_allowInsecureOrigin` accidentally enabled in prod | At server construction the gate emits a `DbscEvent` of kind `insecure_origin_allowed` carrying the origin. Wire alerting on this event kind — any production sighting is a config bug. The construction-time check that restricts the hatch to `localhost`/`127.0.0.1` still throws on anything else. |
| Integrator hook throwing on the protocol path | Both `validateClaims` and `beforeRefresh` are wrapped in try/catch with fail-deny semantics. A thrown error becomes `validate_claims_failed` (registration/refresh) or `refresh_denied` with `reason: "hook_threw: <msg>"`. The session is not implicitly revoked on a hook throw — the integrator can diagnose without losing user state. |
| Challenge-store DoS via unbounded registration offers | New `beforeStartRegistration` hook is the integrator's gate for rate-limiting and abuse mitigation. Denials run BEFORE any pending row is written, so a hostile flood costs zero store slots. On `{allow: false}` (or a thrown hook), `startRegistration` throws `DbscRegistrationDeniedError`; the integrator translates the throw to `429 Too Many Requests`. The hook gives the rate-limit decision a central, discoverable home; per-IP/per-origin enforcement still belongs to the HTTP-layer infrastructure the integrator already runs. |
| `onEvent` payload leakage to public sinks | `DbscEvent` payloads can carry `sessionId`, `userId`, and free-form error reasons. The library now exports `redactEvent(event)`: truncates `sessionId` to 8 chars, strips `userId`, and replaces free-form text (`store_error.message`, `revoked.reason`, `refresh_denied.reason`, `validate_claims_failed.reason`, `registration_denied.reason`) with `"[redacted]"`. Use it in handlers that publish to logging tiers not fully integrator-owned. Hardened JSDoc on `DbscEventHandler` marks the privacy posture. |

The library is **not** responsible for:

- Phishing resistance of the underlying login (use FIDO2/passkeys).
- Cross-site request forgery on the application's own endpoints.
- DoS protection at the request layer (`beforeStartRegistration` provides
  a hook; the rate-limit datastore and per-IP enforcement remain the
  integrator's responsibility).

## 10. Invariants

These are the load-bearing implementation rules. Every leaf claim in
[ASSURANCE.md §4](./ASSURANCE.md) ultimately rests on one or more of these.
A change that violates an invariant requires updating both this section
and the affected assurance leaves — not a unilateral relaxation in code.

1. **No general-purpose security escape hatches.** Strict claim
   verification has no flag to disable any check. The only hatch is
   `unsafe_allowInsecureOrigin`, which is narrow (only `localhost`/
   `127.0.0.1`), named with `unsafe_` prefix, and runtime-gated. New
   "permissive", "skipChecks", or `customXVerifier` knobs are
   off-limits.
2. **Algorithm pinning is mandatory.** Every call to `jose.jwtVerify`
   must pass `algorithms: [pinnedAlg]`. Never accept a header `alg`
   without checking it against the configured whitelist first. The
   `@platform-sec/dbsc-lint-rules` ESLint plugin and Opengrep ruleset
   enforce this at every call site, in both core and integrator code.
3. **The store contract requires explicit `expectedVersion` CAS.** Do
   not add a convenience `update(fn)` method that doesn't expose
   versions. Naive implementations corrupt under concurrency. Every
   store adapter shipped with the library passes the exported
   `runStoreConformance` suite; third-party adapters must too.
4. **Web Fetch API only in `src/`.** No imports of `node:*`, no
   `process.env`, no `http.IncomingMessage`. `globalThis.crypto` is
   the only platform primitive allowed. (Test code is exempt — it
   polyfills via `node:crypto` in `test/setup.ts`.)
5. **The library does not own user state.** `userId` and
   `BoundCredential.value` are opaque strings the integrator provides.
   We persist them, return them, never inspect them.
6. **Telemetry handlers must never break the protocol path.** All calls
   to `onEvent` are wrapped in try/catch. Hook callbacks (`validateClaims`,
   `beforeRefresh`, `beforeStartRegistration`) are also wrapped — a
   thrown hook is fail-deny.
7. **Discriminated unions over runtime checks.** If you find yourself
   writing `if (session.publicKeyJwk == null)`, you're modeling state
   wrong. Add a state variant.
8. **Strict TypeScript stays on.** `noUncheckedIndexedAccess` and
   `exactOptionalPropertyTypes` catch real bugs. Don't disable them.
9. **`Math.random()` is forbidden** in `src/`. Always use the
   injected `RandomSource` or the default `globalThis.crypto.getRandomValues`
   wrapper. CSPRNG matters for challenges; jitter should be predictable
   from the same source for testability.
10. **No bundled framework code in `@platform-sec/dbsc`.** Adapters live
    in their own packages.

## 11. Testing strategy

### v0 (current)

- Unit/integration smoke tests under `packages/core/test/`.
- Real ES256 and RS256 keypairs via `jose.generateKeyPair`.
- Strict-claim negative tests for every error kind that involves a
  JWT path (`challenge_mismatch`, `audience_mismatch`,
  `authorization_mismatch`, `clock_skew_exceeded`, `iat_missing`,
  `missing_jwk_header` for private-key smuggling, `jwt_expired`).
- Pre-flight validation tests for every `DbscConfigError` path.
- Hook tests for `validateClaims` denial and `beforeRefresh` revocation.
- Sweep test with injected clock.

### v0.1 (current)

- Adapter smoke tests for `@platform-sec/dbsc-hono` covering
  registration, refresh, and the `applyTo` Set-Cookie path.
- `@platform-sec/dbsc-store-redis` smoke tests against a real Redis
  via an `ioredis` adapter, exercising CAS rejection, pending →
  active promotion atomicity, and TTL expiry.
- **Conformance fixtures**: replay of captured `chrome://net-export`
  JSON from real Chrome 148 against `drubery/dbsc-test-server`
  (registration + refresh), plus synthetic fixtures for ES256/RS256
  happy paths, the `ot-2024` header era, and challenge-replay
  rejection. Asserts wire-format identity.
- **Web runtime smoke**: CI builds the Fetch-facing core and Hono
  packages, then runs a Web Fetch smoke on Bun and Deno.

### v0.2 (planned)

- **Concurrency stress**: spawn N concurrent `refresh` calls against a
  shared session, assert exactly one wins, refresh count is exactly N
  (or fewer due to CAS rejections, but never more).

## 12. Roadmap

| Version | Scope |
|---|---|
| v0.0.2 | Core protocol, MemoryStore, strict claims, hooks, sweep |
| v0.1 (current) | `@platform-sec/dbsc-hono`; `@platform-sec/dbsc-store-redis` (Lua-backed CAS over a structural `RedisClient` interface) |
| v0.2 | Concurrency stress tests; `@platform-sec/dbsc-express`; `@platform-sec/dbsc-store-postgres`; possible `valueIssuer` callback |
| v0.3 | DBSC(E) helper-app path; `Sec-Session-Revocation` once a browser ships it |
| v1.0 | API frozen pending W3C Recommendation status |

## 13. References

- [DBSC W3C Working Draft][spec]
- [DBSC explainer](https://github.com/w3c/webappsec-dbsc)
- [drubery/dbsc-test-server](https://github.com/drubery/dbsc-test-server)
  — reference Deno implementation
- [Chrome for Developers — DBSC](https://developer.chrome.com/docs/web-platform/device-bound-session-credentials)
- [RFC 8941: Structured Fields](https://datatracker.ietf.org/doc/html/rfc8941) — wire format for `Sec-Session-*` headers
- [RFC 7519: JSON Web Token](https://datatracker.ietf.org/doc/html/rfc7519)
- [`jose`](https://github.com/panva/jose) — runtime JWT library
