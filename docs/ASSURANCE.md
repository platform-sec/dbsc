# dbsc-toolkit assurance case

> **Status.** Snapshot pinned to the commit named in the footer.
> Re-validated on every release. If the footer commit does not match
> `HEAD`, treat the evidence links as approximate and re-validate.

## What this document is

A Claims-Arguments-Evidence (CAE) assurance case. It states one top-level
security claim, names the assumptions that claim depends on, decomposes
the claim into sub-claims aligned to the [threat model in DESIGN.md
§9](./DESIGN.md#9-security-posture), and maps each leaf sub-claim to the
concrete evidence (source code, tests, spec sections) that supports it.

It exists so that an integrator evaluating dbsc-toolkit for adoption — or
an auditor reviewing the security posture — can move from "trust the
maintainers' assertion" to "verify the assertion against pinned
artifacts." Adopters consume the **evidence tables** in §5. Auditors also
care about §3 (assumptions, where the load-bearing trust sits) and §6
(residual risks, where we tell you what we don't claim to defend).

We deliberately did NOT choose a heavier formalism (GSN diagrams, full
ISO/IEC 15026-2). The cost of those is high and the audience for an OSS
protocol library doesn't read them. CAE in Markdown is what gets reviewed.

## 1. Top claim

> **Under the assumptions stated in §3, dbsc-toolkit enforces the DBSC
> spec's session-binding and replay-resistance properties such that an
> attacker holding only a stolen cookie (without the bound private key)
> cannot use the session for any operation guarded by a DBSC-bound
> credential.**

Every sub-claim in §4 is a piece of this top claim. If all sub-claims hold
and the §3 assumptions hold, the top claim follows.

## 2. Scope

| In scope | Out of scope |
|---|---|
| Server-side enforcement of the DBSC protocol: challenge issuance, JWT verification, session lifecycle | The browser-side DBSC implementation (ships in Chrome) |
| Strict, opinionated defaults that close the common misuse cases | Application authentication (login, password reset, account recovery) |
| `MemoryStore` and `RedisStore` adapters and their CAS conformance | Third-party store adapters (must pass [conformance suite](#46-concurrency-safety) to claim conformance) |
| ESLint and Opengrep rules that enforce the same invariants in integrator code | The integrator's HTTP routing, rate limiting, and CSRF defenses |
| Wire-format identity against captured real-Chrome traffic (Chrome 148 fixtures) | Conformance with browsers we haven't tested (Firefox, Safari) |

## 3. Assumptions

These are the trust pillars the top claim rests on. Each assumption
shifts a class of risk onto a party other than dbsc-toolkit. If an
assumption is violated, the corresponding sub-claims do not apply.

| # | Assumption | If violated, what breaks |
|---|---|---|
| A1 | The browser's TPM / Secure Enclave is uncompromised and the bound private key cannot be extracted | Replay resistance disappears — the attacker can sign their own JWTs against any challenge |
| A2 | The integrator binds `userId` to the correct authenticated user before calling `startRegistration`; `userId` is server-decided, never echoed from a request body | The library faithfully persists the wrong binding; `getSession` will return a session attached to whatever `userId` the integrator supplied |
| A3 | TLS terminates between the browser and the integrator's server; the registration JWT is not intercepted in flight | The wrong JWK gets pinned at registration; subsequent refreshes will still verify against that wrong key |
| A4 | Chrome's DBSC implementation is correct for the spec sections this library implements | Real-world traffic may diverge from our captured fixtures and we may accept or reject the wrong shapes |
| A5 | `jose` (our only runtime dependency, version pinned) is uncompromised and its signature-verification semantics match the algorithms it claims to support | All JWT verification claims collapse |
| A6 | `globalThis.crypto.getRandomValues` is a CSPRNG | Challenge nonces become predictable; replay resistance degrades |
| A7 | The integrator does not enable `unsafe_allowInsecureOrigin` in production | `Secure`-cookie defaults can be weakened; `insecure_origin_allowed` event will fire at startup but the integrator must alert on it (see L4.3) |
| A8 | The integrator's `SessionStore` implementation passes [the exported conformance suite](#46-concurrency-safety) — the CAS contract is honored under concurrent writes | Replay defense via single-use challenges can be bypassed (two refreshes both win against the same challenge) |
| A9 | The integrator does not echo `event.error.reason`, `event.userId`, or full `event.sessionId` to untrusted clients verbatim — or routes events through `redactEvent` first | PII may leak to log aggregators and customer-visible dashboards |

## 4. Sub-claim decomposition

Six sub-claim buckets. Each bucket aligns with a property or invariant
discussed in [DESIGN.md §9](./DESIGN.md#9-security-posture) and the
hardened-residual-risk table that follows it. The replay-resistance,
key-binding, spec-conformance, no-bypass, and telemetry buckets map to
rows in those tables; the concurrency-safety bucket additionally covers
the CAS contract documented at `packages/core/src/store/index.ts` and
the [exported conformance suite](#46-concurrency-safety).

### 4.1 Replay resistance

> Same-shape JWT cannot be re-used. Each challenge is single-use, each
> JWT binds to exactly one challenge, and the challenge is cleared
> before the response that consumed it is committed.

- **L1.1** Challenges are CSPRNG-generated with sufficient entropy (default 16 bytes = 128 bits).
- **L1.2** Each successful verification clears `pendingChallenge` to `null` before any state transition is durable; a subsequent JWT with the same `jti` finds no matching challenge.
- **L1.3** A JWT whose payload `jti` does not equal the stored challenge is rejected with `challenge_mismatch` before any side-effect.
- **L1.4** Pending registration records expire after a bounded TTL; expired pending rows are rejected with `pending_expired` and swept.
- **L1.5** Concurrent refresh attempts on the same challenge cannot both succeed: the store's CAS contract guarantees exactly one wins.

### 4.2 Key-binding integrity

> The session is bound to a public key the browser proved possession of
> at registration. Subsequent refreshes must be signed by the same
> private key, verified under a pinned algorithm.

- **L2.1** Registration JWT must carry a `jwk` protected-header; the library extracts and persists it as the session's `publicKeyJwk`.
- **L2.2** Refresh JWT signature is verified against the stored, pinned JWK — never re-extracted from the JWT.
- **L2.3** Every `jwtVerify` call passes an inline `algorithms: [pinnedAlg]` whitelist; algorithm confusion is impossible under a correctly configured server.
- **L2.4** JWKs carrying private-key material (presence of `d`) are rejected at registration with `missing_jwk_header`.
- **L2.5** ESLint and Opengrep rules forbid any `jwtVerify` call without an inline `algorithms` option — including integrator-authored code that uses `jose` alongside dbsc-toolkit.

### 4.3 Spec conformance

> What dbsc-toolkit emits and what it accepts matches the W3C DBSC spec
> and real-world Chrome 148+ traffic.

- **L3.1** Wire-format output (registration offer header, success-response JSON, challenge header, error responses) matches byte-exact snapshots reviewed in code review.
- **L3.2** Real-Chrome JWTs (captured from `chrome://net-export` against `drubery/dbsc-test-server`, Chrome 148) replay through verification unchanged.
- **L3.3** Protected header `typ` is strictly `"dbsc+jwt"`; any other value is rejected with `typ_invalid`.
- **L3.4** Header era selection (`wd-2025` ↔ `Sec-Session-*`, `ot-2024` ↔ `Secure-Session-*`) is honored via lookup table, not hard-coded.
- **L3.5** Bound-credential cookies emitted with `Secure; HttpOnly; SameSite=Strict` by default; `Secure: false` is rejected at runtime unless `unsafe_allowInsecureOrigin` is set AND the origin is `localhost`/`127.0.0.1`.

### 4.4 No-bypass posture

> The strict-defaults posture has no general-purpose escape hatch.

- **L4.1** There is no configuration flag to disable strict claim verification. No "skipChecks", "lenientMode", or `customXVerifier`.
- **L4.2** The only insecure-transport hatch is `unsafe_allowInsecureOrigin`; the `unsafe_` prefix is enforced by convention, and runtime validation restricts it to `localhost` / `127.0.0.1`.
- **L4.3** Activation of `unsafe_allowInsecureOrigin` emits a `DbscEvent` of kind `insecure_origin_allowed` at server construction, regardless of whether the origin is `http://` or `https://` — so production sightings are alert-worthy.
- **L4.4** Algorithm `none` cannot be configured: the public `Algorithm` type is `"ES256" | "RS256"`; the inline algorithm whitelist on `jwtVerify` is enforced by the local ESLint and Opengrep rules.

### 4.5 Telemetry isolation and hook safety

> Integrator-supplied callbacks (event handlers, validation hooks)
> cannot block the protocol path. PII surfaces are minimal and an opt-in
> redactor is shipped.

- **L5.1** Exceptions thrown from `onEvent` are caught and discarded; the protocol path never blocks on telemetry.
- **L5.2** `validateClaims` hook is wrapped: a thrown error becomes `validate_claims_failed` (fail-deny).
- **L5.3** `beforeRefresh` hook is wrapped: a thrown error becomes `refresh_denied` with `reason: "hook_threw: …"`; the session is left intact (no implicit revoke) so a hook bug doesn't lose user state.
- **L5.4** `beforeStartRegistration` hook is wrapped fail-deny; a denial (returned or thrown) prevents any store write — gating the challenge-store DoS vector.
- **L5.5** `redactEvent(event)` strips `userId`, truncates `sessionId`, and replaces free-form error reasons (`store_error.message`, `revoked.reason`, `refresh_denied.reason`, `validate_claims_failed.reason`, `registration_denied.reason`) with `"[redacted]"`.

### 4.6 Concurrency safety

> The store contract is explicit compare-and-swap with `expectedVersion`.
> Every adapter we ship passes the same conformance suite; third-party
> adapters can run the suite themselves.

- **L6.1** `SessionStore` interface requires `expectedVersion` on every mutation; create-only and update-with-version are the only two write modes.
- **L6.2** `promote(pending → active)` is atomic: either both the pending-row delete and the active-row insert apply, or neither does.
- **L6.3** Every store adapter shipped with dbsc-toolkit (`MemoryStore`, `RedisStore`) is exercised by the **exported conformance suite** at [packages/core/src/conformance/store.ts](../packages/core/src/conformance/store.ts) — the same 14-test pack third parties can run.
- **L6.4** CAS retries on conflict are bounded (`CAS_MAX_RETRIES = 3`) with randomized backoff sourced from the configured `RandomSource`; runaway loops are impossible.
- **L6.5** Stores that cannot provide atomic CAS (eventually-consistent KVs without primitives, e.g. Cloudflare KV) are documented as unfit for `SessionStore` and may only be used as read-through caches in front of a conformant store.

## 5. Evidence tables

For each leaf claim: the source location enforcing it, the test that
exercises it, the W3C spec section (where applicable), and any external
evidence as it accumulates.

### 5.1 Replay resistance — evidence

| Leaf | Source | Test | Spec | External |
|---|---|---|---|---|
| L1.1 | [challenge.ts:20](../packages/core/src/challenge.ts#L20) `generateChallenge`; [challenge.ts:14](../packages/core/src/challenge.ts#L14) `defaultRandom` → `globalThis.crypto.getRandomValues`; [constants.ts:35](../packages/core/src/constants.ts#L35) `DEFAULT_CHALLENGE_BYTES = 16` | Indirectly: every happy-path test depends on a fresh nonce; ESLint rule below forbids `Math.random()` in src/ | n/a — implementation choice | TBD: fuzzing of `generateChallenge` |
| L1.2 | [server.ts:465](../packages/core/src/server.ts#L465), [server.ts:573](../packages/core/src/server.ts#L573) `pendingChallenge: null` set in the mutation passed to `casUpdate` | `smoke.test.ts` → "strict claim verification > rejects replayed registration JWT (challenge_mismatch)" | [W3C DBSC §6](https://w3c.github.io/webappsec-dbsc/#challenge) — single-use challenge | n/a |
| L1.3 | [jwt.ts:190-192](../packages/core/src/jwt.ts#L190-L192) `checkClaims` — `payload.jti !== input.expectedChallenge` → `challenge_mismatch` | `smoke.test.ts` → "rejects replayed registration JWT (challenge_mismatch)"; `conformance/fixtures/synthetic-challenge-replay.json` | [W3C DBSC §9.10](https://w3c.github.io/webappsec-dbsc/#sec-session-response) | Captured-Chrome 148 fixture confirms `jti` carries the challenge in real traffic |
| L1.4 | [server.ts:337](../packages/core/src/server.ts#L337) `expiresAt = now + pendingTtlSec`; [server.ts:371-378](../packages/core/src/server.ts#L371-L378) expiry check on completeRegistration | `smoke.test.ts` → "rejects expired pending registration"; `smoke.test.ts` → "sweep > removes expired pending and active sessions" | n/a — defense-in-depth | n/a |
| L1.5 | [store/index.ts:7-15](../packages/core/src/store/index.ts#L7-L15) CAS contract doc; [server.ts:791-828](../packages/core/src/server.ts#L791-L828) `casUpdate` with `expectedVersion` | `store-conformance.test.ts` (MemoryStore), `store-redis/test/smoke.test.ts` (RedisStore); both go through the shared `runStoreConformance` pack covering "CAS semantics" | n/a — store-contract concern | TBD: concurrency stress test (DESIGN §11 v0.2) |

### 5.2 Key-binding integrity — evidence

| Leaf | Source | Test | Spec | External |
|---|---|---|---|---|
| L2.1 | [jwt.ts:81-95](../packages/core/src/jwt.ts#L81-L95) `verifyRegistrationJwt` extracts `jwk` header, refuses if absent (`missing_jwk_header`), pins via `importJWK` | `smoke.test.ts` → "happy path > ES256 registers + refreshes"; conformance fixtures `synthetic-es256-success.json`, `synthetic-rs256-success.json`, `captured-chrome-148-drubery.json` | [W3C DBSC §9.10](https://w3c.github.io/webappsec-dbsc/#sec-session-response) — `jwk` header carries the bound public key | Chrome 148 capture |
| L2.2 | [jwt.ts:110-146](../packages/core/src/jwt.ts#L110-L146) `verifyRefreshJwt` uses the caller-supplied `key` (the session's stored JWK), never re-extracts | `smoke.test.ts` → "ES256: registers + refreshes" / "RS256: register + refresh roundtrip" cover the round-trip; `conformance/fixtures/captured-chrome-148-drubery-refresh.json` | [W3C DBSC §10](https://w3c.github.io/webappsec-dbsc/#refresh) | Chrome 148 refresh capture |
| L2.3 | [jwt.ts:174-187](../packages/core/src/jwt.ts#L174-L187) `runJwtVerify` calls `jwtVerify(jwt, key, { algorithms: [alg] })` inline; [jwt.ts:163-172](../packages/core/src/jwt.ts#L163-L172) `pinAlgorithm` rejects header `alg` not on the whitelist with `alg_not_allowed` | `smoke.test.ts` exercises both ES256 and RS256 happy paths; algorithm mismatch surfaces as `alg_not_allowed` | n/a — defense against alg-confusion class | ESLint + Opengrep rules below |
| L2.4 | [jwt.ts:85-86](../packages/core/src/jwt.ts#L85-L86) `if ("d" in jwk) return missing_jwk_header` | `smoke.test.ts` → "rejects JWK carrying private material (d)" | [JWK §6.2](https://datatracker.ietf.org/doc/html/rfc7517#section-6.2) — `d` is private-key material | n/a |
| L2.5 | [packages/lint-rules/eslint/no-unrestricted-jwt-verify.js](../packages/lint-rules/eslint/no-unrestricted-jwt-verify.js); [packages/lint-rules/opengrep/no-unrestricted-jwt-verify.yml](../packages/lint-rules/opengrep/no-unrestricted-jwt-verify.yml) | `packages/lint-rules/eslint/no-unrestricted-jwt-verify.test.js` (12 RuleTester cases); `opengrep test packages/lint-rules/opengrep` (5 positives + 3 negatives) | n/a — defensive linting | Adopter usage in integrator codebases |

### 5.3 Spec conformance — evidence

| Leaf | Source | Test | Spec | External |
|---|---|---|---|---|
| L3.1 | [headers.ts](../packages/core/src/headers.ts) `buildRegistrationHeader`, `buildChallengeHeader`; [server.ts:719-754](../packages/core/src/server.ts#L719-L754) `buildSuccessResponse`; [server.ts:854-860](../packages/core/src/server.ts#L854-L860) `errorResponse` | `conformance/wire-format.test.ts` (8 snapshot tests); `conformance/snapshots/*.txt` reviewed on every wire-format change | [W3C DBSC §9](https://w3c.github.io/webappsec-dbsc/#registration-completion) | n/a |
| L3.2 | Same as L3.1 + JWT verification path | `conformance/fixtures.test.ts` replays `captured-chrome-148-drubery.json` (registration) and `captured-chrome-148-drubery-refresh.json` (refresh) byte-for-byte | n/a — empirical | Real-Chrome 148 captures from `drubery/dbsc-test-server` |
| L3.3 | [jwt.ts:158-162](../packages/core/src/jwt.ts#L158-L162) `checkTyp` — `typ !== "dbsc+jwt"` → `typ_invalid` | `smoke.test.ts` → "rejects a JWT with the wrong typ" | [W3C DBSC §9.10](https://w3c.github.io/webappsec-dbsc/#sec-session-response) — protected header `typ` | n/a |
| L3.4 | [constants.ts:8-21](../packages/core/src/constants.ts#L8-L21) `HEADERS` lookup keyed on `ProtocolEra` | `conformance/wire-format.test.ts` → "emits stable ot-2024 wire format" + "emits stable wd-2025 wire format"; `conformance/fixtures/synthetic-ot-2024-success.json` | [W3C DBSC](https://w3c.github.io/webappsec-dbsc/) (wd-2025) + Chrome origin trial docs (ot-2024) | Chrome 148 captures are wd-2025 |
| L3.5 | [cookies.ts](../packages/core/src/cookies.ts) `serializeSetCookie`, `validateAttributes`; defaults documented in [types.ts:32-49](../packages/core/src/types.ts#L32-L49) | `smoke.test.ts` happy-path checks `Set-Cookie` carries `; Secure; HttpOnly; SameSite=Strict`; `smoke.test.ts` → "startRegistration rejects secure:false without unsafe_allowInsecureOrigin" | [RFC 6265bis](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis) | n/a |

### 5.4 No-bypass posture — evidence

| Leaf | Source | Test | Spec | External |
|---|---|---|---|---|
| L4.1 | No flag exists — verifiable by reading [server.ts:45-80](../packages/core/src/server.ts#L45-L80) `DbscServerOptions` and the full surface in [index.ts](../packages/core/src/index.ts) | n/a — absence-of-a-thing claim; reviewers verify by grep | n/a — design rule | TBD: independent code review |
| L4.2 | [server.ts:213-227](../packages/core/src/server.ts#L213-L227) origin validation in `resolveOptions`; throws `DbscConfigError` for non-`http(s):` schemes and non-localhost http origins | `smoke.test.ts` → "refuses http:// origin without unsafe_allowInsecureOrigin"; "allows http://localhost with unsafe_allowInsecureOrigin"; "refuses unsafe_allowInsecureOrigin for non-localhost"; `hardening.test.ts` → "still throws DbscConfigError for non-localhost http origins" | n/a — operational defense | n/a |
| L4.3 | [server.ts:152-166](../packages/core/src/server.ts#L152-L166) `createDbscServer` emits `insecure_origin_allowed` once at construction when `allowInsecure` is set | `hardening.test.ts` → "emits the event at construction when the hatch is active"; "does NOT emit the event for a normal https origin" | n/a — operational defense | n/a |
| L4.4 | [types.ts:10](../packages/core/src/types.ts#L10) `Algorithm = "ES256" \| "RS256"`; [constants.ts:36](../packages/core/src/constants.ts#L36) `DEFAULT_ALGORITHMS` excludes `none`; ESLint rule `dbsc/no-unrestricted-jwt-verify` enforces inline whitelist at every callsite | `smoke.test.ts` happy paths cover ES256 + RS256; lint rule tests cover the absence-of-whitelist class | [RFC 7518 §3.6](https://datatracker.ietf.org/doc/html/rfc7518#section-3.6) — `none` is a footgun | n/a |

### 5.5 Telemetry isolation and hook safety — evidence

| Leaf | Source | Test | Spec | External |
|---|---|---|---|---|
| L5.1 | [server.ts:259-268](../packages/core/src/server.ts#L259-L268) `wrapHandler` — `try { h(event) } catch { /* swallow */ }` | `hardening.test.ts` → "a throwing onEvent does not break startRegistration / construction" — installs a handler that throws on every emit, verifies construction + `startRegistration` still complete | n/a — defense-in-depth | n/a |
| L5.2 | [server.ts:830-852](../packages/core/src/server.ts#L830-L852) `runValidateClaimsHook` wraps in try/catch, returns `validate_claims_failed` | `smoke.test.ts` → "hooks > validateClaims hook can deny" (deny path); fail-deny on throw path covered by the wrap structurally | n/a — defense-in-depth | n/a |
| L5.3 | [server.ts:543-555](../packages/core/src/server.ts#L543-L555) `beforeRefresh` wrap; explicit "no implicit revoke on hook throw" comment | `hardening.test.ts` → "converts a thrown hook into refresh_denied (does not propagate)" (asserts session NOT revoked, error.reason starts with `hook_threw:`) | n/a | n/a |
| L5.4 | [server.ts:299-321](../packages/core/src/server.ts#L299-L321) `beforeStartRegistration` wrap; runs before store write | `hardening.test.ts` → "denies registration BEFORE any pending row is written"; "treats a thrown hook as fail-deny and preserves the original error as cause"; "allows registration through unchanged when the hook returns allow:true" | n/a | n/a |
| L5.5 | [redact.ts](../packages/core/src/redact.ts) `redactEvent` | `hardening.test.ts` → 5 `redactEvent` cases covering each variant + non-mutation property | n/a — privacy hygiene | n/a |

### 5.6 Concurrency safety — evidence

| Leaf | Source | Test | Spec | External |
|---|---|---|---|---|
| L6.1 | [store/index.ts:6-57](../packages/core/src/store/index.ts#L6-L57) `SessionStore` interface; CAS contract is contractual, not advisory | `store-conformance.test.ts` (MemoryStore); `store-redis/test/smoke.test.ts` (RedisStore) — both via `runStoreConformance` "CAS semantics" block | n/a — implementation contract | TBD: third-party adapter conformance reports |
| L6.2 | [store/memory.ts:82-98](../packages/core/src/store/memory.ts#L82-L98) `MemoryStore.promote`; equivalent atomic Lua script in [packages/store-redis/src/scripts.ts](../packages/store-redis/src/scripts.ts) | `runStoreConformance` "promote" block: atomic transition, `pending_changed`, `active_exists` rejection reasons | n/a | n/a |
| L6.3 | [packages/core/src/conformance/store.ts](../packages/core/src/conformance/store.ts) exports `runStoreConformance`; both shipped adapters consume it | All 14 cases pass against `MemoryStore` and `RedisStore` (see [README in conformance dir](../packages/core/src/conformance/store.ts) inline doc) | n/a | TBD: Postgres adapter (DESIGN §12 roadmap) |
| L6.4 | [constants.ts:37](../packages/core/src/constants.ts#L37) `CAS_MAX_RETRIES = 3`; [server.ts:791-828](../packages/core/src/server.ts#L791-L828) `casUpdate` bounded retry loop with randomized backoff via `RandomSource` | Indirectly: any test that survives transient store contention exercises the bounded retry | n/a | n/a |
| L6.5 | [store/index.ts:11-14](../packages/core/src/store/index.ts#L11-L14) JSDoc: "Implementations that cannot provide this guarantee... MUST NOT claim to implement `SessionStore`" | n/a — adopter compliance check | n/a | Documented restriction; enforcement is social |

## 5.7 Deliberate non-checks (and why they don't weaken L1.x)

Some spec-optional claim checks are NOT performed. Each is a positive
design decision; the load is carried elsewhere in the assurance case.

| Non-check | Why it's safe to omit | Compensating leaf |
|---|---|---|
| `aud` claim | A captured JWT can only verify against a challenge from a session whose JWK was pinned to a specific origin at registration. Cross-origin replay would need a signature from the wrong key — fails before `aud` would matter. Real Chrome doesn't send `aud`. | L2.2 (signature verified against pinned JWK) |
| `iat` / clock skew | Single-use challenges are the freshness signal. A token cannot be "too old" because the challenge it signed against was cleared on first use. Real Chrome doesn't send `iat`. | L1.2 (single-use clear) |

Integrators with stricter compliance requirements can layer additional
claim checks via the `validateClaims` hook, which composes with AND over
the core checks (tightens, never loosens — see [DESIGN.md §9](./DESIGN.md#9-security-posture)).

## 6. Residual risks

Risks we do NOT claim to defend against. These should not surprise an
adopter — they are listed up front and tracked.

See [DESIGN.md §9](./DESIGN.md#9-security-posture) for the complete table.
Highlights:

- **Stolen cookie + uncompromised key during the cookie's bound lifetime, with no `Sec-Session-Revocation` support in browsers** — server-side revocation works for *future* requests but the in-flight response can't be retracted.
- **Integrator-side `userId` forgery before `startRegistration` is called** — A2 assumption.
- **Phishing of the bootstrap login** — orthogonal; use FIDO2/passkeys.
- **Application-layer DoS** — `beforeStartRegistration` is the hook for rate-limit policy, but the rate-limit datastore and per-IP enforcement remain the integrator's responsibility.

## 7. How to consume this document

**Integrator (adoption decision).** Read §1 (top claim), §3 (assumptions
— check that you can honor each one in your environment), §5 (skim the
evidence tables; spot-check the source links for the leaves that matter
most to your threat model).

**Auditor (independent review).** Read §3 (where trust sits) and §5 (the
mapping). Each leaf claim should be falsifiable: pull the source line,
run the cited test, and decide whether the evidence supports the claim.
Report gaps as issues against the named footer commit.

**Maintainer (release prep).** Re-validate this document on every release.
A change in the source surface (new public API, new hook, new error
kind) requires either (a) a new leaf claim with evidence, or (b) an
explicit note in §6 that the change is out of scope for the top claim.

## 8. Versioning

This document is a snapshot. Each release tags a commit; the footer
below pins the commit this snapshot was validated against. Stale
snapshots are worse than no snapshot — if the footer commit does not
match `HEAD`, treat the evidence links as approximate and re-validate.

---

**Footer.**

- Validated against: pin the commit SHA here on release tag
- Top-claim status: held under §3 assumptions
- Open evidence gaps (tracked in TBDs above): independent third-party audit, fuzzing of `generateChallenge`, concurrency stress test against a real store, additional captured-Chrome fixtures across versions
