# Changelog

## For auditors

The security posture of every release is grounded in two living documents:

- [docs/DESIGN.md](docs/DESIGN.md) — architecture, trade-off log, threat
  model (§9), and the load-bearing implementation invariants (§10) the
  test suites enforce.
- [docs/ASSURANCE.md](docs/ASSURANCE.md) — Claims-Arguments-Evidence
  decomposition: the top security claim, the assumptions it rests on,
  and a per-leaf mapping from each sub-claim to the source code and
  tests that justify it.

When reviewing a release, read those alongside the version notes below.
[SECURITY.md](SECURITY.md) is the disclosure channel.

## 0.1.0

### `@platform-sec/dbsc-hono`

- New package. Web-Fetch-native adapter that mounts a DBSC router on a
  Hono app, derives endpoint paths from the core server config, and
  exposes `attachRegistrationOffer` / `applyTo` helpers for non-clobbering
  `Set-Cookie` composition.

### `@platform-sec/dbsc-store-redis`

- New package. `SessionStore` implementation backed by Redis with
  Lua-scripted compare-and-swap and atomic pending → active promotion.
  Works against any client satisfying a narrow four-method
  `RedisClient` interface. Cluster-safe via hash-tag key layout; TTL is
  set on every write via `PEXPIREAT`.
- Bundled adapters at `@platform-sec/dbsc-store-redis/from-ioredis` and
  `@platform-sec/dbsc-store-redis/from-node-redis` — both gated behind
  optional peer dependencies, so installing the store does not pull
  either client.
- `deleteExpired` sweep: per-key check + delete now executes inside a
  single `SWEEP_ONE` Lua script, eliminating the read/write race window
  the prior HGETALL-then-DEL flow had.
- Hardened `nextVersion`: a non-numeric or negative version field in
  the store now throws instead of silently re-creating the row at
  `v=1`. A corrupted entry should be loud, not invisible.

### `@platform-sec/dbsc-lint-rules`

- New package. ESLint flat-config plugin and parallel Opengrep ruleset
  enforcing the `algorithms: [...]` pinning invariant on every
  `jose.jwtVerify` call site. Dual-shipped so the same rule covers
  TypeScript-toolchain and language-agnostic pipelines. Rule:
  `dbsc/no-unrestricted-jwt-verify` (ESLint) /
  `dbsc-no-unrestricted-jwt-verify` (Opengrep). Mirrors the
  algorithm-pinning invariant the core relies on internally
  ([DESIGN.md §10](docs/DESIGN.md#10-invariants)).

### `@platform-sec/dbsc`

- Conformance fixtures: replay harness for captured Chrome 148
  `chrome://net-export` traces against `drubery/dbsc-test-server`,
  plus synthetic fixtures for ES256/RS256 happy paths, the `ot-2024`
  header era, and challenge-replay rejection.
- Wire-format snapshot suite asserting stable `wd-2025` and `ot-2024`
  output for offers, success responses, and typed error responses.
- `sessionIdGenerator` server option for injecting a deterministic id
  source in tests.

## 0.0.1

- Initial core protocol release: `createDbscServer`, `applyTo`,
  `MemoryStore`, strict claim verification, `validateClaims` /
  `beforeRefresh` hooks, sweep against an injected clock.
