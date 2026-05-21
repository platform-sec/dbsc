# DBSC

Framework-agnostic TypeScript implementation of [Device Bound Session Credentials](https://w3c.github.io/webappsec-dbsc/).

This is a monorepo. The published packages live under `packages/`.

| Package | Status |
|---|---|
| [`@platform-sec/dbsc`](./packages/core) | v0.1 — protocol core, in-memory store, framework-agnostic |
| [`@platform-sec/dbsc-hono`](./packages/hono) | v0.1 — Hono adapter |
| [`@platform-sec/dbsc-store-redis`](./packages/store-redis) | v0.1 — Redis-backed `SessionStore` (Lua CAS, cluster-safe) |
| [`@platform-sec/dbsc-lint-rules`](./packages/lint-rules) | v0.1 — ESLint + Opengrep rules enforcing `jose.jwtVerify` algorithm pinning |

Documentation: <https://platformsecurity.dev/dbsc>

Repository: <https://github.com/platform-sec/dbsc>

## Development

This repository uses pnpm workspaces.

```sh
pnpm install
pnpm lint
pnpm build
pnpm test
```

## Security

- [Threat model and security posture](./docs/DESIGN.md#9-security-posture) — what we defend against and what we don't.
- [Assurance case](./docs/ASSURANCE.md) — Claims-Arguments-Evidence: the top security claim, the assumptions it rests on, and a per-leaf mapping to source code and tests.
- [Security policy](./SECURITY.md) — how to report a vulnerability.

## Project

A Platform Security project by AppSec Science LLC.

Technical support: <support@platformsecurity.dev>

Security contact: <security@platformsecurity.dev>

Business contact: <contact@appsec.science>
