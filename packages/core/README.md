# @platform-sec/dbsc

Framework-agnostic Device Bound Session Credentials (DBSC) server core.

- Web Fetch API primitives (`Request`/`Response`/`Headers`) — runs on Node 20+, Bun, Deno, Workers.
- [`jose`](https://github.com/panva/jose) for JWT verification with mandatory algorithm pinning.
- Strict claim validation by default. No general-purpose escape hatches.
- Discriminated-union session state — pending vs active enforced by the type system.
- Compare-and-swap store interface — race-free challenge rotation under concurrency.

## Install

```sh
pnpm add @platform-sec/dbsc jose
```

## Quick start

```ts
import { createDbscServer, MemoryStore, applyTo } from "@platform-sec/dbsc";

const dbsc = createDbscServer({
  origin: "https://app.example.com",
  store: new MemoryStore(),
});

// After your normal login flow:
const offer = await dbsc.startRegistration({
  scope: {
    origin: "https://app.example.com",
    includeSite: false,
    rules: [{ type: "include", domain: "app.example.com", path: "/app" }],
  },
  credentials: [{
    type: "cookie",
    name: "sid",
    value: "opaque-session-token-from-your-app",   // your session token
    attributes: {}, // safe defaults: Secure, HttpOnly, SameSite=Strict
  }],
  userId: "user-42",
});

// Attach to your existing login response:
return applyTo(loginResponse, offer.additions);
```

The bound cookie's `value` is set by your application — typically an opaque
token that you look up server-side on every request. The library stores it
on the session record and re-issues it as the cookie value on every
successful registration and refresh. Rotation requires `revoke()` +
`startRegistration()`.

Call `await dbsc.sweep()` periodically (e.g. once per minute) to drop
expired pending/active records.

## Writing a custom `SessionStore`

The `SessionStore` interface ([`src/store/index.ts`](./src/store/index.ts))
is a compare-and-swap contract: every write carries an `expectedVersion`
and the store must reject the write if the stored version differs. This
is what keeps challenge rotation race-free under concurrency, and it is
the only correctness guarantee the protocol path depends on.

A reusable conformance suite is shipped at the
`@platform-sec/dbsc/conformance/store` subpath. Import it from any
`vitest` test file and pass a factory:

```ts
import { runStoreConformance } from "@platform-sec/dbsc/conformance/store";
import { MyStore } from "../src/index.js";

runStoreConformance({
  label: "MyStore",
  createStore: () => new MyStore(/* ... */),
});
```

The suite covers put/get round-trips, CAS rejection on stale or absent
versions, atomic `pending → active` promotion, deletion, and the
`deleteExpired` post-condition. `MemoryStore` and the
[Redis](../store-redis) store both pass it; third-party stores are
expected to as well. `vitest` is an optional peer dependency on this
subpath; the runtime entry points do not depend on it.

## Status

v0.1 — protocol core, conformance fixtures replaying Chrome 148
`chrome://net-export` captures, wire-format snapshots locking the
on-the-wire shape. Default era is the W3C Working Draft
(`Sec-Session-*` headers); origin-trial era is selectable via
`protocolEra: "ot-2024"`.

Pre-1.0. The public API may change in minor releases until the W3C
spec reaches Recommendation status.

## Security documentation

These live in the repository and ship outside the npm tarball; auditors
should read them alongside the source.

- [Threat model and security posture](https://github.com/platform-sec/dbsc/blob/main/docs/DESIGN.md#9-security-posture) — what we defend against and what we don't.
- [Invariants](https://github.com/platform-sec/dbsc/blob/main/docs/DESIGN.md#10-invariants) — the rules we won't relax.
- [Assurance case](https://github.com/platform-sec/dbsc/blob/main/docs/ASSURANCE.md) — Claims-Arguments-Evidence: top security claim, assumptions it rests on, and per-leaf mapping to source code and tests.
- [Security policy](https://github.com/platform-sec/dbsc/blob/main/SECURITY.md) — how to report a vulnerability.

## Project

A Platform Security project by AppSec Science LLC.

Documentation: <https://platformsecurity.dev/dbsc>

Repository: <https://github.com/platform-sec/dbsc>

Technical support: <support@platformsecurity.dev>

Security contact: <security@platformsecurity.dev>

Business contact: <contact@appsec.science>
