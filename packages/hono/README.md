# @platform-sec/dbsc-hono

[Hono](https://hono.dev) adapter for [`@platform-sec/dbsc`](../core) — the
framework-agnostic [Device Bound Session Credentials][spec] server.

Hono speaks the Web Fetch API natively, so this adapter is intentionally
thin: it mounts the two protocol endpoints onto a Hono sub-app and
provides a helper for splicing the registration handshake into an
existing login handler.

[spec]: https://w3c.github.io/webappsec-dbsc/

## Install

```sh
npm install @platform-sec/dbsc @platform-sec/dbsc-hono hono
```

## Usage

```ts
import { Hono } from "hono";
import { MemoryStore, createDbscServer } from "@platform-sec/dbsc";
import { attachRegistrationOffer, dbscRouter } from "@platform-sec/dbsc-hono";

const dbsc = createDbscServer({
  origin: "https://app.example.com",
  store: new MemoryStore(),
});

const app = new Hono();

// Mount the two protocol endpoints. Paths come from the server, so
// `Sec-Session-Registration` and the actual route can't drift apart.
app.route("/", dbscRouter(dbsc));

// In your login handler, splice the registration handshake onto the
// response. `attachRegistrationOffer` appends Set-Cookie correctly,
// preserving any app-issued cookies already on the response.
app.post("/login", async (c) => {
  const userId = await authenticate(c); // your code

  const offer = await dbsc.startRegistration({
    scope: {
      origin: "https://app.example.com",
      includeSite: false,
      rules: [{ type: "include", domain: "app.example.com", path: "/" }],
    },
    credentials: [
      {
        type: "cookie",
        name: "sid",
        value: await issueSessionToken(userId), // your code
        attributes: {},
      },
    ],
    userId,
  });
  attachRegistrationOffer(c, offer);

  return c.json({ ok: true });
});

export default app;
```

## API

### `dbscRouter(server)`

Returns a `Hono` sub-app with `POST` handlers mounted at the server's
resolved `registrationPath` and `refreshPath`. Mount with
`app.route("/", dbscRouter(server))`. The handlers pass `c.req.raw`
straight to the core and return the produced `Response` unchanged —
including 401 challenges and typed JSON error bodies. Wrap the router
with Hono middleware for cross-cutting concerns (logging, rate
limiting, tracing).

### `attachRegistrationOffer(c, offer)`

Merges a `RegistrationOffer` (returned by `server.startRegistration`)
onto the Hono `Context`. `Set-Cookie` is appended so existing cookies
on the response survive; every other header is set. Mirrors `applyTo`
from `@platform-sec/dbsc`.

`attachRegistrationOffer` is just header plumbing — it has no opinion
about which route you call it from. Login is the canonical place
because that's when the user transitions from anonymous to
authenticated and you have a fresh `userId` to bind, but the spec
permits the server to advertise `Sec-Session-Registration` on **any**
response. Practical follow-on uses:

- **Re-attempting on the next page load** if the browser failed the
  first registration handshake (see "If the browser never completes
  registration" below).
- **Migrating an already-authenticated session** to DBSC after a code
  rollout — emit the offer from your normal app-shell endpoint until
  the session is bound.
- **Step-up to a tighter scope** by issuing a fresh
  `startRegistration` from a sensitive route. (For challenge-only
  step-up of an already-bound session, use `dbsc.requireRefresh()` —
  see [Step-up](#step-up-on-sensitive-routes) below.)

## Step-up on sensitive routes

For an already-bound session that needs proof-of-possession before a
sensitive operation, call `dbsc.requireRefresh(sessionId)` and merge
the returned additions onto your `401` response — the browser will
perform a refresh handshake against the bound key and retry the
original request. `applyTo` (re-exported from `@platform-sec/dbsc`)
handles the `Set-Cookie`-safe merge:

```ts
import { applyTo } from "@platform-sec/dbsc";

app.post("/transfer", async (c) => {
  const sessionId = c.req.header("sec-session-id");
  if (!sessionId) return c.text("missing session", 401);

  const stepUp = await dbsc.requireRefresh(sessionId);
  if (!stepUp.ok) return c.text("session unknown", 401);

  return applyTo(new Response("step-up required", { status: 401 }), stepUp.data);
});
```

The `dbscRouter` mount handles the resulting refresh round-trip
itself — your sensitive route only needs to gate on bound-cookie
presence and emit the challenge.

## If the browser never completes registration

`startRegistration` is a *server-initiated offer*. Until the browser
posts a signed registration JWT to the registration endpoint, the
bound cookie is never set. Reasons this can happen include: the user
is on a non-DBSC browser, the device has no usable TPM/Secure Enclave,
the JWT POST was blocked at the network layer, or the user closed the
tab before the handshake finished.

This is **not an error you need to surface**. Your application's
existing session cookie still authenticates the user — DBSC layers on
top of (not in place of) whatever you already issue at login. The
typical posture is:

- Treat the bound cookie's presence on incoming requests as a
  **bonus** signal — additional confidence that the request comes
  from the originally authenticated device, not a stolen-cookie
  replay from elsewhere.
- Treat its absence as **status quo** — your normal session cookie
  still gates access. Repeated absence after enough page loads is a
  good signal that the device cannot do DBSC; you can re-issue the
  offer on a future request (see `attachRegistrationOffer` above) or
  give up silently.
- Sweep stale `pending` rows periodically with `dbsc.sweep()` — the
  pending TTL expires them on its own (default 5 minutes), but the
  sweep recovers the storage immediately.

The library does **not** prevent unbound requests from reaching your
handlers; gating on bound-cookie presence (and what to do when
absent) is an integrator policy decision, not a protocol one.

## What this package does not do

- **No application-side session middleware.** The bound cookie value is
  whatever the integrator supplied to `startRegistration`; mapping it
  back to a user is the application's responsibility.
- **No identity, logging, or rate limiting.** The core emits
  `DbscEvent`s and typed `DbscError`s; wire those into your stack.

## Security documentation

These live in the repository and ship outside the npm tarball; auditors
should read them alongside the source.

- [Threat model and security posture](https://github.com/platform-sec/dbsc/blob/main/docs/DESIGN.md#9-security-posture)
- [Invariants](https://github.com/platform-sec/dbsc/blob/main/docs/DESIGN.md#10-invariants)
- [Assurance case](https://github.com/platform-sec/dbsc/blob/main/docs/ASSURANCE.md)
- [Security policy](https://github.com/platform-sec/dbsc/blob/main/SECURITY.md)

## License

MIT

## Project

A Platform Security project by AppSec Science LLC.

Documentation: <https://platformsecurity.dev/dbsc>

Repository: <https://github.com/platform-sec/dbsc>

Technical support: <support@platformsecurity.dev>

Security contact: <security@platformsecurity.dev>

Business contact: <contact@appsec.science>
