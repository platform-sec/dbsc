# @platform-sec/dbsc-store-redis

Redis-backed `SessionStore` for [`@platform-sec/dbsc`](../core) — the
framework-agnostic [Device Bound Session Credentials][spec] server.

Compare-and-swap is implemented with Lua so concurrent registrations or
refresh storms can't tear the version counter or interleave a
`pending → active` promotion. Records are stored as Redis hashes with
`PEXPIREAT` set on every write, so expired sessions are evicted by
Redis itself even if the application sweep never runs.

[spec]: https://w3c.github.io/webappsec-dbsc/

## Install

```sh
pnpm add @platform-sec/dbsc @platform-sec/dbsc-store-redis
# plus whichever Redis client you already use (ioredis or node-redis)
```

## Usage

The store talks to Redis through a narrow `RedisClient` interface
(`hgetall` / `eval` / `del` / `scan`). For the two most common clients
this package ships ready-made adapters at subpath imports — both are
listed as **optional** peer dependencies, so installing the store does
not pull either one onto integrators who use a different client.

### ioredis

```ts
import { Redis } from "ioredis";
import { RedisStore } from "@platform-sec/dbsc-store-redis";
import { fromIoredis } from "@platform-sec/dbsc-store-redis/from-ioredis";

const redis = new Redis(process.env.REDIS_URL!);

const store = new RedisStore({
  client: fromIoredis(redis),
  keyPrefix: "dbsc",
});
```

`fromIoredis` also accepts `Cluster` clients — same four methods, same
shape.

### node-redis

```ts
import { createClient } from "redis";
import { RedisStore } from "@platform-sec/dbsc-store-redis";
import { fromNodeRedis } from "@platform-sec/dbsc-store-redis/from-node-redis";

const redis = createClient({ url: process.env.REDIS_URL });
await redis.connect();

const store = new RedisStore({
  client: fromNodeRedis(redis),
});
```

### Other clients

If you use a different client (Upstash REST shim, an internal proxy,
etc.), implement the four-method `RedisClient` interface directly:

```ts
import { RedisStore, type RedisClient } from "@platform-sec/dbsc-store-redis";

const client: RedisClient = {
  async hgetall(key) { /* ... */ },
  async eval(script, keys, args) { /* ... */ },
  async del(keys) { /* ... */ },
  async scan(cursor, pattern, count) { /* ... */ },
};

const store = new RedisStore({ client });
```

Replies from `eval` should be normalized to `string | number | null` —
the bundled adapters do this for you.

## Key layout

```
<prefix>:p:{<id>}    pending registrations
<prefix>:a:{<id>}    active sessions
```

The `{<id>}` braces are a Redis Cluster hash tag — they keep the pending
and active rows for one session on the same slot so `promote` (which
touches both) stays a single-slot script.

Each key holds a hash with two fields:

- `v` — monotonic version (stringified integer)
- `r` — JSON-encoded record

## Operational notes

- **TTL is automatic.** Every put sets `PEXPIREAT` from the record's
  `expiresAt`. You do not need to run `deleteExpired` on a timer; Redis
  evicts expired rows on its own.
- **`deleteExpired` is defensive.** It scans for any rows whose embedded
  `expiresAt` has passed and removes them. Each candidate is checked +
  deleted via a single atomic Lua call (`SWEEP_ONE`), so there is no
  read/write race window. In healthy operation it returns 0. Run it
  occasionally if you're paranoid about clock skew or legacy rows that
  were written without TTL.
- **Cluster-safe protocol path.** All multi-key operations (`promote`,
  `delete`) use the hash-tag layout above, so they route to a single
  slot.
- **Cluster sweep caveat.** `deleteExpired` issues one `SCAN` against
  whichever node the supplied client is pinned to. On a Redis Cluster
  this means a single sweep call only iterates one node's keyspace, not
  the cluster as a whole. This is safe — Redis still evicts via the
  per-write TTL on every node — but if you rely on `deleteExpired` for
  belt-and-suspenders cleanup, run it from a client that fan-outs over
  all primaries (or call it once per primary in a custom helper). In
  practice the per-write `PEXPIREAT` is the load-bearing eviction
  mechanism; the sweep is a backstop.
- **No connection management.** The store does not open, close, or
  reconnect the underlying client — that's the integrator's
  responsibility, same as with any database access pattern.

## Security documentation

These live in the repository and ship outside the npm tarball; auditors
should read them alongside the source.

- [Threat model and security posture](https://github.com/platform-sec/dbsc/blob/main/docs/DESIGN.md#9-security-posture)
- [Invariants](https://github.com/platform-sec/dbsc/blob/main/docs/DESIGN.md#10-invariants)
- [Assurance case](https://github.com/platform-sec/dbsc/blob/main/docs/ASSURANCE.md)
- [Security policy](https://github.com/platform-sec/dbsc/blob/main/SECURITY.md)
