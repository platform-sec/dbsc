import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Redis } from "ioredis";
import type {
  ActiveSession,
  BoundCredential,
  PendingRegistration,
  SessionScope,
} from "@platform-sec/dbsc";
import { runStoreConformance } from "@platform-sec/dbsc/conformance/store";
import { RedisStore } from "../src/index.js";
import { fromIoredis } from "../src/from-ioredis.js";

const REDIS_URL = process.env["REDIS_URL"] ?? "redis://127.0.0.1:16379";
const KEY_PREFIX = `dbsctest_${Date.now().toString(36)}`;

let redis: Redis;
let store: RedisStore;

beforeAll(async () => {
  redis = new Redis(REDIS_URL, { lazyConnect: true, maxRetriesPerRequest: 1 });
  try {
    await redis.connect();
    await redis.ping();
  } catch (err) {
    throw new Error(
      `Redis at ${REDIS_URL} is not reachable: ${(err as Error).message}. ` +
        `Run \`docker run -d -p 16379:6379 redis:latest\` (or set REDIS_URL).`,
      { cause: err },
    );
  }
  store = new RedisStore({ client: fromIoredis(redis), keyPrefix: KEY_PREFIX });
});

afterAll(async () => {
  if (redis) {
    const keys = await redis.keys(`${KEY_PREFIX}:*`);
    if (keys.length > 0) await redis.del(...keys);
    await redis.quit();
  }
});

runStoreConformance({
  label: "RedisStore",
  createStore: () => store,
});

// Redis-specific behavior beyond the portable conformance contract: the store
// must also push the embedded `expiresAt` through to a Redis TTL so that
// keys expire even if `deleteExpired` is never called.
describe("RedisStore — TTL eviction", () => {
  const SCOPE: SessionScope = {
    origin: "https://app.example.test",
    includeSite: false,
    rules: [{ type: "include", domain: "app.example.test", path: "/app" }],
  };

  const CRED: BoundCredential = {
    type: "cookie",
    name: "sid",
    value: "opaque-token",
    attributes: {},
  };

  function pending(id: string, expiresAtSec: number): PendingRegistration {
    return {
      state: "pending",
      id,
      scope: SCOPE,
      credentials: [CRED],
      challenge: "challenge-value",
      createdAt: Math.floor(Date.now() / 1000),
      expiresAt: expiresAtSec,
    };
  }

  function active(id: string, expiresAtSec: number): ActiveSession {
    return {
      state: "active",
      id,
      publicKeyJwk: { kty: "EC", crv: "P-256", x: "x", y: "y" },
      algorithm: "ES256",
      scope: SCOPE,
      credentials: [CRED],
      pendingChallenge: null,
      createdAt: Math.floor(Date.now() / 1000),
      expiresAt: expiresAtSec,
      lastRefreshedAt: null,
      refreshCount: 0,
    };
  }

  const ttlPrefix = `ttl_${Date.now().toString(36)}_`;
  let n = 0;
  const nextId = (): string => `${ttlPrefix}${++n}`;

  it("Redis evicts records once their expiresAt passes (TTL set by put)", async () => {
    const id = nextId();
    const expSec = Math.floor(Date.now() / 1000) + 1;
    const put = await store.putActive({ record: active(id, expSec) });
    expect(put.ok).toBe(true);

    const ttl = await redis.pttl(`${KEY_PREFIX}:a:{${id}}`);
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(1100);

    await new Promise((r) => setTimeout(r, 1300));
    expect(await store.getActive(id)).toBeNull();
  });

  it("deleteExpired sweeps rows even when Redis hasn't lazily evicted them", async () => {
    // Bypass the store's TTL path so we can exercise the explicit sweep.
    const id = nextId();
    const now = Math.floor(Date.now() / 1000);
    await redis.hset(
      `${KEY_PREFIX}:p:{${id}}`,
      "v",
      "1",
      "r",
      JSON.stringify(pending(id, now - 60)),
    );
    const removed = await store.deleteExpired(now);
    expect(removed).toBeGreaterThanOrEqual(1);
    expect(await store.getPending(id)).toBeNull();
  });
});
