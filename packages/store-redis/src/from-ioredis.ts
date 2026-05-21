import type { RedisClient } from "./client.js";

/**
 * Structural surface of the `ioredis` Redis instance that {@link fromIoredis}
 * relies on. Defined here (rather than importing from the `ioredis` package)
 * so this module has zero runtime or type-time dependency on `ioredis`. Any
 * `ioredis` major that keeps these four methods compatible will work.
 *
 * Cluster clients (`Cluster` from `ioredis/cluster`) expose the same
 * surface and are also accepted.
 */
export interface IoredisLike {
  hgetall(key: string): Promise<Record<string, string>>;
  eval(
    script: string,
    numkeys: number,
    ...keysAndArgs: string[]
  ): Promise<unknown>;
  del(...keys: string[]): Promise<number>;
  scan(
    cursor: string,
    matchToken: "MATCH",
    pattern: string,
    countToken: "COUNT",
    count: number,
  ): Promise<[string, string[]]>;
}

/**
 * Wrap an `ioredis` client (or an `ioredis` Cluster client) into the
 * {@link RedisClient} interface that `RedisStore` expects.
 *
 * Listed as an optional peer dependency so installing this package does
 * not force `ioredis` on integrators who use a different client.
 */
export function fromIoredis(client: IoredisLike): RedisClient {
  return {
    async hgetall(key) {
      const result = await client.hgetall(key);
      if (!result || Object.keys(result).length === 0) return null;
      return result;
    },
    async eval(script, keys, args) {
      const result = await client.eval(script, keys.length, ...keys, ...args);
      return normalizeEvalReply(result);
    },
    async del(keys) {
      if (keys.length === 0) return 0;
      return client.del(...keys);
    },
    async scan(cursor, pattern, count) {
      const [nextCursor, keys] = await client.scan(
        cursor,
        "MATCH",
        pattern,
        "COUNT",
        count,
      );
      return { cursor: nextCursor, keys };
    },
  };
}

function normalizeEvalReply(result: unknown): string | number | null {
  if (result === null) return null;
  if (typeof result === "number" || typeof result === "string") return result;
  // Buffer or other shapes: stringify so downstream comparisons against
  // sentinel values like "ok" / "pending_changed" still match.
  return String(result);
}
