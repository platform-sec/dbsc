import type { RedisClient } from "./client.js";

/**
 * Structural surface of the `redis` (a.k.a. `node-redis`) v4+ client that
 * {@link fromNodeRedis} relies on. Defined here (rather than imported from
 * the `redis` package) so this module has zero runtime or type-time
 * dependency on `redis`.
 *
 * `redis` v5 keeps the same shape; cluster clients via `createCluster()`
 * expose the same four methods and also work.
 */
export interface NodeRedisLike {
  hGetAll(key: string): Promise<Record<string, string>>;
  eval(
    script: string,
    options: { keys: string[]; arguments: string[] },
  ): Promise<unknown>;
  del(keys: string[]): Promise<number>;
  scan(
    cursor: string,
    options: { MATCH: string; COUNT: number },
  ): Promise<{ cursor: string; keys: string[] }>;
}

/**
 * Wrap a `node-redis` v4+ client into the {@link RedisClient} interface
 * that `RedisStore` expects. Connect the underlying client first
 * (`await redis.connect()`); the adapter does not manage the connection.
 *
 * Listed as an optional peer dependency so installing this package does
 * not force `redis` on integrators who use a different client.
 */
export function fromNodeRedis(client: NodeRedisLike): RedisClient {
  return {
    async hgetall(key) {
      const result = await client.hGetAll(key);
      if (!result || Object.keys(result).length === 0) return null;
      return result;
    },
    async eval(script, keys, args) {
      const result = await client.eval(script, {
        keys: [...keys],
        arguments: [...args],
      });
      return normalizeEvalReply(result);
    },
    async del(keys) {
      if (keys.length === 0) return 0;
      return client.del([...keys]);
    },
    async scan(cursor, pattern, count) {
      const reply = await client.scan(cursor, { MATCH: pattern, COUNT: count });
      return { cursor: reply.cursor, keys: reply.keys };
    },
  };
}

function normalizeEvalReply(result: unknown): string | number | null {
  if (result === null) return null;
  if (typeof result === "number" || typeof result === "string") return result;
  return String(result);
}
