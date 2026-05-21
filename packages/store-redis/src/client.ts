/**
 * Minimal Redis client surface that {@link RedisStore} relies on.
 *
 * The interface is intentionally narrow: GET-less hash reads, evalsha-less
 * Lua, no pipelining. Both `ioredis` and `node-redis` can be wrapped in a
 * few lines (see README). Cluster clients work the same way provided all
 * keys for a single operation hash to one slot — `RedisStore` co-locates
 * pending and active keys for a given session id via a hash tag, so cluster
 * routing is correct out of the box.
 */
export interface RedisClient {
  /** Return all fields of a hash, or null if the key does not exist. */
  hgetall(key: string): Promise<Record<string, string> | null>;

  /**
   * Execute a Lua script. Keys are passed via the KEYS table, args via ARGV.
   * Return values: integer, string, or null. We never rely on table returns.
   */
  eval(
    script: string,
    keys: ReadonlyArray<string>,
    args: ReadonlyArray<string>,
  ): Promise<string | number | null>;

  /** Delete the given keys. Returns the number of keys actually removed. */
  del(keys: ReadonlyArray<string>): Promise<number>;

  /**
   * Cursor-based key iteration matching `pattern`. Returns the next cursor
   * (string `"0"` when done) and the keys discovered this page.
   */
  scan(
    cursor: string,
    pattern: string,
    count: number,
  ): Promise<{ cursor: string; keys: ReadonlyArray<string> }>;
}
