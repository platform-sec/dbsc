export { RedisStore } from "./store.js";
export type { RedisStoreOptions } from "./store.js";
export type { RedisClient } from "./client.js";

// Bundled adapters wrapping the two most common Redis clients into the
// structural `RedisClient` surface. Both are zero-runtime-dep — they
// only assume the caller's client exposes the four methods documented
// on `IoredisLike` / `NodeRedisLike`. Available as subpath imports so
// integrators don't pay for whichever one they don't use:
//   import { fromIoredis }   from "@platform-sec/dbsc-store-redis/from-ioredis";
//   import { fromNodeRedis } from "@platform-sec/dbsc-store-redis/from-node-redis";
export { fromIoredis } from "./from-ioredis.js";
export type { IoredisLike } from "./from-ioredis.js";
export { fromNodeRedis } from "./from-node-redis.js";
export type { NodeRedisLike } from "./from-node-redis.js";
