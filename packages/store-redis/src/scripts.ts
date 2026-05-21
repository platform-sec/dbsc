/**
 * Lua scripts that implement compare-and-swap on Redis hashes.
 *
 * The store layout is one Redis hash per record with two fields:
 *   v — monotonic integer version, stringified
 *   r — JSON-encoded record body
 *
 * All version comparisons happen inside Lua so that a concurrent writer
 * cannot interleave between the read and the write. Empty-string sentinel
 * (`""`) for `expectedVersion` means "create only, fail if key exists".
 *
 * PEXPIREAT is set on every write so that records are evicted by Redis
 * even if the application's sweep never runs. A zero or negative value
 * disables the TTL (useful for tests with explicit cleanup).
 */

/** Atomic CAS write. Returns 1 on success, 0 if precondition failed. */
export const PUT_CAS = `
local cur = redis.call('HGET', KEYS[1], 'v')
if ARGV[1] == '' then
  if cur then return 0 end
else
  if not cur or cur ~= ARGV[1] then return 0 end
end
redis.call('HSET', KEYS[1], 'v', ARGV[2], 'r', ARGV[3])
local pexpireat = tonumber(ARGV[4])
if pexpireat and pexpireat > 0 then
  redis.call('PEXPIREAT', KEYS[1], pexpireat)
else
  redis.call('PERSIST', KEYS[1])
end
return 1
`;

/**
 * Atomic pending → active transition. Returns:
 *   "ok"              — promoted
 *   "pending_changed" — pending row missing or version mismatch
 *   "active_exists"   — active row already present at that id
 */
export const PROMOTE = `
local pv = redis.call('HGET', KEYS[1], 'v')
if not pv or pv ~= ARGV[1] then return 'pending_changed' end
if redis.call('EXISTS', KEYS[2]) == 1 then return 'active_exists' end
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[2], 'v', ARGV[2], 'r', ARGV[3])
local pexpireat = tonumber(ARGV[4])
if pexpireat and pexpireat > 0 then
  redis.call('PEXPIREAT', KEYS[2], pexpireat)
end
return 'ok'
`;

/**
 * Conditional sweep of a single record. Reads the JSON body, checks
 * \`expiresAt\` against the supplied wall clock (ARGV[1], seconds), and
 * deletes the key iff expired. Returns 1 on delete, 0 otherwise.
 *
 * Combines the read + check + delete into a single round-trip that
 * Redis executes atomically — no window for a concurrent writer to
 * refresh the record between our read and our delete. This is why the
 * sweep loop calls SWEEP_ONE instead of HGETALL-then-DEL.
 *
 * Each call uses one key, so it is cluster-safe regardless of whether
 * the SCAN cursor and the EVAL target hash to the same slot.
 */
export const SWEEP_ONE = `
local r = redis.call('HGET', KEYS[1], 'r')
if not r then return 0 end
local ok, parsed = pcall(cjson.decode, r)
if not ok then return 0 end
local exp = parsed.expiresAt
if type(exp) == 'number' and exp <= tonumber(ARGV[1]) then
  redis.call('DEL', KEYS[1])
  return 1
end
return 0
`;
