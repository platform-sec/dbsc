# Conformance tests

Two complementary suites:

## `wire-format.test.ts` — what we emit

File-snapshot tests that lock down the exact bytes the library puts on the
wire. Driven by injected `now`, `random`, and `sessionIdGenerator` so output
is byte-stable across runs.

Snapshots live in `snapshots/`. Each is plain text, easy to review.

Update workflow (after a deliberate wire-format change):

```sh
npx vitest run test/conformance/wire-format.test.ts --update
```

Every diff in `snapshots/` must be reviewed in code review — each is a
wire-format change.

## `fixtures.test.ts` — what we accept

Reads every `*.json` file in `fixtures/` and replays it through the server.
Each fixture is a complete registration scenario: server config + offer
inputs + JWT + expected response.

Two fixture modes:

- **`synthesize`** — runner generates a fresh keypair and signs a JWT per the
  fixture's parameters. Use for spec-derived scenarios where we control
  precisely what the browser would send (correct or maliciously crafted).
  The five fixtures shipped today are all synthesize-mode.

- **`captured`** — fixture carries a verbatim JWT captured from a real Chrome
  session. Replayed byte-for-byte. Use to lock down compatibility with real
  browser traffic.

## Contributing a real-Chrome fixture

You need: a Chrome build that has DBSC enabled (v145+ on Windows, or flagged
in `chrome://flags`), and a DBSC-implementing test server (e.g.
[drubery/dbsc-test-server](https://github.com/drubery/dbsc-test-server)).

1. Open `chrome://net-export` → **Start Logging to Disk**, choose
   "Strip private information" if you prefer.
2. Reproduce the protocol step you want to capture (registration, refresh).
3. **Stop Logging**. The resulting JSON file contains every request and
   response.
4. Find the registration request:
   - Header `Sec-Session-Response` — the JWT.
   - Cookie `dbsc-pending-id` (or your server's equivalent) — the session id.
5. Decode the JWT's protected header (e.g. via `jq`/`jose decode` —
   base64url-decode the first dot-separated segment). Extract:
   - `alg`
   - `jwk` — the public key the browser embedded.
6. Find the immediately preceding registration *response* (the one that
   issued the challenge). Extract:
   - The `challenge="..."` value from `Sec-Session-Registration`.
7. Build a fixture JSON. Example skeleton:

   ```json
   {
     "name": "Chrome 145 ES256 registration",
     "description": "Captured 2026-04-15 from Chrome 145.0.7211.x against drubery-dbsc-test-server.deno.dev",
     "config": {
       "origin": "https://drubery-dbsc-test-server.deno.dev",
       "protocolEra": "wd-2025",
       "now": <unix-seconds-at-capture-time>,
       "randomSeed": 0,
       "sessionId": "<the session id from the pending cookie>"
     },
     "registration": {
       "scope": { ... matching what the test server returned ... },
       "credentials": [ ... ]
     },
     "jwt": {
       "mode": "captured",
       "token": "<the full JWT string>",
       "jwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." },
       "alg": "ES256",
       "challenge": "<challenge that was issued>"
     },
     "expect": {
       "status": 200,
       "outcomeOk": true
     }
   }
   ```

8. Drop the file into `fixtures/`. The test suite picks it up automatically
   on the next run.

Captured fixtures keep us honest against the moving target of real Chrome.
The more we have, the earlier we catch spec/Chrome drift.

## Helpers (`deterministic.ts`, `fixture-runner.ts`)

- `fixedRandom(seed)` — counter-based byte stream; not secure; test-only.
- `FIXED_NOW` / `fixedClock` — Unix seconds anchor for all snapshots.
- `fixedSessionIdGenerator()` — emits `session-0001`, `session-0002`, …
- `snapshotResponse(res)` — renders a `Response` to stable text.
- `runRegistrationFixture(fixture)` — replays a fixture and asserts.
