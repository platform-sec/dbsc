// Test fixtures for `dbsc-no-unrestricted-jwt-verify`.
// Run via `opengrep --test --config opengrep` from the package root.

import { jwtVerify } from "jose";

declare const tok: string;
declare const key: Uint8Array;
declare const opts: { algorithms: readonly string[] };
declare const jose: { jwtVerify: typeof jwtVerify };

// ruleid: dbsc-no-unrestricted-jwt-verify
await jwtVerify(tok, key);

// ruleid: dbsc-no-unrestricted-jwt-verify
await jose.jwtVerify(tok, key);

// ruleid: dbsc-no-unrestricted-jwt-verify
await jwtVerify(tok, key, opts);

// ruleid: dbsc-no-unrestricted-jwt-verify
await jwtVerify(tok, key, { issuer: "x" });

// ruleid: dbsc-no-unrestricted-jwt-verify
await jose.jwtVerify(tok, key, {});

// ok: dbsc-no-unrestricted-jwt-verify
await jwtVerify(tok, key, { algorithms: ["ES256"] });

// ok: dbsc-no-unrestricted-jwt-verify
await jose.jwtVerify(tok, key, { algorithms: ["ES256", "RS256"] });

// ok: dbsc-no-unrestricted-jwt-verify
await jwtVerify(tok, key, { issuer: "x", algorithms: ["ES256"] });
