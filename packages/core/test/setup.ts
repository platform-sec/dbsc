// Polyfill globalThis.crypto for Node < 19. Library targets Node 20+ in prod
// where this is unnecessary; this exists so the test suite still runs on
// older Node versions during development.
import { webcrypto } from "node:crypto";
if (typeof globalThis.crypto === "undefined") {
  (globalThis as { crypto: Crypto }).crypto = webcrypto as unknown as Crypto;
}
