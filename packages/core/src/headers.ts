import type { Algorithm } from "./types.js";

/**
 * Build the value of `Sec-Session-Registration` (or the OT-era
 * `Secure-Session-Registration`).
 *
 * Shape: `(ES256 RS256); path="..."; challenge="..."; authorization="..."`
 *
 * Inner list is the supported algorithm whitelist; parameters carry the
 * registration endpoint path, the one-shot challenge nonce, and an optional
 * application-supplied authorization code.
 */
export function buildRegistrationHeader(input: {
  algorithms: ReadonlyArray<Algorithm>;
  path: string;
  challenge: string;
  authorization?: string;
}): string {
  if (input.algorithms.length === 0) {
    throw new Error("algorithms must not be empty");
  }
  const algs = input.algorithms.map(sfToken).join(" ");
  let out = `(${algs}); path=${sfString(input.path)}; challenge=${sfString(input.challenge)}`;
  if (input.authorization !== undefined) {
    out += `; authorization=${sfString(input.authorization)}`;
  }
  return out;
}

/**
 * Build the value of `Sec-Session-Challenge`.
 *
 * Shape: `"nonce";id="session-id"`
 */
export function buildChallengeHeader(challenge: string, sessionId: string): string {
  return `${sfString(challenge)};id=${sfString(sessionId)}`;
}

/** Structured-Fields token (RFC 8941 §3.3.4). */
function sfToken(s: string): string {
  if (!/^[A-Za-z*][A-Za-z0-9!#$%&'*+\-.^_`|~:/]*$/.test(s)) {
    throw new Error(`not a valid sf-token: ${JSON.stringify(s)}`);
  }
  return s;
}

/** Structured-Fields string (RFC 8941 §3.3.3). ASCII only; quote backslash and DQUOTE. */
function sfString(s: string): string {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) {
      throw new Error(
        `sf-string only permits printable ASCII; got 0x${c.toString(16)}`,
      );
    }
  }
  return `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}
