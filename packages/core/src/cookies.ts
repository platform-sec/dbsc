import type { CookieAttributes } from "./types.js";
import { DbscConfigError } from "./errors.js";

/**
 * Serialize a Set-Cookie value with safe defaults.
 *
 * Defaults: `Secure`, `HttpOnly`, `SameSite=Strict`.
 *
 * If `attrs.secure === false`, throws unless `allowInsecure` is true (which
 * the server only sets after validating the origin is a localhost loopback).
 */
export interface SerializeOptions {
  attrs: CookieAttributes;
  defaultDomain?: string;
  allowInsecure: boolean;
}

export function serializeSetCookie(
  name: string,
  value: string,
  opts: SerializeOptions,
): string {
  validateCookieName(name);
  validateAttributes(opts.attrs, opts.allowInsecure);

  const { attrs, defaultDomain } = opts;
  const secure = attrs.secure ?? true;
  const httpOnly = attrs.httpOnly ?? true;
  const sameSite = attrs.sameSite ?? "Strict";

  const parts: string[] = [`${name}=${encodeURIComponent(value)}`];
  const domain = attrs.domain ?? defaultDomain;
  if (domain !== undefined) parts.push(`Domain=${domain}`);
  parts.push(`Path=${attrs.path ?? "/"}`);
  if (typeof attrs.maxAge === "number") parts.push(`Max-Age=${attrs.maxAge}`);
  if (secure) parts.push("Secure");
  if (httpOnly) parts.push("HttpOnly");
  parts.push(`SameSite=${sameSite}`);
  return parts.join("; ");
}

/**
 * Pre-flight check for cookie attributes. Throws `DbscConfigError` on misuse.
 *
 * Called both by `serializeSetCookie` (every emit) and by the server's
 * `startRegistration` (so that bad credentials are rejected before they
 * reach the store).
 */
export function validateAttributes(
  attrs: CookieAttributes,
  allowInsecure: boolean,
): void {
  const secure = attrs.secure ?? true;
  const sameSite = attrs.sameSite ?? "Strict";
  if (!secure && !allowInsecure) {
    throw new DbscConfigError(
      "cookie attribute secure=false requires unsafe_allowInsecureOrigin on the server",
    );
  }
  if (sameSite === "None" && !secure) {
    throw new DbscConfigError("SameSite=None requires Secure");
  }
}

export function validateCookieName(name: string): void {
  if (!COOKIE_NAME.test(name)) {
    throw new DbscConfigError(`invalid cookie name: ${JSON.stringify(name)}`);
  }
}

/** Parse the Cookie request header into a name → value map. */
export function parseCookieHeader(header: string | null): Map<string, string> {
  const out = new Map<string, string>();
  if (!header) return out;
  for (const pair of header.split(";")) {
    const eq = pair.indexOf("=");
    if (eq === -1) continue;
    const name = pair.slice(0, eq).trim();
    const value = pair.slice(eq + 1).trim();
    if (name.length === 0) continue;
    try {
      out.set(name, decodeURIComponent(value));
    } catch {
      out.set(name, value);
    }
  }
  return out;
}

// RFC 6265 token chars: ALPHA / DIGIT / "!#$%&'*+-.^_`|~"
const COOKIE_NAME = /^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/;
