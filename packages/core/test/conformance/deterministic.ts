import type { RandomSource } from "../../src/index.js";

/**
 * Counter-based "random" source for deterministic snapshots. NOT secure;
 * for test fixture generation only. Output is the byte sequence
 * 0x00, 0x01, 0x02, ... wrapping at 0xff.
 */
export function fixedRandom(seed = 0): RandomSource {
  let counter = seed;
  return (bytes) => {
    const buf = new Uint8Array(bytes);
    for (let i = 0; i < bytes; i++) buf[i] = counter++ & 0xff;
    return buf;
  };
}

/** Fixed Unix-second clock used across conformance snapshots. */
export const FIXED_NOW = 1_715_000_000; // 2024-05-06 12:53:20 UTC
export const fixedClock = (): number => FIXED_NOW;

/** Deterministic session-id generator: session-0001, session-0002, ... */
export function fixedSessionIdGenerator(): () => string {
  let n = 0;
  return () => `session-${String(++n).padStart(4, "0")}`;
}

/**
 * Render a Response into a stable text form for snapshotting.
 * Headers are alphabetized (multi-value Set-Cookie order preserved within
 * the header), body is decoded as UTF-8 with JSON pretty-printed when valid.
 */
export async function snapshotResponse(res: Response): Promise<string> {
  const lines: string[] = [];
  lines.push(`HTTP ${res.status}`);
  const headerNames: string[] = [];
  res.headers.forEach((_, name) => {
    if (!headerNames.includes(name)) headerNames.push(name);
  });
  headerNames.sort();
  for (const name of headerNames) {
    if (name === "set-cookie") {
      for (const value of res.headers.getSetCookie()) {
        lines.push(`set-cookie: ${value}`);
      }
    } else {
      lines.push(`${name}: ${res.headers.get(name)}`);
    }
  }
  const body = await res.clone().text();
  lines.push("");
  if (body.length === 0) {
    lines.push("(empty body)");
  } else {
    try {
      lines.push(JSON.stringify(JSON.parse(body), null, 2));
    } catch {
      lines.push(body);
    }
  }
  return lines.join("\n");
}

/** Render ResponseAdditions for snapshotting (used for startRegistration). */
export function snapshotAdditions(headers: ReadonlyArray<readonly [string, string]>): string {
  const sorted = [...headers].sort(([a], [b]) => a.localeCompare(b));
  return sorted.map(([n, v]) => `${n}: ${v}`).join("\n");
}
