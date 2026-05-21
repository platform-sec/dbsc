/**
 * Cryptographically-secure challenge nonces.
 *
 * Output is lowercase hex, length = 2 * bytes. With 16 bytes (default) the
 * value carries 128 bits of entropy — replay-resistant beyond any practical
 * attack on the protocol's challenge-rotation window.
 *
 * Never use `Math.random()` here. Browser-style globalThis.crypto is
 * required and available in Node 20+, Bun, Deno, Workers.
 */

export type RandomSource = (bytes: number) => Uint8Array;

export const defaultRandom: RandomSource = (bytes) => {
  const buf = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(buf);
  return buf;
};

export function generateChallenge(
  bytes: number,
  random: RandomSource = defaultRandom,
): string {
  if (bytes < 8) throw new Error("challenge bytes must be >= 8");
  const buf = random(bytes);
  let out = "";
  for (let i = 0; i < buf.length; i++) {
    out += (buf[i] as number).toString(16).padStart(2, "0");
  }
  return out;
}
