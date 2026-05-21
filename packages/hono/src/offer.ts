import type { Context } from "hono";
import type { RegistrationOffer } from "@platform-sec/dbsc";

/**
 * Merge a `RegistrationOffer`'s additions onto the Hono context. Use this in
 * the application's own login handler — typically right before returning the
 * response that establishes the user's authenticated state.
 *
 * `Set-Cookie` is appended (a session-issuing response usually already sets at
 * least one cookie); every other header is set. This mirrors `applyTo` from
 * `@platform-sec/dbsc`.
 */
export function attachRegistrationOffer(c: Context, offer: RegistrationOffer): void {
  for (const [name, value] of offer.additions.headers) {
    if (name.toLowerCase() === "set-cookie") {
      c.header(name, value, { append: true });
    } else {
      c.header(name, value);
    }
  }
}
