import type { ProtocolEra } from "./types.js";

/**
 * Header names by protocol era. The W3C draft renamed the *response-side*
 * prefix from `Secure-Session-*` (origin trial) to `Sec-Session-*`
 * (WD-2025). The browser-emitted `Sec-Session-Id` request header was
 * unchanged across the two eras — the OT-era prefix change only applied
 * to the headers the server wrote on responses (registration/challenge/
 * response). The two eras are otherwise wire-compatible.
 */
export const HEADERS: Record<ProtocolEra, HeaderNames> = {
  "ot-2024": {
    registration: "secure-session-registration",
    challenge: "secure-session-challenge",
    response: "secure-session-response",
    sessionId: "sec-session-id",
  },
  "wd-2025": {
    registration: "sec-session-registration",
    challenge: "sec-session-challenge",
    response: "sec-session-response",
    sessionId: "sec-session-id",
  },
} as const;

export interface HeaderNames {
  registration: string;
  challenge: string;
  response: string;
  sessionId: string;
}

export const DEFAULT_PENDING_COOKIE_NAME = "dbsc-pending-id";
export const DEFAULT_REGISTRATION_PATH = "/.well-known/dbsc/register";
export const DEFAULT_REFRESH_PATH = "/.well-known/dbsc/refresh";
export const DEFAULT_PENDING_TTL_SEC = 300;
export const DEFAULT_SESSION_TTL_SEC = 3600;
export const DEFAULT_CHALLENGE_BYTES = 16;
export const DEFAULT_ALGORITHMS: ReadonlyArray<"ES256" | "RS256"> = ["ES256", "RS256"];
export const CAS_MAX_RETRIES = 3;
