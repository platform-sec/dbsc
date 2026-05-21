// Public API surface.

export type {
  ActiveSession,
  Algorithm,
  BoundCredential,
  CookieAttributes,
  DbscResponse,
  Outcome,
  PendingChallenge,
  PendingRegistration,
  ProtocolEra,
  PublicSession,
  RefreshDecision,
  RegistrationOffer,
  ResponseAdditions,
  ScopeRule,
  SessionRecord,
  SessionScope,
} from "./types.js";

export type { DbscError } from "./errors.js";
export { DbscConfigError, DbscRegistrationDeniedError } from "./errors.js";

export type { DbscEvent, DbscEventHandler } from "./events.js";
export { redactEvent } from "./redact.js";

export type {
  PromoteResult,
  PutResult,
  SessionStore,
  Versioned,
} from "./store/index.js";

export { MemoryStore } from "./store/memory.js";

export type { RandomSource } from "./challenge.js";
export { generateChallenge } from "./challenge.js";

export {
  HEADERS,
  DEFAULT_PENDING_COOKIE_NAME,
  DEFAULT_REGISTRATION_PATH,
  DEFAULT_REFRESH_PATH,
} from "./constants.js";

export type {
  DbscServer,
  DbscServerOptions,
  StartRegistrationInput,
} from "./server.js";

export { createDbscServer, applyTo, errorStatus } from "./server.js";
