import { Hono } from "hono";
import {
  applyTo,
  createDbscServer,
  MemoryStore,
} from "../../core/dist/index.js";
import {
  attachRegistrationOffer,
  dbscRouter,
} from "../dist/index.js";

const ORIGIN = "https://app.example.test";
const SCOPE = {
  origin: ORIGIN,
  includeSite: false,
  rules: [{ type: "include", domain: "app.example.test", path: "/app" }],
};

const server = createDbscServer({
  origin: ORIGIN,
  store: new MemoryStore(),
  random: (bytes) => new Uint8Array(bytes).fill(7),
  sessionIdGenerator: () => "runtime-smoke-session",
});

const offer = await server.startRegistration({
  scope: SCOPE,
  credentials: [{ type: "cookie", name: "sid", value: "opaque", attributes: {} }],
});

assert(offer.sessionId === "runtime-smoke-session", "session ID was not generated");
assert(
  headerValue(offer.additions.headers, "sec-session-registration").includes(
    'path="/.well-known/dbsc/register"',
  ),
  "registration header is missing the advertised registration path",
);

const steppedUp = applyTo(new Response("retry", { status: 401 }), offer.additions);
assert(steppedUp instanceof Response, "applyTo did not return a Response");
assert(
  steppedUp.headers.get("sec-session-registration")?.includes(
    'path="/.well-known/dbsc/register"',
  ),
  "applyTo did not preserve registration additions",
);

const app = new Hono();
app.post("/login", (c) => {
  attachRegistrationOffer(c, offer);
  c.header("set-cookie", "app_session=login-1; Path=/; HttpOnly", {
    append: true,
  });
  return c.text("ok");
});
app.route("/", dbscRouter(server));

const loginRes = await app.request("/login", { method: "POST" });
assert(loginRes.status === 200, `login returned ${loginRes.status}`);
assert(
  loginRes.headers.get("sec-session-registration")?.includes(
    'path="/.well-known/dbsc/register"',
  ),
  "Hono response is missing the DBSC registration header",
);

const loginCookies = setCookies(loginRes.headers);
assert(
  loginCookies.some((cookie) => cookie.startsWith("dbsc-pending-id=runtime-smoke-session")),
  "Hono response is missing the pending DBSC cookie",
);
assert(
  loginCookies.some((cookie) => cookie.startsWith("app_session=login-1")),
  "Hono response did not preserve an existing app cookie",
);

const refreshRes = await app.request("/.well-known/dbsc/refresh", {
  method: "POST",
});
assert(refreshRes.status === 400, `refresh without session ID returned ${refreshRes.status}`);
assert(
  (await refreshRes.json()).error === "no_session_id",
  "Hono router did not pass through the core error response",
);

function headerValue(headers, name) {
  const found = headers.find(([headerName]) => headerName.toLowerCase() === name);
  assert(found, `missing ${name}`);
  return found[1];
}

function setCookies(headers) {
  if (typeof headers.getSetCookie === "function") {
    return headers.getSetCookie();
  }
  const value = headers.get("set-cookie");
  return value ? value.split(/,\s*(?=[^;,]+=)/) : [];
}

function assert(value, message) {
  if (!value) throw new Error(message);
}
