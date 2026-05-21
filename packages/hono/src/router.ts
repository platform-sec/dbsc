import { Hono } from "hono";
import type { DbscServer } from "@platform-sec/dbsc";

/**
 * Build a Hono sub-app exposing the two protocol endpoints. Routes are
 * mounted at the server's resolved `registrationPath` / `refreshPath`, so
 * a single configuration on `createDbscServer` controls both the wire
 * advertisement and the HTTP wiring. Mount it on the parent app:
 *
 *     const app = new Hono();
 *     app.route("/", dbscRouter(dbsc));
 *
 * The endpoints hand `c.req.raw` to the core and return the produced
 * `Response` unchanged — including challenge 401s and typed JSON error
 * bodies. Application logic (logging, identity lookup, tenant headers)
 * should be layered as Hono middleware around this router.
 */
export function dbscRouter<TMeta>(server: DbscServer<TMeta>): Hono {
  const app = new Hono();

  app.post(server.registrationPath, async (c) => {
    const { response } = await server.completeRegistration(c.req.raw);
    return response;
  });

  app.post(server.refreshPath, async (c) => {
    const { response } = await server.refresh(c.req.raw);
    return response;
  });

  return app;
}
