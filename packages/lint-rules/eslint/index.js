/**
 * @platform-sec/dbsc-lint-rules — ESLint flat-config plugin.
 *
 * Usage (flat config):
 *
 *   import dbsc from "@platform-sec/dbsc-lint-rules";
 *
 *   export default [
 *     {
 *       files: ["src/**\/*.ts"],
 *       plugins: { dbsc },
 *       rules: {
 *         "dbsc/no-unrestricted-jwt-verify": "error",
 *       },
 *     },
 *   ];
 *
 * The companion Opengrep ruleset for non-ESLint pipelines ships at
 * `@platform-sec/dbsc-lint-rules/opengrep`.
 */

import { noUnrestrictedJwtVerify } from "./no-unrestricted-jwt-verify.js";

const plugin = {
  meta: {
    name: "@platform-sec/dbsc-lint-rules",
    version: "0.1.0",
  },
  rules: {
    "no-unrestricted-jwt-verify": noUnrestrictedJwtVerify,
  },
};

export default plugin;
export { noUnrestrictedJwtVerify };
