import { RuleTester } from "eslint";
import { noUnrestrictedJwtVerify } from "./no-unrestricted-jwt-verify.js";

const ruleTester = new RuleTester({
  languageOptions: { ecmaVersion: 2022, sourceType: "module" },
});

ruleTester.run("no-unrestricted-jwt-verify", noUnrestrictedJwtVerify, {
  valid: [
    // Inline options with algorithms — the canonical good shape.
    `jwtVerify(t, k, { algorithms: ["ES256"] });`,
    // Member-call form is also fine when shape is correct.
    `jose.jwtVerify(t, k, { algorithms: ["ES256", "RS256"] });`,
    // String-keyed property is accepted too.
    `jwtVerify(t, k, { "algorithms": ["ES256"] });`,
    // Unrelated calls are ignored.
    `verifyOther(t, k);`,
    `obj.somethingElse(t);`,
  ],
  invalid: [
    {
      code: `jwtVerify(t, k);`,
      errors: [{ messageId: "missingOptions" }],
    },
    {
      code: `jose.jwtVerify(t, k);`,
      errors: [{ messageId: "missingOptions" }],
    },
    {
      code: `const o = { algorithms: ["ES256"] }; jwtVerify(t, k, o);`,
      errors: [{ messageId: "nonInlineOptions" }],
    },
    {
      code: `jwtVerify(t, k, ...spread);`,
      errors: [{ messageId: "nonInlineOptions" }],
    },
    {
      code: `jwtVerify(t, k, { issuer: "x" });`,
      errors: [{ messageId: "missingAlgorithms" }],
    },
    {
      code: `jose.jwtVerify(t, k, {});`,
      errors: [{ messageId: "missingAlgorithms" }],
    },
    {
      // Computed key with the same name does NOT count — must be inert literal.
      code: `const k1 = "algorithms"; jwtVerify(t, k, { [k1]: ["ES256"] });`,
      errors: [{ messageId: "missingAlgorithms" }],
    },
  ],
});

console.log("no-unrestricted-jwt-verify: all RuleTester cases passed");
