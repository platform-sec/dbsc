/**
 * @fileoverview Forbid calls to `jose.jwtVerify` that don't pass an inline
 * `algorithms: [...]` option.
 *
 * Why: Accepting the JWT header `alg` without checking it against a pinned
 * whitelist is the algorithm-confusion class of bug. Pinning at the call
 * site (not via a variable) keeps the whitelist visible to a reviewer and
 * makes the gate refactor-proof.
 *
 * Mirrors the Opengrep rule in `../opengrep/no-unrestricted-jwt-verify.yml`.
 *
 * @type {import("eslint").Rule.RuleModule}
 */
export const noUnrestrictedJwtVerify = {
  meta: {
    type: "problem",
    docs: {
      description:
        "Require an inline `algorithms` option on every `jwtVerify` call",
      url: "https://github.com/platform-sec/dbsc/tree/main/packages/lint-rules#dbsc-no-unrestricted-jwt-verify",
    },
    schema: [],
    messages: {
      missingOptions:
        "`jwtVerify` must be called with an inline options object as the 3rd argument containing `algorithms: [...]`. Pinning the algorithm whitelist at the call site is required to prevent algorithm-confusion attacks.",
      nonInlineOptions:
        "`jwtVerify` options must be an inline object literal (got {{kind}}). Inlining keeps the algorithm whitelist visible at the call site so a refactor can't silently drop it.",
      missingAlgorithms:
        "`jwtVerify` options object does not declare `algorithms`. Add `algorithms: [<allowed>]` to pin the JWT algorithm whitelist.",
    },
  },
  create(context) {
    return {
      CallExpression(node) {
        const callee = node.callee;
        const isDirect = callee.type === "Identifier" && callee.name === "jwtVerify";
        const isMember =
          callee.type === "MemberExpression" &&
          !callee.computed &&
          callee.property.type === "Identifier" &&
          callee.property.name === "jwtVerify";
        if (!isDirect && !isMember) return;

        const opts = node.arguments[2];
        if (opts === undefined) {
          context.report({ node, messageId: "missingOptions" });
          return;
        }
        if (opts.type !== "ObjectExpression") {
          context.report({
            node: opts,
            messageId: "nonInlineOptions",
            data: { kind: opts.type },
          });
          return;
        }
        const hasAlgorithms = opts.properties.some(
          (p) =>
            p.type === "Property" &&
            !p.computed &&
            ((p.key.type === "Identifier" && p.key.name === "algorithms") ||
              (p.key.type === "Literal" && p.key.value === "algorithms")),
        );
        if (!hasAlgorithms) {
          context.report({ node: opts, messageId: "missingAlgorithms" });
        }
      },
    };
  },
};
