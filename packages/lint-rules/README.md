# @platform-sec/dbsc-lint-rules

ESLint and Opengrep rules that enforce the same security invariants
[`@platform-sec/dbsc`][dbsc] relies on internally — usable in any project
that wraps `jose` or any other JWT library on the verifier side.

These rules are dual-shipped so a single source of truth covers both
TypeScript-toolchain (ESLint) and language-agnostic (Opengrep / Semgrep)
pipelines.

[dbsc]: https://github.com/platform-sec/dbsc

## Rules

<a id="dbsc-no-unrestricted-jwt-verify"></a>

### `dbsc/no-unrestricted-jwt-verify`

> ESLint rule id: `dbsc/no-unrestricted-jwt-verify`
> Opengrep rule id: `dbsc-no-unrestricted-jwt-verify`

Every call to `jose.jwtVerify` must pass an **inline** options object whose
keys include `algorithms: [...]`.

```ts
// ✗ no options
await jwtVerify(token, key);

// ✗ options come from a variable (whitelist not visible at the call site)
const opts = { algorithms: ["ES256"] };
await jwtVerify(token, key, opts);

// ✗ inline but missing `algorithms`
await jwtVerify(token, key, { issuer: "x" });

// ✓ inline whitelist
await jwtVerify(token, key, { algorithms: ["ES256"] });
```

**Why.** Accepting the JWT header `alg` without checking it against a pinned
whitelist is the algorithm-confusion class of bug — most famously `alg: "none"`
acceptance, but also HS256/RS256 key confusion. `jose` defends against this
only when the caller explicitly passes `algorithms`. Forcing the whitelist
to be inline (rather than smuggled in via a variable) keeps it visible to a
reviewer at the call site, and makes a future refactor that drops the property
fail loudly.

### ESLint vs Opengrep — known asymmetry

The two rules are aligned on the **mainline** miss (no options, missing
`algorithms`, options object pulled in from a variable instead of inlined),
but the Opengrep rule is **slightly looser** in one corner: it only checks
for the *presence* of an `algorithms` key inside the inline literal, not
that its value is itself an inline array literal. The ESLint rule reaches
into the AST and could be made stricter; the Opengrep `pattern-not` shape
cannot easily express "value must be an array literal" without a brittle
metavariable comparison.

Concretely:

```ts
const algs = ["ES256"];
// ✗ ESLint: flagged (whitelist not visible at call site, same justification)
// ✓ Opengrep: NOT flagged — it sees `algorithms: $A` and stops.
await jwtVerify(token, key, { algorithms: algs });
```

If you rely on **only** the Opengrep rule and your codebase routinely
passes `algorithms` from a variable, layer a code-review check on top.
Both runners catch the more dangerous "no whitelist at all" cases.

## Install

```sh
npm install --save-dev @platform-sec/dbsc-lint-rules
```

## ESLint usage (flat config)

```js
import dbsc from "@platform-sec/dbsc-lint-rules";

export default [
  {
    files: ["src/**/*.{ts,js}"],
    plugins: { dbsc },
    rules: {
      "dbsc/no-unrestricted-jwt-verify": "error",
    },
  },
];
```

## Opengrep / Semgrep usage

```sh
opengrep scan --config node_modules/@platform-sec/dbsc-lint-rules/opengrep src/
```

Or with Semgrep:

```sh
semgrep --config node_modules/@platform-sec/dbsc-lint-rules/opengrep src/
```

The directory contains one YAML rule file per rule; both runners load every
`*.yml` they find under the path.

### Engine version requirements

These rules are not npm packages, so the constraints cannot be expressed
in `peerDependencies`. They are encoded in the rule YAML's
`min-version` field and reproduced here:

| Engine | Minimum version | Notes |
|---|---|---|
| **Opengrep** | `>= 1.0.0` | The rule uses `pattern-either` + `pattern-not`, stable since the 1.0 line. The package's own test suite runs `opengrep test opengrep` against this version family. |
| **Semgrep** | `>= 1.50.0` | Same pattern primitives; any reasonably recent Semgrep release accepts the syntax. |

Opengrep's `test` subcommand syntax shifted during the 0.x line; if you
are running an older build and `opengrep test` fails to parse the rule
test fixtures, upgrade to `>= 1.0` before reporting a bug.

## Versioning

These rules encode security invariants, not stylistic preferences. New rules
or stricter checks are minor-version bumps. A rule's match surface only
widens within a major version — a previously-accepted code shape may start
being flagged in a minor release.

## Security documentation

These live in the repository and ship outside the npm tarball; auditors
should read them alongside the source.

- [Threat model and security posture](https://github.com/platform-sec/dbsc/blob/main/docs/DESIGN.md#9-security-posture)
- [Invariants](https://github.com/platform-sec/dbsc/blob/main/docs/DESIGN.md#10-invariants)
- [Assurance case](https://github.com/platform-sec/dbsc/blob/main/docs/ASSURANCE.md)
- [Security policy](https://github.com/platform-sec/dbsc/blob/main/SECURITY.md)

## License

MIT
