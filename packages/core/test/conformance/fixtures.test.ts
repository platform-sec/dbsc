import { describe, it } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { runFixture, type Fixture } from "./fixture-runner.js";

const FIXTURES_DIR = join(
  dirname(fileURLToPath(import.meta.url)),
  "fixtures",
);

const files = readdirSync(FIXTURES_DIR)
  .filter((f) => f.endsWith(".json"))
  .sort();

describe("conformance fixtures", () => {
  if (files.length === 0) {
    it.skip("(no fixtures in fixtures/)", () => {});
    return;
  }
  for (const file of files) {
    const json = readFileSync(join(FIXTURES_DIR, file), "utf8");
    const fixture = JSON.parse(json) as Fixture;
    it(`${file} — ${fixture.name}`, async () => {
      await runFixture(fixture);
    });
  }
});
