// The toy lab used only by the engine core tests: a made-up door panel with two named matchers.
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createMatcherRegistry } from "../../../engines/core/matchers";

export const FIXTURES = fileURLToPath(new URL("../../../engines/core/fixtures/", import.meta.url));

export const readJson = (path: string): unknown => JSON.parse(readFileSync(path, "utf-8"));

export const toyJson = (): unknown => readJson(`${FIXTURES}toy-scenario.json`);

export const invalidFixtures = (): [string, unknown][] =>
  readdirSync(`${FIXTURES}invalid`)
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map((f) => [f, readJson(`${FIXTURES}invalid/${f}`)]);

export const toyMatchers = createMatcherRegistry({
  "says-knock": (value) => value.toLowerCase().includes("knock"),
  "says-please": (value) => value.toLowerCase().includes("please"),
});
