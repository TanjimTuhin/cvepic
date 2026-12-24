// T09: src/lib/data-types.ts is generated from pipeline/schema/*.json and must not drift.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { generate, OUT_FILE } from "../scripts/gen-data-types.mjs";

describe("generated data types", () => {
  it("src/lib/data-types.ts matches the JSON Schemas (run `npm --prefix site run gen:types`)", () => {
    expect(readFileSync(OUT_FILE, "utf8").replace(/\r\n/g, "\n")).toBe(generate());
  });

  it("covers every data file type", () => {
    const out = generate();
    for (const name of ["CveRecord", "Cvss", "Affected", "IndexFile", "KevList", "RecentList", "FeaturedList", "Meta", "Trends", "VendorFile"]) {
      expect(out).toMatch(new RegExp(`export type ${name} =`));
    }
  });

  it("maps schema shapes to the right TypeScript", () => {
    const out = generate();
    // nullable object via anyOf, enum with null, tuple rows, string|null types, const tuple
    expect(out).toMatch(/cvss: null \| Cvss;/);
    expect(out).toMatch(/engineSource: null \| "cwe" \| "cwe-parent" \| "inferred";/);
    expect(out).toMatch(/schemaVersion: 1;/);
    expect(out).toMatch(/vendor: string \| null;/);
    expect(out).toMatch(/fields: \["id", "title", "vendor", "severity", "kev", "engine"\];/);
    expect(out).toMatch(/rows: \[string, string, string \| null, "NONE" \| "LOW" \| "MEDIUM" \| "HIGH" \| "CRITICAL" \| null, 0 \| 1, null \| string\]\[\];/);
    expect(out).toMatch(/engines: Record<string, number>;/);
  });
});
