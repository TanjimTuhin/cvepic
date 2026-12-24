// T19: weakness-type choices for the Analyst Lab (engines/analyst/distractors.ts). The correct
// CWE is always an option, exactly once; every other option is a different, real (listed,
// usable) CWE from the same family where the family is big enough.
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { cweChoices, readCweCatalog, type CweTable } from "../../../engines/analyst/distractors";

const GOLDEN = fileURLToPath(new URL("../../../pipeline/tests/golden/data/cwe.json.gz", import.meta.url));
const golden = readCweCatalog(JSON.parse(gunzipSync(readFileSync(GOLDEN)).toString("utf8")))!;

const w = (name: string, parents: string[] = [], over: Partial<CweTable[string]> = {}) => ({
  name,
  kind: "weakness" as const,
  status: "Draft",
  parents,
  ...over,
});

/** A made-up family: 1 has children 2, 3, 4, 5; 2 has children 6, 7; 8 is a lone root. */
const FAMILY: CweTable = {
  "CWE-1": w("Root"),
  "CWE-2": w("Child two", ["CWE-1"]),
  "CWE-3": w("Child three", ["CWE-1"]),
  "CWE-4": w("Child four", ["CWE-1"]),
  "CWE-5": w("Child five", ["CWE-1"]),
  "CWE-6": w("Grandchild six", ["CWE-2"]),
  "CWE-7": w("Grandchild seven", ["CWE-2"]),
  "CWE-8": w("Lone root"),
  "CWE-9": w("DEPRECATED: Old", ["CWE-1"], { status: "Deprecated" }),
  "CWE-10": w("A grouping", ["CWE-1"], { kind: "grouping" }),
  "CWE-11": w("Obsolete one", ["CWE-1"], { status: "Obsolete" }),
};

function check(table: CweTable, target: string, exclude: string[] = [target]) {
  const c = cweChoices(target, exclude, table);
  expect(c, target).not.toBeNull();
  const { options } = c!;
  expect(options.filter((o) => o === target), target).toHaveLength(1);
  expect(new Set(options).size).toBe(options.length);
  const names = options.map((o) => table[o]!.name);
  expect(new Set(names).size, "names differ").toBe(names.length);
  for (const o of options.filter((o) => o !== target)) {
    expect(Object.hasOwn(table, o), o).toBe(true);
    expect(table[o]!.kind, o).toBe("weakness");
    expect(["Deprecated", "Obsolete"]).not.toContain(table[o]!.status);
    expect(exclude).not.toContain(o);
  }
  return options;
}

describe("cweChoices", () => {
  it("siblings come first, then children/parents; options are in CWE number order", () => {
    expect(check(FAMILY, "CWE-3")).toEqual(["CWE-2", "CWE-3", "CWE-4", "CWE-5"]);
  });

  it("a grandchild gets its sibling, its parent and the parent's siblings", () => {
    expect(check(FAMILY, "CWE-6")).toEqual(["CWE-2", "CWE-6", "CWE-7", "CWE-3"].sort((a, b) => +a.slice(4) - +b.slice(4)));
  });

  it("never offers deprecated, obsolete or grouping entries, or the record's other CWEs", () => {
    const opts = check(FAMILY, "CWE-3", ["CWE-3", "CWE-2", "CWE-4"]);
    expect(opts).not.toContain("CWE-9");
    expect(opts).not.toContain("CWE-10");
    expect(opts).not.toContain("CWE-11");
    expect(opts).toHaveLength(4);
  });

  it("a CWE with no family falls back to other top-level weaknesses", () => {
    const opts = check(FAMILY, "CWE-8");
    expect(opts).toContain("CWE-1");
    expect(opts.length).toBeGreaterThanOrEqual(2);
  });

  it("the target may be a grouping (a CWE category); distractors are still weaknesses", () => {
    check({ ...FAMILY, "CWE-264": { name: "Permissions", kind: "grouping", status: "Obsolete", parents: [] } }, "CWE-264");
  });

  it("is null when the target is not in the catalog or no distractor exists", () => {
    expect(cweChoices("CWE-999", ["CWE-999"], FAMILY)).toBeNull();
    expect(cweChoices("CWE-1", ["CWE-1"], { "CWE-1": w("Root") })).toBeNull();
  });

  it("never offers two options with the same name", () => {
    const table = { ...FAMILY, "CWE-12": w("Child three", ["CWE-1"]) };
    expect(check(table, "CWE-3")).not.toContain("CWE-12");
  });

  it("is the same every time (deterministic)", () => {
    expect(cweChoices("CWE-6", ["CWE-6"], FAMILY)).toEqual(cweChoices("CWE-6", ["CWE-6"], FAMILY));
  });

  it.each(Object.keys(golden).filter((id) => golden[id]!.kind === "weakness"))(
    "golden MITRE catalog: %s gets valid choices",
    (id) => {
      const c = cweChoices(id, [id], golden);
      if (c) check(golden, id);
    },
  );

  it("golden: CWE-79 gets 3 real distractors from its family", () => {
    const opts = check(golden, "CWE-79");
    expect(opts).toHaveLength(4);
    expect(opts).toContain("CWE-74"); // its parent
  });
});

describe("readCweCatalog (untrusted data file)", () => {
  it("keeps only well-formed entries", () => {
    const table = readCweCatalog({
      cwes: {
        "CWE-1": { name: "Ok", kind: "weakness", status: "Draft", parents: ["CWE-2", "bad", 3] },
        "CWE-x": { name: "Bad id", kind: "weakness", status: null, parents: [] },
        "CWE-3": { name: 5, kind: "weakness", status: null, parents: [] },
        "CWE-4": { name: "View", kind: "view", status: null, parents: [] },
        __proto__: { name: "x", kind: "weakness", status: null, parents: [] },
      },
    });
    expect(table).not.toBeNull();
    expect(Object.keys(table!)).toEqual(["CWE-1"]);
    expect(table!["CWE-1"]!.parents).toEqual(["CWE-2"]);
  });

  it("is null for anything that is not a catalog", () => {
    for (const v of [null, 1, "x", [], { cwes: [] }, { cwes: null }]) expect(readCweCatalog(v)).toBeNull();
  });
});
