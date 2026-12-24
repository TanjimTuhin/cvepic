// T13: build-time data for the static rooms (src/lib/build-data.ts). Uses the pipeline's
// golden sample build (pipeline/tests/golden/data) as the data folder.
import { cpSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync, gzipSync } from "node:zlib";
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import { fileFetch, loadDataUpdated, loadRoomRecords } from "../src/lib/build-data";

const GOLDEN = fileURLToPath(new URL("../../pipeline/tests/golden/data/", import.meta.url));
const golden = (rel: string) => JSON.parse(gunzipSync(readFileSync(join(GOLDEN, rel))).toString("utf8"));
const temps: string[] = [];
afterEach(() => {
  for (const d of temps.splice(0)) rmSync(d, { recursive: true, force: true });
});
function copyGolden(): string {
  const d = mkdtempSync(join(tmpdir(), "cvepic-data-"));
  temps.push(d);
  cpSync(GOLDEN, d, { recursive: true });
  return d;
}

describe("loadRoomRecords", () => {
  it("returns every KEV and Featured record of the data folder, sorted by ID", async () => {
    const records = await loadRoomRecords(GOLDEN);
    const kev: string[] = golden("lists/kev.json.gz").cves.map((c: { id: string }) => c.id);
    const featured: string[] = golden("lists/featured.json.gz").cves.map((c: { id: string }) => c.id);
    const want = [...new Set([...kev, ...featured])].sort();
    expect(records.map((r) => r.id)).toEqual(want);
    expect(records.length).toBe(6);
    for (const r of records) expect(r.state).toBe("PUBLISHED");
    expect(records.find((r) => r.id === "CVE-2021-41773")?.kev).not.toBeNull();
  });

  it("no data folder set: no static rooms (empty list)", async () => {
    expect(await loadRoomRecords(undefined)).toEqual([]);
    expect(await loadRoomRecords("")).toEqual([]);
  });

  it("a data folder that does not exist fails the build", async () => {
    await expect(loadRoomRecords(join(tmpdir(), "cvepic-no-such-folder-xyz"))).rejects.toThrow(/CVEPIC_DATA_DIR/);
  });

  it("a listed ID with no record fails the build (data out of step)", async () => {
    const d = copyGolden();
    const kev = golden("lists/kev.json.gz");
    kev.cves.push({ ...kev.cves[0], id: "CVE-2021-41999" });
    writeFileSync(join(d, "lists/kev.json.gz"), gzipSync(JSON.stringify(kev)));
    await expect(loadRoomRecords(d)).rejects.toThrow(/CVE-2021-41999/);
  });

  it("a corrupt list fails the build", async () => {
    const d = copyGolden();
    writeFileSync(join(d, "lists/featured.json.gz"), "not json");
    await expect(loadRoomRecords(d)).rejects.toThrow(/featured/);
  });
});

describe("loadDataUpdated (T25: footer \"last updated\")", () => {
  it("returns the build date of meta.json.gz", async () => {
    expect(await loadDataUpdated(GOLDEN)).toBe(golden("meta.json.gz").updated);
    expect(await loadDataUpdated(GOLDEN)).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });

  it("no data folder set: no date", async () => {
    expect(await loadDataUpdated(undefined)).toBeNull();
    expect(await loadDataUpdated("")).toBeNull();
  });

  it("a data folder that does not exist fails the build", async () => {
    await expect(loadDataUpdated(join(tmpdir(), "cvepic-no-such-folder-xyz"))).rejects.toThrow(/CVEPIC_DATA_DIR/);
  });

  it("a corrupt or missing meta.json.gz fails the build", async () => {
    const d = copyGolden();
    writeFileSync(join(d, "meta.json.gz"), "not json");
    await expect(loadDataUpdated(d)).rejects.toThrow(/meta/);
    rmSync(join(d, "meta.json.gz"));
    await expect(loadDataUpdated(d)).rejects.toThrow(/meta/);
  });

  it("a date that is not YYYY-MM-DD fails the build", async () => {
    const d = copyGolden();
    const meta = golden("meta.json.gz");
    writeFileSync(join(d, "meta.json.gz"), gzipSync(JSON.stringify({ ...meta, updated: "<b>today</b>" })));
    await expect(loadDataUpdated(d)).rejects.toThrow(/meta/);
  });
});

describe("fileFetch", () => {
  const fetch = fileFetch(GOLDEN);
  it("serves files under the data folder", async () => {
    const r = await fetch("file:///data/meta.json.gz");
    expect(r.status).toBe(200);
    expect(new Uint8Array(await r.arrayBuffer())[0]).toBe(0x1f);
  });
  it("a missing file is 404", async () => {
    expect((await fetch("file:///data/cve/1999/0.json.gz")).status).toBe(404);
  });
  it.each(["file:///data/../package.json", "file:///data/%2e%2e/x", "file:///data/a\\b", "https://x.test/data/meta.json.gz"])(
    "refuses %s",
    async (url) => {
      expect((await fetch(url)).status).toBe(404);
    },
  );
});
