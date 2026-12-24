// T09: the data client (src/lib/data.ts). Fixture data is the pipeline's golden
// sample build (pipeline/tests/golden/data), served through a fake fetch.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync, gzipSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import cases from "../../pipeline/tests/fixtures/shard-path-cases.json";
import en from "../../content/i18n/en.json";
import {
  DEFAULT_DATA_BASE_URL,
  createDataClient,
  productLabel,
  shardPath,
  vendorLabel,
  type FetchLike,
} from "../src/lib/data";

const GOLDEN = fileURLToPath(new URL("../../pipeline/tests/golden/data/", import.meta.url));
const BASE = "https://data.example.test/data/";

type Body = Uint8Array | "network-error";

/** A fake fetch over a map of paths (relative to BASE); unknown paths are 404. */
function fakeFetch(files: Record<string, Body>) {
  const fn = vi.fn(async (url: string) => {
    if (!url.startsWith(BASE)) throw new Error(`unexpected URL ${url}`);
    const body = files[url.slice(BASE.length)];
    if (body === "network-error") throw new TypeError("Failed to fetch");
    if (body === undefined) return new Response("not found", { status: 404 });
    return new Response(body as BodyInit, { status: 200 });
  });
  return fn as typeof fn & FetchLike;
}

/** Serve the golden build from disk (as stored: gzip). */
function goldenFetch(transform: (bytes: Uint8Array) => Uint8Array = (b) => b) {
  const fn = vi.fn(async (url: string) => {
    const rel = url.slice(BASE.length);
    const file = join(GOLDEN, rel);
    if (!url.startsWith(BASE) || rel.includes("..") || !existsSync(file)) {
      return new Response("not found", { status: 404 });
    }
    return new Response(transform(new Uint8Array(readFileSync(file))) as BodyInit, { status: 200 });
  });
  return fn as typeof fn & FetchLike;
}

const gz = (value: unknown) => new Uint8Array(gzipSync(Buffer.from(JSON.stringify(value))));
const plain = (value: unknown) => new Uint8Array(Buffer.from(JSON.stringify(value)));
const golden = (rel: string) => JSON.parse(gunzipSync(readFileSync(join(GOLDEN, rel))).toString("utf8"));

describe("shardPath (shared cases with the Python pipeline)", () => {
  it("has the 20 shared cases", () => {
    expect(cases.cases).toHaveLength(20);
  });
  for (const c of cases.cases) {
    it(`${JSON.stringify(c.id)} -> ${c.path}`, () => {
      const r = shardPath(c.id);
      if (c.path === null) {
        expect(r).toEqual({ ok: false, error: { kind: "not-found", reason: "invalid-id" } });
      } else {
        expect(r).toEqual({ ok: true, value: c.path });
      }
    });
  }
  it("is exact for very long numbers and rejects non-strings", () => {
    expect(shardPath("CVE-2026-9999999999999999999")).toEqual({
      ok: true,
      value: "cve/2026/19999999999999999.json.gz",
    });
    expect(shardPath(undefined as unknown as string).ok).toBe(false);
    expect(shardPath(44228 as unknown as string).ok).toBe(false);
  });
});

describe("getCve", () => {
  it("loads a record from a gzip shard", async () => {
    const client = createDataClient({ baseUrl: BASE, fetch: goldenFetch() });
    const r = await client.getCve("CVE-2021-41773");
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.id).toBe("CVE-2021-41773");
    expect(r.value).toEqual(golden("cve/2021/83.json.gz")["CVE-2021-41773"]);
  });

  it("loads the same shard served already decompressed (no gzip magic)", async () => {
    const zipped = createDataClient({ baseUrl: BASE, fetch: goldenFetch() });
    const unzipped = createDataClient({
      baseUrl: BASE,
      fetch: goldenFetch((b) => new Uint8Array(gunzipSync(b))),
    });
    const a = await zipped.getCve("CVE-2021-41773");
    const b = await unzipped.getCve("CVE-2021-41773");
    expect(b.ok).toBe(true);
    expect(b).toEqual(a);
  });

  it("malformed IDs are a typed not-found and never fetch", async () => {
    const fetch = goldenFetch();
    const client = createDataClient({ baseUrl: BASE, fetch });
    for (const c of cases.cases.filter((x) => x.path === null)) {
      await expect(client.getCve(c.id)).resolves.toEqual({
        ok: false,
        error: { kind: "not-found", reason: "invalid-id" },
      });
    }
    await expect(client.getCve(null as unknown as string)).resolves.toMatchObject({ ok: false });
    expect(fetch).not.toHaveBeenCalled();
  });

  it("an unknown ID whose shard exists is not-found", async () => {
    const client = createDataClient({ baseUrl: BASE, fetch: goldenFetch() });
    await expect(client.getCve("CVE-2021-41774")).resolves.toEqual({
      ok: false,
      error: { kind: "not-found", reason: "no-record" },
    });
  });

  it("an unknown ID whose shard is missing (404) is not-found", async () => {
    const client = createDataClient({ baseUrl: BASE, fetch: goldenFetch() });
    await expect(client.getCve("CVE-2011-1234")).resolves.toEqual({
      ok: false,
      error: { kind: "not-found", reason: "no-file" },
    });
  });

  it("a valid ID missing from its shard is not-found", async () => {
    const client = createDataClient({ baseUrl: BASE, fetch: fakeFetch({ "cve/2021/0.json.gz": gz({}) }) });
    const r = await client.getCve("CVE-2021-0001");
    expect(r).toEqual({ ok: false, error: { kind: "not-found", reason: "no-record" } });
  });

  it("a corrupt gzip is a typed error, never a throw", async () => {
    const bad = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    const truncated = gz({ "CVE-2021-41773": {} }).slice(0, 20);
    for (const body of [bad, truncated]) {
      const client = createDataClient({ baseUrl: BASE, fetch: fakeFetch({ "cve/2021/83.json.gz": body }) });
      const r = await client.getCve("CVE-2021-41773");
      expect(r).toEqual({ ok: false, error: { kind: "corrupt", path: "cve/2021/83.json.gz" } });
    }
  });

  it("bad JSON, bad UTF-8 and a wrong shape are corrupt", async () => {
    const bodies: Uint8Array[] = [
      new Uint8Array(Buffer.from("{not json")),
      gz("just a string"),
      plain([1, 2, 3]),
      new Uint8Array([0x7b, 0xff, 0xfe, 0x7d]),
      plain({ "CVE-2021-41773": { id: "CVE-2021-0001", schemaVersion: 1 } }),
      plain({ "CVE-2021-41773": "text" }),
      new Uint8Array(),
    ];
    for (const body of bodies) {
      const client = createDataClient({ baseUrl: BASE, fetch: fakeFetch({ "cve/2021/83.json.gz": body }) });
      const r = await client.getCve("CVE-2021-41773");
      expect(r).toEqual({ ok: false, error: { kind: "corrupt", path: "cve/2021/83.json.gz" } });
    }
  });

  it("a network failure or a server error is a typed error", async () => {
    const down = createDataClient({
      baseUrl: BASE,
      fetch: fakeFetch({ "cve/2021/83.json.gz": "network-error" }),
    });
    await expect(down.getCve("CVE-2021-41773")).resolves.toEqual({
      ok: false,
      error: { kind: "network", path: "cve/2021/83.json.gz" },
    });
    const broken = createDataClient({
      baseUrl: BASE,
      fetch: (async () => new Response("oops", { status: 503 })) as FetchLike,
    });
    await expect(broken.getCve("CVE-2021-41773")).resolves.toEqual({
      ok: false,
      error: { kind: "network", path: "cve/2021/83.json.gz", status: 503 },
    });
  });

  it("a fetch that throws synchronously is still a typed error", async () => {
    const client = createDataClient({
      baseUrl: BASE,
      fetch: (() => {
        throw new Error("boom");
      }) as FetchLike,
    });
    await expect(client.getCve("CVE-2021-41773")).resolves.toMatchObject({
      ok: false,
      error: { kind: "network" },
    });
  });
});

describe("cache", () => {
  it("fetches each file once, also for parallel calls", async () => {
    const fetch = goldenFetch();
    const client = createDataClient({ baseUrl: BASE, fetch });
    const [a, b] = await Promise.all([client.getCve("CVE-2021-41773"), client.getCve("CVE-2021-41773")]);
    await client.getCve("CVE-2021-41774");
    expect(a).toEqual(b);
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("does not keep failures, so a later call can succeed", async () => {
    const files: Record<string, Body> = { "meta.json.gz": "network-error" };
    const fetch = fakeFetch(files);
    const client = createDataClient({ baseUrl: BASE, fetch });
    expect((await client.getMeta()).ok).toBe(false);
    files["meta.json.gz"] = readFileSync(join(GOLDEN, "meta.json.gz"));
    expect((await client.getMeta()).ok).toBe(true);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("separate clients do not share a cache", async () => {
    const fetch = goldenFetch();
    await createDataClient({ baseUrl: BASE, fetch }).getMeta();
    await createDataClient({ baseUrl: BASE, fetch }).getMeta();
    expect(fetch).toHaveBeenCalledTimes(2);
  });
});

describe("DATA_BASE_URL", () => {
  it("defaults to the site's /data/ folder", () => {
    expect(DEFAULT_DATA_BASE_URL).toBe("/data/");
  });

  it("works with or without a trailing slash", async () => {
    for (const baseUrl of [BASE, BASE.slice(0, -1)]) {
      const fetch = goldenFetch();
      const r = await createDataClient({ baseUrl, fetch }).getMeta();
      expect(r.ok).toBe(true);
      expect(fetch).toHaveBeenCalledWith(`${BASE}meta.json.gz`);
    }
  });
});

describe("getMeta / getList", () => {
  it("loads meta", async () => {
    const r = await createDataClient({ baseUrl: BASE, fetch: goldenFetch() }).getMeta();
    expect(r).toEqual({ ok: true, value: golden("meta.json.gz") });
  });

  it("loads each list", async () => {
    const client = createDataClient({ baseUrl: BASE, fetch: goldenFetch() });
    for (const name of ["kev", "recent", "featured"] as const) {
      const r = await client.getList(name);
      expect(r).toEqual({ ok: true, value: golden(`lists/${name}.json.gz`) });
    }
    const kev = await client.getList("kev");
    if (kev.ok) expect(kev.value.cves[0]?.added).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });

  it("an unknown list name is not-found without a fetch", async () => {
    const fetch = goldenFetch();
    const client = createDataClient({ baseUrl: BASE, fetch });
    for (const name of ["nope", "../meta", "__proto__"]) {
      await expect(client.getList(name as "kev")).resolves.toEqual({
        ok: false,
        error: { kind: "not-found", reason: "invalid-name" },
      });
    }
    expect(fetch).not.toHaveBeenCalled();
  });

  it("a list without a cves array is corrupt", async () => {
    const client = createDataClient({ baseUrl: BASE, fetch: fakeFetch({ "lists/kev.json.gz": gz({ cves: 3 }) }) });
    await expect(client.getList("kev")).resolves.toMatchObject({ ok: false, error: { kind: "corrupt" } });
  });
});

describe("getCweCatalog (T19)", () => {
  it("loads the CWE catalog of the golden build", async () => {
    const r = await createDataClient({ baseUrl: BASE, fetch: goldenFetch() }).getCweCatalog();
    expect(r).toEqual({ ok: true, value: golden("cwe.json.gz") });
    if (r.ok) expect(r.value.cwes["CWE-79"]?.name).toBe("Improper Neutralization of Input During Web Page Generation");
  });

  it("a catalog without a cwes object is corrupt; a missing one is not-found", async () => {
    const bad = createDataClient({ baseUrl: BASE, fetch: fakeFetch({ "cwe.json.gz": gz({ cwes: [] }) }) });
    await expect(bad.getCweCatalog()).resolves.toMatchObject({ ok: false, error: { kind: "corrupt" } });
    const none = createDataClient({ baseUrl: BASE, fetch: fakeFetch({}) });
    await expect(none.getCweCatalog()).resolves.toMatchObject({ ok: false, error: { kind: "not-found" } });
  });
});

describe("getIndex", () => {
  it("loads a one-file year from the golden build", async () => {
    const r = await createDataClient({ baseUrl: BASE, fetch: goldenFetch() }).getIndex(2021);
    expect(r).toEqual({ ok: true, value: golden("index/2021.json.gz") });
  });

  it("joins the parts of a split year in meta order", async () => {
    const meta = { ...golden("meta.json.gz"), index: { "2026": ["index/2026-1.json.gz", "index/2026-2.json.gz"] } };
    const fields = ["id", "title", "vendor", "severity", "kev"];
    const rowA = ["CVE-2026-0001", "A", null, "LOW", 0];
    const rowB = ["CVE-2026-0002", "B", "Acme", null, 1];
    const client = createDataClient({
      baseUrl: BASE,
      fetch: fakeFetch({
        "meta.json.gz": gz(meta),
        "index/2026-1.json.gz": gz({ year: 2026, fields, rows: [rowA] }),
        "index/2026-2.json.gz": plain({ year: 2026, fields, rows: [rowB] }),
      }),
    });
    await expect(client.getIndex(2026)).resolves.toEqual({ ok: true, value: { year: 2026, fields, rows: [rowA, rowB] } });
  });

  it("a year not in meta is not-found; a bad year never fetches", async () => {
    const fetch = goldenFetch();
    const client = createDataClient({ baseUrl: BASE, fetch });
    await expect(client.getIndex(2011)).resolves.toEqual({ ok: false, error: { kind: "not-found", reason: "no-file" } });
    fetch.mockClear();
    for (const y of [1998, 20.5, Number.NaN, 12345, "2021" as unknown as number]) {
      await expect(client.getIndex(y)).resolves.toEqual({ ok: false, error: { kind: "not-found", reason: "invalid-year" } });
    }
    expect(fetch).not.toHaveBeenCalled();
  });

  it("a missing or corrupt part is an error, not a partial index", async () => {
    const meta = { ...golden("meta.json.gz"), index: { "2026": ["index/2026-1.json.gz", "index/2026-2.json.gz"] } };
    const client = createDataClient({
      baseUrl: BASE,
      fetch: fakeFetch({
        "meta.json.gz": gz(meta),
        "index/2026-1.json.gz": gz({ year: 2026, fields: [], rows: [] }),
        "index/2026-2.json.gz": new Uint8Array([0x1f, 0x8b, 0]),
      }),
    });
    await expect(client.getIndex(2026)).resolves.toMatchObject({ ok: false, error: { kind: "corrupt" } });
  });

  it("a meta file entry outside index/ is never fetched", async () => {
    const meta = { ...golden("meta.json.gz"), index: { "2026": ["https://evil.example/x.json.gz"] } };
    const fetch = fakeFetch({ "meta.json.gz": gz(meta) });
    const client = createDataClient({ baseUrl: BASE, fetch });
    await expect(client.getIndex(2026)).resolves.toMatchObject({ ok: false, error: { kind: "corrupt" } });
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});

describe("getVendor", () => {
  it("loads a one-file vendor from the golden build", async () => {
    const r = await createDataClient({ baseUrl: BASE, fetch: goldenFetch() }).getVendor("microsoft");
    expect(r).toEqual({ ok: true, value: golden("vendor/microsoft.json.gz") });
  });

  it("joins the year files of a split vendor, oldest year first", async () => {
    const index = {
      slug: "acme",
      name: "Acme",
      years: {
        "2024": { count: 1, file: "vendor/acme/2024.json.gz" },
        "2021": { count: 2, file: "vendor/acme/2021.json.gz" },
      },
    };
    const client = createDataClient({
      baseUrl: BASE,
      fetch: fakeFetch({
        "vendor/acme.json.gz": gz(index),
        "vendor/acme/2021.json.gz": gz({ slug: "acme", name: "Acme", year: 2021, cves: ["CVE-2021-0001", "CVE-2021-0002"] }),
        "vendor/acme/2024.json.gz": plain({ slug: "acme", name: "Acme", year: 2024, cves: ["CVE-2024-0003"] }),
      }),
    });
    await expect(client.getVendor("acme")).resolves.toEqual({
      ok: true,
      value: { slug: "acme", name: "Acme", cves: ["CVE-2021-0001", "CVE-2021-0002", "CVE-2024-0003"] },
    });
  });

  it("unknown and malformed slugs are not-found", async () => {
    const fetch = goldenFetch();
    const client = createDataClient({ baseUrl: BASE, fetch });
    await expect(client.getVendor("nosuchvendor")).resolves.toEqual({
      ok: false,
      error: { kind: "not-found", reason: "no-file" },
    });
    fetch.mockClear();
    for (const slug of ["", "Microsoft", "../meta", "a--b", "-a", "a b", "a/b", null as unknown as string]) {
      await expect(client.getVendor(slug)).resolves.toEqual({
        ok: false,
        error: { kind: "not-found", reason: "invalid-slug" },
      });
    }
    expect(fetch).not.toHaveBeenCalled();
  });

  it("a vendor file whose cves is not an array is corrupt", async () => {
    const years = { "2021": { count: 1, file: "vendor/acme/2021.json.gz" } };
    const heads = [
      { slug: "acme", name: "Acme", cves: 3, years },
      { slug: "acme", name: "Acme", cves: "CVE-2021-0001" },
    ];
    for (const head of heads) {
      const client = createDataClient({ baseUrl: BASE, fetch: fakeFetch({ "vendor/acme.json.gz": gz(head) }) });
      await expect(client.getVendor("acme")).resolves.toMatchObject({ ok: false, error: { kind: "corrupt" } });
    }
    const split = createDataClient({
      baseUrl: BASE,
      fetch: fakeFetch({
        "vendor/acme.json.gz": gz({ slug: "acme", name: "Acme", years }),
        "vendor/acme/2021.json.gz": gz({ slug: "acme", name: "Acme", year: 2021, cves: 3, years: {} }),
      }),
    });
    await expect(split.getVendor("acme")).resolves.toMatchObject({ ok: false, error: { kind: "corrupt" } });
  });

  it("a split vendor pointing outside its own folder is corrupt and not fetched", async () => {
    const index = { slug: "acme", name: "Acme", years: { "2021": { count: 1, file: "vendor/other/2021.json.gz" } } };
    const fetch = fakeFetch({ "vendor/acme.json.gz": gz(index) });
    const client = createDataClient({ baseUrl: BASE, fetch });
    await expect(client.getVendor("acme")).resolves.toMatchObject({ ok: false, error: { kind: "corrupt" } });
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});

describe("vendor and product labels", () => {
  it("null is shown with the en.json text", () => {
    expect(vendorLabel(null)).toBe(en.data.vendorNotSpecified);
    expect(productLabel(null)).toBe(en.data.productNotSpecified);
    expect(en.data.vendorNotSpecified).toBe("Vendor not specified");
    expect(en.data.productNotSpecified).toBe("Product not specified");
  });
  it("a name is shown as given", () => {
    expect(vendorLabel("Microsoft")).toBe("Microsoft");
    expect(productLabel("Apache Log4j2")).toBe("Apache Log4j2");
  });
});
