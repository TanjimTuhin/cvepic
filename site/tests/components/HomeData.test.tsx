// @vitest-environment jsdom
// T11: the live part of Home (stats, Featured row, recently exploited row). Data is the
// pipeline's golden sample build (pipeline/tests/golden/data) served through a fake fetch.
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { gunzipSync } from "node:zlib";
import { cleanup, render, screen, within } from "@testing-library/preact";
import { afterEach, describe, expect, it } from "vitest";
import HomeData, { KEV_ROW_SIZE } from "../../src/components/HomeData";
import { createDataClient, type FetchLike } from "../../src/lib/data";
import { t } from "../../src/lib/i18n";

afterEach(cleanup);

// jsdom gives import.meta.url an http: scheme; Vitest runs from site/.
const GOLDEN = resolve(process.cwd(), "../pipeline/tests/golden/data");
const BASE = "https://data.example.test/data/";
const golden = (rel: string) => JSON.parse(gunzipSync(readFileSync(join(GOLDEN, rel))).toString("utf8"));
const json = (value: unknown) => new Uint8Array(Buffer.from(JSON.stringify(value)));

type Override = Uint8Array | "network-error" | 404 | 500;

/**
 * The golden build, with some paths replaced (a body, a network error or a status). Files are
 * served already decompressed (as a server may do): jsdom's Blob has no stream(), so the gzip
 * path cannot run here. data.test.ts covers gzip in Node.
 */
function client(overrides: Record<string, Override> = {}) {
  const fetch: FetchLike = async (url) => {
    const rel = url.slice(BASE.length);
    const o = overrides[rel];
    if (o === "network-error") throw new TypeError("Failed to fetch");
    if (typeof o === "number") return new Response("x", { status: o });
    if (o) return new Response(o as BodyInit, { status: 200 });
    const file = join(GOLDEN, rel);
    if (!url.startsWith(BASE) || rel.includes("..") || !existsSync(file)) return new Response("x", { status: 404 });
    return new Response(new Uint8Array(gunzipSync(readFileSync(file))) as BodyInit, { status: 200 });
  };
  return createDataClient({ baseUrl: BASE, fetch });
}

const section = (key: string) => screen.getByRole("region", { name: t(key) });

describe("HomeData with the sample data", () => {
  it("shows a loading message first, then the stats from meta.json", async () => {
    render(<HomeData data={client()} />);
    expect(within(section("home.stats.heading")).getByText(t("home.loading"))).toBeTruthy();
    const meta = golden("meta.json.gz");
    const stats = section("home.stats.heading");
    expect(await within(stats).findByText(String(meta.totals.published))).toBeTruthy();
    expect(within(stats).getByText(t("home.stats.published"))).toBeTruthy();
    expect(within(stats).getByText(String(meta.totals.kev))).toBeTruthy();
    expect(within(stats).getByText(t("home.stats.kev"))).toBeTruthy();
    expect(within(stats).getByText(meta.updated)).toBeTruthy();
    expect(within(stats).getByText(t("home.stats.updated"))).toBeTruthy();
    expect(stats.getAttribute("aria-busy")).toBe("false");
  });

  it("formats large totals with digit grouping", async () => {
    const meta = { ...golden("meta.json.gz"), totals: { ...golden("meta.json.gz").totals, published: 433963 } };
    render(<HomeData data={client({ "meta.json.gz": json(meta) })} />);
    expect(await within(section("home.stats.heading")).findByText("433,963")).toBeTruthy();
  });

  it("lists the Featured rooms with links to their rooms", async () => {
    render(<HomeData data={client()} />);
    const featured = section("home.featured.heading");
    const ids = golden("lists/featured.json.gz").cves.map((c: { id: string }) => c.id);
    for (const id of ids) {
      const link = await within(featured).findByRole("link", { name: id });
      expect(link.getAttribute("href")).toBe(`/room/${id}/`);
    }
    const labels = [...featured.querySelectorAll(".badge-featured")].map((b) => b.textContent);
    expect(labels).toEqual(ids.map(() => `${t("room.label")}${t("room.featured")}`));
  });

  it("links a Featured CVE with a hand-written room to that room, the others to their Auto Room (T22)", async () => {
    const ids: string[] = golden("lists/featured.json.gz").cves.map((c: { id: string }) => c.id);
    const [first, ...rest] = ids;
    render(<HomeData data={client()} featuredRooms={{ [first]: "/featured/x-room/", "CVE-2099-0001": "/featured/other/" }} />);
    const featured = section("home.featured.heading");
    expect((await within(featured).findByRole("link", { name: first })).getAttribute("href")).toBe("/featured/x-room/");
    for (const id of rest) expect(within(featured).getByRole("link", { name: id }).getAttribute("href")).toBe(`/room/${id}/`);
  });

  it("ignores a Featured room link that is not a site path", async () => {
    const [first] = golden("lists/featured.json.gz").cves.map((c: { id: string }) => c.id);
    render(<HomeData data={client()} featuredRooms={{ [first]: "javascript:alert(1)" }} />);
    const link = await within(section("home.featured.heading")).findByRole("link", { name: first });
    expect(link.getAttribute("href")).toBe(`/room/${first}/`);
  });

  it("lists the most recently exploited CVEs from kev.json, newest first, as cards", async () => {
    render(<HomeData data={client()} />);
    const kevRow = section("home.kev.heading");
    const kev = golden("lists/kev.json.gz").cves.slice(0, KEV_ROW_SIZE);
    await within(kevRow).findByRole("link", { name: kev[0].id });
    const links = within(kevRow).getAllByRole("link").filter((a) => a.textContent?.startsWith("CVE-"));
    expect(links.map((a) => a.textContent)).toEqual(kev.map((c: { id: string }) => c.id));
    expect(links[0].getAttribute("href")).toBe(`/room/${kev[0].id}/`);
    expect(within(kevRow).getByText(t("home.kev.added", { date: kev[0].added }))).toBeTruthy();
    const badges = [...kevRow.querySelectorAll(".badge-kev")];
    expect(badges).toHaveLength(kev.length);
    for (const b of badges) expect(b.textContent).toContain(t("kev.label"));
    // A null vendor reads "Vendor not specified" (CVE-2023-34362 in the sample).
    expect(within(kevRow).getAllByText(t("data.vendorNotSpecified")).length).toBeGreaterThan(0);
  });

  it("shows at most KEV_ROW_SIZE exploited CVEs and links to the full list on Explore", async () => {
    const many = { cves: Array.from({ length: 20 }, (_, i) => ({ ...golden("lists/kev.json.gz").cves[0], id: `CVE-2026-${1000 + i}` })) };
    render(<HomeData data={client({ "lists/kev.json.gz": json(many) })} />);
    const kevRow = section("home.kev.heading");
    await within(kevRow).findByRole("link", { name: "CVE-2026-1000" });
    expect(within(kevRow).getAllByRole("article")).toHaveLength(KEV_ROW_SIZE);
    expect(within(kevRow).getByRole("link", { name: t("home.kev.all") }).getAttribute("href")).toBe("/explore/?kev=1");
  });

  it("renders source titles as text, never as HTML", async () => {
    const evil = "<script>alert(1)</script><img src=x onerror=alert(2)>";
    const kev = { cves: [{ ...golden("lists/kev.json.gz").cves[0], title: evil, vendor: "<b>v</b>" }] };
    const featured = { cves: [{ id: "CVE-2024-6670", title: evil, engine: "sqli" }] };
    const { container } = render(
      <HomeData data={client({ "lists/kev.json.gz": json(kev), "lists/featured.json.gz": json(featured) })} />,
    );
    await within(section("home.kev.heading")).findByRole("link", { name: kev.cves[0].id });
    await within(section("home.featured.heading")).findByRole("link", { name: "CVE-2024-6670" });
    expect(container.querySelector("script, img, b")).toBeNull();
    expect(within(section("home.kev.heading")).getByText(evil)).toBeTruthy();
    expect(within(section("home.featured.heading")).getByText(evil)).toBeTruthy();
  });
});

describe("HomeData with empty or failed data", () => {
  it("empty lists show a friendly message, not a blank row", async () => {
    const empty = json({ cves: [] });
    render(<HomeData data={client({ "lists/kev.json.gz": empty, "lists/featured.json.gz": empty })} />);
    expect(await within(section("home.featured.heading")).findByText(t("home.featured.empty"))).toBeTruthy();
    expect(await within(section("home.kev.heading")).findByText(t("home.kev.empty"))).toBeTruthy();
  });

  it.each<[string, Override]>([
    ["missing (404)", 404],
    ["server error (500)", 500],
    ["network failure", "network-error"],
    ["not valid JSON", new Uint8Array(Buffer.from("{\"cves\": ["))],
    ["wrong shape", json({ hello: "world" })],
  ])("%s data shows a friendly message in every section", async (_name, failure) => {
    render(
      <HomeData
        data={client({ "meta.json.gz": failure, "lists/kev.json.gz": failure, "lists/featured.json.gz": failure })}
      />,
    );
    for (const key of ["home.stats.heading", "home.featured.heading", "home.kev.heading"]) {
      const s = section(key);
      const msg = await within(s).findByText(t("home.error"));
      expect(msg.getAttribute("role")).toBe("status");
      expect(s.getAttribute("aria-busy")).toBe("false");
    }
  });

  it("one failed file does not hide the sections that loaded", async () => {
    render(<HomeData data={client({ "lists/kev.json.gz": 500 })} />);
    expect(await within(section("home.kev.heading")).findByText(t("home.error"))).toBeTruthy();
    const featuredId = golden("lists/featured.json.gz").cves[0].id;
    expect(await within(section("home.featured.heading")).findByRole("link", { name: featuredId })).toBeTruthy();
    expect(
      await within(section("home.stats.heading")).findByText(String(golden("meta.json.gz").totals.published)),
    ).toBeTruthy();
  });

  it("a data client that throws still ends in the friendly message", async () => {
    const broken = {
      getMeta: () => Promise.reject(new Error("boom")),
      getList: () => Promise.reject(new Error("boom")),
    };
    render(<HomeData data={broken} />);
    for (const key of ["home.stats.heading", "home.featured.heading", "home.kev.heading"]) {
      expect(await within(section(key)).findByText(t("home.error"))).toBeTruthy();
    }
  });
});
