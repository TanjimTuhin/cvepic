// @vitest-environment jsdom
// T12: the Explore island: exact CVE ID jump, keyword search, filter combinations, the URL
// query as the state, the back button, newest years first with more on demand, pagination.
// Data is the pipeline's golden sample build (pipeline/tests/golden/data) through a fake fetch.
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { gunzipSync } from "node:zlib";
import { cleanup, render, screen, waitFor, within } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import Explore from "../../src/components/Explore";
import { createDataClient, type FetchLike } from "../../src/lib/data";
import { PAGE_SIZE } from "../../src/lib/explore";
import { t } from "../../src/lib/i18n";

const GOLDEN = resolve(process.cwd(), "../pipeline/tests/golden/data");
const BASE = "https://data.example.test/data/";
const golden = (rel: string) => JSON.parse(gunzipSync(readFileSync(join(GOLDEN, rel))).toString("utf8"));
const json = (value: unknown) => new Uint8Array(Buffer.from(JSON.stringify(value)));

type Override = Uint8Array | "network-error" | 404 | 500;

/** The golden build (served decompressed, see HomeData.test.tsx), some paths replaced; logs requests. */
function client(overrides: Record<string, Override> = {}) {
  const requested: string[] = [];
  const fetch: FetchLike = async (url) => {
    const rel = url.slice(BASE.length);
    requested.push(rel);
    const o = overrides[rel];
    if (o === "network-error") throw new TypeError("Failed to fetch");
    if (typeof o === "number") return new Response("x", { status: o });
    if (o) return new Response(o as BodyInit, { status: 200 });
    const file = join(GOLDEN, rel);
    if (!url.startsWith(BASE) || rel.includes("..") || !existsSync(file)) return new Response("x", { status: 404 });
    return new Response(new Uint8Array(gunzipSync(readFileSync(file))) as BodyInit, { status: 200 });
  };
  return { data: createDataClient({ baseUrl: BASE, fetch }), requested };
}

const FIELDS = ["id", "title", "vendor", "severity", "kev", "engine"];

function setUrl(search: string) {
  window.history.replaceState(null, "", `/explore/${search}`);
}

function setup(search = "", overrides: Record<string, Override> = {}) {
  setUrl(search);
  const navigate = vi.fn();
  const c = client(overrides);
  const user = userEvent.setup();
  render(<Explore data={c.data} navigate={navigate} />);
  return { navigate, user, requested: c.requested };
}

const results = () => screen.getByRole("region", { name: t("explore.results.heading") });
/** The CVE IDs shown, in order, once loading is over. */
async function shown(): Promise<string[]> {
  await waitFor(() => expect(results().getAttribute("aria-busy")).toBe("false"));
  return within(results())
    .queryAllByRole("link")
    .map((a) => a.textContent ?? "")
    .filter((s) => s.startsWith("CVE-"));
}
const query = () => window.location.search;
const searchBox = () => screen.getByRole("searchbox", { name: t("explore.search.label") });
const select = (key: string) => screen.getByRole("combobox", { name: t(key) });
const checkbox = (key: string) => screen.getByRole("checkbox", { name: t(key) });

beforeEach(() => setUrl(""));
afterEach(cleanup);

describe("exact CVE ID", () => {
  it("typing a full CVE ID goes straight to its room", async () => {
    const { navigate, user } = setup();
    await user.type(searchBox(), "cve-2021-44228{Enter}");
    expect(navigate).toHaveBeenCalledWith("/room/CVE-2021-44228/", false);
  });

  it("the Search button does the same", async () => {
    const { navigate, user } = setup();
    await user.type(searchBox(), "  CVE-2024-6670 ");
    await user.click(screen.getByRole("button", { name: t("explore.search.submit") }));
    expect(navigate).toHaveBeenCalledWith("/room/CVE-2024-6670/", false);
  });

  it("a CVE ID in the URL (Home's search box) replaces the page with the room", async () => {
    const { navigate } = setup("?q=CVE-2021-41773");
    await waitFor(() => expect(navigate).toHaveBeenCalledWith("/room/CVE-2021-41773/", true));
  });

  it("text that only looks like an ID is a keyword search, not a jump", async () => {
    const { navigate, user } = setup();
    await user.type(searchBox(), "CVE-2024{Enter}");
    expect(navigate).not.toHaveBeenCalled();
    expect(query()).toBe("?q=CVE-2024");
  });
});

describe("loading: newest years first, more on demand", () => {
  it("shows the two newest years, newest first, then more on request", async () => {
    const { user, requested } = setup();
    expect(await shown()).toEqual(["CVE-2025-4123", "CVE-2024-38292", "CVE-2024-38204", "CVE-2024-6670"]);
    expect(requested.filter((r) => r.startsWith("index/"))).toEqual(["index/2025.json.gz", "index/2024.json.gz"]);
    expect(within(results()).getByText(t("explore.results.years", { years: "2025, 2024" }))).toBeTruthy();
    expect(within(results()).getByText(t("explore.results.count", { count: 4 }))).toBeTruthy();

    await user.click(screen.getByRole("button", { name: t("explore.results.loadOlder") }));
    expect(await shown()).toEqual([
      "CVE-2025-4123", "CVE-2024-38292", "CVE-2024-38204", "CVE-2024-6670",
      "CVE-2023-34362", "CVE-2022-39044", "CVE-2022-38476", "CVE-2022-38334",
    ]);
    expect(within(results()).getByText(t("explore.results.years", { years: "2025, 2024, 2023, 2022" }))).toBeTruthy();
  });

  it("no 'older years' button when everything is loaded", async () => {
    const { user } = setup();
    await shown();
    for (let i = 0; i < 2; i++) {
      await user.click(screen.getByRole("button", { name: t("explore.results.loadOlder") }));
      await shown();
    }
    expect(screen.getByRole("button", { name: t("explore.results.loadOlder") })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: t("explore.results.loadOlder") }));
    expect(await shown()).toHaveLength(14);
    expect(screen.queryByRole("button", { name: t("explore.results.loadOlder") })).toBeNull();
  });
});

describe("Home's links", () => {
  it("?kev=1 shows exploited CVEs only, with the KEV box ticked", async () => {
    setup("?kev=1");
    expect(await shown()).toEqual(["CVE-2025-4123", "CVE-2024-6670"]);
    expect((checkbox("explore.filters.kev") as HTMLInputElement).checked).toBe(true);
  });

  it("?q=<text> runs that search, with the text in the box", async () => {
    setup("?q=sql+injection");
    expect(await shown()).toEqual(["CVE-2024-6670"]);
    expect((searchBox() as HTMLInputElement).value).toBe("sql injection");
  });
});

describe("filter combinations, reflected in the URL", () => {
  it("severity + has simulation, then + KEV", async () => {
    const { user } = setup();
    await shown();
    await user.selectOptions(select("explore.filters.severity"), t("severity.CRITICAL"));
    expect(query()).toBe("?severity=critical");
    expect(await shown()).toEqual(["CVE-2024-38292", "CVE-2024-6670"]);
    await user.click(checkbox("explore.filters.sim"));
    expect(query()).toBe("?severity=critical&sim=1");
    expect(await shown()).toEqual(["CVE-2024-38292", "CVE-2024-6670"]);
    await user.click(checkbox("explore.filters.kev"));
    expect(query()).toBe("?severity=critical&kev=1&sim=1");
    expect(await shown()).toEqual(["CVE-2024-6670"]);
  });

  it("a year loads only that year's index; + weakness type", async () => {
    const { user, requested } = setup();
    await shown();
    await user.selectOptions(select("explore.filters.year"), "2021");
    expect(query()).toBe("?year=2021");
    expect(await shown()).toEqual(["CVE-2021-41773", "CVE-2021-24869", "CVE-2021-22674"]);
    expect(requested).toContain("index/2021.json.gz");
    expect(requested).not.toContain("index/2023.json.gz");
    expect(screen.queryByRole("button", { name: t("explore.results.loadOlder") })).toBeNull();
    await user.selectOptions(select("explore.filters.engine"), t("engines.traversal"));
    expect(query()).toBe("?year=2021&engine=traversal");
    expect(await shown()).toEqual(["CVE-2021-41773", "CVE-2021-22674"]);
  });

  it("weakness type options come from meta.json, with readable names", async () => {
    setup();
    await shown();
    const options = within(select("explore.filters.engine")).getAllByRole("option").map((o) => o.textContent);
    expect(options).toEqual([t("explore.filters.any"), ...["sqli", "traversal", "uaf", "xss"].map((e) => t(`engines.${e}`)).sort()]);
  });

  it("vendor name + keyword, sent with the Search button", async () => {
    const { user } = setup();
    await shown();
    await user.type(screen.getByRole("textbox", { name: t("explore.filters.vendor") }), "MICRO");
    await user.type(searchBox(), "disclosure{Enter}");
    expect(query()).toBe("?q=disclosure&vendor=MICRO");
    expect(await shown()).toEqual(["CVE-2024-38204"]);
  });

  it("keyword + year + KEV", async () => {
    setup("?q=traversal&year=2021&kev=1");
    expect(await shown()).toEqual(["CVE-2021-41773"]);
  });

  it("Not scored", async () => {
    setup("?severity=unscored&year=2022");
    expect(await shown()).toEqual(["CVE-2022-38334"]);
  });

  it("nothing matches: a friendly message", async () => {
    setup("?q=zzzqqq");
    expect(await shown()).toEqual([]);
    expect(within(results()).getByText(t("explore.results.empty"))).toBeTruthy();
  });

  it("a year with no index file", async () => {
    setup("?year=2001");
    expect(await shown()).toEqual([]);
    expect(within(results()).getByText(t("explore.results.noYears"))).toBeTruthy();
  });

  it("invalid URL values are ignored", async () => {
    setup("?engine=%3Cscript%3E&severity=evil&year=abcd&page=x");
    expect(await shown()).toHaveLength(4);
    expect((select("explore.filters.engine") as HTMLSelectElement).value).toBe("");
  });

  it("Clear resets everything", async () => {
    const { user } = setup("?q=sql&kev=1&severity=critical");
    await shown();
    await user.click(screen.getByRole("button", { name: t("explore.filters.clear") }));
    expect(query()).toBe("");
    expect((searchBox() as HTMLInputElement).value).toBe("");
    expect(await shown()).toHaveLength(4);
  });
});

describe("back button", () => {
  it("restores the earlier search and filters", async () => {
    const { user } = setup();
    await shown();
    await user.type(searchBox(), "sql{Enter}");
    expect(await shown()).toEqual(["CVE-2024-6670"]);
    await user.click(checkbox("explore.filters.kev"));
    await user.selectOptions(select("explore.filters.year"), "2021");
    expect(query()).toBe("?q=sql&year=2021&kev=1");
    expect(await shown()).toEqual([]);

    window.history.back();
    await waitFor(() => expect(query()).toBe("?q=sql&kev=1"));
    await waitFor(() => expect((select("explore.filters.year") as HTMLSelectElement).value).toBe(""));
    expect(await shown()).toEqual(["CVE-2024-6670"]);
    expect((checkbox("explore.filters.kev") as HTMLInputElement).checked).toBe(true);

    window.history.back();
    await waitFor(() => expect(query()).toBe("?q=sql"));
    await waitFor(() => expect((checkbox("explore.filters.kev") as HTMLInputElement).checked).toBe(false));
    expect((searchBox() as HTMLInputElement).value).toBe("sql");

    window.history.back();
    await waitFor(() => expect(query()).toBe(""));
    await waitFor(() => expect((searchBox() as HTMLInputElement).value).toBe(""));
    expect(await shown()).toHaveLength(4);

    window.history.forward();
    await waitFor(() => expect((searchBox() as HTMLInputElement).value).toBe("sql"));
    expect(await shown()).toEqual(["CVE-2024-6670"]);
  });
});

describe("pagination", () => {
  const many = Array.from({ length: PAGE_SIZE * 2 + 5 }, (_, i) => [`CVE-2025-${10000 + i}`, `Bug ${i}`, "Acme", "LOW", 0, null]);
  const overrides = {
    "meta.json.gz": json({ ...golden("meta.json.gz"), index: { "2025": ["index/2025.json.gz"] } }),
    "index/2025.json.gz": json({ year: 2025, fields: FIELDS, rows: many }),
  };

  it("pages of PAGE_SIZE, page number in the URL, back restores the page", async () => {
    const { user } = setup("", overrides);
    let ids = await shown();
    expect(ids).toHaveLength(PAGE_SIZE);
    expect(ids[0]).toBe("CVE-2025-10044");
    const nav = screen.getByRole("navigation", { name: t("explore.pagination.label") });
    expect(within(nav).getByText(t("explore.pagination.page", { page: 1, pages: 3 }))).toBeTruthy();
    expect((within(nav).getByRole("button", { name: t("explore.pagination.previous") }) as HTMLButtonElement).disabled).toBe(true);

    await user.click(within(nav).getByRole("button", { name: t("explore.pagination.next") }));
    expect(query()).toBe("?page=2");
    ids = await shown();
    expect(ids[0]).toBe("CVE-2025-10024");
    expect(document.activeElement?.textContent).toBe(t("explore.results.heading"));

    await user.click(within(nav).getByRole("button", { name: t("explore.pagination.next") }));
    expect(await shown()).toHaveLength(5);
    expect((within(nav).getByRole("button", { name: t("explore.pagination.next") }) as HTMLButtonElement).disabled).toBe(true);

    window.history.back();
    await waitFor(() => expect(query()).toBe("?page=2"));
    await waitFor(async () => expect((await shown())[0]).toBe("CVE-2025-10024"));
  });

  it("a filter change goes back to page 1", async () => {
    const { user } = setup("?page=3", overrides);
    expect(await shown()).toHaveLength(5);
    await user.click(checkbox("explore.filters.sim"));
    expect(query()).toBe("?sim=1");
  });

  it("a page past the end shows the last page", async () => {
    setup("?page=99", overrides);
    expect(await shown()).toHaveLength(5);
  });
});

describe("failures and untrusted data", () => {
  it("meta.json fails: an error message", async () => {
    setup("", { "meta.json.gz": 500 });
    await waitFor(() => expect(within(results()).getByRole("status").textContent).toBe(t("explore.results.error")));
  });

  it("an index file fails: an error message", async () => {
    setup("", { "index/2024.json.gz": "network-error" });
    await waitFor(() => expect(within(results()).getByRole("status").textContent).toBe(t("explore.results.error")));
  });

  it("titles are text, rows with an invalid ID are left out, engine names shown as text", async () => {
    const rows = [
      ["CVE-2025-1111", "<img src=x onerror=alert(1)><script>alert(2)</script>", "<b>Evil</b>", "HIGH", 1, "xss"],
      ["javascript:alert(1)", "bad", null, null, 0, null],
      ["CVE-2025-2222", "unknown engine", null, null, 0, "not-in-en-json"],
    ];
    setup("", {
      "meta.json.gz": json({ ...golden("meta.json.gz"), index: { "2025": ["index/2025.json.gz"] } }),
      "index/2025.json.gz": json({ year: 2025, fields: FIELDS, rows }),
    });
    expect(await shown()).toEqual(["CVE-2025-2222", "CVE-2025-1111"]);
    const region = results();
    expect(region.querySelector("script, img, b")).toBeNull();
    expect(within(region).getByText("<img src=x onerror=alert(1)><script>alert(2)</script>")).toBeTruthy();
    expect(within(region).getByText("<b>Evil</b>")).toBeTruthy();
    expect(within(region).getByText(t("explore.results.engine", { name: t("engines.xss") }))).toBeTruthy();
    expect(within(region).getByText(t("explore.results.engine", { name: "not-in-en-json" }))).toBeTruthy();
    for (const a of within(region).getAllByRole("link")) expect(a.getAttribute("href")).toMatch(/^\/room\/CVE-\d{4}-\d+\/$/);
  });
});
