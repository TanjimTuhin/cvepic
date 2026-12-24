// T12: Explore page logic (src/lib/explore.ts): URL state, exact CVE ID jump, filters,
// keyword search (MiniSearch), pagination and the order years are loaded in.
import { describe, expect, it } from "vitest";
import {
  EMPTY_STATE,
  PAGE_SIZE,
  YEARS_PER_LOAD,
  cveIdFromQuery,
  createSearch,
  filterRows,
  newestFirst,
  paginate,
  parseState,
  roomHref,
  toQuery,
  yearsToLoad,
  type ExploreState,
  type IndexRow,
} from "../src/lib/explore";

const row = (
  id: string,
  title: string,
  vendor: string | null,
  severity: IndexRow[3],
  kev: 0 | 1,
  engine: string | null,
): IndexRow => [id, title, vendor, severity, kev, engine];

const ROWS: IndexRow[] = [
  row("CVE-2024-1001", "SQL injection in Acme Shop login", "Acme", "CRITICAL", 1, "sqli"),
  row("CVE-2024-1002", "Stored cross-site scripting in Acme Blog", "Acme", "MEDIUM", 0, "xss"),
  row("CVE-2024-1003", "Path traversal in Globex Files", "Globex", "HIGH", 1, "traversal"),
  row("CVE-2023-2001", "Memory bug in Initech parser", "Initech", null, 0, null),
  row("CVE-2023-2002", "SQL injection in Globex Reports", "Globex", "HIGH", 0, "sqli"),
  row("CVE-2023-2003", "Login bypass in an unnamed product", null, "LOW", 1, null),
];
const ids = (rows: IndexRow[]) => rows.map((r) => r[0]);
const state = (s: Partial<ExploreState>): ExploreState => ({ ...EMPTY_STATE, ...s });

describe("cveIdFromQuery: a full CVE ID goes straight to its room", () => {
  it.each([
    ["CVE-2021-44228", "CVE-2021-44228"],
    ["  cve-2021-44228 ", "CVE-2021-44228"],
    ["Cve-2024-123456", "CVE-2024-123456"],
  ])("%j -> %s", (q, id) => {
    expect(cveIdFromQuery(q)).toBe(id);
  });

  it.each(["CVE-2021", "CVE-2021-442", "CVE-1998-0001", "CVE-2021-0000", "log4j", "CVE-2021-44228 log4j", "", "CVE-2021-44228/../x"])(
    "%j is not a CVE ID",
    (q) => {
      expect(cveIdFromQuery(q)).toBeNull();
    },
  );
});

describe("roomHref", () => {
  it("builds /room/<id>/ under the site base", () => {
    expect(roomHref("CVE-2021-44228", "/")).toBe("/room/CVE-2021-44228/");
    expect(roomHref("CVE-2021-44228", "/cvepic")).toBe("/cvepic/room/CVE-2021-44228/");
  });

  it("refuses anything that is not a valid CVE ID (untrusted index data)", () => {
    expect(roomHref("javascript:alert(1)", "/")).toBeNull();
    expect(roomHref("CVE-2021-1/../../x", "/")).toBeNull();
  });
});

describe("parseState / toQuery: the URL query reflects the state", () => {
  it("reads every filter", () => {
    expect(parseState("?q=sql+injection&year=2024&severity=high&engine=sqli&vendor=Acme&kev=1&sim=1&page=3")).toEqual({
      q: "sql injection",
      year: 2024,
      severity: "HIGH",
      engine: "sqli",
      vendor: "Acme",
      kev: true,
      sim: true,
      page: 3,
    });
  });

  it("accepts Home's links: ?q=<text> and ?kev=1", () => {
    expect(parseState("?q=apache")).toEqual(state({ q: "apache" }));
    expect(parseState("?kev=1")).toEqual(state({ kev: true }));
  });

  it("an empty query is the empty state", () => {
    expect(parseState("")).toEqual(EMPTY_STATE);
    expect(toQuery(EMPTY_STATE)).toBe("");
  });

  it("drops invalid values instead of using them", () => {
    expect(
      parseState("?year=20x4&severity=extreme&engine=%3Cscript%3E&kev=yes&sim=2&page=-1&vendor=" + "a".repeat(101)),
    ).toEqual(EMPTY_STATE);
    expect(parseState("?year=1998")).toEqual(EMPTY_STATE);
    expect(parseState("?page=0")).toEqual(EMPTY_STATE);
    expect(parseState("?page=1e3")).toEqual(EMPTY_STATE);
    expect(parseState("?engine=SQLI")).toEqual(EMPTY_STATE);
  });

  it("caps and trims the text fields", () => {
    expect(parseState(`?q=${"x".repeat(250)}`).q).toHaveLength(200);
    expect(parseState("?q=%20%20sql%20%20").q).toBe("sql");
    expect(parseState("?vendor=%20Acme%20").vendor).toBe("Acme");
  });

  it("accepts 'Not scored' as a severity filter", () => {
    expect(parseState("?severity=unscored").severity).toBe("unscored");
  });

  it("round-trips, in a stable order, leaving out defaults", () => {
    const s = state({ q: "a&b=c", year: 2023, severity: "unscored", engine: "auth-idor", vendor: "Ac me", kev: true, sim: true, page: 2 });
    const query = toQuery(s);
    expect(query).toBe("?q=a%26b%3Dc&year=2023&severity=unscored&engine=auth-idor&vendor=Ac+me&kev=1&sim=1&page=2");
    expect(parseState(query)).toEqual(s);
    expect(toQuery(state({ kev: true }))).toBe("?kev=1");
    expect(toQuery(state({ page: 1, q: "x" }))).toBe("?q=x");
  });
});

describe("filterRows: filter combinations", () => {
  it("no filters keeps every row", () => {
    expect(ids(filterRows(ROWS, EMPTY_STATE))).toEqual(ids(ROWS));
  });

  it.each<[string, Partial<ExploreState>, string[]]>([
    ["year", { year: 2023 }, ["CVE-2023-2001", "CVE-2023-2002", "CVE-2023-2003"]],
    ["severity", { severity: "HIGH" }, ["CVE-2024-1003", "CVE-2023-2002"]],
    ["not scored", { severity: "unscored" }, ["CVE-2023-2001"]],
    ["engine", { engine: "sqli" }, ["CVE-2024-1001", "CVE-2023-2002"]],
    ["vendor (any case, part of the name)", { vendor: "glob" }, ["CVE-2024-1003", "CVE-2023-2002"]],
    ["KEV", { kev: true }, ["CVE-2024-1001", "CVE-2024-1003", "CVE-2023-2003"]],
    ["has simulation", { sim: true }, ["CVE-2024-1001", "CVE-2024-1002", "CVE-2024-1003", "CVE-2023-2002"]],
    ["year + severity", { year: 2024, severity: "HIGH" }, ["CVE-2024-1003"]],
    ["engine + vendor", { engine: "sqli", vendor: "globex" }, ["CVE-2023-2002"]],
    ["KEV + has simulation", { kev: true, sim: true }, ["CVE-2024-1001", "CVE-2024-1003"]],
    ["KEV + year + vendor", { kev: true, year: 2024, vendor: "acme" }, ["CVE-2024-1001"]],
    ["severity + engine + KEV (none match)", { severity: "HIGH", engine: "sqli", kev: true }, []],
    ["all at once", { year: 2024, severity: "CRITICAL", engine: "sqli", vendor: "Acme", kev: true, sim: true }, ["CVE-2024-1001"]],
  ])("%s", (_name, s, expected) => {
    expect(ids(filterRows(ROWS, state(s)))).toEqual(expected);
  });

  it("a vendor filter never matches a row with no vendor", () => {
    expect(ids(filterRows(ROWS, state({ vendor: "unnamed" })))).toEqual([]);
  });

  it("the year comes from the CVE ID", () => {
    expect(ids(filterRows([row("CVE-2022-9", "x", null, null, 0, null), row("CVE-2022-10000", "y", null, null, 0, null)], state({ year: 2022 })))).toEqual(["CVE-2022-9", "CVE-2022-10000"]);
  });
});

describe("createSearch: keyword search over the loaded index rows", () => {
  const search = createSearch(ROWS);

  it("finds words in titles", () => {
    expect(ids(search("traversal"))).toEqual(["CVE-2024-1003"]);
  });

  it("needs every word (AND), with prefixes", () => {
    expect(ids(search("sql glob"))).toEqual(["CVE-2023-2002"]);
    expect(new Set(ids(search("injec")))).toEqual(new Set(["CVE-2024-1001", "CVE-2023-2002"]));
  });

  it("searches vendor names and ID parts", () => {
    expect(new Set(ids(search("initech")))).toEqual(new Set(["CVE-2023-2001"]));
    expect(ids(search("1003"))).toEqual(["CVE-2024-1003"]);
  });

  it("forgives a small typo", () => {
    expect(ids(search("traversel"))).toEqual(["CVE-2024-1003"]);
  });

  it("nothing found is an empty list; markup in a query is just text", () => {
    expect(search("zzzqqq")).toEqual([]);
    expect(search("<script>alert(1)</script>")).toEqual([]);
  });

  it("a blank query returns nothing", () => {
    expect(search("   ")).toEqual([]);
  });

  it("rows with the same ID (should not happen) do not break the index", () => {
    const s = createSearch([...ROWS, ROWS[0]]);
    expect(ids(s("traversal"))).toEqual(["CVE-2024-1003"]);
  });
});

describe("newestFirst", () => {
  it("orders by year, then number, newest first", () => {
    const rows = [row("CVE-2023-9", "", null, null, 0, null), row("CVE-2024-100", "", null, null, 0, null), row("CVE-2024-99", "", null, null, 0, null), row("CVE-2024-10000", "", null, null, 0, null)];
    expect(ids(newestFirst(rows))).toEqual(["CVE-2024-10000", "CVE-2024-100", "CVE-2024-99", "CVE-2023-9"]);
  });
});

describe("paginate", () => {
  const items = Array.from({ length: PAGE_SIZE * 2 + 5 }, (_, i) => i);

  it("cuts pages of PAGE_SIZE", () => {
    expect(paginate(items, 1)).toEqual({ items: items.slice(0, PAGE_SIZE), page: 1, pages: 3 });
    expect(paginate(items, 3)).toEqual({ items: items.slice(PAGE_SIZE * 2), page: 3, pages: 3 });
  });

  it("a page past the end shows the last page", () => {
    expect(paginate(items, 9).page).toBe(3);
  });

  it("no items is one empty page", () => {
    expect(paginate([], 1)).toEqual({ items: [], page: 1, pages: 1 });
  });
});

describe("yearsToLoad: newest years first, more on demand", () => {
  const years = ["2019", "2025", "2024", "2023", "2021", "2022"];

  it(`loads the newest ${YEARS_PER_LOAD} years first`, () => {
    expect(yearsToLoad(years, EMPTY_STATE, 1)).toEqual([2025, 2024].slice(0, YEARS_PER_LOAD));
  });

  it("each 'load older years' step adds more", () => {
    expect(yearsToLoad(years, EMPTY_STATE, 2)).toEqual([2025, 2024, 2023, 2022].slice(0, YEARS_PER_LOAD * 2));
    expect(yearsToLoad(years, EMPTY_STATE, 99)).toEqual([2025, 2024, 2023, 2022, 2021, 2019]);
  });

  it("a year filter loads that year only", () => {
    expect(yearsToLoad(years, state({ year: 2021 }), 1)).toEqual([2021]);
  });

  it("a year with no index loads nothing", () => {
    expect(yearsToLoad(years, state({ year: 2020 }), 1)).toEqual([]);
  });

  it("ignores keys that are not years", () => {
    expect(yearsToLoad(["2024", "../x", "abcd"], EMPTY_STATE, 1)).toEqual([2024]);
  });
});
