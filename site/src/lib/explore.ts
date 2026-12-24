// Explore page logic (DESIGN §7.1, T12): the URL query <-> state, the exact CVE ID jump,
// filters over index rows, keyword search with MiniSearch, pagination and the order the
// year index files are loaded in (newest first, more on demand).
//
// Everything here is pure and works on the untrusted index rows as plain data: values from
// the URL are validated before use, and only valid CVE IDs ever become room links.
import MiniSearch from "minisearch";
import { shardPath } from "./data";
import type { Cvss, IndexFile } from "./data-types";

export type IndexRow = IndexFile["rows"][number];
export type SeverityFilter = Cvss["severity"] | "unscored";

export interface ExploreState {
  /** Keyword query (or a CVE ID, which jumps to its room instead). */
  q: string;
  year: number | null;
  severity: SeverityFilter | null;
  /** Simulation engine slug (the weakness class, from the CWE). */
  engine: string | null;
  /** Part of the vendor name, any case. */
  vendor: string;
  kev: boolean;
  /** Only CVEs whose weakness class has a simulation engine. */
  sim: boolean;
  page: number;
}

export const EMPTY_STATE: ExploreState = Object.freeze({
  q: "",
  year: null,
  severity: null,
  engine: null,
  vendor: "",
  kev: false,
  sim: false,
  page: 1,
}) as ExploreState;

export const PAGE_SIZE = 20;
/** How many year index files load at first, and with each "load older years". */
export const YEARS_PER_LOAD = 2;
export const QUERY_MAX = 200;
export const VENDOR_MAX = 100;
export const SEVERITIES: readonly SeverityFilter[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "unscored"];

const CVE_QUERY_RE = /^CVE-\d{4}-\d{4,19}$/;
const ENGINE_RE = /^[a-z][a-z0-9-]{0,39}$/;
const YEAR_RE = /^\d{4}$/;
const PAGE_RE = /^[1-9]\d{0,5}$/;

/** The CVE ID a query names exactly (any case, spaces around it allowed), else null. */
export function cveIdFromQuery(q: string): string | null {
  const id = q.trim().toUpperCase();
  return CVE_QUERY_RE.test(id) && shardPath(id).ok ? id : null;
}

/** The room URL of a CVE ID, or null when the ID is not valid (index data is untrusted). */
export function roomHref(id: string, base: string): string | null {
  if (!CVE_QUERY_RE.test(id) || !shardPath(id).ok) return null;
  return `${base.replace(/\/+$/, "")}/room/${encodeURIComponent(id)}/`;
}

const year = (v: string | null): number | null => {
  if (v === null || !YEAR_RE.test(v)) return null;
  const n = Number(v);
  return n >= 1999 ? n : null;
};

const text = (v: string | null, max: number): string => {
  const s = (v ?? "").replace(/\s+/g, " ").trim();
  return s.length > max ? "" : s;
};

/** The state a URL query (location.search) describes; invalid values fall back to defaults. */
export function parseState(search: string): ExploreState {
  const p = new URLSearchParams(search);
  const sev = (p.get("severity") ?? "").toUpperCase();
  const severity = sev === "UNSCORED" ? "unscored" : (SEVERITIES.find((s) => s === sev) ?? null);
  const engine = p.get("engine");
  const page = p.get("page");
  return {
    q: (p.get("q") ?? "").replace(/\s+/g, " ").trim().slice(0, QUERY_MAX).trim(),
    year: year(p.get("year")),
    severity,
    engine: engine !== null && ENGINE_RE.test(engine) ? engine : null,
    vendor: text(p.get("vendor"), VENDOR_MAX),
    kev: p.get("kev") === "1",
    sim: p.get("sim") === "1",
    page: page !== null && PAGE_RE.test(page) ? Number(page) : 1,
  };
}

/** The URL query for a state ("" for the empty state), keys in a fixed order, defaults left out. */
export function toQuery(s: ExploreState): string {
  const p = new URLSearchParams();
  if (s.q) p.set("q", s.q);
  if (s.year !== null) p.set("year", String(s.year));
  if (s.severity) p.set("severity", s.severity.toLowerCase());
  if (s.engine) p.set("engine", s.engine);
  if (s.vendor) p.set("vendor", s.vendor);
  if (s.kev) p.set("kev", "1");
  if (s.sim) p.set("sim", "1");
  if (s.page > 1) p.set("page", String(s.page));
  const q = p.toString();
  return q ? `?${q}` : "";
}

const idYear = (id: string) => Number(id.slice(4, 8));
const idNumber = (id: string) => BigInt(id.slice(9));

/** The rows that pass every filter in the state (the keyword query is not applied here). */
export function filterRows(rows: readonly IndexRow[], s: ExploreState): IndexRow[] {
  const vendor = s.vendor.toLowerCase();
  return rows.filter(([id, , rowVendor, severity, kev, engine]) => {
    if (s.year !== null && idYear(id) !== s.year) return false;
    if (s.severity !== null && (severity ?? "unscored") !== s.severity) return false;
    if (s.engine !== null && engine !== s.engine) return false;
    if (vendor && !(rowVendor ?? "").toLowerCase().includes(vendor)) return false;
    if (s.kev && kev !== 1) return false;
    if (s.sim && engine === null) return false;
    return true;
  });
}

/** Rows ordered newest first: by ID year, then ID number (both descending). */
export function newestFirst(rows: readonly IndexRow[]): IndexRow[] {
  return [...rows].sort((a, b) => {
    const y = idYear(b[0]) - idYear(a[0]);
    if (y !== 0) return y;
    const na = idNumber(a[0]);
    const nb = idNumber(b[0]);
    return na === nb ? 0 : nb > na ? 1 : -1;
  });
}

/**
 * A keyword search over index rows (ID, title, vendor): every word must match, word prefixes
 * and small typos are allowed. Returns rows, best match first.
 */
export function createSearch(rows: readonly IndexRow[]): (q: string) => IndexRow[] {
  const byId = new Map<string, IndexRow>();
  for (const r of rows) if (!byId.has(r[0])) byId.set(r[0], r);
  const index = new MiniSearch<{ id: string; title: string; vendor: string }>({
    fields: ["id", "title", "vendor"],
    searchOptions: {
      prefix: true,
      // typos only in words of 5+ letters; numbers (ID parts) must match exactly
      fuzzy: (term) => (term.length < 5 || /\d/.test(term) ? false : 0.2),
      combineWith: "AND",
      boost: { id: 2, title: 1.5 },
    },
  });
  index.addAll([...byId.values()].map(([id, title, vendor]) => ({ id, title, vendor: vendor ?? "" })));
  return (q: string) => {
    if (q.trim() === "") return [];
    return index.search(q.slice(0, QUERY_MAX)).flatMap((hit) => {
      const r = byId.get(String(hit.id));
      return r ? [r] : [];
    });
  };
}

/** One page of items (1-based); a page past the end is the last page. */
export function paginate<T>(items: readonly T[], page: number): { items: T[]; page: number; pages: number } {
  const pages = Math.max(1, Math.ceil(items.length / PAGE_SIZE));
  const p = Math.min(Math.max(1, Math.floor(page)), pages);
  return { items: items.slice((p - 1) * PAGE_SIZE, p * PAGE_SIZE), page: p, pages };
}

/**
 * The years whose index files to load: the filtered year only, or the newest
 * YEARS_PER_LOAD × steps years. `available` are the keys of meta.json's index.
 */
export function yearsToLoad(available: readonly string[], s: ExploreState, steps: number): number[] {
  const years = available.filter((y) => YEAR_RE.test(y)).map(Number).sort((a, b) => b - a);
  if (s.year !== null) return years.includes(s.year) ? [s.year] : [];
  return years.slice(0, YEARS_PER_LOAD * Math.max(1, steps));
}
