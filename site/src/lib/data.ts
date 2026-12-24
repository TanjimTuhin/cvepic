// Data client for the static data files the pipeline builds (DESIGN §6, T09).
//
// Every function returns a DataResult and never throws: a malformed or unknown ID is a typed
// "not-found", a failed request is "network", and bytes that are not valid (gzip) JSON of the
// expected shape are "corrupt". Files are stored as .json.gz; when a server has already
// decompressed them (no gzip magic 1f 8b), they are parsed as plain JSON.
//
// The data are validated against the JSON Schemas in the pipeline before deploy; here only the
// outer shape is checked (a full validator such as Ajv compiles with `new Function`, which the
// CSP and CLAUDE.md forbid). Record text is untrusted: render it as text, never as HTML.
import { t } from "./i18n";
import type {
  CweCatalog,
  CveRecord,
  FeaturedList,
  IndexFile,
  KevList,
  Meta,
  RecentList,
  VendorFile,
} from "./data-types";

export type * from "./data-types";

export type NotFoundReason =
  | "invalid-id"
  | "invalid-slug"
  | "invalid-year"
  | "invalid-name"
  | "no-file"
  | "no-record";

export type DataError =
  | { kind: "not-found"; reason: NotFoundReason }
  | { kind: "network"; path: string; status?: number }
  | { kind: "corrupt"; path: string };

export type DataResult<T> = { ok: true; value: T } | { ok: false; error: DataError };

/** A shard file: full records keyed by CVE ID (rejected records included). */
export type Shard = Record<string, CveRecord>;
/** A vendor's CVE IDs, with the year files of a split vendor already joined. */
export type Vendor = { slug: string; name: string; cves: string[] };
export type ListName = "kev" | "recent" | "featured";
export type Lists = { kev: KevList; recent: RecentList; featured: FeaturedList };
export type FetchLike = (url: string) => Promise<Response>;

/** Largest decompressed file accepted (the pipeline's raw budget is 2.5 MB per file). */
export const MAX_FILE_BYTES = 10_000_000;

const ID_RE = /^CVE-(\d{4})-(\d{4}|[1-9]\d{4,18})$/;
const SLUG_RE = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const LIST_NAMES: readonly string[] = ["kev", "recent", "featured"];
const SHARD_SIZE = 500n;

function withSlash(base: string): string {
  return `${base.replace(/\/+$/, "")}/`;
}

function defaultBaseUrl(): string {
  const configured: unknown = import.meta.env.PUBLIC_DATA_BASE_URL;
  if (typeof configured === "string" && configured.trim() !== "") return withSlash(configured.trim());
  const siteBase = typeof import.meta.env.BASE_URL === "string" ? import.meta.env.BASE_URL : "/";
  return `${withSlash(siteBase)}data/`;
}

/**
 * Where the data files live. Set PUBLIC_DATA_BASE_URL at build time to serve them from
 * elsewhere (e.g. Cloudflare R2, DESIGN §16.2); the default is the site's own /data/ folder.
 */
export const DEFAULT_DATA_BASE_URL = defaultBaseUrl();

const notFound = (reason: NotFoundReason): DataResult<never> => ({ ok: false, error: { kind: "not-found", reason } });
const corrupt = (path: string): DataResult<never> => ({ ok: false, error: { kind: "corrupt", path } });

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** The shard file of a CVE, relative to the data root: cve/{year}/{number // 500}.json.gz. */
export function shardPath(cveId: string): DataResult<string> {
  const m = typeof cveId === "string" ? ID_RE.exec(cveId) : null;
  if (!m || Number(m[1]) < 1999 || BigInt(m[2]) === 0n) return notFound("invalid-id");
  return { ok: true, value: `cve/${m[1]}/${BigInt(m[2]) / SHARD_SIZE}.json.gz` };
}

/** Display text for a vendor that may be null (no vendor named in the record). */
export function vendorLabel(vendor: string | null): string {
  return vendor ?? t("data.vendorNotSpecified");
}

/** Display text for a product that may be null (no product named in the record). */
export function productLabel(product: string | null): string {
  return product ?? t("data.productNotSpecified");
}

async function readCapped(stream: ReadableStream<Uint8Array>): Promise<Uint8Array | null> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_FILE_BYTES) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

/** Decode file bytes (gzip or plain) into a JSON value; undefined when they are not valid. */
async function decode(bytes: Uint8Array): Promise<unknown> {
  try {
    let raw: Uint8Array | null = bytes;
    if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
      const stream = new Blob([bytes as BlobPart]).stream().pipeThrough(new DecompressionStream("gzip"));
      raw = await readCapped(stream);
    } else if (bytes.length > MAX_FILE_BYTES) {
      raw = null;
    }
    if (raw === null) return undefined;
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw)) as unknown;
  } catch {
    return undefined;
  }
}

export type DataClient = ReturnType<typeof createDataClient>;

/** A data client with its own in-memory cache. Use the default exports in the site. */
export function createDataClient(options: { baseUrl?: string; fetch?: FetchLike } = {}) {
  const baseUrl = withSlash(options.baseUrl ?? DEFAULT_DATA_BASE_URL);
  const doFetch: FetchLike = options.fetch ?? ((url) => globalThis.fetch(url));
  const cache = new Map<string, Promise<DataResult<unknown>>>();

  async function load(path: string): Promise<DataResult<unknown>> {
    let response: Response;
    try {
      response = await doFetch(baseUrl + path);
    } catch {
      return { ok: false, error: { kind: "network", path } };
    }
    if (response.status === 404) return notFound("no-file");
    if (!response.ok) return { ok: false, error: { kind: "network", path, status: response.status } };
    let bytes: Uint8Array;
    try {
      bytes = new Uint8Array(await response.arrayBuffer());
    } catch {
      return { ok: false, error: { kind: "network", path } };
    }
    const value = await decode(bytes);
    return value === undefined ? corrupt(path) : { ok: true, value };
  }

  /** Fetch + decode a file once; parallel callers share the request; failures are not kept. */
  async function file<T>(path: string, check: (v: unknown) => v is T): Promise<DataResult<T>> {
    let pending = cache.get(path);
    if (!pending) {
      pending = load(path).then((r) => (r.ok && !check(r.value) ? corrupt(path) : r));
      cache.set(path, pending);
    }
    const result = await pending;
    if (!result.ok && cache.get(path) === pending) cache.delete(path);
    return result as DataResult<T>;
  }

  const isShard = (v: unknown): v is Shard => isObject(v);
  const isMeta = (v: unknown): v is Meta => isObject(v) && v.schemaVersion === 1 && isObject(v.index);
  const isList = (v: unknown): v is Lists[ListName] => isObject(v) && Array.isArray(v.cves);
  const isIndex = (v: unknown): v is IndexFile =>
    isObject(v) && Array.isArray(v.rows) && Array.isArray(v.fields);
  const isVendorFile = (v: unknown): v is VendorFile =>
    isObject(v) &&
    typeof v.slug === "string" &&
    typeof v.name === "string" &&
    (Object.hasOwn(v, "cves") ? Array.isArray(v.cves) : isObject(v.years));

  async function getCve(id: string): Promise<DataResult<CveRecord>> {
    const path = shardPath(id);
    if (!path.ok) return path;
    const shard = await file(path.value, isShard);
    if (!shard.ok) return shard;
    if (!Object.hasOwn(shard.value, id)) return notFound("no-record");
    const record: unknown = shard.value[id];
    if (!isObject(record) || record.id !== id || record.schemaVersion !== 1) return corrupt(path.value);
    return { ok: true, value: record as CveRecord };
  }

  function getMeta(): Promise<DataResult<Meta>> {
    return file("meta.json.gz", isMeta);
  }

  function getList<N extends ListName>(name: N): Promise<DataResult<Lists[N]>> {
    if (typeof name !== "string" || !LIST_NAMES.includes(name)) return Promise.resolve(notFound("invalid-name"));
    return file(`lists/${name}.json.gz`, isList) as Promise<DataResult<Lists[N]>>;
  }

  /** All search rows of a year (the parts listed in meta joined in order). */
  async function getIndex(year: number): Promise<DataResult<IndexFile>> {
    if (!Number.isInteger(year) || year < 1999 || year > 9999) return notFound("invalid-year");
    const meta = await getMeta();
    if (!meta.ok) return meta;
    const key = String(year);
    if (!Object.hasOwn(meta.value.index, key)) return notFound("no-file");
    const parts: unknown = meta.value.index[key];
    const partRe = new RegExp(`^index/${key}(-[0-9]+)?\\.json\\.gz$`);
    if (!Array.isArray(parts) || parts.length === 0 || !parts.every((p) => typeof p === "string" && partRe.test(p))) {
      return corrupt("meta.json.gz");
    }
    const loaded = await Promise.all((parts as string[]).map((p) => file(p, isIndex)));
    const rows: IndexFile["rows"] = [];
    for (const part of loaded) {
      if (!part.ok) return part.error.kind === "not-found" ? corrupt("meta.json.gz") : part;
      rows.push(...part.value.rows);
    }
    const first = loaded[0] as { ok: true; value: IndexFile };
    return { ok: true, value: { year, fields: first.value.fields, rows } };
  }

  /** A vendor's CVE IDs: one file, or the year files of a split vendor joined (oldest first). */
  async function getVendor(slug: string): Promise<DataResult<Vendor>> {
    if (typeof slug !== "string" || !SLUG_RE.test(slug)) return notFound("invalid-slug");
    const path = `vendor/${slug}.json.gz`;
    const head = await file(path, isVendorFile);
    if (!head.ok) return head;
    const v = head.value;
    if (v.slug !== slug) return corrupt(path);
    if ("cves" in v) return { ok: true, value: { slug: v.slug, name: v.name, cves: v.cves } };
    const years = Object.keys(v.years).sort();
    const files: string[] = [];
    for (const year of years) {
      const entry: unknown = v.years[year];
      const expected = `vendor/${slug}/${year}.json.gz`;
      if (!/^\d{4}$/.test(year) || !isObject(entry) || entry.file !== expected) return corrupt(path);
      files.push(expected);
    }
    if (files.length === 0) return corrupt(path);
    const loaded = await Promise.all(files.map((f) => file(f, isVendorFile)));
    const cves: string[] = [];
    for (const [i, part] of loaded.entries()) {
      if (!part.ok) return part.error.kind === "not-found" ? corrupt(path) : part;
      if (!("cves" in part.value) || part.value.slug !== slug) return corrupt(files[i] as string);
      cves.push(...part.value.cves);
    }
    return { ok: true, value: { slug: v.slug, name: v.name, cves } };
  }

  const isCweCatalog = (v: unknown): v is CweCatalog => isObject(v) && isObject(v.cwes) && !Array.isArray(v.cwes);

  /** MITRE CWE names and parents (cwe.json.gz, T19). Entries are checked again where they are used. */
  function getCweCatalog(): Promise<DataResult<CweCatalog>> {
    return file("cwe.json.gz", isCweCatalog);
  }

  return { getCve, getCweCatalog, getIndex, getList, getMeta, getVendor };
}

const defaultClient = createDataClient();

/** The MITRE CWE catalog (names, parents), or a typed error. Never throws. */
export const getCweCatalog = defaultClient.getCweCatalog;
/** A full CVE record, or a typed error. Never throws. */
export const getCve = defaultClient.getCve;
/** The search index rows of one year, or a typed error. Never throws. */
export const getIndex = defaultClient.getIndex;
/** A prebuilt list (kev, recent, featured), or a typed error. Never throws. */
export const getList = defaultClient.getList;
/** Build date, totals, sources and index files, or a typed error. Never throws. */
export const getMeta = defaultClient.getMeta;
/** A vendor's CVE IDs, or a typed error. Never throws. */
export const getVendor = defaultClient.getVendor;
