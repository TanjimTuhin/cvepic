// Build-time data for the static rooms (T13, DESIGN §7.4). Node only: used by getStaticPaths.
//
// CVEPIC_DATA_DIR names a pipeline output folder (e.g. ../build/data). Every CVE in its KEV
// and Featured lists gets a static room. Not set: no static rooms (every room is then
// rendered in the browser by the 404 page). Set but unreadable or out of step: the build fails,
// so a deploy never loses its static rooms silently. The files are read with the T09 data
// client, so the same checks apply as in the browser.
import { existsSync, readFileSync, statSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { createDataClient, shardPath, type FetchLike } from "./data";
import type { CveRecord } from "./data-types";

const BASE = "file:///data/";
const SAFE_PATH = /^[a-z0-9]+(?:[a-z0-9._-]*[a-z0-9])?(?:\/[a-z0-9]+(?:[a-z0-9._-]*[a-z0-9])?)*$/i;

/** A fetch over files under `dir` (URLs below file:///data/); anything else is a 404. */
export function fileFetch(dir: string): FetchLike {
  const root = resolve(dir);
  return async (url) => {
    const rel = url.startsWith(BASE) ? url.slice(BASE.length) : "";
    const file = join(root, rel);
    if (!SAFE_PATH.test(rel) || rel.split("/").includes("..") || !file.startsWith(root + sep) || !existsSync(file)) {
      return new Response("not found", { status: 404 });
    }
    return new Response(new Uint8Array(readFileSync(file)) as BodyInit, { status: 200 });
  };
}

function fail(message: string): never {
  throw new Error(`CVEPIC_DATA_DIR: ${message}`);
}

/** The published records of every KEV and Featured CVE in the data folder, sorted by ID. */
export async function loadRoomRecords(dir: string | undefined): Promise<CveRecord[]> {
  if (!dir) return [];
  const root = resolve(dir);
  if (!existsSync(root) || !statSync(root).isDirectory()) fail(`${root} is not a folder`);
  const fetch = fileFetch(root);
  const lists = createDataClient({ baseUrl: BASE, fetch });
  const ids = new Set<string>();
  for (const name of ["kev", "featured"] as const) {
    const list = await lists.getList(name);
    if (!list.ok) fail(`lists/${name}.json.gz could not be read (${list.error.kind})`);
    for (const entry of list.value.cves) ids.add(entry.id);
  }
  // One client per shard: its cache is dropped after the shard's records are read, so the
  // build never holds more than one shard in memory.
  const byShard = new Map<string, string[]>();
  for (const id of ids) {
    const path = shardPath(id);
    if (!path.ok) fail(`listed ID ${id} is not a valid CVE ID`);
    byShard.set(path.value, [...(byShard.get(path.value) ?? []), id]);
  }
  const records: CveRecord[] = [];
  for (const group of byShard.values()) {
    const client = createDataClient({ baseUrl: BASE, fetch });
    for (const id of group) {
      const r = await client.getCve(id);
      if (!r.ok) fail(`listed ID ${id} has no readable record (${r.error.kind})`);
      if (r.value.state === "PUBLISHED") records.push(r.value);
    }
  }
  return records.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const updatedCache = new Map<string, Promise<string | null>>();

/**
 * The build date of the data folder (meta.json.gz `updated`, YYYY-MM-DD), for the footer's
 * "last updated" (T25). Not set: null. Set but unreadable: the build fails. Read once per folder.
 */
export function loadDataUpdated(dir: string | undefined): Promise<string | null> {
  if (!dir) return Promise.resolve(null);
  const root = resolve(dir);
  let result = updatedCache.get(root);
  if (!result) {
    result = readUpdated(root);
    updatedCache.set(root, result);
    result.catch(() => updatedCache.delete(root));
  }
  return result;
}

async function readUpdated(root: string): Promise<string | null> {
  if (!existsSync(root) || !statSync(root).isDirectory()) fail(`${root} is not a folder`);
  const meta = await createDataClient({ baseUrl: BASE, fetch: fileFetch(root) }).getMeta();
  if (!meta.ok) fail(`meta.json.gz could not be read (${meta.error.kind})`);
  const updated: unknown = meta.value.updated;
  if (typeof updated !== "string" || !DATE_RE.test(updated)) fail("meta.json.gz has no YYYY-MM-DD build date");
  return updated;
}
