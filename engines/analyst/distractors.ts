// Weakness-type choices for the Analyst Lab (T19): the record's CWE plus up to three plausible
// wrong answers, all real CWEs from the MITRE CWE list (cwe.json.gz, built by the pipeline from
// MITRE's catalog and passed in by the site; engines never fetch).
//
// "Same family" uses the view-1000 parent links: siblings first (other children of the CWE's
// parents), then its children, its parents, its parents' siblings, then anything else by
// distance in the hierarchy. A CWE with no family (a lone top-level entry) falls back to other
// top-level weaknesses. Ties go by CWE number, so the choices are the same on every visit.

export interface CweEntry {
  name: string;
  kind: "weakness" | "grouping";
  status: string | null;
  parents: string[];
}
/** CWE ID -> entry, checked (see readCweCatalog). */
export type CweTable = Record<string, CweEntry>;

const CWE_ID = /^CWE-[1-9][0-9]{0,5}$/;
const isCweId = (v: unknown): v is string => typeof v === "string" && CWE_ID.test(v);
const num = (id: string) => Number(id.slice(4));
const byNumber = (a: string, b: string) => num(a) - num(b);
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * The CWE catalog from the data file, keeping only well-formed entries (the file is checked
 * against its schema before deploy, but the site treats it as untrusted). Null if unusable.
 */
export function readCweCatalog(raw: unknown): CweTable | null {
  if (!isObject(raw) || !isObject(raw.cwes)) return null;
  const table: CweTable = Object.create(null) as CweTable;
  for (const [id, e] of Object.entries(raw.cwes)) {
    if (!isCweId(id) || !isObject(e)) continue;
    if (typeof e.name !== "string" || e.name.trim() === "") continue;
    if (e.kind !== "weakness" && e.kind !== "grouping") continue;
    const status = typeof e.status === "string" ? e.status : null;
    const parents = Array.isArray(e.parents) ? e.parents.filter(isCweId) : [];
    table[id] = { name: e.name, kind: e.kind, status, parents };
  }
  return table;
}

/** A weakness that may be offered as a wrong answer: listed, not deprecated or obsolete. */
function usable(table: CweTable, id: string): boolean {
  const e = Object.hasOwn(table, id) ? table[id] : undefined;
  return !!e && e.kind === "weakness" && e.status !== "Deprecated" && e.status !== "Obsolete";
}

const childCache = new WeakMap<CweTable, Map<string, string[]>>();
function childrenOf(table: CweTable): Map<string, string[]> {
  let map = childCache.get(table);
  if (!map) {
    map = new Map();
    for (const id of Object.keys(table).sort(byNumber)) {
      for (const p of table[id]!.parents) map.set(p, [...(map.get(p) ?? []), id]);
    }
    childCache.set(table, map);
  }
  return map;
}

/** Every CWE in family order (see the module note), without the target. */
function familyOrder(target: string, table: CweTable): string[] {
  const children = childrenOf(table);
  const parentsOf = (id: string) => (Object.hasOwn(table, id) ? table[id]!.parents : []);
  const kidsOf = (id: string) => children.get(id) ?? [];
  const sorted = (ids: Iterable<string>) => [...new Set(ids)].sort(byNumber);

  const parents = parentsOf(target);
  const steps: string[][] = [
    sorted(parents.flatMap(kidsOf)), // siblings
    sorted(kidsOf(target)), // children
    sorted(parents), // parents
    sorted(parents.flatMap(parentsOf).flatMap(kidsOf)), // parents' siblings
  ];
  // Then everything reachable, nearest first.
  const dist = new Map<string, number>([[target, 0]]);
  const queue = [target];
  for (let i = 0; i < queue.length; i++) {
    const id = queue[i]!;
    for (const next of sorted([...parentsOf(id), ...kidsOf(id)])) {
      if (!dist.has(next)) {
        dist.set(next, dist.get(id)! + 1);
        queue.push(next);
      }
    }
  }
  steps.push([...dist.keys()].sort((a, b) => dist.get(a)! - dist.get(b)! || byNumber(a, b)));
  // Fallback: other top-level weaknesses.
  steps.push(Object.keys(table).filter((id) => table[id]!.parents.length === 0).sort(byNumber));
  const seen = new Set<string>([target]);
  const out: string[] = [];
  for (const id of steps.flat()) {
    if (!seen.has(id)) {
      seen.add(id);
      out.push(id);
    }
  }
  return out;
}

/**
 * Choices for "which is the name of `target`?": the target and up to `count` distractors, in CWE
 * number order. `exclude` holds every CWE the record names (none of them may be a wrong answer).
 * Null when the target is not listed or no distractor exists.
 */
export function cweChoices(
  target: string,
  exclude: readonly string[],
  table: CweTable,
  count = 3,
): { correct: string; options: string[] } | null {
  if (!isCweId(target) || !Object.hasOwn(table, target)) return null;
  const names = new Set([table[target]!.name.trim().toLowerCase()]);
  const picked: string[] = [];
  for (const id of familyOrder(target, table)) {
    if (picked.length >= count) break;
    if (exclude.includes(id) || !usable(table, id)) continue;
    const name = table[id]!.name.trim().toLowerCase();
    if (names.has(name)) continue;
    names.add(name);
    picked.push(id);
  }
  if (picked.length === 0) return null;
  return { correct: target, options: [target, ...picked].sort(byNumber) };
}
