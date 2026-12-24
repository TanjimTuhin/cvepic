// Hand-written rooms and learning paths for the site (T21). Build-time only (reads content/ with
// node:fs). Every room is checked with the content:check rules (T20) before it is used, so a room
// that fails the checker fails the build. The Markdown body becomes a tree of text nodes
// (src/lib/markdown.ts): no room text is ever rendered as raw HTML.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, posix, resolve } from "node:path";
import { parseDocument } from "yaml";
import { checkRoom, listRoomFiles, loadContext, parseRoom, ROOM_FOLDERS } from "../../scripts/content/check";
import type { MatcherRegistry } from "../../../engines/core/matchers";
import { validateScenario } from "../../../engines/core/scenario";
import { sqliMatchers } from "../../../engines/sqli/matchers";
import { traversalMatchers } from "../../../engines/traversal/matchers";
import { xssMatchers } from "../../../engines/xss/matchers";
import { parseBlocks, splitSections, type Block, type LinkResolver } from "./markdown";
import type { Difficulty, Question } from "./questions";
import { roomTypeOf, type ContentFolder, type RoomType } from "./content-types";

export { CONTENT_FOLDERS, roomTypeOf, type ContentFolder, type RoomType } from "./content-types";

export interface ContentTask {
  id: string;
  title: string;
  blocks: Block[];
  /** Questions as in the room file: salt + answer hashes only, never a plain answer. */
  questions: Question[];
}

/** What a Featured room adds (T22): its CVE, its engine and its tailored lab scenario. */
export interface FeaturedInfo {
  cve: string;
  engine: string;
  /** The scenario JSON as in the file, checked against the engine's matchers at build time. */
  scenario: unknown;
}

/** Engines that have a Simulation Lab, with their named matchers (a Featured room needs one). */
export const LAB_MATCHERS: Readonly<Record<string, MatcherRegistry>> = { sqli: sqliMatchers, xss: xssMatchers, traversal: traversalMatchers };

export interface ContentRoomData {
  /** Progress key and URL path: `<folder>/<id>`. */
  key: string;
  folder: ContentFolder;
  id: string;
  title: string;
  summary: string;
  difficulty: Difficulty;
  sources: { title: string; url: string }[];
  intro: Block[];
  tasks: ContentTask[];
  /** Featured rooms only. */
  featured?: FeaturedInfo;
}

export type PathRoom =
  | { kind: "content"; key: string; type: RoomType; title: string; summary: string; href: string }
  | { kind: "cve"; key: string; href: string };

export interface LearningPath {
  id: string;
  title: string;
  summary: string;
  rooms: PathRoom[];
}

interface Options {
  /** The repository root (default: found from the working folder). */
  repoRoot?: string;
  /** The content folder (default: `<repoRoot>/content`). */
  contentDir?: string;
  /** The site base path for internal links (default "/"). */
  base?: string;
}

/** The repository root: the first folder at or above `start` that has engines/cwe-map.json. */
export function findRepoRoot(start = process.cwd()): string {
  let dir = resolve(start);
  for (;;) {
    if (existsSync(join(dir, "engines", "cwe-map.json")) && existsSync(join(dir, "content"))) return dir;
    const up = dirname(dir);
    if (up === dir) throw new Error(`content: no repository root (engines/cwe-map.json) at or above ${start}`);
    dir = up;
  }
}

const SITE_PATH = /^\/(?:[A-Za-z0-9._~-]+\/)*(?:\?[^#\s]*)?(?:#task-[a-z0-9-]+)?$/;
const ROOM_FILE = /^([a-z]+)\/([a-z0-9]+(?:-[a-z0-9]+)*)\.md$/;

/**
 * Where a link in a room of `folder` points. External links: well-formed https:// only (the
 * checker refused everything else; this is a second guard). Room files become their pages.
 */
export function contentLinkResolver(folder: string, base = "/"): LinkResolver {
  const root = base.endsWith("/") ? base : `${base}/`;
  return (target) => {
    if (/^https:\/\//i.test(target)) {
      try {
        const url = new URL(target);
        return url.protocol === "https:" && url.username === "" && url.password === "" && url.port === "" && !/[\s<>"'`\\]/.test(target)
          ? { href: target, external: true }
          : null;
      } catch {
        return null;
      }
    }
    if (/^#task-[a-z0-9-]+$/.test(target)) return { href: target, external: false };
    if (target.startsWith("//") || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(target)) return null;
    if (target.startsWith("/")) return SITE_PATH.test(target) ? { href: `${root}${target.slice(1)}`, external: false } : null;
    const [path, fragment] = target.split("#", 2);
    const file = posix.normalize(posix.join(folder, path));
    const m = ROOM_FILE.exec(file);
    if (!m || !Object.hasOwn(ROOM_FOLDERS, m[1])) return null;
    if (fragment !== undefined && !/^task-[a-z0-9-]+$/.test(fragment)) return null;
    return { href: `${root}${m[1]}/${m[2]}/${fragment === undefined ? "" : `#${fragment}`}`, external: false };
  };
}

type Obj = Record<string, unknown>;
const str = (v: unknown) => (typeof v === "string" ? v : "");

/** The checked scenario of a Featured room (throws with the validator's messages). */
function featuredInfo(fm: Obj, repoRoot: string, where: string): FeaturedInfo {
  const engine = str(fm.engine);
  if (!Object.hasOwn(LAB_MATCHERS, engine)) throw new Error(`content: ${where}: engine "${engine}" has no Simulation Lab yet; a Featured room needs one`);
  const scenario = JSON.parse(readFileSync(join(repoRoot, str(fm.scenario)), "utf8")) as unknown;
  const checked = validateScenario(scenario, LAB_MATCHERS[engine]);
  if (!checked.ok) throw new Error(`content: ${where}: scenario ${str(fm.scenario)} is invalid: ${checked.errors.join("; ")}`);
  return { cve: str(fm.cve), engine, scenario };
}

function toRoom(folder: ContentFolder, fm: Obj, body: string, base: string): ContentRoomData {
  const resolveLink = contentLinkResolver(folder, base);
  const { intro, sections } = splitSections(body);
  const tasks = (fm.tasks as Obj[]).map((t, i): ContentTask => {
    const questions = ((t.questions as Obj[] | undefined) ?? []).map((q): Question => {
      const common = {
        id: str(q.id),
        task: str(t.id),
        prompt: str(q.prompt),
        hint: str(q.hint),
        salt: str(q.salt),
        answers: (q.answers as string[]).slice(),
      };
      return q.kind === "choice"
        ? { ...common, kind: "choice", options: (q.options as Obj[]).map((o) => ({ value: str(o.value), label: str(o.label) })) }
        : { ...common, kind: q.kind === "flag" ? "flag" : "text" };
    });
    return { id: str(t.id), title: str(t.title), blocks: parseBlocks(sections[i]?.body ?? "", resolveLink), questions };
  });
  return {
    key: `${folder}/${str(fm.id)}`,
    folder,
    id: str(fm.id),
    title: str(fm.title),
    summary: str(fm.summary),
    difficulty: fm.difficulty as Difficulty,
    sources: (fm.sources as Obj[]).map((s) => ({ title: str(s.title), url: str(s.url) })),
    intro: parseBlocks(intro, resolveLink),
    tasks,
  };
}

function dirs(opts: Options) {
  const repoRoot = opts.repoRoot ?? findRepoRoot();
  return { repoRoot, contentDir: opts.contentDir ?? join(repoRoot, "content"), base: opts.base ?? "/" };
}

/** Every room of one content folder, checked (throws with the checker's messages) and parsed, by ID. */
export async function loadContentRooms(folder: ContentFolder, opts: Options = {}): Promise<ContentRoomData[]> {
  const { repoRoot, contentDir, base } = dirs(opts);
  const ctx = loadContext(repoRoot, contentDir);
  const files = listRoomFiles(contentDir).filter((f) => resolve(dirname(f)) === resolve(contentDir, folder));
  const rooms: ContentRoomData[] = [];
  for (const file of files) {
    const text = readFileSync(file, "utf8");
    const errors = await checkRoom(text, file, ctx);
    if (errors.length > 0) throw new Error(`content: room failed content:check:\n${errors.join("\n")}`);
    const parsed = parseRoom(text);
    if (!parsed.ok) throw new Error(`content: ${file}: ${parsed.error}`);
    const fm = parsed.frontmatter as Obj;
    const room = toRoom(folder, fm, parsed.body, base);
    if (folder === "featured") room.featured = featuredInfo(fm, repoRoot, file);
    rooms.push(room);
  }
  return rooms.sort((a, b) => (a.id < b.id ? -1 : 1));
}

const PATH_KEYS = ["format", "id", "title", "summary", "rooms"];
const CVE_RE = /^CVE-\d{4}-\d{4,19}$/;
const CONTENT_REF = /^(fundamentals|concepts|featured)\/([a-z0-9]+(?:-[a-z0-9]+)*)$/;

/** A learning path from content/paths/<id>.yaml: its rooms in order (each must exist). */
export async function loadPath(id: string, opts: Options = {}): Promise<LearningPath> {
  const { repoRoot, contentDir, base } = dirs(opts);
  const file = join(contentDir, "paths", `${id}.yaml`);
  const fail = (message: string): never => {
    throw new Error(`content: paths/${id}.yaml: ${message}`);
  };
  const doc = parseDocument(readFileSync(file, "utf8"), { uniqueKeys: true });
  if (doc.errors.length > 0) fail(`not valid YAML: ${doc.errors[0].message.split("\n")[0]}`);
  const fm = doc.toJS() as unknown;
  if (typeof fm !== "object" || fm === null || Array.isArray(fm)) return fail("must be a YAML mapping");
  const data = fm as Obj;
  for (const key of Object.keys(data)) if (!PATH_KEYS.includes(key)) fail(`unknown key "${key}"`);
  if (data.format !== 1) fail("format must be 1");
  if (data.id !== id) fail(`id must match the file name "${id}"`);
  for (const key of ["title", "summary"]) if (typeof data[key] !== "string" || (data[key] as string).trim() === "") fail(`${key} is required`);
  if (!Array.isArray(data.rooms) || data.rooms.length === 0) fail("rooms: at least one room");

  const folders = new Map<ContentFolder, ContentRoomData[]>();
  const roomsOf = async (folder: ContentFolder) => {
    if (!folders.has(folder)) folders.set(folder, await loadContentRooms(folder, { repoRoot, contentDir, base }));
    return folders.get(folder)!;
  };
  const root = base.endsWith("/") ? base : `${base}/`;
  const seen = new Set<string>();
  const rooms: PathRoom[] = [];
  for (const ref of data.rooms as unknown[]) {
    if (typeof ref !== "string") fail("rooms: each room is `<folder>/<room id>` or a CVE ID");
    const key = ref as string;
    if (seen.has(key)) fail(`rooms: ${key} is listed twice`);
    seen.add(key);
    if (CVE_RE.test(key)) {
      rooms.push({ kind: "cve", key, href: `${root}room/${key}/` });
      continue;
    }
    const m = CONTENT_REF.exec(key);
    if (!m) fail(`rooms: "${key}" is not \`<fundamentals|concepts|featured>/<room id>\` or a CVE ID`);
    const room = (await roomsOf(m![1] as ContentFolder)).find((r) => r.id === m![2]);
    if (!room) fail(`rooms: no room ${key} in content/`);
    rooms.push({ kind: "content", key, type: roomTypeOf(room!.folder), title: room!.title, summary: room!.summary, href: `${root}${key}/` });
  }
  return { id, title: data.title as string, summary: data.summary as string, rooms };
}

/** The IDs of every learning path in content/paths/ (`<id>.yaml`), sorted. */
export function listPaths(opts: Options = {}): string[] {
  const { contentDir } = dirs(opts);
  const dir = join(contentDir, "paths");
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((n) => /^[a-z0-9]+(?:-[a-z0-9]+)*\.yaml$/.test(n))
    .map((n) => n.slice(0, -".yaml".length))
    .sort();
}

/**
 * CVE ID -> its Featured room page, for every room in content/featured/ (build-time; read from the
 * frontmatter only). Home and the static Auto Rooms use it to point to the hand-written room.
 */
export function featuredRoomHrefs(opts: Options = {}): Record<string, string> {
  const { contentDir, base } = dirs(opts);
  const root = base.endsWith("/") ? base : `${base}/`;
  const out: Record<string, string> = {};
  for (const file of listRoomFiles(contentDir).filter((f) => resolve(dirname(f)) === resolve(contentDir, "featured"))) {
    const parsed = parseRoom(readFileSync(file, "utf8"));
    if (!parsed.ok) throw new Error(`content: ${file}: ${parsed.error}`);
    const fm = parsed.frontmatter as Obj;
    if (CVE_RE.test(str(fm.cve)) && /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(str(fm.id))) out[str(fm.cve)] = `${root}featured/${str(fm.id)}/`;
  }
  return Object.fromEntries(Object.entries(out).sort(([a], [b]) => (a < b ? -1 : 1)));
}
