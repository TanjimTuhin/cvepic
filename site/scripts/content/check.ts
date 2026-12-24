// The content checker (T20, DESIGN §9.6): validates hand-written Markdown rooms in content/.
// Run: npm --prefix site run content:check   (CLI: ../content-check.ts)
//
// Runs under Node's type stripping as well as Vite/Vitest, so it imports only `.ts` files and
// uses erasable TypeScript. It never makes network calls: external links are checked for form
// (https://, a real host name, not an exploit site), not fetched.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { isAlias, parseDocument, visit } from "yaml";
import { hashAnswer } from "../../src/lib/answers.ts";

/** Folder in content/ → the room type its rooms must have. templates/ may hold any type. */
export const ROOM_FOLDERS: Readonly<Record<string, RoomType>> = {
  fundamentals: "fundamentals",
  concepts: "concept",
  featured: "featured",
};
export const TEMPLATE_FOLDER = "templates";
export const ROOM_TYPES = ["fundamentals", "concept", "featured"] as const;
export type RoomType = (typeof ROOM_TYPES)[number];
export const DIFFICULTIES = ["easy", "medium", "hard"] as const;
export const QUESTION_KINDS = ["text", "choice", "flag"] as const;
/** The Featured Room template (DESIGN §9.2), as task IDs in order. */
export const FEATURED_TASKS = ["what-happened", "who-is-affected", "how-it-works", "lab", "timeline", "detection", "fix", "quiz"] as const;

const MAX_FILE_BYTES = 256 * 1024;
const ID_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const MAX_ID = 60;
const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
const SALT_RE = /^[0-9a-f]{32}$/;
const HASH_RE = /^[0-9a-f]{64}$/;
const SCENARIO_RE = /^(?:engines|content)\/[A-Za-z0-9._/-]+\.json$/;
const IMAGE_RE = /\.(?:png|jpe?g|webp|svg)$/i;
const SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;
// Control characters are exactly what this refuses (as in pipeline/references.py).
// eslint-disable-next-line no-control-regex
const BAD_URL_CHARS = /[\s\x00-\x1f\x7f<>"'`\\]/;
const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;
/** Site pages a room may link to (besides other rooms at /<folder>/<id>/). */
const SITE_ROUTES = [/^\/$/, /^\/explore\/(?:\?[^#\s]*)?$/, /^\/me\/$/, /^\/room\/CVE-\d{4}-\d{4,}\/$/];

const KEYS = {
  room: ["format", "id", "type", "title", "summary", "difficulty", "cve", "engine", "scenario", "sources", "tasks"],
  source: ["title", "url"],
  task: ["id", "title", "questions"],
  question: ["id", "kind", "prompt", "hint", "salt", "answers", "options"],
  option: ["value", "label"],
};

export interface Context {
  repoRoot: string;
  contentDir: string;
  /** Engine names from engines/cwe-map.json. */
  engines: ReadonlySet<string>;
  /** Exploit / PoC hosts from pipeline/exploit_hosts.txt (also used by the pipeline, T05). */
  denylist: readonly string[];
}

export function loadContext(repoRoot: string, contentDir: string): Context {
  const map = JSON.parse(readFileSync(join(repoRoot, "engines", "cwe-map.json"), "utf8")) as { engines: Record<string, unknown> };
  const denylist = readFileSync(join(repoRoot, "pipeline", "exploit_hosts.txt"), "utf8")
    .split(/\r?\n/)
    .map((line) => line.split("#", 1)[0].trim())
    .filter(Boolean);
  return { repoRoot: resolve(repoRoot), contentDir: resolve(contentDir), engines: new Set(Object.keys(map.engines)), denylist };
}

/** Room files: every `.md` (except README.md) directly in a room folder or templates/. */
export function listRoomFiles(contentDir: string): string[] {
  const files: string[] = [];
  for (const folder of [...Object.keys(ROOM_FOLDERS), TEMPLATE_FOLDER]) {
    const dir = join(contentDir, folder);
    if (!existsSync(dir)) continue;
    for (const name of readdirSync(dir).sort()) {
      if (name.endsWith(".md") && name !== "README.md" && statSync(join(dir, name)).isFile()) files.push(join(dir, name));
    }
  }
  return files;
}

export type ParsedRoom = { ok: true; frontmatter: unknown; body: string; bodyLine: number } | { ok: false; error: string };

/** Split a room into its YAML frontmatter (parsed) and Markdown body. */
export function parseRoom(text: string): ParsedRoom {
  const lines = text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n").split("\n");
  if (lines[0] !== "---") return { ok: false, error: "no frontmatter: a room starts with a line `---`, then YAML, then `---`" };
  const end = lines.indexOf("---", 1);
  if (end < 0) return { ok: false, error: "no frontmatter: the closing `---` line is missing" };
  const doc = parseDocument(lines.slice(1, end).join("\n"), { uniqueKeys: true, prettyErrors: false });
  if (doc.errors.length > 0) {
    return { ok: false, error: `frontmatter is not valid YAML: ${doc.errors[0].message.split("\n")[0]}` };
  }
  let aliased = false;
  visit(doc, {
    Node(_key, node) {
      if (isAlias(node) || (node as { anchor?: string }).anchor) aliased = true;
    },
  });
  if (aliased) return { ok: false, error: "frontmatter: YAML anchors and aliases are not allowed" };
  return { ok: true, frontmatter: doc.toJS(), body: lines.slice(end + 1).join("\n"), bodyLine: end + 2 };
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const posix = (p: string) => p.split(sep).join("/");
const insideDir = (dir: string, target: string) => {
  const rel = relative(dir, target);
  return rel !== "" && !rel.startsWith("..") && !/^[a-zA-Z]:/.test(rel) && !rel.startsWith("/");
};

/** Why `url` is not an allowed external link, or null when it is. Never fetches it. */
export function externalUrlProblem(url: string, ctx: Context): string | null {
  if (!url.toLowerCase().startsWith("https://")) return "external links must use https://";
  if (BAD_URL_CHARS.test(url)) return "not a well-formed https:// link";
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return "not a well-formed https:// link";
  }
  const host = parsed.hostname.toLowerCase();
  const labels = host.split(".");
  if (
    parsed.protocol !== "https:" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.port !== "" ||
    labels.length < 2 ||
    !labels.every((l) => HOST_LABEL.test(l)) ||
    /^[0-9]+$/.test(labels[labels.length - 1])
  ) {
    return "not a well-formed https:// link";
  }
  if (ctx.denylist.some((d) => host === d || host.endsWith(`.${d}`))) {
    return `${host} is an exploit or proof-of-concept site (pipeline/exploit_hosts.txt); link official advisories and patches only`;
  }
  return null;
}

function taskIds(fm: unknown): Set<string> {
  const tasks = isObj(fm) && Array.isArray(fm.tasks) ? fm.tasks : [];
  return new Set(tasks.filter(isObj).map((t) => t.id).filter((id): id is string => typeof id === "string"));
}

/** Task IDs of another room file, or null when it cannot be read as a room. */
function roomTaskIds(file: string): Set<string> | null {
  try {
    const parsed = parseRoom(readFileSync(file, "utf8"));
    return parsed.ok ? taskIds(parsed.frontmatter) : null;
  } catch {
    return null;
  }
}

class Report {
  readonly errors: string[] = [];
  readonly rel: string;
  constructor(rel: string) {
    this.rel = rel;
  }
  add(where: string, message: string) {
    this.errors.push(`${this.rel}: ${where}: ${message}`);
  }
}

function keysOnly(obj: Obj, allowed: readonly string[], where: string, report: Report) {
  for (const key of Object.keys(obj)) if (!allowed.includes(key)) report.add(where, `unknown key "${key}"`);
}

function text(obj: Obj, key: string, max: number, where: string, report: Report): string | null {
  const value = obj[key];
  if (value === undefined || value === null || (typeof value === "string" && value.trim() === "")) {
    report.add(`${where}${key}`, "required");
    return null;
  }
  if (typeof value !== "string" || value.length > max) {
    report.add(`${where}${key}`, `must be text of at most ${max} characters`);
    return null;
  }
  return value;
}

function id(obj: Obj, key: string, where: string, report: Report): string | null {
  const value = obj[key];
  if (typeof value !== "string" || value.length > MAX_ID || !ID_RE.test(value)) {
    report.add(`${where}${key}`, `lower-case letters, digits and single hyphens, at most ${MAX_ID} characters`);
    return null;
  }
  return value;
}

function oneOf<T extends string>(obj: Obj, key: string, allowed: readonly T[], where: string, report: Report): T | null {
  const value = obj[key];
  if (typeof value !== "string" || !(allowed as readonly string[]).includes(value)) {
    report.add(`${where}${key}`, `must be one of ${allowed.join(", ")}`);
    return null;
  }
  return value as T;
}

async function checkQuestion(q: unknown, where: string, seenIds: Set<string>, report: Report) {
  if (!isObj(q)) {
    report.add(where, "must be a question (id, kind, prompt, hint, salt, answers)");
    return;
  }
  keysOnly(q, KEYS.question, where, report);
  const qid = id(q, "id", `${where}.`, report);
  if (qid !== null) {
    if (seenIds.has(qid)) report.add(`${where}.id`, "duplicate question ID in this room");
    seenIds.add(qid);
  }
  const kind = oneOf(q, "kind", QUESTION_KINDS, `${where}.`, report);
  text(q, "prompt", 300, `${where}.`, report);
  text(q, "hint", 300, `${where}.`, report);

  const salt = typeof q.salt === "string" && SALT_RE.test(q.salt) ? q.salt : null;
  if (salt === null) report.add(`${where}.salt`, "32 hex characters (from npm run content:hash)");

  const answers: string[] = [];
  if (!Array.isArray(q.answers) || q.answers.length === 0) {
    report.add(`${where}.answers`, "every question needs at least one answer hash (npm run content:hash)");
  } else {
    q.answers.forEach((a, i) => {
      if (typeof a !== "string" || !HASH_RE.test(a)) report.add(`${where}.answers[${i}]`, "must be a hash from npm run content:hash, never a plain answer");
      else if (answers.includes(a)) report.add(`${where}.answers[${i}]`, "listed twice");
      else answers.push(a);
    });
  }

  if (kind !== "choice") {
    if (q.options !== undefined) report.add(`${where}.options`, "only choice questions have options");
    return;
  }
  if (!Array.isArray(q.options) || q.options.length < 2 || q.options.length > 8) {
    report.add(`${where}.options`, "at least 2 options (at most 8)");
    return;
  }
  const values: string[] = [];
  q.options.forEach((o, i) => {
    const ow = `${where}.options[${i}]`;
    if (!isObj(o)) {
      report.add(ow, "must be an option (value, label)");
      return;
    }
    keysOnly(o, KEYS.option, ow, report);
    text(o, "label", 120, `${ow}.`, report);
    const value = id(o, "value", `${ow}.`, report);
    if (value === null) return;
    if (values.includes(value)) report.add(`${ow}.value`, "listed twice");
    else values.push(value);
  });
  if (salt === null || answers.length === 0) return;
  const optionHashes = new Set(await Promise.all(values.map((v) => hashAnswer(salt, v))));
  const right = answers.filter((a) => optionHashes.has(a)).length;
  if (right === 0) report.add(where, "no option matches an answer hash; hash the right option's value with npm run content:hash");
  else if (right > 1) report.add(where, `${right} options match an answer hash; a choice question has exactly one right option`);
  answers.forEach((a, i) => {
    if (!optionHashes.has(a) && right > 0) report.add(`${where}.answers[${i}]`, "matches no option value");
  });
}

interface BodyCheck {
  file: string;
  body: string;
  bodyLine: number;
  tasks: { id: string | null; title: string | null }[];
  ownTaskIds: Set<string>;
  ctx: Context;
  report: Report;
}

function checkLink(target: string, image: boolean, line: number, b: BodyCheck) {
  const where = `line ${line}`;
  const fail = (message: string) => b.report.add(where, `${image ? "image" : "link"} "${target}": ${message}`);
  if (target === "") return fail("empty link");
  const external = SCHEME_RE.test(target) || target.startsWith("//");
  if (image) {
    if (external || target.startsWith("/") || target.startsWith("#")) return fail("images must be files in content/ (no external images)");
    if (!IMAGE_RE.test(target)) return fail("images must be .png, .jpg, .webp or .svg files");
  }
  if (external) {
    const problem = externalUrlProblem(target, b.ctx);
    if (problem) fail(problem);
    return;
  }
  if (target.startsWith("#")) {
    if (!target.startsWith("#task-")) return fail("same-page links must be #task-<task id>");
    const task = target.slice("#task-".length);
    if (!b.ownTaskIds.has(task)) fail(`no task "${task}" in this room`);
    return;
  }
  if (target.startsWith("/")) return checkSiteRoute(target, fail, b);
  const [path, fragment] = target.split("#", 2);
  let decoded: string;
  try {
    decoded = decodeURIComponent(path.split("?", 1)[0]);
  } catch {
    return fail("not a well-formed link");
  }
  const file = resolve(dirname(b.file), decoded);
  if (!insideDir(b.ctx.contentDir, file)) return fail("links must stay inside the content folder");
  if (!existsSync(file) || !statSync(file).isFile()) return fail("file not found");
  if (fragment !== undefined) checkRoomFragment(file, fragment, fail);
}

function checkRoomFragment(file: string, fragment: string, fail: (message: string) => void) {
  if (!fragment.startsWith("task-")) return fail("links into a room must use #task-<task id>");
  const ids = roomTaskIds(file);
  if (ids === null) return fail("that file is not a room");
  const task = fragment.slice("task-".length);
  if (!ids.has(task)) fail(`no task "${task}" in that room`);
}

function checkSiteRoute(target: string, fail: (message: string) => void, b: BodyCheck) {
  if (SITE_ROUTES.some((re) => re.test(target))) return;
  // A learning path (T21): /paths/<id>/ when content/paths/<id>.yaml exists.
  const path = /^\/paths\/([a-z0-9]+(?:-[a-z0-9]+)*)\/$/.exec(target);
  if (path && existsSync(join(b.ctx.contentDir, "paths", `${path[1]}.yaml`))) return;
  const room = /^\/([a-z]+)\/([a-z0-9-]+)\/(?:#(.*))?$/.exec(target);
  if (room && room[1] in ROOM_FOLDERS) {
    const file = join(b.ctx.contentDir, room[1], `${room[2]}.md`);
    if (existsSync(file)) {
      if (room[3] !== undefined) checkRoomFragment(file, room[3], fail);
      return;
    }
  }
  fail("not a known site page (/, /explore/, /me/, /room/<CVE ID>/, /paths/<path id>/ or /<fundamentals|concepts|featured>/<room id>/)");
}

const INLINE_LINK = /(!?)\[(?:[^\]\\]|\\.)*\]\(\s*(<[^>]*>|(?:[^()\s]|\([^()\s]*\))*)(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)/g;
/** The end of a link whose text began on an earlier line: `...text](target)`. */
const WRAPPED_LINK_END = /\]\(\s*(<[^>]*>|(?:[^()\s]|\([^()\s]*\))*)(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)/g;
const AUTOLINK = /<([a-zA-Z][a-zA-Z0-9+.-]*:[^\s<>]*)>/g;
const REF_DEF = /^ {0,3}\[[^\]]+\]:\s*(<[^>]*>|\S+)/;
const BARE_URL = /[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s<>()[\]]*/g;
const RAW_HTML = /<[A-Za-z/!?]/;

function checkBody(b: BodyCheck) {
  const lines = b.body.split("\n");
  const sections: { title: string; line: number }[] = [];
  let fence: string | null = null;
  lines.forEach((raw, i) => {
    const line = b.bodyLine + i;
    const fenceMatch = /^ {0,3}(`{3,}|~{3,})/.exec(raw);
    if (fence !== null) {
      if (fenceMatch && fenceMatch[1][0] === fence[0] && fenceMatch[1].length >= fence.length && raw.trim() === fenceMatch[1]) fence = null;
      return;
    }
    if (fenceMatch) {
      fence = fenceMatch[1];
      return;
    }
    let rest = raw.replace(/(`+)[\s\S]*?\1/g, " ");
    if (/^ {0,3}#(?:\s|$)/.test(rest)) b.report.add(`line ${line}`, "no # headings; the title comes from the frontmatter");
    const heading = /^ {0,3}##\s+(.*?)\s*#*\s*$/.exec(rest);
    if (heading) sections.push({ title: heading[1], line });

    const def = REF_DEF.exec(rest);
    if (def) {
      checkLink(def[1].replace(/^<|>$/g, ""), false, line, b);
      return;
    }
    rest = rest.replace(INLINE_LINK, (_m, bang: string, target: string) => {
      checkLink(target.replace(/^<|>$/g, ""), bang === "!", line, b);
      return " ";
    });
    rest = rest.replace(WRAPPED_LINK_END, (_m, target: string) => {
      checkLink(target.replace(/^<|>$/g, ""), false, line, b);
      return " ";
    });
    rest = rest.replace(AUTOLINK, (_m, target: string) => {
      checkLink(target, false, line, b);
      return " ";
    });
    if (RAW_HTML.test(rest)) {
      b.report.add(`line ${line}`, "raw HTML is not allowed (write Markdown; put code in `code` or a fenced block)");
    }
    for (const url of rest.match(BARE_URL) ?? []) checkLink(url, false, line, b);
  });
  if (fence !== null) b.report.add("body", "a fenced code block is not closed");

  if (sections.length !== b.tasks.length) {
    b.report.add("body", `${sections.length} ## sections for ${b.tasks.length} tasks; write one ## section per task, in order, headed with the task's title`);
  }
  for (let i = 0; i < Math.min(sections.length, b.tasks.length); i++) {
    const title = b.tasks[i].title;
    if (title !== null && sections[i].title !== title) {
      b.report.add("body", `section ${i + 1} is "${sections[i].title}", but task ${i + 1} is "${title}" (line ${sections[i].line})`);
    }
  }
}

/** All problems of one room file, each as "<repo-relative path>: <where>: <message>". */
export async function checkRoom(source: string, file: string, ctx: Context): Promise<string[]> {
  const report = new Report(posix(relative(ctx.repoRoot, file)));
  if (Buffer.byteLength(source, "utf8") > MAX_FILE_BYTES) {
    report.add("file", `larger than ${MAX_FILE_BYTES / 1024} KB`);
    return report.errors;
  }
  const folder = posix(relative(ctx.contentDir, dirname(file)));
  const folderType = ROOM_FOLDERS[folder];
  if (folderType === undefined && folder !== TEMPLATE_FOLDER) {
    report.add("file", `rooms live in ${Object.keys(ROOM_FOLDERS).join("/, ")}/ or ${TEMPLATE_FOLDER}/`);
  }
  const parsed = parseRoom(source);
  if (!parsed.ok) {
    report.add("frontmatter", parsed.error);
    return report.errors;
  }
  const fm = parsed.frontmatter;
  if (!isObj(fm)) {
    report.add("frontmatter", "must be a YAML mapping (key: value lines)");
    return report.errors;
  }
  keysOnly(fm, KEYS.room, "frontmatter", report);
  if (fm.format !== 1) report.add("format", "must be 1");
  const roomId = id(fm, "id", "", report);
  const fileId = basename(file, ".md");
  if (roomId !== null && roomId !== fileId) report.add("id", `must match the file name "${fileId}"`);
  const type = oneOf(fm, "type", ROOM_TYPES, "", report);
  if (type !== null && folderType !== undefined && type !== folderType) {
    report.add("type", `a room in ${folder}/ must have type "${folderType}"`);
  }
  text(fm, "title", 120, "", report);
  text(fm, "summary", 300, "", report);
  oneOf(fm, "difficulty", DIFFICULTIES, "", report);
  const featured = type === "featured";

  // CVE
  if (featured) {
    if (fm.cve === undefined) report.add("cve", "a Featured room needs its CVE ID");
    else if (typeof fm.cve !== "string" || !CVE_RE.test(fm.cve)) report.add("cve", "must look like CVE-2024-12345");
  } else if (fm.cve !== undefined) {
    report.add("cve", "only Featured rooms name a CVE");
  }

  // Engine and scenario
  let engine: string | null = null;
  if (fm.engine === undefined) {
    if (featured) report.add("engine", "a Featured room needs an engine");
    else if (type === "concept") report.add("engine", "a Concept room needs an engine");
  } else if (typeof fm.engine !== "string" || !ctx.engines.has(fm.engine)) {
    report.add("engine", `unknown engine "${String(fm.engine)}" (engines/cwe-map.json has ${[...ctx.engines].join(", ")})`);
  } else {
    engine = fm.engine;
  }
  if (fm.scenario === undefined) {
    if (featured) report.add("scenario", "a Featured room needs a scenario (a repository path such as engines/sqli/scenario.json)");
  } else {
    checkScenario(fm.scenario, engine, fm.engine !== undefined, ctx, report);
  }

  // Sources
  if (!Array.isArray(fm.sources) || fm.sources.length === 0) {
    report.add("sources", featured ? "a Featured room must cite at least one official source" : "every room must cite at least one official source");
  } else {
    const urls: string[] = [];
    fm.sources.forEach((s, i) => {
      const where = `sources[${i}]`;
      if (!isObj(s)) return report.add(where, "must be a source (title, url)");
      keysOnly(s, KEYS.source, where, report);
      text(s, "title", 200, `${where}.`, report);
      if (typeof s.url !== "string" || s.url === "") return report.add(`${where}.url`, "required");
      const problem = externalUrlProblem(s.url, ctx);
      if (problem) report.add(`${where}.url`, problem);
      else if (urls.includes(s.url)) report.add(`${where}.url`, "listed twice");
      urls.push(s.url);
    });
  }

  // Tasks and questions
  const tasks: { id: string | null; title: string | null }[] = [];
  const questionIds = new Set<string>();
  if (!Array.isArray(fm.tasks) || fm.tasks.length === 0) {
    report.add("tasks", "at least one task");
  } else {
    const seen = new Set<string>();
    for (const [i, t] of fm.tasks.entries()) {
      const where = `tasks[${i}]`;
      if (!isObj(t)) {
        report.add(where, "must be a task (id, title, questions)");
        tasks.push({ id: null, title: null });
        continue;
      }
      keysOnly(t, KEYS.task, where, report);
      const tid = id(t, "id", `${where}.`, report);
      if (tid !== null) {
        if (seen.has(tid)) report.add(`${where}.id`, "duplicate task ID");
        seen.add(tid);
      }
      tasks.push({ id: tid, title: text(t, "title", 120, `${where}.`, report) });
      if (t.questions === undefined) continue;
      if (!Array.isArray(t.questions)) {
        report.add(`${where}.questions`, "must be a list of questions");
        continue;
      }
      for (const [j, q] of t.questions.entries()) await checkQuestion(q, `${where}.questions[${j}]`, questionIds, report);
    }
    if (featured && tasks.map((t) => t.id).join(",") !== FEATURED_TASKS.join(",")) {
      report.add("tasks", `a Featured room has these tasks in this order: ${FEATURED_TASKS.join(", ")} (DESIGN §9.2)`);
    }
  }

  checkBody({ file, body: parsed.body, bodyLine: parsed.bodyLine, tasks, ownTaskIds: taskIds(fm), ctx, report });
  return report.errors;
}

function checkScenario(value: unknown, engine: string | null, engineGiven: boolean, ctx: Context, report: Report) {
  if (typeof value !== "string" || !SCENARIO_RE.test(value) || value.split("/").some((part) => part === ".." || part === ".")) {
    return report.add("scenario", "must be a .json file under engines/ or content/ (a repository path)");
  }
  if (!engineGiven) return report.add("engine", "needed when a scenario is named");
  const file = join(ctx.repoRoot, value);
  if (!existsSync(file)) return report.add("scenario", `file not found: ${value}`);
  let scenario: unknown;
  try {
    scenario = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return report.add("scenario", `not valid JSON: ${value}`);
  }
  const scenarioEngine = isObj(scenario) ? scenario.engine : undefined;
  if (engine !== null && scenarioEngine !== engine) {
    report.add("scenario", `the scenario is for engine "${String(scenarioEngine)}", not "${engine}"`);
  }
}

/** Check every room in the context's content folder. */
export async function checkContent(ctx: Context): Promise<{ files: number; failed: number; errors: string[] }> {
  const files = listRoomFiles(ctx.contentDir);
  const errors: string[] = [];
  let failed = 0;
  for (const file of files) {
    const found = await checkRoom(readFileSync(file, "utf8"), file, ctx);
    if (found.length > 0) failed++;
    errors.push(...found);
  }
  return { files: files.length, failed, errors };
}
