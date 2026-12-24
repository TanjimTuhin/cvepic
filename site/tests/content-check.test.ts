// T20: the content checker (`npm run content:check`) and the answer hash CLI (`npm run content:hash`).
import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
import { checkAnswer, hashAnswer } from "../src/lib/answers";
import { checkContent, checkRoom, FEATURED_TASKS, listRoomFiles, loadContext, parseRoom } from "../scripts/content/check";
import { validateScenario } from "../../engines/core/scenario";
import type { MatcherRegistry } from "../../engines/core/matchers";
import { sqliMatchers } from "../../engines/sqli/matchers";
import { xssMatchers } from "../../engines/xss/matchers";
import { traversalMatchers } from "../../engines/traversal/matchers";

const SITE = fileURLToPath(new URL("..", import.meta.url));
const REPO = join(SITE, "..");
const FIXTURES = join(SITE, "tests", "fixtures", "content");
const VALID = join(FIXTURES, "valid");
const BROKEN = join(FIXTURES, "broken");
const VALID_FEATURED = join(VALID, "featured", "sample-featured.md");

const validCtx = () => loadContext(REPO, VALID);

/** Split a fixture into its frontmatter object and body, so a test can change one thing. */
function fixture(path: string): { fm: Record<string, unknown>; body: string } {
  const text = readFileSync(path, "utf8").replace(/\r\n/g, "\n");
  const [, yaml, body] = /^---\n([\s\S]*?)\n---\n([\s\S]*)$/.exec(text)!;
  return { fm: parseYaml(yaml) as Record<string, unknown>, body };
}
const build = (fm: unknown, body: string) => `---\n${stringifyYaml(fm)}---\n${body}`;

interface OptionFm {
  value: string;
  label: string;
}
interface QuestionFm {
  [key: string]: unknown;
  id: string;
  kind: string;
  salt: string;
  answers: string[];
  options: OptionFm[];
}
interface TaskFm {
  [key: string]: unknown;
  id: string;
  title: string;
  questions: QuestionFm[];
}
interface RoomFm {
  [key: string]: unknown;
  tasks: TaskFm[];
  sources: { title: string; url: string }[];
}
const drop = (obj: object, key: string) => void Reflect.deleteProperty(obj, key);

/** Errors for the valid featured fixture after `change` edits a copy of it. */
async function featuredErrors(change: (fm: RoomFm, body: string) => string | void, file = VALID_FEATURED): Promise<string[]> {
  const { fm, body } = fixture(VALID_FEATURED);
  const copy = structuredClone(fm) as RoomFm;
  const newBody = change(copy, body);
  return checkRoom(build(copy, typeof newBody === "string" ? newBody : body), file, validCtx());
}

const has = (errors: string[], text: string | RegExp) =>
  expect(errors.some((e) => (typeof text === "string" ? e.includes(text) : text.test(e))), `${String(text)} in\n${errors.join("\n")}`).toBe(true);

describe("valid content", () => {
  it("the valid fixture folder passes", async () => {
    const result = await checkContent(validCtx());
    expect(result.errors).toEqual([]);
    expect(result.files).toBe(3);
  });

  it("the repository's content folder (templates included) passes", async () => {
    const result = await checkContent(loadContext(REPO, join(REPO, "content")));
    expect(result.errors).toEqual([]);
    expect(result.files).toBeGreaterThanOrEqual(2);
  });

  it("lists room files in the room folders and templates, never READMEs", () => {
    const files = listRoomFiles(join(REPO, "content")).map((f) => f.replace(/\\/g, "/"));
    expect(files.some((f) => f.endsWith("content/templates/featured.md"))).toBe(true);
    expect(files.some((f) => f.endsWith("content/templates/concept.md"))).toBe(true);
    expect(files.some((f) => f.endsWith("README.md"))).toBe(false);
  });

  it("templates follow the DESIGN §9.2 Featured order and carry the ethics rules", () => {
    const featured = fixture(join(REPO, "content", "templates", "featured.md"));
    expect((featured.fm.tasks as { id: string }[]).map((t) => t.id)).toEqual([...FEATURED_TASKS]);
    const concept = fixture(join(REPO, "content", "templates", "concept.md"));
    expect(concept.fm.type).toBe("concept");
  });
});

describe("the broken sample room", () => {
  it("fails with a clear message for each problem", async () => {
    const result = await checkContent(loadContext(REPO, BROKEN));
    const errors = result.errors;
    expect(result.files).toBe(1);
    for (const e of errors) expect(e.startsWith("site/tests/fixtures/content/broken/featured/broken-room.md")).toBe(true);
    has(errors, "sources: a Featured room must cite at least one official source");
    has(errors, "tasks[0].questions[0].answers: every question needs at least one answer hash");
    has(errors, "scenario: a Featured room needs a scenario");
    has(errors, /line \d+: link "http:\/\/www\.cve\.org\/": external links must use https:\/\//);
    has(errors, /line \d+: link "\.\.\/fundamentals\/no-such-room\.md": file not found/);
    has(errors, /line \d+: raw HTML is not allowed/);
  });
});

describe("frontmatter", () => {
  it("needs a frontmatter block", async () => {
    has(await checkRoom("# Just text\n", VALID_FEATURED, validCtx()), "no frontmatter");
  });

  it("reports YAML errors", async () => {
    has(await checkRoom("---\nid: [unclosed\n---\n", VALID_FEATURED, validCtx()), "frontmatter is not valid YAML");
  });

  it("refuses YAML anchors and aliases", async () => {
    const text = readFileSync(VALID_FEATURED, "utf8").replace("title: Sample Featured Room", "title: &t Sample Featured Room\nsummary2: *t");
    has(await checkRoom(text, VALID_FEATURED, validCtx()), "anchors and aliases are not allowed");
  });

  it("parses the body start line", () => {
    const parsed = parseRoom("---\nid: x\n---\nbody\n");
    expect(parsed.ok && parsed.bodyLine).toBe(4);
  });

  it("refuses unknown keys", async () => {
    has(await featuredErrors((fm) => void (fm.colour = "red")), 'unknown key "colour"');
    has(await featuredErrors((fm) => void (fm.tasks[0].questions[0].answer = "2024")), 'tasks[0].questions[0]: unknown key "answer"');
  });

  it("checks format, id, type and folder", async () => {
    has(await featuredErrors((fm) => void (fm.format = 2)), "format: must be 1");
    has(await featuredErrors((fm) => void (fm.id = "other-id")), 'id: must match the file name "sample-featured"');
    has(await featuredErrors((fm) => void (fm.id = "Bad_ID")), "id: lower-case letters, digits and single hyphens");
    has(await featuredErrors((fm) => void (fm.type = "concept")), 'type: a room in featured/ must have type "featured"');
    has(await featuredErrors((fm) => void (fm.type = "auto")), "type: must be one of fundamentals, concept, featured");
  });

  it("checks title, summary and difficulty", async () => {
    has(await featuredErrors((fm) => drop(fm, "title")), "title: required");
    has(await featuredErrors((fm) => void (fm.summary = "")), "summary: required");
    has(await featuredErrors((fm) => void (fm.difficulty = "insane")), "difficulty: must be one of easy, medium, hard");
  });

  it("checks the CVE ID of a Featured room and refuses one elsewhere", async () => {
    has(await featuredErrors((fm) => drop(fm, "cve")), "cve: a Featured room needs its CVE ID");
    has(await featuredErrors((fm) => void (fm.cve = "CVE-24-1")), "cve: must look like CVE-2024-12345");
    const concept = join(VALID, "concepts", "sample-concept.md");
    const { fm, body } = fixture(concept);
    has(await checkRoom(build({ ...fm, cve: "CVE-2024-6670" }, body), concept, validCtx()), "cve: only Featured rooms name a CVE");
  });

  it("checks sources", async () => {
    has(await featuredErrors((fm) => drop(fm, "sources")), "sources: a Featured room must cite at least one official source");
    has(await featuredErrors((fm) => void (fm.sources[0].url = "http://www.cve.org/")), "sources[0].url: external links must use https://");
    has(await featuredErrors((fm) => void (fm.sources[0].url = "javascript:alert(1)")), "sources[0].url: external links must use https://");
    has(await featuredErrors((fm) => void (fm.sources[0].url = "https://www.exploit-db.com/exploits/1")), "sources[0].url: www.exploit-db.com is an exploit or proof-of-concept site");
    has(await featuredErrors((fm) => void (fm.sources[0].title = "")), "sources[0].title: required");
    has(await featuredErrors((fm) => void fm.sources.push({ ...fm.sources[0] })), "sources[1].url: listed twice");
    const basics = join(VALID, "fundamentals", "sample-basics.md");
    const { fm, body } = fixture(basics);
    has(await checkRoom(build({ ...fm, sources: [] }, body), basics, validCtx()), "sources: every room must cite at least one official source");
  });

  it("checks engine and scenario", async () => {
    has(await featuredErrors((fm) => void (fm.engine = "rce")), 'engine: unknown engine "rce"');
    has(await featuredErrors((fm) => drop(fm, "engine")), "engine: a Featured room needs an engine");
    has(await featuredErrors((fm) => void (fm.scenario = "engines/sqli/none.json")), "scenario: file not found");
    has(await featuredErrors((fm) => void (fm.scenario = "engines/xss/scenario.json")), 'scenario: the scenario is for engine "xss", not "sqli"');
    has(await featuredErrors((fm) => void (fm.scenario = "../outside.json")), "scenario: must be a .json file under engines/ or content/");
    has(await featuredErrors((fm) => void (fm.scenario = "pipeline/schema/cve.schema.json")), "scenario: must be a .json file under engines/ or content/");
    has(await featuredErrors((fm) => void (fm.scenario = "engines/eslint.config.js")), "scenario: must be a .json file under engines/ or content/");
  });

  it("checks tasks", async () => {
    has(await featuredErrors((fm) => void (fm.tasks = [])), "tasks: at least one task");
    has(await featuredErrors((fm) => void (fm.tasks[1].id = "what-happened")), "tasks[1].id: duplicate");
    has(await featuredErrors((fm) => void (fm.tasks[1].title = "")), "tasks[1].title: required");
    has(
      await featuredErrors((fm) => void ([fm.tasks[1], fm.tasks[2]] = [fm.tasks[2], fm.tasks[1]])),
      `tasks: a Featured room has these tasks in this order: ${FEATURED_TASKS.join(", ")}`,
    );
  });

  it("checks questions: every question has an answer", async () => {
    const q = (fm: RoomFm) => fm.tasks[0].questions[0];
    has(await featuredErrors((fm) => drop(q(fm), "answers")), "tasks[0].questions[0].answers: every question needs at least one answer hash");
    has(await featuredErrors((fm) => void (q(fm).answers = ["2024"])), "tasks[0].questions[0].answers[0]: must be a hash from npm run content:hash");
    has(await featuredErrors((fm) => void (q(fm).salt = "abc")), "tasks[0].questions[0].salt: 32 hex characters");
    has(await featuredErrors((fm) => void (q(fm).kind = "essay")), "tasks[0].questions[0].kind: must be one of text, choice, flag");
    has(await featuredErrors((fm) => void (q(fm).prompt = "")), "tasks[0].questions[0].prompt: required");
    has(await featuredErrors((fm) => drop(q(fm), "hint")), "tasks[0].questions[0].hint: required");
    has(await featuredErrors((fm) => void (fm.tasks[7].questions[0].id = "year")), "tasks[7].questions[0].id: duplicate");
    has(await featuredErrors((fm) => void (q(fm).options = [{ value: "a", label: "A" }])), "tasks[0].questions[0].options: only choice questions have options");
  });

  it("checks choice questions have exactly one right option", async () => {
    const q = (fm: RoomFm) => fm.tasks[7].questions[0];
    has(await featuredErrors((fm) => void q(fm).options.pop()), "tasks[7].questions[0].options: at least 2 options");
    has(await featuredErrors((fm) => void (q(fm).options[1].value = "choice-3")), "tasks[7].questions[0]: no option matches an answer hash");
    has(await featuredErrors((fm) => void (q(fm).answers = [q(fm).answers[0], q(fm).answers[0]])), "tasks[7].questions[0].answers[1]: listed twice");
    // Two options whose values both hash to an answer = more than one right answer (DESIGN §9.6).
    has(
      await featuredErrors((fm) => void (q(fm).answers = [q(fm).answers[0], "02c5d8f7f973debac283b995cde868d05e0fda9bc15b304c81cbfc97b7a54e4a"])),
      "tasks[7].questions[0]: 2 options match an answer hash; a choice question has exactly one right option",
    );
    has(await featuredErrors((fm) => void (q(fm).options[0].value = "choice-2")), "tasks[7].questions[0].options[1].value: listed twice");
    has(await featuredErrors((fm) => void (q(fm).options[0].label = "")), "tasks[7].questions[0].options[0].label: required");
  });
});

describe("body", () => {
  it("needs one ## section per task, in order, with the task's title", async () => {
    has(await featuredErrors((_fm, body) => body.replace("## Timeline", "## When")), 'body: section 5 is "When", but task 5 is "Timeline"');
    has(await featuredErrors((_fm, body) => body.replace("## Quiz\n", "")), "body: 7 ## sections for 8 tasks");
    has(await featuredErrors((_fm, body) => `# Title\n${body}`), /line \d+: no # headings; the title comes from the frontmatter/);
  });

  it("refuses raw HTML outside code", async () => {
    has(await featuredErrors((_fm, body) => body.replace("Text.", "<img src=x onerror=alert(1)>")), "raw HTML is not allowed");
    has(await featuredErrors((_fm, body) => body.replace("Text.", "<!-- note -->")), "raw HTML is not allowed");
    expect(await featuredErrors((_fm, body) => body.replace("Text.", "`<b>` and 1 < 2"))).toEqual([]);
  });

  it("checks external links", async () => {
    const link = (url: string) => (_fm: unknown, body: string) => body.replace("Text.", `[x](${url})`);
    has(await featuredErrors(link("http://example.org/")), 'link "http://example.org/": external links must use https://');
    has(await featuredErrors(link("javascript:alert(1)")), 'link "javascript:alert(1)": external links must use https://');
    has(await featuredErrors(link("mailto:a@b.org")), "external links must use https://");
    has(await featuredErrors(link("https://user:pw@example.org/")), "not a well-formed https:// link");
    has(await featuredErrors(link("https://localhost/")), "not a well-formed https:// link");
    has(await featuredErrors(link("https://exploit-db.com/x")), "exploit-db.com is an exploit or proof-of-concept site");
    has(await featuredErrors(link("https://gist.github.com/a/b")), "gist.github.com is an exploit or proof-of-concept site");
    has(await featuredErrors((_fm, body) => body.replace("Text.", "see http://example.org/ for more")), 'link "http://example.org/": external links must use https://');
    has(await featuredErrors((_fm, body) => body.replace("Text.", "[x][r]\n\n[r]: http://example.org/")), 'link "http://example.org/"');
    has(await featuredErrors((_fm, body) => body.replace("Text.", "![logo](https://example.org/logo.png)")), "images must be files in content/");
    expect(await featuredErrors(link("https://nvd.nist.gov/vuln/detail/CVE-2024-6670"))).toEqual([]);
    expect(await featuredErrors((_fm, body) => body.replace("Text.", "<https://www.cisa.gov/known-exploited-vulnerabilities-catalog>"))).toEqual([]);
  });

  it("checks internal links", async () => {
    const link = (url: string) => (_fm: unknown, body: string) => body.replace("Text.", `[x](${url})`);
    has(await featuredErrors(link("../../../../README.md")), "links must stay inside the content folder");
    has(await featuredErrors(link("../fundamentals/%E0%A4%A.md")), "not a well-formed link");
    has(await featuredErrors(link("#task-nope")), 'link "#task-nope": no task "nope" in this room');
    has(await featuredErrors(link("../fundamentals/sample-basics.md#task-nope")), 'no task "nope" in that room');
    has(await featuredErrors(link("/secret/")), 'link "/secret/": not a known site page');
    has(await featuredErrors(link("/room/CVE-2024/")), "not a known site page");
    has(await featuredErrors(link("/fundamentals/no-such-room/")), "not a known site page");
    expect(await featuredErrors(link("/explore/"))).toEqual([]);
    expect(await featuredErrors(link("/fundamentals/sample-basics/"))).toEqual([]);
    expect(await featuredErrors(link("/concepts/sample-concept/#task-what-it-is"))).toEqual([]);
    // Learning paths (T21): /paths/<id>/ when content/paths/<id>.yaml exists.
    expect(await featuredErrors(link("/paths/sample/"))).toEqual([]);
    has(await featuredErrors(link("/paths/no-such-path/")), "not a known site page");
    has(await featuredErrors(link("/paths/../secret/")), "not a known site page");
  });

  it("checks links whose text wraps onto the next line", async () => {
    const wrapped = (url: string) => (_fm: unknown, body: string) => body.replace("Text.", `See [the basics\nroom](${url}).`);
    has(await featuredErrors(wrapped("../fundamentals/no-such-room.md")), 'link "../fundamentals/no-such-room.md": file not found');
    has(await featuredErrors(wrapped("http://example.org/")), "external links must use https://");
    expect(await featuredErrors(wrapped("../fundamentals/sample-basics.md"))).toEqual([]);
  });

  it("gives line numbers of the room file", async () => {
    const text = readFileSync(join(BROKEN, "featured", "broken-room.md"), "utf8");
    const line = text.split(/\r?\n/).findIndex((l) => l.includes("http://www.cve.org/")) + 1;
    const errors = await checkRoom(text, join(BROKEN, "featured", "broken-room.md"), loadContext(REPO, BROKEN));
    has(errors, `line ${line}: link "http://www.cve.org/"`);
  });
});

describe("scenarios of real rooms", () => {
  const registries: Record<string, MatcherRegistry> = { sqli: sqliMatchers, xss: xssMatchers, traversal: traversalMatchers };
  it("every scenario a room names is valid for its engine", () => {
    const rooms = [...listRoomFiles(join(REPO, "content")), ...listRoomFiles(VALID)];
    let checked = 0;
    for (const file of rooms) {
      const parsed = parseRoom(readFileSync(file, "utf8"));
      if (!parsed.ok) continue;
      const fm = parsed.frontmatter as { engine?: string; scenario?: string };
      if (!fm.scenario || !fm.engine) continue;
      const registry = registries[fm.engine];
      expect(registry, `${file}: engine ${fm.engine} has no matchers yet`).toBeDefined();
      const result = validateScenario(JSON.parse(readFileSync(join(REPO, fm.scenario), "utf8")), registry);
      expect(result.ok, `${file}: ${JSON.stringify(result)}`).toBe(true);
      checked++;
    }
    expect(checked).toBeGreaterThanOrEqual(2);
  });
});

describe("CLIs", () => {
  const node = (script: string, args: string[]) =>
    spawnSync(process.execPath, [join(SITE, "scripts", script), ...args], { cwd: SITE, encoding: "utf8" });

  it("content:check exits 1 with clear messages for the broken room", () => {
    const run = node("content-check.ts", ["--content", BROKEN]);
    expect(run.status).toBe(1);
    expect(run.stderr).toContain("site/tests/fixtures/content/broken/featured/broken-room.md");
    expect(run.stderr).toContain("a Featured room must cite at least one official source");
    expect(run.stderr).toMatch(/content:check: \d+ problems? in 1 of 1 rooms/);
  });

  it("content:check exits 0 for valid rooms and for the repository content", () => {
    const valid = node("content-check.ts", ["--content", VALID]);
    expect(valid.stderr).toBe("");
    expect(valid.status).toBe(0);
    expect(valid.stdout).toContain("content:check: 3 rooms OK");
    const repo = node("content-check.ts", []);
    expect(repo.status, repo.stderr).toBe(0);
  });

  it("content:check refuses a content folder that does not exist", () => {
    const run = node("content-check.ts", ["--content", join(FIXTURES, "no-such-folder")]);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain("not a folder");
  });

  it("content:check refuses unknown options", () => {
    const run = node("content-check.ts", ["--online"]);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain("usage:");
  });

  it("content:hash prints a salt and hashes that T14's checkAnswer accepts", async () => {
    const run = node("content-hash.ts", ["  Command  Injection ", "cmdi"]);
    expect(run.status, run.stderr).toBe(0);
    const out = parseYaml(run.stdout) as { salt: string; answers: string[] };
    expect(out.salt).toMatch(/^[0-9a-f]{32}$/);
    expect(out.answers).toHaveLength(2);
    expect(await checkAnswer(out, "command injection")).toBe(true);
    expect(await checkAnswer(out, "CMDI")).toBe(true);
    expect(await checkAnswer(out, "sqli")).toBe(false);
  });

  it("content:hash reuses a given salt", async () => {
    const salt = "c0ffee00c0ffee00c0ffee00c0ffee00";
    const out = parseYaml(execFileSync(process.execPath, [join(SITE, "scripts", "content-hash.ts"), "--salt", salt, "example answer"], { encoding: "utf8" })) as {
      salt: string;
      answers: string[];
    };
    expect(out).toEqual({ salt, answers: [await hashAnswer(salt, "example answer")] });
  });

  it("content:hash refuses empty, too long or missing answers and bad salts", () => {
    expect(node("content-hash.ts", []).status).toBe(2);
    expect(node("content-hash.ts", ["   "]).status).toBe(2);
    expect(node("content-hash.ts", ["x".repeat(201)]).status).toBe(2);
    expect(node("content-hash.ts", ["--salt", "xyz", "a"]).status).toBe(2);
    expect(node("content-hash.ts", ["--salt"]).status).toBe(2);
  });
});
