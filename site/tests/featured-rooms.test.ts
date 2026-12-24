// T22: the three Featured rooms (content/featured/*.md): loading them for the site, their tailored
// scenarios, their quiz answers, sources and the ethics rules for their text.
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { checkAnswer } from "../src/lib/answers";
import { featuredRoomHrefs, loadContentRooms, loadPath, type ContentRoomData } from "../src/lib/content";
import type { Block, Inline } from "../src/lib/markdown";

const SITE = fileURLToPath(new URL("..", import.meta.url));
const REPO = join(SITE, "..");
const tmp: string[] = [];
afterAll(() => tmp.forEach((d) => rmSync(d, { recursive: true, force: true })));

const ROOMS = { "cve-2024-6670": ["CVE-2024-6670", "sqli"], "cve-2020-11023": ["CVE-2020-11023", "xss"], "cve-2021-41773": ["CVE-2021-41773", "traversal"] } as const;
const TASKS = ["what-happened", "who-is-affected", "how-it-works", "lab", "timeline", "detection", "fix", "quiz"];

/** The intended answer of every question (hashed in the room files), to prove each hash is right. */
const ANSWERS: Record<string, Record<string, string[]>> = {
  "cve-2024-6670": {
    "who-could": ["choice-2"],
    "fixed-version": ["2024.0.0", "24.0.0"],
    "root-cause": ["choice-1"],
    first: ["choice-1"],
    sign: ["choice-3"],
    "code-fix": ["choice-2"],
    cwe: ["89", "CWE-89"],
    "kev-means": ["choice-1"],
    "fixed-mode": ["choice-3"],
  },
  "cve-2020-11023": {
    "even-after": ["choice-2"],
    "fixed-version": ["3.5.0"],
    "root-cause": ["choice-1"],
    years: ["choice-3"],
    check: ["choice-2"],
    "code-fix": ["choice-3"],
    cwe: ["79", "CWE-79"],
    stored: ["choice-1"],
    filter: ["choice-2"],
  },
  "cve-2021-41773": {
    protected: ["choice-1"],
    version: ["2.4.49"],
    "dot-dot": ["choice-2"],
    "follow-up": ["CVE-2021-42013", "cve-2021-42013"],
    check: ["choice-3"],
    "fixed-version": ["2.4.51"],
    cwe: ["22", "CWE-22"],
    "fixed-mode": ["choice-1"],
    "deny-default": ["choice-2"],
  },
};

const inlineText = (nodes: Inline[]): string => nodes.map((n) => ("text" in n ? n.text : inlineText(n.children))).join("");
const blockText = (b: Block): string => (b.type === "list" ? b.items.map(inlineText).join("\n") : b.type === "code" ? b.text : inlineText(b.children));
const roomText = (r: ContentRoomData) => [...r.intro, ...r.tasks.flatMap((t) => t.blocks)].map(blockText).join("\n");
const inlineLinks = (nodes: Inline[]): string[] =>
  nodes.flatMap((n) => (n.type === "link" ? [n.href, ...inlineLinks(n.children)] : "children" in n ? inlineLinks(n.children) : []));
const roomLinks = (r: ContentRoomData) =>
  [...r.intro, ...r.tasks.flatMap((t) => t.blocks)].flatMap((b) => (b.type === "list" ? b.items.flatMap(inlineLinks) : b.type === "code" ? [] : inlineLinks(b.children)));

describe("the three Featured rooms (T22)", () => {
  let rooms: ContentRoomData[];
  beforeAll(async () => {
    rooms = await loadContentRooms("featured");
  });

  it("are the owner-approved CVEs, one per MVP engine, with the eight Featured tasks", () => {
    expect(rooms.map((r) => r.id).sort()).toEqual(Object.keys(ROOMS).sort());
    for (const r of rooms) {
      const [cve, engine] = ROOMS[r.id as keyof typeof ROOMS];
      expect(r.featured, r.id).toMatchObject({ cve, engine });
      expect(r.key).toBe(`featured/${r.id}`);
      expect(r.tasks.map((t) => t.id)).toEqual(TASKS);
    }
  });

  it("carry their own tailored scenario (the file next to the room), not the engine default", () => {
    for (const r of rooms) {
      const file = JSON.parse(readFileSync(join(REPO, "content", "featured", `${r.id}.scenario.json`), "utf8"));
      const engineDefault = JSON.parse(readFileSync(join(REPO, "engines", r.featured!.engine, "scenario.json"), "utf8"));
      expect(r.featured!.scenario, r.id).toEqual(file);
      expect(r.featured!.scenario, r.id).not.toEqual(engineDefault);
    }
  });

  it("every question's hash matches its intended answer (and a wrong answer fails)", async () => {
    for (const r of rooms) {
      const questions = r.tasks.flatMap((t) => t.questions);
      expect(questions.map((q) => q.id).sort(), r.id).toEqual(Object.keys(ANSWERS[r.id]).sort());
      for (const q of questions) {
        for (const a of ANSWERS[r.id][q.id]) expect(await checkAnswer(q, a), `${r.id} ${q.id} ${a}`).toBe(true);
        expect(await checkAnswer(q, "choice-9"), `${r.id} ${q.id}`).toBe(false);
        expect(await checkAnswer(q, "wrong"), `${r.id} ${q.id}`).toBe(false);
      }
      // The lab task has no question: its flag is shown by the lab, never asked (T16 decision).
      expect(r.tasks.find((t) => t.id === "lab")!.questions, r.id).toEqual([]);
    }
  });

  it("every external link in a room is one of its sources, and every source is an official page", () => {
    const OFFICIAL =
      /^https:\/\/(?:www\.cve\.org\/CVERecord\?id=CVE-\d{4}-\d+|www\.cisa\.gov\/known-exploited-vulnerabilities-catalog\?field_cve=CVE-\d{4}-\d+|cwe\.mitre\.org\/data\/definitions\/\d+\.html|community\.progress\.com\/s\/article\/WhatsUp-Gold-Security-Bulletin-August-2024|www\.progress\.com\/network-monitoring|github\.com\/jquery\/jquery\/security\/advisories\/GHSA-[a-z0-9-]+|blog\.jquery\.com\/2020\/04\/10\/jquery-3-5-0-released\/|jquery\.com\/upgrade-guide\/3\.5\/|httpd\.apache\.org\/security\/vulnerabilities_24\.html)$/;
    for (const r of rooms) {
      const sources = new Set(r.sources.map((s) => s.url));
      for (const s of r.sources) expect(s.url, `${r.id}: ${s.url}`).toMatch(OFFICIAL);
      const links = roomLinks(r);
      for (const href of links.filter((h) => /^https:/.test(h))) expect(sources.has(href), `${r.id}: ${href}`).toBe(true);
      // Each source is used in the text, and the room links its CVE Record and its Auto Room.
      for (const url of sources) expect(links, `${r.id}: ${url}`).toContain(url);
      expect(links).toContain(`/room/${r.featured!.cve}/`);
    }
  });

  it("the text keeps the ethics rules: no payloads, real attack paths, encodings or exploit references", () => {
    const BANNED = [
      "%2e", "%2f", "passwd", "/etc/", "cgi-bin", "/bin/", "win.ini", "onerror", "onload", "alert(", "<img", "<svg", "javascript:",
      "document.cookie", "union select", "sqlmap", "metasploit", "exploit-db", "packetstorm", "proof of concept", "proof-of-concept",
      "poc", "payload", "haserrors", "/api/", "nmap", "curl ",
    ];
    for (const r of rooms) {
      const text = roomText(r).toLowerCase();
      for (const word of BANNED) expect(text.includes(word), `${r.id} contains "${word}"`).toBe(false);
      // The made-up app is named, and the lab says it is not the real product.
      expect(text, r.id).toMatch(/made-up/);
    }
  });

  it("featuredRoomHrefs maps each Featured CVE to its room page (with the base path)", () => {
    expect(featuredRoomHrefs({ base: "/cvepic/" })).toEqual({
      "CVE-2020-11023": "/cvepic/featured/cve-2020-11023/",
      "CVE-2021-41773": "/cvepic/featured/cve-2021-41773/",
      "CVE-2024-6670": "/cvepic/featured/cve-2024-6670/",
    });
  });

  it("the Beginner path now leads to the three Featured rooms", async () => {
    const path = await loadPath("beginner");
    expect(path.rooms.slice(4).map((r) => [r.key, r.href])).toEqual([
      ["featured/cve-2024-6670", "/featured/cve-2024-6670/"],
      ["featured/cve-2020-11023", "/featured/cve-2020-11023/"],
      ["featured/cve-2021-41773", "/featured/cve-2021-41773/"],
    ]);
  });
});

describe("loading a Featured room checks its scenario", () => {
  /** A tiny repository with one Featured room whose scenario file the test writes. */
  function repoWith(scenario: unknown, engine = "sqli"): string {
    const root = mkdtempSync(join(tmpdir(), "cvepic-featured-"));
    tmp.push(root);
    mkdirSync(join(root, "engines"), { recursive: true });
    mkdirSync(join(root, "pipeline"), { recursive: true });
    mkdirSync(join(root, "content", "featured"), { recursive: true });
    cpSync(join(REPO, "engines", "cwe-map.json"), join(root, "engines", "cwe-map.json"));
    cpSync(join(REPO, "pipeline", "exploit_hosts.txt"), join(root, "pipeline", "exploit_hosts.txt"));
    const room = readFileSync(join(REPO, "content", "templates", "featured.md"), "utf8")
      .replace("id: featured ", "id: sample ")
      .replace("engine: sqli ", `engine: ${engine} `)
      .replace("scenario: engines/sqli/scenario.json", "scenario: content/featured/sample.scenario.json");
    writeFileSync(join(root, "content", "featured", "sample.md"), room);
    writeFileSync(join(root, "content", "featured", "sample.scenario.json"), JSON.stringify(scenario));
    return root;
  }
  const good = () => JSON.parse(readFileSync(join(REPO, "engines", "sqli", "scenario.json"), "utf8"));

  it("a valid scenario loads", async () => {
    const root = repoWith(good());
    const [room] = await loadContentRooms("featured", { repoRoot: root });
    expect(room.featured).toMatchObject({ cve: "CVE-0000-0000", engine: "sqli" });
  });

  it("a scenario with a matcher the engine does not have fails the build", async () => {
    const bad = good();
    bad.states.start.rules[0].match.pattern = "no-such-matcher";
    await expect(loadContentRooms("featured", { repoRoot: repoWith(bad) })).rejects.toThrow(/scenario.*no-such-matcher/s);
  });

  it("an engine without a Simulation Lab fails the build", async () => {
    const other = { ...good(), engine: "cmdi" };
    await expect(loadContentRooms("featured", { repoRoot: repoWith(other, "cmdi") })).rejects.toThrow(/no Simulation Lab/);
  });
});
