// Builds the site into a temp folder and checks the static output against the
// CSP rules in CLAUDE.md / DESIGN §15.3.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { gunzipSync } from "node:zlib";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { JSDOM } from "jsdom";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import { CSP_DIRECTIVES, CSP_SCRIPT_SRC, CSP_STYLE_SRC } from "../src/lib/security";
import type { CveRecord } from "../src/lib/data-types";
import { t } from "../src/lib/i18n";
import { autoQuestionSpecs } from "../src/lib/questions";
import { readCweCatalog } from "../../engines/analyst/distractors";
import { analystPlan } from "../../engines/analyst/tasks";
import { loadContentRooms, type ContentRoomData } from "../src/lib/content";

const root = fileURLToPath(new URL("..", import.meta.url));
const SOURCE_LINKS = [
  "https://github.com/CVEProject/cvelistV5",
  "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
  "https://www.first.org/epss/",
  "https://cwe.mitre.org/",
];
// The About page (T23) also links each source's terms and CVEpiC's own repository files.
const ABOUT_LINKS = [
  "https://www.cve.org/Legal/TermsOfUse",
  "https://github.com/cisagov/kev-data",
  "https://www.first.org/epss/faq",
  "https://cwe.mitre.org/about/termsofuse.html",
  "https://github.com/TanjimTuhin/cvepic/blob/main/LICENSE",
  "https://github.com/TanjimTuhin/cvepic/blob/main/content/LICENSE",
  "https://github.com/TanjimTuhin/cvepic/security/advisories/new",
  "https://github.com/TanjimTuhin/cvepic/blob/main/SECURITY.md",
];

let out: string;
let files: string[];
/** The Fundamentals rooms (T21), by ID. */
let fundamentals: Record<string, ContentRoomData>;
const FUNDAMENTALS_ROOM = "fundamentals/what-is-a-cve/index.html";
/** The Featured rooms (T22), by ID. */
let featured: Record<string, ContentRoomData>;
const FEATURED_ROOM = "featured/cve-2024-6670/index.html";
const BEGINNER_PATH = "paths/beginner/index.html";
const read = (f: string) => readFileSync(join(out, f), "utf8");
// Static rooms are built from this data folder (T13): the pipeline's golden sample build.
const GOLDEN = fileURLToPath(new URL("../../pipeline/tests/golden/data/", import.meta.url));
const golden = (rel: string) => JSON.parse(gunzipSync(readFileSync(join(GOLDEN, rel))).toString("utf8"));
const STATIC_ROOM = "room/CVE-2021-41773/index.html";
/** All golden records by ID (every shard). */
function goldenRecords(): Record<string, { id: string; description: string; references: string[]; state: string }> {
  return Object.assign({}, ...walk(join(GOLDEN, "cve")).map((f) => golden(`cve/${f}`)));
}

function walk(dir: string, base = ""): string[] {
  return readdirSync(dir).flatMap((n) => {
    const rel = base ? `${base}/${n}` : n;
    return statSync(join(dir, n)).isDirectory() ? walk(join(dir, n), rel) : [rel];
  });
}

/** Room/page JS budget (PLAN T11, T24): uncompressed bytes of all JS a page can load (files + inline). */
const JS_BUDGET_BYTES = 200 * 1024;

/**
 * Every JS file a page can load: <script src>, modulepreload links, island component and
 * renderer URLs, then (transitively) every static and dynamic relative import in them.
 * Paths are relative to the build root.
 */
function reachableJs(doc: Document): string[] {
  const start = [
    ...[...doc.querySelectorAll("script[src]")].map((e) => e.getAttribute("src")!),
    ...[...doc.querySelectorAll("link[rel='modulepreload']")].map((e) => e.getAttribute("href")!),
    ...[...doc.querySelectorAll("astro-island")].flatMap((e) => [
      e.getAttribute("component-url")!,
      e.getAttribute("renderer-url")!,
    ]),
  ].filter(Boolean);
  const seen = new Set<string>();
  const queue = start.map((u) => u.replace(/^\//, ""));
  while (queue.length > 0) {
    const f = queue.pop()!;
    if (seen.has(f)) continue;
    expect(files, `missing JS file ${f}`).toContain(f);
    seen.add(f);
    const dir = f.includes("/") ? f.slice(0, f.lastIndexOf("/") + 1) : "";
    for (const m of read(f).matchAll(/(?:\bfrom\s*|\bimport\s*\(?\s*)["'`](\.{1,2}\/[^"'`]+\.js)["'`]/g)) {
      queue.push(new URL(m[1], `file:///${dir}`).pathname.slice(1));
    }
  }
  return [...seen];
}

beforeAll(async () => {
  out = mkdtempSync(join(tmpdir(), "cvepic-build-"));
  execFileSync(process.execPath, [join(root, "node_modules/astro/bin/astro.mjs"), "build", "--outDir", out], {
    cwd: root,
    stdio: "pipe",
    // A production build, as in the deploy workflow (not the test mode Vitest puts in process.env).
    env: { ...productionEnv(), CVEPIC_DATA_DIR: GOLDEN },
  });
  files = walk(out);
  fundamentals = Object.fromEntries((await loadContentRooms("fundamentals")).map((r) => [r.id, r]));
  featured = Object.fromEntries((await loadContentRooms("featured")).map((r) => [r.id, r]));
});
afterAll(() => rmSync(out, { recursive: true, force: true }));

describe("static build", () => {
  it("produces index.html and the theme script", () => {
    expect(files).toContain("index.html");
    expect(files).toContain("theme.js");
  });

  it("every page's footer shows the data build date from meta.json.gz (T25)", () => {
    const updated: string = golden("meta.json.gz").updated;
    const pages = files.filter((f) => f.endsWith(".html"));
    expect(pages.length).toBeGreaterThan(5);
    for (const f of pages) {
      const doc = new JSDOM(read(f)).window.document;
      const time = doc.querySelector('footer [data-slot="last-updated"] time');
      expect(time?.getAttribute("datetime"), f).toBe(updated);
      expect(time?.textContent, f).toBe(updated);
    }
  });

  it("leaves the dev-only pages out of the production build", () => {
    expect(files.filter((f) => f.startsWith("dev/") || f.includes("/dev/"))).toEqual([]);
    for (const f of files.filter((f) => f.endsWith(".html"))) expect(read(f), f).not.toContain("data-component=");
  });

  it("the CSP config is the CLAUDE.md policy", () => {
    expect([...CSP_DIRECTIVES]).toEqual(["default-src 'self'", "object-src 'none'", "base-uri 'self'"]);
    expect(CSP_SCRIPT_SRC).toEqual(["'self'"]);
    expect(CSP_STYLE_SRC).toEqual(["'self'"]);
  });

  describe.each([
    "index.html",
    "explore/index.html",
    STATIC_ROOM,
    "404.html",
    "me/index.html",
    FUNDAMENTALS_ROOM,
    BEGINNER_PATH,
    "featured/cve-2024-6670/index.html",
    "featured/cve-2020-11023/index.html",
    "featured/cve-2021-41773/index.html",
    "about/index.html",
  ])("%s", (page) => {
    let doc: Document;
    let csp: Map<string, string[]>;
    const sha = (text: string) => `'sha256-${createHash("sha256").update(text).digest("base64")}'`;
    beforeAll(() => {
      doc = new JSDOM(read(page)).window.document;
      const metas = doc.querySelectorAll('meta[http-equiv="content-security-policy" i]');
      expect(metas).toHaveLength(1);
      csp = new Map(
        metas[0]
          .getAttribute("content")!
          .split(";")
          .map((d) => d.trim().split(/\s+/))
          .filter((d) => d[0])
          .map(([name, ...values]) => [name, values]),
      );
    });

    it("CSP is CLAUDE.md's policy plus sha256 hashes only", () => {
      expect([...csp.keys()].sort()).toEqual(["base-uri", "default-src", "object-src", "script-src", "style-src"]);
      expect(csp.get("default-src")).toEqual(["'self'"]);
      expect(csp.get("object-src")).toEqual(["'none'"]);
      expect(csp.get("base-uri")).toEqual(["'self'"]);
      for (const d of ["script-src", "style-src"]) {
        const [first, ...rest] = csp.get(d)!;
        expect(first).toBe("'self'");
        for (const v of rest) expect(v, d).toMatch(/^'sha256-[A-Za-z0-9+/]+=*'$/);
      }
    });

    it("every inline script and style is allowed by a hash", () => {
      for (const s of doc.querySelectorAll("script:not([src])")) {
        expect(csp.get("script-src"), s.textContent!.slice(0, 80)).toContain(sha(s.textContent!));
      }
      for (const s of doc.querySelectorAll("style")) {
        expect(csp.get("style-src"), s.textContent!.slice(0, 80)).toContain(sha(s.textContent!));
      }
    });

    it("only theme.js and the favicon come before the CSP meta", () => {
      // A <meta> CSP covers only what follows it. Astro puts it at the end of <head>;
      // theme.js and favicon.svg (same-origin, fixed paths) are the only resources before it.
      const kids = [...doc.head.children];
      const cspAt = kids.findIndex((e) => e.matches('meta[http-equiv="content-security-policy" i]'));
      const before = kids.slice(0, cspAt).filter((e) => e.matches("script, link, style"));
      expect(before.map((e) => [e.tagName, e.getAttribute("src") ?? e.getAttribute("href")])).toEqual([
        ["LINK", "/favicon.svg"],
        ["SCRIPT", "/theme.js"],
      ]);
    });

    it("has a referrer policy", () => {
      expect(doc.querySelector('meta[name="referrer"]')?.getAttribute("content")).toBe(
        "strict-origin-when-cross-origin",
      );
    });

    it("has no style attributes (style-src has no 'unsafe-inline')", () => {
      expect(doc.querySelectorAll("[style]")).toHaveLength(0);
    });

    it("has no inline event handlers", () => {
      for (const el of doc.querySelectorAll("*")) {
        for (const a of el.getAttributeNames()) expect(a.startsWith("on"), `${el.tagName} ${a}`).toBe(false);
      }
    });

    it("loads theme.js in <head>, blocking (no defer/async)", () => {
      const s = doc.head.querySelector('script[src="/theme.js"]');
      expect(s).not.toBeNull();
      expect(s!.hasAttribute("defer")).toBe(false);
      expect(s!.hasAttribute("async")).toBe(false);
      expect(s!.getAttribute("type")).toBeNull();
    });

    it("links to no other site except the data sources (rooms: + the record's https references and MITRE CWE pages; hand-written rooms: + their sources)", () => {
      const urls = [...doc.querySelectorAll("[href], [src]")].map(
        (e) => e.getAttribute("href") ?? e.getAttribute("src")!,
      );
      const content = /^(fundamentals|featured)\/([a-z0-9-]+)\//.exec(page);
      if (content) {
        const sources = (content[1] === "featured" ? featured : fundamentals)[content[2]].sources.map((s) => s.url);
        for (const u of urls.filter((u) => /^[a-z]+:/i.test(u) || u.startsWith("//"))) {
          expect(SOURCE_LINKS.includes(u) || sources.includes(u), u).toBe(true);
        }
        return;
      }
      if (page === "about/index.html") {
        for (const u of urls.filter((u) => /^[a-z]+:/i.test(u) || u.startsWith("//"))) {
          expect(SOURCE_LINKS.includes(u) || ABOUT_LINKS.includes(u), u).toBe(true);
        }
        return;
      }
      const id = /^room\/(CVE-[0-9-]+)\//.exec(page)?.[1];
      const refs = id ? goldenRecords()[id].references : [];
      for (const u of urls) {
        if (!/^[a-z]+:/i.test(u) && !u.startsWith("//")) continue;
        if (SOURCE_LINKS.includes(u)) continue;
        expect(id, u).toBeDefined();
        expect(u, u).toMatch(/^https:\/\//);
        expect(refs.includes(u) || /^https:\/\/cwe\.mitre\.org\/data\/definitions\/[1-9][0-9]*\.html$/.test(u), u).toBe(true);
      }
    });
  });

  it.each([
    ["Home", "index.html", /HomeData/],
    ["Explore", "explore/index.html", /Explore/],
    ["Static room", STATIC_ROOM, /Room/],
    ["Static room with the SQL Injection lab", "room/CVE-2024-6670/index.html", /Room/],
    ["Client room (404 page)", "404.html", /ClientRoom/],
    ["My progress", "me/index.html", /MyProgress/],
    ["Fundamentals room", FUNDAMENTALS_ROOM, /ContentRoom/],
    ["Beginner path", BEGINNER_PATH, /ThemeToggle/],
    ["Featured room (SQL Injection lab)", FEATURED_ROOM, /FeaturedRoom/],
    ["Featured room (XSS lab)", "featured/cve-2020-11023/index.html", /FeaturedRoom/],
    ["Featured room (Path Traversal lab)", "featured/cve-2021-41773/index.html", /FeaturedRoom/],
    ["About", "about/index.html", /ThemeToggle/],
  ])("%s loads under 200 KB of JavaScript (everything it can reach, uncompressed)", (_name, page, island) => {
    const js = reachableJs(new JSDOM(read(page)).window.document);
    expect(js.length).toBeGreaterThan(1);
    expect(js.some((f) => island.test(f)), js.join(", ")).toBe(true);
    // The walk must not miss a file: every relative .js path named in a reached file (any
    // quote style, e.g. Vite's import(`./x.js`)) is itself reached.
    for (const f of js) {
      const dir = f.includes("/") ? f.slice(0, f.lastIndexOf("/") + 1) : "";
      for (const m of read(f).matchAll(/["'`](\.{1,2}\/[^"'`]+\.js)["'`]/g)) {
        expect(js, `${f} names ${m[1]}`).toContain(new URL(m[1], `file:///${dir}`).pathname.slice(1));
      }
    }
    const doc = new JSDOM(read(page)).window.document;
    const inline = [...doc.querySelectorAll("script:not([src])")].reduce(
      (sum, s) => sum + Buffer.byteLength(s.textContent ?? ""),
      0,
    );
    const bytes = js.reduce((sum, f) => sum + statSync(join(out, f)).size, inline);
    expect(bytes).toBeLessThan(JS_BUDGET_BYTES);
  });

  describe("Fundamentals rooms and the Beginner path (T21)", () => {
    const ids = ["what-is-a-cve", "reading-a-cvss-score", "cwe-and-weakness-types", "kev-and-epss"];

    it("each Fundamentals room is a static page with its whole text, as elements and text only", () => {
      expect(Object.keys(fundamentals).sort()).toEqual([...ids].sort());
      expect(files.filter((f) => f.startsWith("fundamentals/")).sort()).toEqual(ids.map((id) => `fundamentals/${id}/index.html`).sort());
      for (const id of ids) {
        const doc = new JSDOM(read(`fundamentals/${id}/index.html`)).window.document;
        const room = doc.querySelector("main article.room")!;
        expect([...doc.querySelectorAll("h1")].map((h) => h.textContent), id).toEqual([fundamentals[id].title]);
        expect(doc.querySelector("main")!.textContent).toContain(t("room.ethics"));
        for (const task of fundamentals[id].tasks) {
          const panel = doc.getElementById(`task-${task.id}-panel`);
          expect(panel, `${id} ${task.id}`).not.toBeNull();
          // every link of the Markdown became an element: no "[text](url)" is left as text
          expect(panel!.textContent, `${id} ${task.id}`).not.toMatch(/\]\(|\*\*/);
        }
        expect(room.querySelector("script, style, iframe, object, embed"), id).toBeNull();
        for (const el of room.querySelectorAll("*")) for (const a of el.getAttributeNames()) expect(a.startsWith("on"), `${id} ${a}`).toBe(false);
        for (const a of room.querySelectorAll("a[href^='https:']")) expect(a.getAttribute("rel"), id).toBe("noopener noreferrer");
        // every site link in the room points to a page of this build
        for (const a of room.querySelectorAll("a[href^='/']")) {
          const href = a.getAttribute("href")!.split("#")[0];
          expect(files, `${id} links to ${href}`).toContain(`${href.slice(1)}index.html`);
        }
      }
    });

    it("the Beginner path page lists the 4 Fundamentals rooms and the 3 Featured rooms, each built", () => {
      const doc = new JSDOM(read(BEGINNER_PATH)).window.document;
      const links = [...doc.querySelectorAll("ol.path-rooms > li h3 a")].map((a) => a.getAttribute("href")!);
      expect(links).toEqual([
        ...ids.map((id) => `/fundamentals/${id}/`),
        "/featured/cve-2024-6670/",
        "/featured/cve-2020-11023/",
        "/featured/cve-2021-41773/",
      ]);
      for (const href of links) expect(files).toContain(`${href.slice(1)}index.html`);
      expect(doc.querySelectorAll("main astro-island")).toHaveLength(0);
    });

    it("the Home page's Beginner path link has its page now", () => {
      const home = new JSDOM(read("index.html")).window.document;
      expect(home.querySelector("a[href='/paths/beginner/']")).not.toBeNull();
      expect(files).toContain(BEGINNER_PATH);
    });
  });

  describe("Featured rooms (T22)", () => {
    const LAB: Record<string, string> = { sqli: ".sqli-lab", xss: ".xss-lab", traversal: ".traversal-lab" };

    it("each Featured room is a static page with its whole text and its engine's lab, as elements and text only", () => {
      const ids = Object.keys(featured).sort();
      expect(ids).toEqual(["cve-2020-11023", "cve-2021-41773", "cve-2024-6670"]);
      expect(files.filter((f) => f.startsWith("featured/")).sort()).toEqual(ids.map((id) => `featured/${id}/index.html`));
      for (const id of ids) {
        const doc = new JSDOM(read(`featured/${id}/index.html`)).window.document;
        const room = doc.querySelector("main article.room")!;
        expect([...doc.querySelectorAll("h1")].map((h) => h.textContent), id).toEqual([featured[id].title]);
        expect(doc.querySelector("main")!.textContent).toContain(t("room.ethics"));
        for (const task of featured[id].tasks) {
          const panel = doc.getElementById(`task-${task.id}-panel`);
          expect(panel, `${id} ${task.id}`).not.toBeNull();
          expect(panel!.textContent, `${id} ${task.id}`).not.toMatch(/\]\(|\*\*/);
        }
        const lab = doc.getElementById("task-lab-panel")!;
        expect(lab.querySelector(`${LAB[featured[id].featured!.engine]} .fake-browser`), id).not.toBeNull();
        expect(room.querySelector("script, style, iframe, object, embed"), id).toBeNull();
        for (const el of room.querySelectorAll("*")) for (const a of el.getAttributeNames()) expect(a.startsWith("on"), `${id} ${a}`).toBe(false);
        for (const a of room.querySelectorAll("a[href^='https:']")) expect(a.getAttribute("rel"), id).toBe("noopener noreferrer");
        for (const a of room.querySelectorAll("a[href^='/']")) {
          const href = a.getAttribute("href")!.split("#")[0];
          // /room/<id>/ pages exist for KEV/Featured CVEs of the data; others are served by 404.html.
          if (/^\/room\/CVE-/.test(href) && !files.includes(`${href.slice(1)}index.html`)) continue;
          expect(files, `${id} links to ${href}`).toContain(`${href.slice(1)}index.html`);
        }
      }
    });

    it("the static Auto Rooms of the three CVEs link to their Featured room, and the Featured rooms link back", () => {
      for (const [id, room] of Object.entries(featured)) {
        const cve = room.featured!.cve;
        expect(files, cve).toContain(`room/${cve}/index.html`);
        const auto = new JSDOM(read(`room/${cve}/index.html`)).window.document;
        expect(auto.querySelector(`a[href='/featured/${id}/']`), cve).not.toBeNull();
        const page = new JSDOM(read(`featured/${id}/index.html`)).window.document;
        expect(page.querySelector(`main a[href='/room/${cve}/']`), id).not.toBeNull();
      }
    });

    it("Home's Featured row gets the Featured room pages (island props)", () => {
      const home = new JSDOM(read("index.html")).window.document;
      const island = [...home.querySelectorAll("astro-island")].find((i) => i.getAttribute("component-url")?.includes("HomeData"))!;
      for (const id of Object.keys(featured)) expect(island.getAttribute("props"), id).toContain(`/featured/${id}/`);
    });

    it("the tailored flags are in the Featured pages only, not in the shared Auto Room bundles", () => {
      const flags = ["FLAG{quillmoor-open-shelf}", "FLAG{fernhollow-attribute-script}", "FLAG{thistledown-outside-the-folder}"];
      for (const f of files.filter((f) => f.endsWith(".js"))) for (const flag of flags) expect(read(f).includes(flag), `${f} ${flag}`).toBe(false);
    });
  });

  describe("SQL Injection lab (T16)", () => {
    it("the CWE-89 room of the golden data has the lab in its HTML; a traversal room does not", () => {
      const sqli = new JSDOM(read("room/CVE-2024-6670/index.html")).window.document;
      const lab = sqli.getElementById("task-lab-panel")!;
      expect(lab.querySelector(".sqli-lab .fake-browser")).not.toBeNull();
      expect(lab.textContent).toContain(t("engine.sqli.intro"));
      expect(lab.querySelector("script")).toBeNull();
      expect(sqli.querySelector("main")!.textContent).toContain(t("room.ethics"));
      const other = new JSDOM(read(STATIC_ROOM)).window.document.getElementById("task-lab-panel")!;
      expect(other.querySelector(".sqli-lab")).toBeNull();
    });
  });

  describe("Path Traversal lab (T18)", () => {
    it("the CWE-22 room of the golden data has the traversal lab in its HTML, with no script and the ethics notice", () => {
      const doc = new JSDOM(read(STATIC_ROOM)).window.document;
      const lab = doc.getElementById("task-lab-panel")!;
      expect(lab.querySelector(".traversal-lab .fake-browser")).not.toBeNull();
      expect(lab.querySelector(".traversal-lab .fake-terminal")).not.toBeNull();
      expect(lab.querySelector(".sqli-lab, .xss-lab")).toBeNull();
      expect(lab.textContent).toContain(t("engine.traversal.intro"));
      expect(lab.querySelector("script")).toBeNull();
      expect(doc.querySelector("main")!.textContent).toContain(t("room.ethics"));
      const other = new JSDOM(read("room/CVE-2024-6670/index.html")).window.document.getElementById("task-lab-panel")!;
      expect(other.querySelector(".traversal-lab")).toBeNull();
    });
  });

  describe("XSS lab (T17)", () => {
    it("the CWE-79 room of the golden data has the XSS lab in its HTML, with no script and the ethics notice", () => {
      const doc = new JSDOM(read("room/CVE-2020-11023/index.html")).window.document;
      const lab = doc.getElementById("task-lab-panel")!;
      expect(lab.querySelector(".xss-lab .fake-browser")).not.toBeNull();
      expect(lab.querySelector(".sqli-lab")).toBeNull();
      expect(lab.textContent).toContain(t("engine.xss.intro"));
      expect(lab.querySelector("script")).toBeNull();
      expect(doc.querySelector("main")!.textContent).toContain(t("room.ethics"));
      const other = new JSDOM(read(STATIC_ROOM)).window.document.getElementById("task-lab-panel")!;
      expect(other.querySelector(".xss-lab")).toBeNull();
    });
  });

  describe("rooms (T13)", () => {
    it("every KEV and Featured CVE of the data has a static room with its record as text", () => {
      const ids = new Set<string>([
        ...golden("lists/kev.json.gz").cves.map((c: { id: string }) => c.id),
        ...golden("lists/featured.json.gz").cves.map((c: { id: string }) => c.id),
      ]);
      expect(ids.size).toBe(6);
      const records = goldenRecords();
      for (const id of ids) {
        const page = `room/${id}/index.html`;
        expect(files, page).toContain(page);
        const doc = new JSDOM(read(page)).window.document;
        expect([...doc.querySelectorAll("h1")].map((h) => h.textContent), id).toEqual([id]);
        expect(doc.getElementById("task-summary-panel")!.textContent, id).toContain(records[id].description);
        expect(doc.querySelector("main")!.textContent).toContain(
          "For learning only. Trying this on systems you do not own or have permission to test is illegal.",
        );
      }
      expect(files.filter((f) => f.startsWith("room/")).sort()).toEqual([...ids].map((id) => `room/${id}/index.html`).sort());
    });

    it("other IDs get no static page; the 404 page renders them in the browser", () => {
      for (const id of ["CVE-2018-0845", "CVE-2021-24869", "CVE-2000-1248"]) {
        expect(files).not.toContain(`room/${id}/index.html`);
      }
      const doc = new JSDOM(read("404.html")).window.document;
      const islands = [...doc.querySelectorAll("astro-island")].map((i) => i.getAttribute("component-url") ?? "");
      expect(islands.filter((u) => /ClientRoom/.test(u))).toHaveLength(1);
      expect(doc.querySelector('meta[name="robots"]')?.getAttribute("content")).toBe("noindex");
    });

    it("asset URLs are absolute, so the 404 page works at any path", () => {
      const doc = new JSDOM(read("404.html")).window.document;
      for (const e of doc.querySelectorAll("[href], [src], astro-island")) {
        for (const a of ["href", "src", "component-url", "renderer-url"]) {
          const v = e.getAttribute(a);
          if (v && !v.startsWith("#")) expect(v, `${e.tagName} ${a}`).toMatch(/^(\/|https:\/\/)/);
        }
      }
    });
  });

  describe("answers (T14)", () => {
    // Auto Room questions are made and hashed in the browser from the record; no question,
    // answer or answer hash is written into the HTML, and no answer is a literal in the JS.
    const staticRooms = () => files.filter((f) => /^room\/CVE-[0-9-]+\/index\.html$/.test(f));
    const recordOf = (page: string) => goldenRecords()[/^room\/(CVE-[0-9-]+)\//.exec(page)![1]] as unknown as CveRecord;

    it("no typed answer of any static room appears in the built JS", () => {
      const js = files.filter((f) => f.endsWith(".js")).map((f) => [f, read(f)] as const);
      expect(staticRooms().length).toBe(6);
      let checked = 0;
      for (const page of staticRooms()) {
        for (const spec of autoQuestionSpecs(recordOf(page)).filter((s) => s.kind !== "choice")) {
          for (const answer of spec.accept.filter((a) => a.length > 2)) {
            const literal = new RegExp(`(?<![0-9A-Za-z-])${answer.replace(/[-]/g, "\\-")}(?![0-9A-Za-z-])`, "i");
            for (const [f, text] of js) expect(literal.test(text), `${page} ${spec.id} answer in ${f}`).toBe(false);
            checked++;
          }
        }
      }
      expect(checked).toBeGreaterThanOrEqual(6);
    });

    it("no generated Analyst Lab answer (T19) of any golden engine-less room appears in the built JS", () => {
      const js = files.filter((f) => f.endsWith(".js")).map((f) => [f, read(f)] as const);
      const catalog = readCweCatalog(golden("cwe.json.gz"))!;
      const rooms = Object.values(goldenRecords()).filter((r) => r.state === "PUBLISHED" && (r as unknown as CveRecord).engine === null);
      expect(rooms.length).toBeGreaterThanOrEqual(3);
      let checked = 0;
      for (const record of rooms) {
        const plan = analystPlan(record as unknown as CveRecord, catalog)!;
        for (const spec of plan.specs) {
          const right = spec.options!.find((o) => spec.accept.includes(o.value))!;
          // the accepted (opaque) value, and the right label when it comes from the data (CWE names)
          const secrets = [...spec.accept, ...(spec.group === "weakness" ? [right.label] : [])];
          for (const secret of secrets) {
            for (const [f, text] of js) expect(text.includes(secret), `${record.id} ${spec.id} answer in ${f}`).toBe(false);
            checked++;
          }
        }
      }
      expect(checked).toBeGreaterThanOrEqual(8);
    });

    it("static rooms and the 404 page carry no question data (prompts, salts, hashes)", () => {
      for (const page of [...staticRooms(), "404.html"]) {
        const html = read(page);
        expect(html, page).not.toMatch(/[0-9a-f]{64}/);
        expect(html, page).not.toContain(t("questions.year.prompt"));
        expect(html, page).not.toContain(t("questions.kev.prompt"));
        expect(html, page).not.toContain(t("engine.analyst.exploited.prompt"));
        expect(html, page).not.toMatch(/&quot;salt&quot;|"salt"|&quot;answers&quot;|"answers"/);
        expect(new JSDOM(html).window.document.querySelector(".question"), page).toBeNull();
      }
    });
  });

  it("ships /.well-known/security.txt (RFC 9116) pointing at GitHub, not an e-mail address", () => {
    expect(files).toContain(".well-known/security.txt");
    const txt = read(".well-known/security.txt");
    const fields = txt
      .split(/\r?\n/)
      .filter((l) => l && !l.startsWith("#"))
      .map((l) => [l.slice(0, l.indexOf(":")), l.slice(l.indexOf(":") + 1).trim()]);
    expect(fields).toEqual([
      ["Contact", "https://github.com/TanjimTuhin/cvepic/security/advisories/new"],
      ["Expires", "2027-12-01T00:00:00.000Z"],
      ["Policy", "https://github.com/TanjimTuhin/cvepic/blob/main/SECURITY.md"],
      ["Preferred-Languages", "en"],
    ]);
    // RFC 9116 §2.5.5: Expires should be less than a year ahead (written on 2026-12-24).
    const expires = Date.parse(fields[1][1]);
    expect(expires - Date.parse("2026-12-24T00:00:00Z")).toBeLessThan(365 * 24 * 3600 * 1000);
    expect(txt).not.toMatch(/mailto:|@/);
  });

  it("CSS and JS load nothing from other sites", () => {
    for (const f of files.filter((f) => /\.(css|js)$/.test(f))) {
      const text = read(f);
      expect(text, f).not.toMatch(/url\(\s*["']?(https?:)?\/\//);
      expect(text, f).not.toMatch(/@import\s+(url\()?["']?(https?:)?\/\//);
    }
  });

  it("self-hosts Inter and JetBrains Mono", () => {
    const css = files.filter((f) => f.endsWith(".css")).map(read).join("\n");
    expect(css).toMatch(/font-family:\s*["']?Inter/);
    expect(css).toMatch(/font-family:\s*["']?JetBrains Mono/);
    const fonts = files.filter((f) => f.endsWith(".woff2"));
    // SIL OFL 1.1 requires the licence to travel with every copy of the fonts.
    for (const [lic, name] of [
      ["fonts/Inter-OFL.txt", "The Inter Project Authors"],
      ["fonts/JetBrainsMono-OFL.txt", "JetBrains Mono Project Authors"],
    ]) {
      expect(files).toContain(lic);
      expect(read(lic)).toContain(name);
      expect(read(lic)).toContain("SIL OPEN FONT LICENSE Version 1.1");
    }
    expect(fonts.some((f) => /inter/i.test(f))).toBe(true);
    expect(fonts.some((f) => /jetbrains/i.test(f))).toBe(true);
  });

  // T24: the web font swap moved the whole page (Lighthouse CLS up to 0.38). Every page
  // preloads the Inter files its CSS uses, so the text is drawn once with the right font.
  it("preloads the Inter woff2 files the CSS uses, same-origin, after the CSP, on every page", () => {
    const css = files.filter((f) => f.endsWith(".css")).map(read).join("\n");
    const interFiles = [...css.matchAll(/url\(([^)]*inter-latin-\d00-normal[^)]*\.woff2)\)/g)].map((m) => m[1].replace(/["']/g, ""));
    expect(new Set(interFiles).size).toBe(3);
    for (const page of files.filter((f) => f.endsWith(".html"))) {
      const doc = new JSDOM(read(page)).window.document;
      const preloads = [...doc.querySelectorAll("link[rel='preload'][as='font']")];
      const csp = doc.querySelector('meta[http-equiv="content-security-policy" i]')!;
      for (const l of preloads) expect(csp.compareDocumentPosition(l) & 4, page).toBe(4); // FOLLOWING
      expect(preloads.map((l) => l.getAttribute("href")).sort(), page).toEqual([...new Set(interFiles)].sort());
      for (const l of preloads) {
        expect(l.getAttribute("type"), page).toBe("font/woff2");
        expect(l.hasAttribute("crossorigin"), page).toBe(true);
      }
    }
  });
});

// T25: a build for GitHub Pages (a project site under /cvepic/). Every same-site URL in the
// output must start with the base path, or the page breaks once Pages serves it from /cvepic/.
// In this file (not its own) so the two builds never run at the same time.
/**
 * process.env without what Vitest adds to it (BASE_URL=/, NODE_ENV=test, MODE, DEV, ...): a
 * child build would take BASE_URL=/ from it instead of the configured base, as on no real host.
 */
function productionEnv(): NodeJS.ProcessEnv {
  const vitestKeys = ["BASE_URL", "ASSETS_PREFIX", "SITE", "MODE", "DEV", "PROD", "SSR", "NODE_ENV", "TEST", "VITEST"];
  return Object.fromEntries(Object.entries(process.env).filter(([k]) => !vitestKeys.includes(k) && !k.startsWith("VITEST_")));
}

describe("build with CVEPIC_BASE=/cvepic/ (GitHub Pages project site, T25)", () => {
  const BASE = "/cvepic/";
  let baseOut: string;
  let baseFiles: string[];
  const readBase = (f: string) => readFileSync(join(baseOut, f), "utf8");

  beforeAll(() => {
    baseOut = mkdtempSync(join(tmpdir(), "cvepic-build-base-"));
    execFileSync(process.execPath, [join(root, "node_modules/astro/bin/astro.mjs"), "build", "--outDir", baseOut], {
      cwd: root,
      stdio: "pipe",
      env: { ...productionEnv(), CVEPIC_DATA_DIR: GOLDEN, CVEPIC_BASE: BASE },
    });
    baseFiles = walk(baseOut);
  });
  afterAll(() => rmSync(baseOut, { recursive: true, force: true }));

  it("writes the files at the root of the output (Pages serves them under the base)", () => {
    for (const f of ["index.html", "404.html", "theme.js", ".well-known/security.txt", STATIC_ROOM]) {
      expect(baseFiles).toContain(f);
    }
  });

  it("every same-site URL in every page starts with the base path", () => {
    const attrs = ["href", "src", "action", "component-url", "renderer-url", "before-hydration-url"];
    const pages = baseFiles.filter((f) => f.endsWith(".html"));
    expect(pages.length).toBeGreaterThan(5);
    let checked = 0;
    for (const f of pages) {
      const doc = new JSDOM(readBase(f)).window.document;
      for (const u of attrs.flatMap((a) => [...doc.querySelectorAll(`[${a}]`)].map((e) => e.getAttribute(a)!))) {
        if (/^(https:|mailto:|#)/.test(u)) continue;
        expect(u.startsWith(BASE), `${f}: ${u}`).toBe(true);
        checked += 1;
      }
    }
    expect(checked).toBeGreaterThan(100);
  });

  it("every url(...) in the CSS (fonts) starts with the base path", () => {
    const css = baseFiles.filter((f) => f.endsWith(".css"));
    expect(css.length).toBeGreaterThan(0);
    for (const f of css) {
      for (const m of readBase(f).matchAll(/url\(\s*["']?([^"')]+)["']?\s*\)/g)) {
        if (m[1].startsWith("data:")) continue;
        expect(m[1].startsWith(BASE), `${f}: ${m[1]}`).toBe(true);
      }
    }
  });

  it("the browser code is built with the base path (data client, 404 room loader)", () => {
    const js = baseFiles.filter((f) => f.endsWith(".js") && f.startsWith("_astro/")).map(readBase).join("\n");
    expect(js).toContain(`\`${BASE}\``);
  });

  it("the footer shows the data build date here too", () => {
    const doc = new JSDOM(readBase("index.html")).window.document;
    expect(doc.querySelector('footer [data-slot="last-updated"] time')?.getAttribute("datetime")).toBe(
      golden("meta.json.gz").updated,
    );
  });
});
