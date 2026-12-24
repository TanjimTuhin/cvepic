// T21: loading hand-written rooms and learning paths for the site (src/lib/content.ts).
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync, cpSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { checkAnswer } from "../src/lib/answers";
import { contentLinkResolver, findRepoRoot, loadContentRooms, loadPath, type ContentRoomData } from "../src/lib/content";
import type { Block, Inline } from "../src/lib/markdown";

const SITE = fileURLToPath(new URL("..", import.meta.url));
const REPO = join(SITE, "..");
const VALID = join(SITE, "tests", "fixtures", "content", "valid");
const tmp: string[] = [];
afterAll(() => tmp.forEach((d) => rmSync(d, { recursive: true, force: true })));

/** A copy of the valid fixture folder that a test may change. */
function copyFixture(): string {
  const dir = mkdtempSync(join(tmpdir(), "cvepic-content-"));
  tmp.push(dir);
  cpSync(VALID, dir, { recursive: true });
  return dir;
}

const inlineLinks = (nodes: Inline[]): string[] =>
  nodes.flatMap((n) => (n.type === "link" ? [n.href, ...inlineLinks(n.children)] : "children" in n ? inlineLinks(n.children) : []));
const blockLinks = (blocks: Block[]): string[] =>
  blocks.flatMap((b) =>
    b.type === "list" ? b.items.flatMap(inlineLinks) : b.type === "code" ? [] : inlineLinks(b.children),
  );
const roomLinks = (room: ContentRoomData) => [...blockLinks(room.intro), ...room.tasks.flatMap((t) => blockLinks(t.blocks))];

describe("findRepoRoot", () => {
  it("finds the repository from site/ or the repository itself", () => {
    expect(findRepoRoot(SITE)).toBe(REPO);
    expect(findRepoRoot(REPO)).toBe(REPO);
  });
});

describe("contentLinkResolver", () => {
  const resolve = contentLinkResolver("fundamentals", "/");
  it("keeps valid https links as external and refuses other schemes", () => {
    expect(resolve("https://www.cve.org/")).toEqual({ href: "https://www.cve.org/", external: true });
    for (const bad of ["http://www.cve.org/", "javascript:alert(1)", "data:text/html,x", "//evil.example/", "mailto:a@b.c"]) {
      expect(resolve(bad), bad).toBeNull();
    }
  });

  it("maps room files and site pages to site URLs", () => {
    expect(resolve("kev-and-epss.md")).toEqual({ href: "/fundamentals/kev-and-epss/", external: false });
    expect(resolve("../concepts/sql-injection.md#task-lab")).toEqual({ href: "/concepts/sql-injection/#task-lab", external: false });
    expect(resolve("#task-quiz")).toEqual({ href: "#task-quiz", external: false });
    expect(resolve("/room/CVE-2021-41773/")).toEqual({ href: "/room/CVE-2021-41773/", external: false });
    expect(contentLinkResolver("fundamentals", "/cvepic/")("/explore/")).toEqual({ href: "/cvepic/explore/", external: false });
    expect(resolve("../../secret.md")).toBeNull();
  });
});

describe("loadContentRooms", () => {
  it("loads the valid fixture room: tasks, rendered blocks, hashed questions, sources", async () => {
    const [room] = await loadContentRooms("fundamentals", { repoRoot: REPO, contentDir: VALID });
    expect(room.key).toBe("fundamentals/sample-basics");
    expect(room.title).toBe("Sample Basics");
    expect(room.difficulty).toBe("easy");
    expect(room.sources).toEqual([{ title: "About the CVE Program", url: "https://www.cve.org/About/Overview" }]);
    expect(room.tasks.map((t) => t.id)).toEqual(["intro"]);
    expect(roomLinks(room)).toEqual(["https://www.cve.org/About/Overview", "/concepts/sample-concept/#task-what-it-is"]);
    const q = room.tasks[0].questions[0];
    expect(q).toMatchObject({ id: "who-writes", task: "intro", kind: "text" });
    expect(await checkAnswer(q, "CNA")).toBe(true);
    expect(JSON.stringify(room)).not.toMatch(/"accept"/);
  });

  it("refuses to build a room that fails content:check, with the checker's message", async () => {
    const dir = copyFixture();
    const file = join(dir, "fundamentals", "sample-basics.md");
    writeFileSync(file, readFileSync(file, "utf8").replace("Read the", "<script>alert(1)</script> Read the"));
    await expect(loadContentRooms("fundamentals", { repoRoot: REPO, contentDir: dir })).rejects.toThrow(/raw HTML is not allowed/);
  });
});

describe("loadPath", () => {
  const writePath = (dir: string, yaml: string) => {
    mkdirSync(join(dir, "paths"), { recursive: true });
    writeFileSync(join(dir, "paths", "test.yaml"), yaml);
  };
  const ok = "format: 1\nid: test\ntitle: Test path\nsummary: A path.\nrooms:\n  - fundamentals/sample-basics\n  - CVE-2021-41773\n";

  it("lists content rooms (with their titles) and CVE rooms in order", async () => {
    const dir = copyFixture();
    writePath(dir, ok);
    const path = await loadPath("test", { repoRoot: REPO, contentDir: dir });
    expect(path.title).toBe("Test path");
    expect(path.rooms).toEqual([
      { kind: "content", key: "fundamentals/sample-basics", type: "fundamentals", title: "Sample Basics", summary: "A test fixture for content:check.", href: "/fundamentals/sample-basics/" },
      { kind: "cve", key: "CVE-2021-41773", href: "/room/CVE-2021-41773/" },
    ]);
  });

  it.each([
    ["an unknown room", ok.replace("sample-basics", "no-such-room"), /no-such-room/],
    ["a bad CVE ID", ok.replace("CVE-2021-41773", "CVE-21"), /CVE-21/],
    ["an unknown key", `${ok}extra: 1\n`, /extra/],
    ["a room twice", `${ok}  - CVE-2021-41773\n`, /twice/],
    ["a wrong id", ok.replace("id: test", "id: other"), /id/],
  ])("refuses %s", async (_name, yaml, message) => {
    const dir = copyFixture();
    writePath(dir, yaml);
    await expect(loadPath("test", { repoRoot: REPO, contentDir: dir })).rejects.toThrow(message);
  });
});

describe("the real content (T21)", () => {
  const FUNDAMENTALS = ["what-is-a-cve", "reading-a-cvss-score", "cwe-and-weakness-types", "kev-and-epss"];
  let rooms: ContentRoomData[];

  it("has the four Fundamentals rooms, each with questions and official https sources", async () => {
    rooms = await loadContentRooms("fundamentals");
    expect(rooms.map((r) => r.id).sort()).toEqual([...FUNDAMENTALS].sort());
    for (const room of rooms) {
      expect(room.tasks.flatMap((t) => t.questions).length, room.id).toBeGreaterThanOrEqual(3);
      expect(room.sources.length, room.id).toBeGreaterThanOrEqual(2);
    }
  });

  it("every external link in a room body is one of the room's listed sources", () => {
    for (const room of rooms) {
      const sources = new Set(room.sources.map((s) => s.url));
      for (const href of roomLinks(room).filter((h) => /^https:/.test(h))) expect(sources.has(href), `${room.id}: ${href}`).toBe(true);
    }
  });

  it("sources are official sites only", () => {
    const OFFICIAL = /^https:\/\/(?:www\.cve\.org|www\.first\.org|cwe\.mitre\.org|www\.cisa\.gov|nvd\.nist\.gov)\//;
    for (const room of rooms) for (const s of room.sources) expect(s.url, `${room.id}: ${s.url}`).toMatch(OFFICIAL);
  });

  it("the Beginner path lists the 4 Fundamentals rooms, then the 3 Featured rooms (T22)", async () => {
    const path = await loadPath("beginner");
    expect(path.rooms.map((r) => r.key)).toEqual([
      ...FUNDAMENTALS.map((id) => `fundamentals/${id}`),
      "featured/cve-2024-6670",
      "featured/cve-2020-11023",
      "featured/cve-2021-41773",
    ]);
  });
});
