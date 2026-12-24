// T21: the Fundamentals room pages (src/pages/fundamentals/[id].astro) and the learning path
// pages (src/pages/paths/[id].astro), rendered on the server.
import { experimental_AstroContainer as AstroContainer } from "astro/container";
import { loadRenderers } from "astro:container";
import { getContainerRenderer } from "@astrojs/preact/container-renderer";
import { JSDOM } from "jsdom";
import { beforeAll, describe, expect, it } from "vitest";
import FundamentalsPage, { getStaticPaths as fundamentalsPaths } from "../src/pages/fundamentals/[id].astro";
import FeaturedPage, { getStaticPaths as featuredPaths } from "../src/pages/featured/[id].astro";
import PathPage, { getStaticPaths as pathPaths } from "../src/pages/paths/[id].astro";
import MePage from "../src/pages/me.astro";
import { t } from "../src/lib/i18n";
import type { ContentRoomData, LearningPath } from "../src/lib/content";

const ETHICS = "For learning only. Trying this on systems you do not own or have permission to test is illegal.";
let container: AstroContainer;
beforeAll(async () => {
  const renderers = await loadRenderers([getContainerRenderer()]);
  container = await AstroContainer.create({ renderers });
});
const dom = async (html: Promise<string>) => new JSDOM(await html).window.document;

describe("/fundamentals/<id>/", () => {
  let paths: { params: { id: string }; props: { room: ContentRoomData } }[];
  beforeAll(async () => {
    paths = (await fundamentalsPaths()) as typeof paths;
  });

  it("has a page for each of the four Fundamentals rooms", () => {
    expect(paths.map((p) => p.params.id).sort()).toEqual(["cwe-and-weakness-types", "kev-and-epss", "reading-a-cvss-score", "what-is-a-cve"]);
  });

  it("each page is the whole room in the HTML: one h1, every task, the ethics notice, one island", async () => {
    for (const { params, props } of paths) {
      const doc = await dom(container.renderToString(FundamentalsPage, { props, params }));
      expect([...doc.querySelectorAll("h1")].map((h) => h.textContent), params.id).toEqual([props.room.title]);
      expect(doc.title).toContain(props.room.title);
      expect(doc.querySelector('meta[name="description"]')!.getAttribute("content")).toBe(props.room.summary);
      for (const task of props.room.tasks) expect(doc.getElementById(`task-${task.id}-panel`), `${params.id} ${task.id}`).not.toBeNull();
      expect(doc.querySelector("main")!.textContent).toContain(ETHICS);
      const islands = [...doc.querySelectorAll("astro-island")].filter((i) => i.getAttribute("component-url")?.includes("ContentRoom"));
      expect(islands).toHaveLength(1);
      // Room text is elements and text only: no script, style, iframe or event handler inside the room.
      const room = doc.querySelector("article.room")!;
      expect(room.querySelector("script, style, iframe, object, embed, img")).toBeNull();
      for (const el of room.querySelectorAll("*")) {
        for (const a of el.getAttributeNames()) expect(a.startsWith("on"), `${params.id} ${el.tagName} ${a}`).toBe(false);
      }
      for (const a of room.querySelectorAll("a[href]")) {
        expect(a.getAttribute("href")!, params.id).toMatch(/^(https:\/\/|\/|#task-)/);
      }
    }
  });
});

describe("/featured/<id>/ (T22)", () => {
  let paths: { params: { id: string }; props: { room: ContentRoomData } }[];
  beforeAll(async () => {
    paths = (await featuredPaths()) as typeof paths;
  });

  it("has a page for each of the three Featured rooms", () => {
    expect(paths.map((p) => p.params.id).sort()).toEqual(["cve-2020-11023", "cve-2021-41773", "cve-2024-6670"]);
  });

  it("each page is the whole room in the HTML with its lab: one h1, every task, the ethics notice, one island", async () => {
    const LAB = { sqli: ".sqli-lab", xss: ".xss-lab", traversal: ".traversal-lab" } as Record<string, string>;
    for (const { params, props } of paths) {
      const doc = await dom(container.renderToString(FeaturedPage, { props, params }));
      expect([...doc.querySelectorAll("h1")].map((h) => h.textContent), params.id).toEqual([props.room.title]);
      expect(doc.querySelector('meta[name="description"]')!.getAttribute("content")).toBe(props.room.summary);
      for (const task of props.room.tasks) expect(doc.getElementById(`task-${task.id}-panel`), `${params.id} ${task.id}`).not.toBeNull();
      expect(doc.querySelector("main")!.textContent).toContain(ETHICS);
      const islands = [...doc.querySelectorAll("astro-island")].filter((i) => i.getAttribute("component-url")?.includes("FeaturedRoom"));
      expect(islands).toHaveLength(1);
      expect(doc.getElementById("task-lab-panel")!.querySelector(LAB[props.room.featured!.engine]), params.id).not.toBeNull();
      const room = doc.querySelector("article.room")!;
      expect(room.querySelector("script, style, iframe, object, embed, img")).toBeNull();
      for (const el of room.querySelectorAll("*")) {
        for (const a of el.getAttributeNames()) expect(a.startsWith("on"), `${params.id} ${el.tagName} ${a}`).toBe(false);
      }
      for (const a of room.querySelectorAll("a[href]")) expect(a.getAttribute("href")!, params.id).toMatch(/^(https:\/\/|\/|#task-)/);
    }
  });
});

describe("/paths/<id>/", () => {
  let doc: Document;
  let path: LearningPath;
  beforeAll(async () => {
    const all = (await pathPaths()) as { params: { id: string }; props: { path: LearningPath } }[];
    expect(all.map((p) => p.params.id)).toEqual(["beginner"]);
    path = all[0].props.path;
    doc = await dom(container.renderToString(PathPage, { props: all[0].props, params: all[0].params }));
  });

  it("the Beginner path page lists its 7 rooms in order, linked to their pages", () => {
    expect([...doc.querySelectorAll("h1")].map((h) => h.textContent)).toEqual([path.title]);
    const items = [...doc.querySelectorAll("ol.path-rooms > li")];
    expect(items).toHaveLength(7);
    expect(items.map((li) => li.querySelector("a")!.getAttribute("href"))).toEqual([
      "/fundamentals/what-is-a-cve/",
      "/fundamentals/reading-a-cvss-score/",
      "/fundamentals/cwe-and-weakness-types/",
      "/fundamentals/kev-and-epss/",
      "/featured/cve-2024-6670/",
      "/featured/cve-2020-11023/",
      "/featured/cve-2021-41773/",
    ]);
    expect(items[0].querySelector("a")!.textContent).toBe("What is a CVE?");
    expect(items[0].textContent).toContain(t("content.types.fundamentals"));
    expect(items[4].querySelector("a")!.textContent).toBe(path.rooms[4].kind === "content" ? path.rooms[4].title : "");
    expect(items[4].textContent).toContain(t("content.types.featured"));
  });

  it("says no room is locked, and needs no island of its own", () => {
    expect(doc.querySelector("main")!.textContent).toContain(t("paths.suggestion"));
    const islands = [...doc.querySelectorAll("main astro-island")];
    expect(islands).toHaveLength(0);
  });
});

describe("/me/ (T21)", () => {
  it("passes the hand-written rooms' titles to the MyProgress island", async () => {
    const doc = await dom(container.renderToString(MePage));
    const island = [...doc.querySelectorAll("astro-island")].find((i) => i.getAttribute("component-url")?.includes("MyProgress"))!;
    expect(island.getAttribute("props")).toContain("What is a CVE?");
  });
});
