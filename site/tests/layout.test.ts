import { experimental_AstroContainer as AstroContainer } from "astro/container";
import { loadRenderers } from "astro:container";
import { getContainerRenderer } from "@astrojs/preact/container-renderer";
import { JSDOM } from "jsdom";
import { beforeAll, describe, expect, it } from "vitest";
import en from "../../content/i18n/en.json";
import BaseLayout from "../src/layouts/BaseLayout.astro";
import Home from "../src/pages/index.astro";
import { t } from "../src/lib/i18n";

let container: AstroContainer;
beforeAll(async () => {
  const renderers = await loadRenderers([getContainerRenderer()]);
  container = await AstroContainer.create({ renderers });
});

async function dom(html: Promise<string>): Promise<Document> {
  return new JSDOM(await html).window.document;
}

function allStrings(obj: unknown): string[] {
  if (typeof obj === "string") return [obj];
  if (obj && typeof obj === "object") return Object.values(obj).flatMap(allStrings);
  return [];
}

const FOCUSABLE = "a[href], button, input, select, textarea, [tabindex]";

describe("BaseLayout", () => {
  it("starts with a skip link to the main content", async () => {
    const doc = await dom(container.renderToString(Home));
    const first = doc.querySelector(FOCUSABLE);
    expect(first?.textContent?.trim()).toBe(t("a11y.skipToContent"));
    expect(first?.getAttribute("href")).toBe("#main");
    expect(doc.querySelector("main#main")).not.toBeNull();
    expect(doc.documentElement.getAttribute("lang")).toBe("en");
  });

  it("has a navbar with logo, Explore, Paths, Trends and My progress", async () => {
    const doc = await dom(container.renderToString(Home));
    const nav = doc.querySelector(`nav[aria-label="${t("a11y.mainNav")}"]`);
    expect(nav).not.toBeNull();
    const links = [...nav!.querySelectorAll("a")].map((a) => [a.textContent?.trim(), a.getAttribute("href")]);
    expect(links).toEqual([
      [t("site.name"), "/"],
      [t("nav.explore"), "/explore/"],
      [t("nav.paths"), "/paths/"],
      [t("nav.trends"), "/trends/"],
      [t("nav.me"), "/me/"],
    ]);
    expect(nav!.querySelector(`a[href="/"]`)?.getAttribute("aria-label")).toBe(t("site.homeLink"));
  });

  it("renders the search, progress and last-updated slots", async () => {
    const doc = await dom(
      container.renderToString(BaseLayout, {
        props: { title: "Test" },
        slots: {
          search: '<span id="s">search here</span>',
          progress: '<span id="p">progress here</span>',
          "last-updated": '<time id="u">2026-12-24</time>',
          default: "<p>body</p>",
        },
      }),
    );
    expect(doc.querySelector('[data-slot="search"] #s')).not.toBeNull();
    expect(doc.querySelector('[data-slot="progress"] #p')).not.toBeNull();
    expect(doc.querySelector('[data-slot="last-updated"] #u')).not.toBeNull();
    expect(doc.querySelector("main#main p")?.textContent).toBe("body");
  });

  it("shows a placeholder when no last-updated date is given", async () => {
    const doc = await dom(container.renderToString(Home));
    expect(doc.querySelector('[data-slot="last-updated"]')?.textContent?.trim()).toBe(
      t("footer.lastUpdatedUnknown"),
    );
  });

  it("footer credits the four data sources with https links", async () => {
    const doc = await dom(container.renderToString(Home));
    const footer = doc.querySelector("footer")!;
    const links = [...footer.querySelectorAll("a")].map((a) => [a.textContent?.trim(), a.getAttribute("href")]);
    expect(links).toEqual([
      [t("footer.sources.cve"), "https://github.com/CVEProject/cvelistV5"],
      [t("footer.sources.kev"), "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
      [t("footer.sources.epss"), "https://www.first.org/epss/"],
      [t("footer.sources.cwe"), "https://cwe.mitre.org/"],
      [t("footer.about"), "/about/"],
    ]);
  });

  it("footer carries the exact trademark sentence", async () => {
    const doc = await dom(container.renderToString(Home));
    expect(doc.querySelector("footer")!.textContent).toContain(
      "CVE is a registered trademark of The MITRE Corporation. CVEpiC is not affiliated with MITRE or the CVE Program.",
    );
  });

  it("all visible text comes from en.json", async () => {
    const doc = await dom(container.renderToString(Home));
    const known = new Set(allStrings(en));
    const walker = doc.createTreeWalker(doc.body, 4 /* NodeFilter.SHOW_TEXT */);
    const texts: string[] = [];
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      if (n.parentElement?.closest("script, style")) continue;
      const s = n.textContent?.trim();
      if (s) texts.push(s);
    }
    expect(texts.length).toBeGreaterThan(5);
    for (const s of texts) expect(known.has(s), `hard-coded text: "${s}"`).toBe(true);
    expect(doc.title).toBe(`${t("home.title")} · ${t("site.name")}`);
  });
});
