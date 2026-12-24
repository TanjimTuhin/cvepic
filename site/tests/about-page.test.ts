// T23: the /about/ page (src/pages/about.astro), rendered on the server.
import { experimental_AstroContainer as AstroContainer } from "astro/container";
import { loadRenderers } from "astro:container";
import { getContainerRenderer } from "@astrojs/preact/container-renderer";
import { readFileSync } from "node:fs";
import { JSDOM } from "jsdom";
import { beforeAll, describe, expect, it } from "vitest";
import en from "../../content/i18n/en.json";
import AboutPage from "../src/pages/about.astro";
import { t } from "../src/lib/i18n";
import { DATA_SOURCES, REPO_URL, SECURITY_REPORT_URL } from "../src/lib/sources";

let html: string;
let doc: Document;
let main: Element;
beforeAll(async () => {
  const renderers = await loadRenderers([getContainerRenderer()]);
  const container = await AstroContainer.create({ renderers });
  html = await container.renderToString(AboutPage);
  doc = new JSDOM(html).window.document;
  main = doc.querySelector("main")!;
});

function allStrings(obj: unknown): string[] {
  if (typeof obj === "string") return [obj];
  if (obj && typeof obj === "object") return Object.values(obj).flatMap(allStrings);
  return [];
}

const links = (root: Element) => [...root.querySelectorAll("a")].map((a) => a.getAttribute("href"));
const text = (root: Element) => (root.textContent ?? "").replace(/\s+/g, " ");

describe("/about/ page", () => {
  it("has one h1 and the page title", () => {
    expect([...doc.querySelectorAll("h1")].map((h) => h.textContent?.trim())).toEqual([t("about.heading")]);
    expect(doc.title).toBe(`${t("about.title")} · ${t("site.name")}`);
  });

  it("explains how it works: daily pipeline, static files, browser simulations", () => {
    const section = doc.getElementById("how")!.closest("section")!;
    for (const key of ["pipeline", "files", "simulations", "progress"]) {
      expect(text(section)).toContain(t(`about.how.${key}`));
    }
  });

  it("names the four official sources: CVE List V5, CISA KEV, FIRST EPSS, MITRE CWE", () => {
    expect(DATA_SOURCES.map((s) => s.id)).toEqual(["cve", "kev", "epss", "cwe"]);
    expect(DATA_SOURCES.map((s) => [s.href, s.termsHref])).toEqual([
      ["https://github.com/CVEProject/cvelistV5", "https://www.cve.org/Legal/TermsOfUse"],
      ["https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "https://github.com/cisagov/kev-data"],
      ["https://www.first.org/epss/", "https://www.first.org/epss/faq"],
      ["https://cwe.mitre.org/", "https://cwe.mitre.org/about/termsofuse.html"],
    ]);
  });

  it.each(DATA_SOURCES.map((s) => [s.id, s] as const))("attributes %s with its source and terms links", (id, s) => {
    const item = doc.querySelector(`[data-source="${id}"]`)!;
    expect(item).not.toBeNull();
    expect(text(item)).toContain(t(`footer.sources.${id}`));
    expect(text(item)).toContain(t(`about.sources.${id}.terms`));
    expect(links(item)).toEqual([s.href, s.termsHref]);
  });

  it("reproduces MITRE's CWE copyright designation and licence, as the CWE Terms of Use require", () => {
    const item = text(doc.querySelector('[data-source="cwe"]')!);
    // Same words as pipeline/tests/fixtures/feeds/CWE-NOTICE.txt (copied from the Terms of Use).
    const notice = readFileSync(new URL("../../pipeline/tests/fixtures/feeds/CWE-NOTICE.txt", import.meta.url), "utf8");
    for (const line of notice.split(/\r?\n/).filter((l) => l.startsWith("Copyright") || l.startsWith("CWE™"))) {
      expect(item).toContain(line.trim());
    }
  });

  it("carries the ethics notice", () => {
    expect(text(main)).toContain("For learning only. Trying this on systems you do not own or have permission to test is illegal.");
    expect(t("about.ethics.notice")).toBe(t("room.ethics"));
  });

  it("carries the exact trademark line and the not-affiliated note", () => {
    expect(text(main)).toContain(
      "CVE is a registered trademark of The MITRE Corporation. CVEpiC is not affiliated with MITRE or the CVE Program.",
    );
  });

  it("states the licences: MIT code, CC BY 4.0 content, sources' own terms, OFL fonts with their files", () => {
    const section = doc.getElementById("licences")!.closest("section")!;
    for (const key of ["code", "content", "data", "fonts"]) expect(text(section)).toContain(t(`about.licences.${key}`));
    expect(links(section)).toEqual([
      `${REPO_URL}/blob/main/LICENSE`,
      `${REPO_URL}/blob/main/content/LICENSE`,
      "/fonts/Inter-OFL.txt",
      "/fonts/JetBrainsMono-OFL.txt",
    ]);
  });

  it("says how to report a security problem in CVEpiC itself (GitHub, no e-mail address)", () => {
    const section = doc.getElementById("security")!.closest("section")!;
    expect(links(section)).toEqual([SECURITY_REPORT_URL, `${REPO_URL}/blob/main/SECURITY.md`, "/.well-known/security.txt"]);
    expect(SECURITY_REPORT_URL).toBe("https://github.com/TanjimTuhin/cvepic/security/advisories/new");
    expect(html).not.toMatch(/mailto:|@[a-z0-9-]+\.[a-z]{2,}/i);
  });

  it("every external link is https", () => {
    for (const href of links(main)) expect(href!.startsWith("https://") || href!.startsWith("/"), href!).toBe(true);
  });

  it("all visible text comes from en.json", () => {
    const known = new Set(allStrings(en));
    const walker = doc.createTreeWalker(doc.body, 4 /* NodeFilter.SHOW_TEXT */);
    let count = 0;
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      if (n.parentElement?.closest("script, style")) continue;
      const s = n.textContent?.trim();
      if (!s) continue;
      count++;
      expect(known.has(s), `hard-coded text: "${s}"`).toBe(true);
    }
    expect(count).toBeGreaterThan(20);
  });
});
