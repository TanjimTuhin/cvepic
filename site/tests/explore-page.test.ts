// T12: the Explore page (src/pages/explore/index.astro), rendered on the server.
import { experimental_AstroContainer as AstroContainer } from "astro/container";
import { loadRenderers } from "astro:container";
import { getContainerRenderer } from "@astrojs/preact/container-renderer";
import { JSDOM } from "jsdom";
import { beforeAll, describe, expect, it } from "vitest";
import ExplorePage from "../src/pages/explore/index.astro";
import { t } from "../src/lib/i18n";

let doc: Document;
beforeAll(async () => {
  const renderers = await loadRenderers([getContainerRenderer()]);
  const container = await AstroContainer.create({ renderers });
  doc = new JSDOM(await container.renderToString(ExplorePage)).window.document;
});

describe("Explore page", () => {
  it("has one h1", () => {
    expect([...doc.querySelectorAll("h1")].map((h) => h.textContent?.trim())).toEqual([t("explore.heading")]);
  });

  it("is one island with a labelled search box, the filters and a results region (loading)", () => {
    const islands = [...doc.querySelectorAll("astro-island")].filter((i) => i.getAttribute("component-url")?.includes("Explore"));
    expect(islands).toHaveLength(1);
    const form = islands[0].querySelector("form[role='search']") as HTMLFormElement;
    expect(form.getAttribute("action")).toBe("/explore/");
    expect(form.getAttribute("method")).toBe("get");
    const q = form.querySelector("input[name='q']") as HTMLInputElement;
    expect(doc.querySelector(`label[for='${q.id}']`)?.textContent?.trim()).toBe(t("explore.search.label"));
    for (const name of ["year", "severity", "engine", "vendor", "kev", "sim"]) {
      const control = form.querySelector(`[name='${name}']`);
      expect(control, name).not.toBeNull();
      expect(doc.querySelector(`label[for='${control!.id}']`), name).not.toBeNull();
    }
    expect(form.querySelector("fieldset legend")?.textContent?.trim()).toBe(t("explore.filters.legend"));
    const results = islands[0].querySelector("section[aria-labelledby='explore-results']")!;
    expect(results.getAttribute("aria-busy")).toBe("true");
    expect(results.querySelector("[role='status']")?.textContent?.trim()).toBe(t("explore.results.loading"));
  });

  it("says that it needs JavaScript when scripts are off", () => {
    expect(doc.querySelector("noscript")?.textContent).toContain(t("explore.noscript"));
  });

  it("shows the ethics notice", () => {
    expect(doc.querySelector("main")!.textContent).toContain(
      "For learning only. Trying this on systems you do not own or have permission to test is illegal.",
    );
  });
});
