// T14: the /me page (src/pages/me.astro), rendered on the server.
import { experimental_AstroContainer as AstroContainer } from "astro/container";
import { loadRenderers } from "astro:container";
import { getContainerRenderer } from "@astrojs/preact/container-renderer";
import { JSDOM } from "jsdom";
import { beforeAll, describe, expect, it } from "vitest";
import MePage from "../src/pages/me.astro";
import { t } from "../src/lib/i18n";

let doc: Document;
beforeAll(async () => {
  const renderers = await loadRenderers([getContainerRenderer()]);
  const container = await AstroContainer.create({ renderers });
  doc = new JSDOM(await container.renderToString(MePage)).window.document;
});

describe("/me page", () => {
  it("has one h1 and one MyProgress island that starts loading", () => {
    expect([...doc.querySelectorAll("h1")].map((h) => h.textContent)).toEqual([t("me.heading")]);
    const islands = [...doc.querySelectorAll("astro-island")].filter((i) => i.getAttribute("component-url")?.includes("MyProgress"));
    expect(islands).toHaveLength(1);
    expect(islands[0].querySelector("[role='status']")?.textContent).toBe(t("me.loading"));
  });

  it("says progress stays in this browser, works without indexing, explains no-JS", () => {
    expect(doc.querySelector("main")!.textContent).toContain(t("me.privacy"));
    expect(doc.querySelector('meta[name="robots"]')?.getAttribute("content")).toBe("noindex");
    expect(doc.querySelector("noscript")?.textContent).toContain(t("me.noscript"));
  });
});
