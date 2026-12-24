// T11: the Home page (src/pages/index.astro), rendered on the server.
import { experimental_AstroContainer as AstroContainer } from "astro/container";
import { loadRenderers } from "astro:container";
import { getContainerRenderer } from "@astrojs/preact/container-renderer";
import { JSDOM } from "jsdom";
import { beforeAll, describe, expect, it } from "vitest";
import Home from "../src/pages/index.astro";
import { t } from "../src/lib/i18n";

let doc: Document;
beforeAll(async () => {
  const renderers = await loadRenderers([getContainerRenderer()]);
  const container = await AstroContainer.create({ renderers });
  doc = new JSDOM(await container.renderToString(Home)).window.document;
});

describe("Home page", () => {
  it("has one h1", () => {
    expect([...doc.querySelectorAll("h1")].map((h) => h.textContent?.trim())).toEqual([t("home.heading")]);
  });

  it("has a big search box that sends the query to Explore (works without JavaScript)", () => {
    const form = doc.querySelector("main form[role='search']") as HTMLFormElement;
    expect(form).not.toBeNull();
    expect(form.getAttribute("action")).toBe("/explore/");
    expect(form.getAttribute("method")).toBe("get");
    const input = form.querySelector("input[name='q']") as HTMLInputElement;
    expect(input).not.toBeNull();
    expect(input.getAttribute("type")).toBe("search");
    const label = doc.querySelector(`label[for='${input.id}']`);
    expect(label?.textContent?.trim()).toBe(t("home.search.label"));
    expect(input.getAttribute("placeholder")).toBe(t("home.search.placeholder"));
    expect(form.querySelector("button[type='submit']")?.textContent?.trim()).toBe(t("home.search.submit"));
    expect(form.getAttribute("aria-label")).toBe(t("home.search.label"));
  });

  it("has the live data sections as one island, with a loading message before JavaScript runs", () => {
    const islands = doc.querySelectorAll("astro-island");
    const home = [...islands].filter((i) => i.getAttribute("component-url")?.includes("HomeData"));
    expect(home).toHaveLength(1);
    for (const key of ["home.stats.heading", "home.featured.heading", "home.kev.heading"]) {
      const heading = [...home[0].querySelectorAll("h2")].find((h) => h.textContent?.trim() === t(key));
      expect(heading, key).toBeDefined();
      const region = heading!.closest("section")!;
      expect(region.getAttribute("aria-labelledby")).toBe(heading!.id);
      expect(region.textContent).toContain(t("home.loading"));
    }
  });

  it("has a learning paths row with the Beginner path only", () => {
    const heading = [...doc.querySelectorAll("h2")].find((h) => h.textContent?.trim() === t("home.paths.heading"));
    expect(heading).toBeDefined();
    const region = heading!.closest("section")!;
    const links = [...region.querySelectorAll("a")].map((a) => [a.textContent?.trim(), a.getAttribute("href")]);
    expect(links).toEqual([[t("home.paths.beginner.title"), "/paths/beginner/"]]);
    expect(region.textContent).toContain(t("home.paths.beginner.description"));
  });

  it("shows the ethics notice", () => {
    expect(doc.querySelector("main")!.textContent).toContain(
      "For learning only. Trying this on systems you do not own or have permission to test is illegal.",
    );
  });
});
