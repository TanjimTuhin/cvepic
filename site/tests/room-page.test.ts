// T13: the static room page (src/pages/room/[id].astro) and the 404 page that renders any
// other /room/<id>/ in the browser (src/pages/404.astro), rendered on the server.
import { experimental_AstroContainer as AstroContainer } from "astro/container";
import { loadRenderers } from "astro:container";
import { getContainerRenderer } from "@astrojs/preact/container-renderer";
import { JSDOM } from "jsdom";
import { beforeAll, describe, expect, it } from "vitest";
import RoomPage from "../src/pages/room/[id].astro";
import NotFoundPage from "../src/pages/404.astro";
import { t } from "../src/lib/i18n";
import { sampleRecord } from "./components/sample";

const ETHICS = "For learning only. Trying this on systems you do not own or have permission to test is illegal.";
let container: AstroContainer;
beforeAll(async () => {
  const renderers = await loadRenderers([getContainerRenderer()]);
  container = await AstroContainer.create({ renderers });
});
const dom = async (html: Promise<string>) => new JSDOM(await html).window.document;

describe("static room page", () => {
  const description = "Text with <script>alert(1)</script> inside.";
  let doc: Document;
  beforeAll(async () => {
    const record = sampleRecord({ id: "CVE-2099-0002", description });
    doc = await dom(container.renderToString(RoomPage, { props: { record }, params: { id: record.id } }));
  });

  it("is the full room in the HTML (one h1, the tasks, the facts)", () => {
    expect([...doc.querySelectorAll("h1")].map((h) => h.textContent)).toEqual(["CVE-2099-0002"]);
    expect(doc.querySelector(".task-panel")).not.toBeNull();
    expect(doc.querySelector("aside.facts")).not.toBeNull();
    expect(doc.title).toContain("CVE-2099-0002");
  });

  it("the description is text in the HTML, never a script element", () => {
    for (const s of doc.querySelectorAll("script")) expect(s.textContent).not.toContain("alert(1)");
    expect(doc.getElementById("task-summary-panel")!.textContent).toContain(description);
  });

  it("is one hydrated Room island", () => {
    const islands = [...doc.querySelectorAll("astro-island")];
    expect(islands.filter((i) => i.getAttribute("component-url")?.includes("Room"))).toHaveLength(1);
  });

  it("has a description meta for search engines (from the record, as text)", () => {
    const meta = doc.querySelector('meta[name="description"]')!.getAttribute("content")!;
    expect(meta.startsWith("CVE-2099-0002: Text with <script>")).toBe(true);
    expect(meta.length).toBeLessThanOrEqual(200);
  });

  it("shows the ethics notice", () => {
    expect(doc.querySelector("main")!.textContent).toContain(ETHICS);
  });
});

describe("404 page (client room fallback)", () => {
  let doc: Document;
  beforeAll(async () => {
    doc = await dom(container.renderToString(NotFoundPage));
  });

  it("is one ClientRoom island showing a loading status", () => {
    const islands = [...doc.querySelectorAll("astro-island")].filter((i) => i.getAttribute("component-url")?.includes("ClientRoom"));
    expect(islands).toHaveLength(1);
    expect(islands[0].querySelector("[role='status']")?.textContent).toBe(t("room.loading"));
  });

  it("is not indexed and explains itself without JavaScript", () => {
    expect(doc.querySelector('meta[name="robots"]')?.getAttribute("content")).toBe("noindex");
    expect(doc.querySelector("noscript")?.textContent).toContain(t("notFound.noscript"));
  });
});
