import { experimental_AstroContainer as AstroContainer } from "astro/container";
import { loadRenderers } from "astro:container";
import { getContainerRenderer } from "@astrojs/preact/container-renderer";
import { JSDOM } from "jsdom";
import { beforeAll, describe, expect, it, vi } from "vitest";
import ComponentsPage from "../../src/dev/components.astro";
import { devPages, DEV_ROUTES } from "../../src/lib/dev-pages";
import { t } from "../../src/lib/i18n";

let doc: Document;
beforeAll(async () => {
  const renderers = await loadRenderers([getContainerRenderer()]);
  const container = await AstroContainer.create({ renderers });
  doc = new JSDOM(await container.renderToString(ComponentsPage)).window.document;
});

const COMPONENTS = [
  "SeverityBadge",
  "KevBadge",
  "EpssMeter",
  "RoomTypeLabel",
  "CveCard",
  "ProgressBar",
  "TaskList",
  "TaskPanel",
  "FactsPanel",
  "GlossaryTerm",
];

describe("/dev/components page", () => {
  it("shows every core component in its own section", () => {
    expect(doc.querySelector("h1")?.textContent).toBe(t("dev.title"));
    for (const name of COMPONENTS) {
      const section = doc.querySelector(`section[data-component="${name}"]`);
      expect(section, name).not.toBeNull();
      expect(section!.querySelector("h2")?.textContent, name).toBe(name);
      expect(section!.children.length, name).toBeGreaterThan(1);
    }
  });

  it("tells search engines not to index it", () => {
    expect(doc.querySelector('meta[name="robots"]')?.getAttribute("content")).toBe("noindex");
  });

  it("has no style attributes or inline handlers", () => {
    expect(doc.querySelectorAll("[style]")).toHaveLength(0);
    for (const el of doc.querySelectorAll("*")) {
      for (const a of el.getAttributeNames()) expect(a.startsWith("on"), `${el.tagName} ${a}`).toBe(false);
    }
  });
});

describe("devPages integration", () => {
  const run = (command: string) => {
    const injectRoute = vi.fn();
    const hook = devPages().hooks["astro:config:setup"]!;
    // Only the two fields the hook reads.
    (hook as (o: unknown) => void)({ command, injectRoute });
    return injectRoute;
  };

  it("adds /dev/components to the dev server", () => {
    const injectRoute = run("dev");
    expect(injectRoute).toHaveBeenCalledTimes(DEV_ROUTES.length);
    expect(injectRoute).toHaveBeenCalledWith(expect.objectContaining({ pattern: "/dev/components" }));
  });

  it.each(["build", "preview", "sync"])("adds nothing for astro %s", (command) => {
    expect(run(command)).not.toHaveBeenCalled();
  });
});
