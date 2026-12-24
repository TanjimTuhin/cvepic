// Shared Playwright fixtures (T24). Every page only talks to the local test server: any other
// request is aborted and fails the test, so the site never reaches the network (CSP 'self',
// self-hosted fonts, no third-party scripts) and the tests never do either.
import AxeBuilder from "@axe-core/playwright";
import { test as base, expect, type Page } from "@playwright/test";

export const test = base.extend<{ external: string[] }>({
  external: [
    async ({ context }, use) => {
      const external: string[] = [];
      await context.route(
        (url) => url.hostname !== "127.0.0.1" && url.hostname !== "localhost",
        (route) => {
          external.push(route.request().url());
          return route.abort("blockedbyclient");
        },
      );
      await use(external);
      expect(external, "requests that left localhost").toEqual([]);
    },
    { auto: true },
  ],
});

export { expect };

/** axe-core on the current page; returns the serious and critical violations (none allowed). */
export async function seriousViolations(page: Page): Promise<string[]> {
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  return results.violations
    .filter((v) => v.impact === "serious" || v.impact === "critical")
    .map((v) => `${v.id} (${v.impact}): ${v.help} — ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`);
}

/**
 * Wait until every Astro island has hydrated (Astro drops the `ssr` attribute then). A click on
 * server-rendered markup before that would be lost.
 */
export async function islandsReady(page: Page): Promise<void> {
  await expect(page.locator("astro-island[ssr]")).toHaveCount(0);
}
