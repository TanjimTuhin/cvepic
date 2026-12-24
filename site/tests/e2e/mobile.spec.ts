// Mobile viewport (T24, Pixel 7 project): no page scrolls sideways and the key controls can be
// reached and used by touch.
import type { Page } from "@playwright/test";
import { expect, islandsReady, test } from "./fixtures";

const PAGES = ["/", "/explore/?q=apache&year=2021", "/room/CVE-2021-41773/", "/featured/cve-2021-41773/", "/me/", "/about/", "/fundamentals/what-is-a-cve/"];

async function expectNoSidewaysScroll(page: Page) {
  const { scroll, width } = await page.evaluate(() => ({
    scroll: document.documentElement.scrollWidth,
    width: window.innerWidth,
  }));
  expect(scroll, "page width vs viewport").toBeLessThanOrEqual(width);
}

for (const path of PAGES) {
  test(`no horizontal overflow: ${path}`, async ({ page }) => {
    await page.goto(path);
    await islandsReady(page);
    await page.waitForLoadState("networkidle");
    await expectNoSidewaysScroll(page);
  });
}

test("main navigation, theme toggle and search are reachable", async ({ page }) => {
  await page.goto("/");
  await islandsReady(page);
  const nav = page.getByRole("navigation", { name: "Main" });
  for (const name of ["Explore", "My progress"]) {
    const link = nav.getByRole("link", { name, exact: true });
    await expect(link).toBeInViewport();
  }
  await expect(page.getByRole("button", { name: "Light theme" })).toBeInViewport();
  const box = page.getByRole("search", { name: "Search CVEs" }).getByRole("searchbox");
  await box.tap();
  await box.fill("apache");
  await page.getByRole("search", { name: "Search CVEs" }).getByRole("button", { name: "Search" }).tap();
  await expect(page).toHaveURL(/\/explore\/\?q=apache$/);
  await nav.getByRole("link", { name: "My progress", exact: true }).tap();
  await expect(page).toHaveURL(/\/me\/$/);
});

test("room tasks, the lab and a question work by touch", async ({ page }) => {
  await page.goto("/room/CVE-2021-41773/");
  await islandsReady(page);
  const labHeader = page.getByRole("button", { name: /Simulation Lab/ });
  await labHeader.scrollIntoViewIfNeeded();
  await labHeader.tap();
  await expect(labHeader).toHaveAttribute("aria-expanded", "true");
  await expectNoSidewaysScroll(page);

  const summaryHeader = page.getByRole("button", { name: /Summary/ });
  if ((await summaryHeader.getAttribute("aria-expanded")) !== "true") await summaryHeader.tap();
  const summary = page.getByRole("region", { name: /Summary/ });
  await summary.getByRole("textbox", { name: /Which year/ }).fill("2021");
  const check = summary.getByRole("button", { name: "Check answer" }).first();
  await check.scrollIntoViewIfNeeded();
  await check.tap();
  await expect(summary.getByRole("status").filter({ hasText: /Correct!/ })).toBeVisible();
});
