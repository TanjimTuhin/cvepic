// axe-core (T24): no serious or critical violations on the main pages, in both themes, and with
// a lab open.
import { expect, islandsReady, seriousViolations, test } from "./fixtures";

const PAGES: { name: string; path: string; ready: RegExp | string }[] = [
  { name: "Home", path: "/", ready: "Featured rooms" },
  { name: "Explore", path: "/explore/?q=apache&year=2021", ready: "Results" },
  { name: "Auto Room", path: "/room/CVE-2021-41773/", ready: "CVE-2021-41773" },
  { name: "Featured Room", path: "/featured/cve-2021-41773/", ready: /CVE-2021-41773/ },
  { name: "My progress", path: "/me/", ready: "My progress" },
];

for (const theme of ["dark", "light"] as const) {
  for (const { name, path, ready } of PAGES) {
    test(`${name} (${theme}) has no serious or critical axe violations`, async ({ page }) => {
      await page.addInitScript((t) => window.localStorage.setItem("cvepic-theme", t), theme);
      await page.goto(path);
      await islandsReady(page);
      await expect(page.getByRole("heading", { name: ready }).first()).toBeVisible();
      await page.waitForLoadState("networkidle");
      await expect(page.locator("[aria-busy='true']")).toHaveCount(0);
      expect(await seriousViolations(page)).toEqual([]);
    });
  }
}

for (const path of ["/room/CVE-2021-41773/", "/room/CVE-2024-6670/", "/room/CVE-2020-11023/", "/featured/cve-2024-6670/"]) {
  test(`lab open on ${path} has no serious or critical axe violations`, async ({ page }) => {
    await page.goto(path);
    await islandsReady(page);
    const lab = page.getByRole("button", { name: /Lab/ }).first();
    await lab.click();
    await expect(lab).toHaveAttribute("aria-expanded", "true");
    await page.waitForLoadState("networkidle");
    expect(await seriousViolations(page)).toEqual([]);
  });
}
