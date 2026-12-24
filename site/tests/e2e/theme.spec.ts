// Theme toggle (T24): dark by default, light after a click, kept after a reload and on other pages.
import { expect, islandsReady, test } from "./fixtures";

test("theme toggle switches the theme and the choice persists", async ({ page }) => {
  await page.goto("/");
  await islandsReady(page);
  const html = page.locator("html");
  const toggle = page.getByRole("button", { name: "Light theme" });
  await expect(html).toHaveAttribute("data-theme", "dark");
  await expect(toggle).toHaveAttribute("aria-pressed", "false");

  await toggle.click();
  await expect(html).toHaveAttribute("data-theme", "light");
  await expect(toggle).toHaveAttribute("aria-pressed", "true");

  await page.reload();
  await islandsReady(page);
  await expect(html).toHaveAttribute("data-theme", "light");
  await expect(page.getByRole("button", { name: "Light theme" })).toHaveAttribute("aria-pressed", "true");

  await page.goto("/explore/");
  await islandsReady(page);
  await expect(html).toHaveAttribute("data-theme", "light");

  await page.getByRole("button", { name: "Light theme" }).click();
  await page.reload();
  await islandsReady(page);
  await expect(html).toHaveAttribute("data-theme", "dark");
});
