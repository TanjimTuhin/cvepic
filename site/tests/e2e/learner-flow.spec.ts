// The main learner journey (T24): Home -> search -> room -> lab -> answer -> progress saved.
import { expect, islandsReady, test } from "./fixtures";

const ROOM = "CVE-2021-41773";

test("Home -> search -> room -> lab -> answer -> progress is saved", async ({ page }) => {
  await page.goto("/");
  await islandsReady(page);
  await expect(page.getByRole("heading", { level: 1, name: "Learn from every published CVE" })).toBeVisible();

  // Search from Home: a plain GET form to Explore.
  const search = page.getByRole("search", { name: "Search CVEs" });
  await search.getByRole("searchbox").fill("apache");
  await search.getByRole("button", { name: "Search" }).click();
  await expect(page).toHaveURL(/\/explore\/\?q=apache$/);
  await islandsReady(page);
  // Explore searches the newest years first; narrow to the room's year with the filter.
  await page.getByRole("combobox", { name: "Year" }).selectOption("2021");
  await expect(page.getByRole("status").filter({ hasText: /Matching CVEs: [1-9]/ })).toBeVisible();

  // Open the room from the results.
  await page.getByRole("link", { name: ROOM, exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/room/${ROOM}/$`));
  await islandsReady(page);
  await expect(page.getByRole("heading", { level: 1, name: ROOM })).toBeVisible();
  await expect(page.getByText("For learning only. Trying this on systems you do not own").first()).toBeVisible();

  // Open the lab task: the simulation of a made-up app runs in the page.
  const labHeader = page.getByRole("button", { name: /Simulation Lab/ });
  await labHeader.click();
  await expect(labHeader).toHaveAttribute("aria-expanded", "true");
  const lab = page.getByRole("region", { name: /Simulation Lab/ });
  await expect(lab.getByText("Labs use made-up apps only, never the real product.")).toBeVisible();
  const app = lab.getByRole("region", { name: "Simulated browser: Thistledown Print Shop" });
  await expect(app).toBeVisible();
  const pathView = lab.getByRole("region", { name: "Path the app builds (simulated)" });
  await expect(pathView.getByText("Download a file to see the path the made-up app builds.")).toBeVisible();
  await app.getByRole("button", { name: "Get price-list.txt" }).click();
  await expect(pathView.getByText("Download a file to see the path the made-up app builds.")).toHaveCount(0);

  // Answer a question (Task 1: the year in the CVE ID).
  const summaryHeader = page.getByRole("button", { name: /Summary/ });
  if ((await summaryHeader.getAttribute("aria-expanded")) !== "true") await summaryHeader.click();
  const summary = page.getByRole("region", { name: /Summary/ });
  const wrong = summary.getByRole("textbox", { name: /Which year/ });
  await wrong.fill("1999");
  await summary.getByRole("button", { name: "Check answer" }).first().click();
  await expect(summary.getByRole("status").filter({ hasText: "Not quite. Try again." })).toBeVisible();
  await wrong.fill("2021");
  await summary.getByRole("button", { name: "Check answer" }).first().click();
  await expect(summary.getByRole("status").filter({ hasText: /Correct! You earned \d+ points\./ })).toBeVisible();

  // Saved: still solved after a reload ...
  await page.reload();
  await islandsReady(page);
  const summaryAgain = page.getByRole("region", { name: /Summary/ });
  if (!(await summaryAgain.isVisible())) await page.getByRole("button", { name: /Summary/ }).click();
  await expect(summaryAgain.getByText(/Solved: \d+ points\./).first()).toBeVisible();

  // ... and listed on My progress.
  await page.goto("/me/");
  await islandsReady(page);
  await expect(page.getByText(/Total points: [1-9]\d*/)).toBeVisible();
  const started = page.getByRole("region", { name: "Rooms in progress" });
  await expect(started.getByRole("link", { name: new RegExp(ROOM) })).toBeVisible();
});
