// @vitest-environment jsdom
// T22: a Featured room = the hand-written room with the engine's lab in task 4, running the room's
// own tailored scenario (not the engine default).
import "fake-indexeddb/auto";
import { cleanup, render, screen, within } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { join, resolve } from "node:path";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { SQLI_FLAG } from "../../../engines/sqli/lab-data";
import FeaturedRoom from "../../src/components/FeaturedRoom";
import { loadContentRooms, type ContentRoomData } from "../../src/lib/content";
import { t } from "../../src/lib/i18n";
import { clearProgressForTests } from "../../src/lib/progress";

const REPO = join(resolve(process.cwd()), "..");
let rooms: Record<string, ContentRoomData>;
beforeAll(async () => {
  rooms = Object.fromEntries((await loadContentRooms("featured", { repoRoot: REPO })).map((r) => [r.id, r]));
});
beforeEach(async () => {
  await clearProgressForTests();
});
afterEach(() => {
  cleanup();
  history.replaceState(null, "", "/");
});

const labPanel = () => document.getElementById("task-lab-panel") as HTMLElement;

describe("FeaturedRoom", () => {
  it.each([
    ["cve-2024-6670", ".sqli-lab", "Quillmoor Library"],
    ["cve-2020-11023", ".xss-lab", "Fernhollow Recipe Board"],
    ["cve-2021-41773", ".traversal-lab", "Thistledown Print Shop"],
  ])("%s: title, CVE, ethics notice and the made-up app's lab in the lab task", (id, labClass, app) => {
    const room = rooms[id];
    render(<FeaturedRoom room={room} />);
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(room.title);
    expect(document.body.textContent).toContain(t("content.featured.cve", { id: room.featured!.cve }));
    expect(document.body.textContent).toContain(t("room.ethics"));
    expect(document.body.textContent).toContain(t("content.types.featured"));
    const panel = labPanel();
    expect(panel.querySelector(labClass), id).not.toBeNull();
    expect(within(panel).getByRole("region", { name: t("engine.browser.label", { app }), hidden: true })).toBeTruthy();
    expect(panel.textContent).toContain(t("content.featured.labNote"));
    // Only the lab task has a lab.
    expect(document.querySelectorAll(".featured-lab")).toHaveLength(1);
  });

  it("the SQL Injection room's lab runs the tailored scenario: the flag comes from the search, without signing in", async () => {
    history.replaceState(null, "", "/#task-lab"); // opens the lab task
    render(<FeaturedRoom room={rooms["cve-2024-6670"]} />);
    const user = userEvent.setup();
    const panel = labPanel();
    await user.type(within(panel).getByRole("textbox", { name: t("engine.sqli.search.label") }), "' OR 'a'='a");
    await user.click(within(panel).getByRole("button", { name: t("engine.sqli.search.submit") }));
    expect(panel.textContent).toContain("FLAG{quillmoor-open-shelf}");
    expect(panel.textContent).not.toContain(SQLI_FLAG);
    expect(panel.textContent).toContain("never signed in");
  });

  it("an invalid scenario shows a notice instead of a lab (the rest of the room still works)", () => {
    const room = rooms["cve-2024-6670"];
    const broken: ContentRoomData = { ...room, featured: { ...room.featured!, scenario: { engine: "sqli" } } };
    render(<FeaturedRoom room={broken} />);
    expect(labPanel().querySelector(".sqli-lab")).toBeNull();
    expect(labPanel().textContent).toContain(t("content.featured.labUnavailable"));
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(room.title);
  });

  it("a scenario for another engine is refused too", () => {
    const room = rooms["cve-2024-6670"];
    const other: ContentRoomData = { ...room, featured: { ...room.featured!, scenario: rooms["cve-2021-41773"].featured!.scenario } };
    render(<FeaturedRoom room={other} />);
    expect(labPanel().querySelector(".sqli-lab, .traversal-lab")).toBeNull();
    expect(labPanel().textContent).toContain(t("content.featured.labUnavailable"));
  });
});
