// @vitest-environment jsdom
// T21: a hand-written room (Fundamentals): Markdown as text nodes, tasks, questions, progress.
import "fake-indexeddb/auto";
import { cleanup, render, screen, waitFor, within } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { join, resolve } from "node:path";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import ContentRoom from "../../src/components/ContentRoom";
import { loadContentRooms, type ContentRoomData } from "../../src/lib/content";
import { t } from "../../src/lib/i18n";
import { clearProgressForTests, loadProgress } from "../../src/lib/progress";

// jsdom gives import.meta.url an http: scheme; Vitest runs from site/.
const SITE = resolve(process.cwd());
const REPO = join(SITE, "..");
const VALID = join(SITE, "tests", "fixtures", "content", "valid");
let fixture: ContentRoomData;
beforeAll(async () => {
  [fixture] = await loadContentRooms("fundamentals", { repoRoot: REPO, contentDir: VALID });
});
beforeEach(async () => {
  await clearProgressForTests();
});
afterEach(() => {
  cleanup();
  history.replaceState(null, "", "/");
});

/** The fixture room plus a second task without questions, whose text looks like HTML. */
function withTextTask(): ContentRoomData {
  return {
    ...fixture,
    intro: [{ type: "paragraph", children: [{ type: "text", text: "Intro <script>alert(1)</script>" }] }],
    tasks: [
      ...fixture.tasks,
      {
        id: "reading",
        title: "Reading",
        questions: [],
        blocks: [
          { type: "heading", children: [{ type: "text", text: "<img src=x onerror=alert(2)>" }] },
          { type: "list", ordered: false, items: [[{ type: "code", text: "<b>x</b>" }]] },
          { type: "code", text: "<svg onload=alert(3)>" },
        ],
      },
    ],
  };
}

const panel = (id: string) => document.getElementById(`task-${id}-panel`)!;
const listStatus = (title: string) =>
  within(screen.getByRole("navigation", { name: t("tasks.listLabel") })).getByRole("link", { name: new RegExp(title) }).textContent;

describe("ContentRoom", () => {
  it("shows the title as the only h1, the summary, the room type, difficulty and the ethics notice", () => {
    render(<ContentRoom room={fixture} />);
    expect(screen.getAllByRole("heading", { level: 1 }).map((h) => h.textContent)).toEqual(["Sample Basics"]);
    const main = document.body.textContent!;
    expect(main).toContain("A test fixture for content:check.");
    expect(main).toContain(t("content.types.fundamentals"));
    expect(main).toContain(t("content.difficulty", { level: t("content.difficulties.easy") }));
    expect(main).toContain(t("room.ethics"));
  });

  it("renders the Markdown as elements and text: HTML-looking text never becomes elements", () => {
    const { container } = render(<ContentRoom room={withTextTask()} />);
    expect(container.querySelector("script, img, svg[onload], b")).toBeNull();
    expect(container.textContent).toContain("Intro <script>alert(1)</script>");
    expect(panel("reading").querySelector("h4")!.textContent).toBe("<img src=x onerror=alert(2)>");
    expect(panel("reading").querySelector("li code")!.textContent).toBe("<b>x</b>");
    expect(panel("reading").querySelector("pre code")!.textContent).toBe("<svg onload=alert(3)>");
  });

  it("links: external ones open safely (rel noopener noreferrer), room links stay on the site", () => {
    render(<ContentRoom room={fixture} />);
    const external = within(panel("intro")).getByRole("link", { name: "overview" });
    expect(external.getAttribute("href")).toBe("https://www.cve.org/About/Overview");
    expect(external.getAttribute("rel")).toBe("noopener noreferrer");
    const internal = within(panel("intro")).getByRole("link", { name: "concept room" });
    expect(internal.getAttribute("href")).toBe("/concepts/sample-concept/#task-what-it-is");
    expect(internal.getAttribute("rel")).toBeNull();
  });

  it("lists the room's sources as links", () => {
    render(<ContentRoom room={fixture} />);
    const sources = screen.getByRole("region", { name: t("content.sourcesHeading") });
    const link = within(sources).getByRole("link", { name: "About the CVE Program" });
    expect(link.getAttribute("href")).toBe("https://www.cve.org/About/Overview");
    expect(link.getAttribute("rel")).toBe("noopener noreferrer");
  });

  it("a right answer earns the room's points, marks the task done and is saved under the room key", async () => {
    const user = userEvent.setup();
    render(<ContentRoom room={fixture} />);
    const input = within(panel("intro")).getByRole("textbox", { name: "Who writes the official description of a CVE?" });
    await user.type(input, "nobody{Enter}");
    await waitFor(() => expect(panel("intro").textContent).toContain(t("questionBox.incorrect")));
    await user.clear(input);
    await user.type(input, "cna{Enter}");
    await waitFor(() => expect(screen.getByText(t("progress.points", { points: 10 }))).toBeTruthy());
    expect(listStatus("Introduction")).toContain(t("tasks.status.done"));
    await waitFor(() => expect(screen.getByText(t("progress.completed"))).toBeTruthy());
    const saved = (await loadProgress()).rooms["fundamentals/sample-basics"];
    expect(saved.solved).toEqual({ "who-writes": 10 });
    expect(saved.completed).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });

  it("a task without questions is done once opened; #task-<id> opens it", async () => {
    history.replaceState(null, "", "/fundamentals/sample-basics/#task-reading");
    render(<ContentRoom room={withTextTask()} />);
    await waitFor(() => expect(listStatus("Reading")).toContain(t("tasks.status.done")));
    expect(panel("reading").hidden).toBe(false);
    await waitFor(async () => expect((await loadProgress()).rooms["fundamentals/sample-basics"]?.read).toEqual(["reading"]));
  });

  it("saved progress is shown again on the next visit", async () => {
    const user = userEvent.setup();
    const first = render(<ContentRoom room={fixture} />);
    await user.type(within(panel("intro")).getByRole("textbox"), "CNA{Enter}");
    await waitFor(() => expect(screen.getByText(t("progress.points", { points: 10 }))).toBeTruthy());
    first.unmount();
    render(<ContentRoom room={fixture} />);
    await waitFor(() => expect(screen.getByText(t("questionBox.solved", { points: 10 }))).toBeTruthy());
  });
});
