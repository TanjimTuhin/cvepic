// @vitest-environment jsdom
// T14: the /me page island: completed rooms, points, Export and a safe Import.
import "fake-indexeddb/auto";
import { cleanup, render, screen, waitFor, within } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import MyProgress from "../../src/components/MyProgress";
import { t } from "../../src/lib/i18n";
import { MAX_IMPORT_BYTES, clearProgressForTests, loadProgress, updateRoomProgress } from "../../src/lib/progress";

const A = "CVE-2021-41773";
const B = "CVE-2099-0001";

beforeEach(async () => {
  await clearProgressForTests();
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

async function seed() {
  await updateRoomProgress(A, () => ({ solved: { year: 10, kev: 10 }, hints: [], read: ["lab"], completed: "2026-12-20" }));
  await updateRoomProgress(B, () => ({ solved: { year: 5 }, hints: ["year"], read: [], completed: null }));
}
const fileOf = (text: string, name = "progress.json") => new File([text], name, { type: "application/json" });
const exportText = (rooms: unknown) =>
  JSON.stringify({ format: "cvepic-progress", version: 1, exported: "2026-12-24", rooms });

describe("My progress", () => {
  it("shows total points, completed rooms and rooms in progress, linked to their rooms", async () => {
    await seed();
    render(<MyProgress base="/" />);
    expect(await screen.findByText(t("me.total", { points: 25 }))).toBeTruthy();
    const done = screen.getByRole("region", { name: t("me.completedHeading") });
    const link = within(done).getByRole("link", { name: A });
    expect(link.getAttribute("href")).toBe(`/room/${A}/`);
    expect(done.textContent).toContain(t("me.roomCompleted", { date: "2026-12-20", points: 20 }));
    const doing = screen.getByRole("region", { name: t("me.inProgressHeading") });
    expect(within(doing).getByRole("link", { name: B }).getAttribute("href")).toBe(`/room/${B}/`);
    expect(doing.textContent).toContain(t("me.roomPoints", { points: 5 }));
  });

  it("lists hand-written rooms (T21) by their title, linked to their pages", async () => {
    await updateRoomProgress("fundamentals/what-is-a-cve", () => ({ solved: { names: 10 }, hints: [], read: [], completed: "2026-12-21" }));
    await updateRoomProgress("fundamentals/kev-and-epss", () => ({ solved: {}, hints: [], read: ["kev"], completed: null }));
    render(<MyProgress base="/" titles={{ "fundamentals/what-is-a-cve": "What is a CVE?" }} />);
    const done = await screen.findByRole("region", { name: t("me.completedHeading") });
    expect(within(done).getByRole("link", { name: "What is a CVE?" }).getAttribute("href")).toBe("/fundamentals/what-is-a-cve/");
    // A room the site no longer has a title for is shown by its key.
    const doing = screen.getByRole("region", { name: t("me.inProgressHeading") });
    expect(within(doing).getByRole("link", { name: "fundamentals/kev-and-epss" }).getAttribute("href")).toBe("/fundamentals/kev-and-epss/");
  });

  it("says so when there is nothing yet", async () => {
    render(<MyProgress base="/" />);
    expect(await screen.findByText(t("me.completedEmpty"))).toBeTruthy();
    expect(screen.getByText(t("me.inProgressEmpty"))).toBeTruthy();
    expect(screen.getByText(t("me.total", { points: 0 }))).toBeTruthy();
  });

  it("states that progress stays in this browser", async () => {
    render(<MyProgress base="/" />);
    expect(screen.getByText(t("me.privacy"))).toBeTruthy();
  });
});

describe("Export", () => {
  it("downloads the progress as a JSON file", async () => {
    await seed();
    const user = userEvent.setup();
    let blob: Blob | null = null;
    URL.createObjectURL = vi.fn((b: Blob) => {
      blob = b;
      return "blob:test";
    });
    URL.revokeObjectURL = vi.fn();
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      expect(this.download).toMatch(/^cvepic-progress-[0-9]{4}-[0-9]{2}-[0-9]{2}\.json$/);
      expect(this.href).toBe("blob:test");
    });
    render(<MyProgress base="/" />);
    await screen.findByText(t("me.total", { points: 25 }));
    await user.click(screen.getByRole("button", { name: t("me.export") }));
    expect(click).toHaveBeenCalledTimes(1);
    expect(blob!.type).toBe("application/json");
    const data = JSON.parse(await blob!.text());
    expect(data.format).toBe("cvepic-progress");
    expect(Object.keys(data.rooms).sort()).toEqual([A, B]);
  });
});

describe("Import", () => {
  it("adds a valid file's rooms to the saved progress", async () => {
    await seed();
    const user = userEvent.setup();
    render(<MyProgress base="/" />);
    await screen.findByText(t("me.total", { points: 25 }));
    const text = exportText({ "CVE-2020-11023": { solved: { year: 10 }, hints: [], read: [], completed: "2026-12-23" } });
    await user.upload(screen.getByLabelText(t("me.importLabel")), fileOf(text));
    expect(await screen.findByText(t("me.imported", { count: 1 }))).toBeTruthy();
    expect(screen.getByText(t("me.total", { points: 35 }))).toBeTruthy();
    expect(Object.keys((await loadProgress()).rooms).sort()).toEqual(["CVE-2020-11023", A, B]);
  });

  it.each([
    ["not JSON", "{nope", "not-json"],
    ["the wrong shape", JSON.stringify({ rooms: [] }), "invalid"],
    ["markup in a room ID", exportText({ "<img src=x onerror=alert(1)>": { solved: {}, hints: [], read: [], completed: null } }), "invalid"],
    ["a __proto__ room", `{"format":"cvepic-progress","version":1,"exported":"2026-12-24","rooms":{"__proto__":{"polluted":1}}}`, "invalid"],
  ])("rejects %s, changes nothing and renders nothing from it", async (_name, text, error) => {
    await seed();
    const before = await loadProgress();
    const user = userEvent.setup();
    const { container } = render(<MyProgress base="/" />);
    await screen.findByText(t("me.total", { points: 25 }));
    await user.upload(screen.getByLabelText(t("me.importLabel")), fileOf(text));
    expect(await screen.findByText(t(`me.errors.${error}`))).toBeTruthy();
    expect(await loadProgress()).toEqual(before);
    expect(container.querySelector("img")).toBeNull();
    expect(container.textContent).not.toContain("onerror");
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it("rejects a too large file without reading it", async () => {
    const user = userEvent.setup();
    render(<MyProgress base="/" />);
    await screen.findByText(t("me.total", { points: 0 }));
    const big = fileOf("x");
    Object.defineProperty(big, "size", { value: MAX_IMPORT_BYTES + 1 });
    const read = vi.spyOn(big, "text");
    await user.upload(screen.getByLabelText(t("me.importLabel")), big);
    expect(await screen.findByText(t("me.errors.too-large"))).toBeTruthy();
    expect(read).not.toHaveBeenCalled();
  });

  it("the file input accepts JSON and is keyboard reachable", async () => {
    render(<MyProgress base="/" />);
    const input = screen.getByLabelText(t("me.importLabel"));
    expect(input.getAttribute("type")).toBe("file");
    expect(input.getAttribute("accept")).toContain("application/json");
    await waitFor(() => expect(screen.getByRole("button", { name: t("me.export") })).toBeTruthy());
  });
});
