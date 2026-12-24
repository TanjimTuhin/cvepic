// @vitest-environment jsdom
// T14: questions, task status, points and saved progress in the Auto Room.
import "fake-indexeddb/auto";
import { cleanup, render, screen, waitFor, within } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import Room from "../../src/components/Room";
import { t } from "../../src/lib/i18n";
import { clearProgressForTests, loadProgress } from "../../src/lib/progress";
import { sampleRecord } from "./sample";

beforeEach(async () => {
  await clearProgressForTests();
});
afterEach(() => {
  cleanup();
  history.replaceState(null, "", "/");
});

const panel = (id: string) => document.getElementById(`task-${id}-panel`)!;
const taskList = () => screen.getByRole("navigation", { name: t("tasks.listLabel") });
const listStatus = (title: string) => within(taskList()).getByRole("link", { name: new RegExp(title) }).textContent;
const ID = "CVE-2099-0001";

async function answerText(task: string, prompt: string, answer: string) {
  const user = userEvent.setup();
  const input = await within(panel(task)).findByRole("textbox", { name: prompt });
  await user.clear(input);
  await user.type(input, `${answer}{Enter}`);
}
async function choose(task: string, prompt: string, option: string) {
  const user = userEvent.setup();
  const group = await within(panel(task)).findByRole("group", { name: prompt });
  await user.click(within(group).getByRole("radio", { name: option }));
  await user.click(within(group.closest("form")!).getByRole("button", { name: t("questionBox.submit") }));
}
async function solveSummary() {
  await answerText("summary", t("questions.year.prompt"), "2099");
  await waitFor(() => expect(panel("summary").textContent).toContain(t("questionBox.solved", { points: 10 })));
  await choose("summary", t("questions.kev.prompt"), t("questions.kev.options.yes"));
  await choose("summary", t("questions.cvssAv.prompt", { part: "AV:N" }), t("questions.cvssAv.options.network"));
  await waitFor(() => expect(listStatus(t("room.tasks.summary"))).toContain(t("tasks.status.done")));
}

describe("questions in the room", () => {
  it("summary asks year, KEV and attack vector; weakness asks the CWE ID", async () => {
    render(<Room record={sampleRecord()} />);
    expect(await within(panel("summary")).findByRole("textbox", { name: t("questions.year.prompt") })).toBeTruthy();
    expect(within(panel("summary")).getByRole("group", { name: t("questions.kev.prompt") })).toBeTruthy();
    expect(within(panel("summary")).getByRole("group", { name: t("questions.cvssAv.prompt", { part: "AV:N" }) })).toBeTruthy();
    expect(within(panel("weakness")).getByRole("textbox", { name: t("questions.cwe.prompt"), hidden: true })).toBeTruthy();
    for (const id of ["affected", "defend", "references"]) expect(panel(id).querySelector("input"), id).toBeNull();
    // The sqli lab has its own made-up app forms, but no question box (its flag is shown, not asked).
    expect(panel("lab").querySelector(".question")).toBeNull();
  });

  it("a wrong answer gives feedback and no points; a right one updates points and status", async () => {
    render(<Room record={sampleRecord()} />);
    await answerText("summary", t("questions.year.prompt"), "1999");
    await waitFor(() => expect(panel("summary").textContent).toContain(t("questionBox.incorrect")));
    expect(screen.getByText(t("progress.points", { points: 0 }))).toBeTruthy();
    await answerText("summary", t("questions.year.prompt"), "2099");
    await waitFor(() => expect(screen.getByText(t("progress.points", { points: 10 }))).toBeTruthy());
    // Summary has more questions, so it is in progress (open), not done.
    expect(listStatus(t("room.tasks.summary"))).toContain(t("tasks.status.current"));
  });

  it("a task is done when all its questions are solved", async () => {
    render(<Room record={sampleRecord()} />);
    await solveSummary();
    expect(screen.getByText(t("progress.points", { points: 30 }))).toBeTruthy();
    expect(screen.getByText(t("progress.tasks", { done: 1, total: 6 }))).toBeTruthy();
  });

  it("a task without questions is done once it is opened", async () => {
    const user = userEvent.setup();
    render(<Room record={sampleRecord()} />);
    await within(panel("summary")).findByRole("textbox", { name: t("questions.year.prompt") });
    expect(listStatus(t("room.tasks.references"))).toContain(t("tasks.status.todo"));
    await user.click(document.getElementById("task-references-header")!);
    await waitFor(() => expect(listStatus(t("room.tasks.references"))).toContain(t("tasks.status.done")));
  });
});

describe("saved progress", () => {
  it("survives a reload: solved questions, hints and their cost", async () => {
    const user = userEvent.setup();
    const first = render(<Room record={sampleRecord()} />);
    await answerText("summary", t("questions.year.prompt"), "2099");
    await waitFor(() => expect(panel("summary").textContent).toContain(t("questionBox.solved", { points: 10 })));
    await user.click(document.getElementById("task-weakness-header")!);
    await user.click(within(panel("weakness")).getByRole("button", { name: t("questionBox.hint", { cost: 5 }) }));
    await waitFor(async () => expect((await loadProgress()).rooms[ID]?.hints).toEqual(["cwe"]));
    first.unmount();

    render(<Room record={sampleRecord()} />);
    await waitFor(() => expect(panel("summary").textContent).toContain(t("questionBox.solved", { points: 10 })));
    expect((within(panel("summary")).getByRole("textbox", { name: t("questions.year.prompt") }) as HTMLInputElement).disabled).toBe(true);
    expect(panel("weakness").textContent).toContain(t("questionBox.pointsAfterHint", { points: 5 }));
    expect(screen.getByText(t("progress.points", { points: 10 }))).toBeTruthy();
    await user.click(document.getElementById("task-weakness-header")!);
    await answerText("weakness", t("questions.cwe.prompt"), "CWE-89");
    await waitFor(() => expect(screen.getByText(t("progress.points", { points: 15 }))).toBeTruthy());
    expect((await loadProgress()).rooms[ID].solved).toEqual({ year: 10, cwe: 5 });
  });

  it("finishing every task completes the room (saved with the day)", async () => {
    const user = userEvent.setup();
    render(<Room record={sampleRecord()} />);
    await solveSummary();
    await user.click(document.getElementById("task-weakness-header")!);
    await answerText("weakness", t("questions.cwe.prompt"), "89");
    for (const id of ["affected", "lab", "defend", "references"]) await user.click(document.getElementById(`task-${id}-header`)!);
    await waitFor(() => expect(screen.getByText(t("progress.completed"))).toBeTruthy());
    expect(screen.getByText(t("progress.tasks", { done: 6, total: 6 }))).toBeTruthy();
    const saved = (await loadProgress()).rooms[ID];
    expect(saved.completed).toMatch(/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/);
    expect(saved.read.sort()).toEqual(["affected", "defend", "lab", "references"]);
  });

  it("progress of one room does not show in another", async () => {
    const first = render(<Room record={sampleRecord()} />);
    await answerText("summary", t("questions.year.prompt"), "2099");
    await waitFor(() => expect(panel("summary").textContent).toContain(t("questionBox.solved", { points: 10 })));
    first.unmount();
    render(<Room record={sampleRecord({ id: "CVE-2099-0002" })} />);
    const input = await within(panel("summary")).findByRole("textbox", { name: t("questions.year.prompt") });
    expect((input as HTMLInputElement).disabled).toBe(false);
  });

  it("a record without CVSS vector and CWE still gets the year and KEV questions", async () => {
    render(<Room record={sampleRecord({ cvss: null, cwe: [], cweSource: null, engine: null, engineSource: null })} />);
    await within(panel("summary")).findByRole("textbox", { name: t("questions.year.prompt") });
    expect(panel("summary").querySelectorAll(".question")).toHaveLength(2);
    expect(panel("weakness").querySelector(".question")).toBeNull();
  });
});
