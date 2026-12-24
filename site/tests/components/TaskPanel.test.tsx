// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import TaskPanel from "../../src/components/TaskPanel";
import { t } from "../../src/lib/i18n";

afterEach(cleanup);

const tasks = [
  { id: "overview", title: "Overview", status: "done" as const, content: <p>First body</p> },
  { id: "affected", title: "Who is affected", status: "current" as const, content: <p>Second body</p> },
  { id: "lab", title: "Lab", status: "todo" as const, content: <p>Third body</p> },
];

const headers = () => screen.getAllByRole("button");

describe("TaskPanel (accordion)", () => {
  it("each task has a heading button that controls its region", () => {
    render(<TaskPanel tasks={tasks} defaultOpen={["overview"]} />);
    const [first, second] = headers();
    expect(first.closest("h3")).not.toBeNull();
    expect(first.getAttribute("aria-expanded")).toBe("true");
    expect(second.getAttribute("aria-expanded")).toBe("false");
    const region = document.getElementById(first.getAttribute("aria-controls")!)!;
    expect(region.getAttribute("role")).toBe("region");
    expect(region.getAttribute("aria-labelledby")).toBe(first.id);
    expect(region.hidden).toBe(false);
    expect(document.getElementById(second.getAttribute("aria-controls")!)!.hidden).toBe(true);
    expect(document.getElementById("task-overview")).not.toBeNull();
  });

  it("shows each task's number and status as text", () => {
    render(<TaskPanel tasks={tasks} />);
    const [first, , third] = headers();
    expect(first.textContent).toContain(t("tasks.number", { n: 1 }));
    expect(first.textContent).toContain(t("tasks.status.done"));
    expect(third.textContent).toContain(t("tasks.status.todo"));
  });

  it("opens and closes with a click", async () => {
    const user = userEvent.setup();
    render(<TaskPanel tasks={tasks} />);
    const second = headers()[1];
    await user.click(second);
    expect(second.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByText("Second body")).not.toBeNull();
    await user.click(second);
    expect(second.getAttribute("aria-expanded")).toBe("false");
  });

  it("works with the keyboard: Enter/Space toggle, arrows/Home/End move", async () => {
    const user = userEvent.setup();
    render(<TaskPanel tasks={tasks} />);
    const [first, second, third] = headers();
    await user.tab();
    expect(document.activeElement).toBe(first);
    await user.keyboard("{Enter}");
    expect(first.getAttribute("aria-expanded")).toBe("true");
    await user.keyboard(" ");
    expect(first.getAttribute("aria-expanded")).toBe("false");
    await user.keyboard("{ArrowDown}");
    expect(document.activeElement).toBe(second);
    await user.keyboard("{End}");
    expect(document.activeElement).toBe(third);
    await user.keyboard("{ArrowDown}");
    expect(document.activeElement).toBe(first);
    await user.keyboard("{ArrowUp}");
    expect(document.activeElement).toBe(third);
    await user.keyboard("{Home}");
    expect(document.activeElement).toBe(first);
  });

  it("Tab reaches links inside an open panel", async () => {
    const user = userEvent.setup();
    render(
      <TaskPanel
        tasks={[{ id: "a", title: "A", status: "todo", content: <a href="#x">inner</a> }]}
        defaultOpen={["a"]}
      />,
    );
    await user.tab();
    await user.tab();
    expect(document.activeElement?.textContent).toBe("inner");
  });

  it("controlled mode (T13): `open` decides which tasks are open; header clicks call onToggle", async () => {
    const user = userEvent.setup();
    const toggled: string[] = [];
    const { rerender } = render(<TaskPanel tasks={tasks} open={["lab"]} onToggle={(id) => toggled.push(id)} />);
    const [first, , third] = headers();
    expect(first.getAttribute("aria-expanded")).toBe("false");
    expect(third.getAttribute("aria-expanded")).toBe("true");
    await user.click(first);
    expect(toggled).toEqual(["overview"]);
    expect(first.getAttribute("aria-expanded")).toBe("false");
    rerender(<TaskPanel tasks={tasks} open={["overview", "lab"]} onToggle={(id) => toggled.push(id)} />);
    expect(headers()[0].getAttribute("aria-expanded")).toBe("true");
  });
});
