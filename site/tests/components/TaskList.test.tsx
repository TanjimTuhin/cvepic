// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import TaskList from "../../src/components/TaskList";
import { t } from "../../src/lib/i18n";

afterEach(cleanup);

const tasks = [
  { id: "overview", title: "Overview", status: "done" as const },
  { id: "affected", title: "Who is affected", status: "current" as const },
  { id: "lab", title: "Lab <b>", status: "todo" as const },
];

describe("TaskList", () => {
  it("is a labelled navigation list of links to the task sections", () => {
    render(<TaskList tasks={tasks} />);
    const nav = screen.getByRole("navigation", { name: t("tasks.listLabel") });
    const links = [...nav.querySelectorAll("a")];
    expect(links.map((a) => a.getAttribute("href"))).toEqual(["#task-overview", "#task-affected", "#task-lab"]);
    expect(links[2].textContent).toContain("Lab <b>");
  });

  it("gives every status a text label, not only an icon or colour", () => {
    render(<TaskList tasks={tasks} />);
    const links = screen.getAllByRole("link");
    expect(links[0].textContent).toContain(t("tasks.status.done"));
    expect(links[1].textContent).toContain(t("tasks.status.current"));
    expect(links[2].textContent).toContain(t("tasks.status.todo"));
    for (const svg of document.querySelectorAll("svg")) expect(svg.getAttribute("aria-hidden")).toBe("true");
  });

  it("marks the current task with aria-current", () => {
    render(<TaskList tasks={tasks} />);
    const links = screen.getAllByRole("link");
    expect(links[1].getAttribute("aria-current")).toBe("step");
    expect(links[0].hasAttribute("aria-current")).toBe(false);
  });

  it("works with the keyboard: Tab moves through tasks, Enter selects", async () => {
    const onSelect = vi.fn();
    const user = userEvent.setup();
    render(<TaskList tasks={tasks} onSelect={onSelect} />);
    await user.tab();
    await user.tab();
    expect(document.activeElement).toBe(screen.getAllByRole("link")[1]);
    await user.keyboard("{Enter}");
    expect(onSelect).toHaveBeenCalledWith("affected");
  });
});
