// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/preact";
import { afterEach, describe, expect, it } from "vitest";
import ProgressBar from "../../src/components/ProgressBar";
import { t } from "../../src/lib/i18n";

afterEach(cleanup);

describe("ProgressBar", () => {
  it("is a labelled native progress bar with the count as text", () => {
    const { container } = render(<ProgressBar done={3} total={6} />);
    const bar = screen.getByRole("progressbar", { name: t("progress.label") });
    expect(bar.tagName).toBe("PROGRESS");
    expect(bar.getAttribute("value")).toBe("3");
    expect(bar.getAttribute("max")).toBe("6");
    expect(container.textContent).toContain(t("progress.tasks", { done: 3, total: 6 }));
    expect(container.querySelectorAll("[style]")).toHaveLength(0);
  });

  it("clamps impossible values", () => {
    const { container } = render(<ProgressBar done={9} total={6} />);
    expect(container.textContent).toContain(t("progress.tasks", { done: 6, total: 6 }));
    cleanup();
    const neg = render(<ProgressBar done={-2} total={0} />);
    expect(neg.container.textContent).toContain(t("progress.tasks", { done: 0, total: 0 }));
  });

  it("takes a custom label", () => {
    render(<ProgressBar done={1} total={2} label="Beginner path" />);
    expect(screen.getByRole("progressbar", { name: "Beginner path" })).not.toBeNull();
  });
});
