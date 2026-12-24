// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import GlossaryTerm from "../../src/components/GlossaryTerm";

afterEach(cleanup);

const definition = "A list of <b>known</b> exploited vulnerabilities.";

function setup() {
  const user = userEvent.setup();
  render(
    <p>
      Read about <GlossaryTerm term="KEV" definition={definition} /> here.
    </p>,
  );
  const trigger = screen.getByRole("button", { name: "KEV" });
  const tip = document.getElementById(trigger.getAttribute("aria-describedby")!)!;
  return { user, trigger, tip };
}

describe("GlossaryTerm", () => {
  it("is a button described by a hidden tooltip holding the definition as text", () => {
    const { trigger, tip } = setup();
    expect(trigger.getAttribute("type")).toBe("button");
    expect(tip.getAttribute("role")).toBe("tooltip");
    expect(tip.textContent).toBe(definition);
    expect(tip.querySelector("b")).toBeNull();
    expect(tip.hidden).toBe(true);
  });

  it("shows on keyboard focus and hides on blur", async () => {
    const { user, trigger, tip } = setup();
    await user.tab();
    expect(document.activeElement).toBe(trigger);
    expect(tip.hidden).toBe(false);
    await user.tab();
    expect(tip.hidden).toBe(true);
  });

  it("Escape hides it without moving focus", async () => {
    const { user, trigger, tip } = setup();
    await user.tab();
    await user.keyboard("{Escape}");
    expect(tip.hidden).toBe(true);
    expect(document.activeElement).toBe(trigger);
  });

  it("Enter opens it again after Escape", async () => {
    const { user, tip } = setup();
    await user.tab();
    await user.keyboard("{Escape}");
    await user.keyboard("{Enter}");
    expect(tip.hidden).toBe(false);
  });

  it("shows on hover and stays while the pointer is on the tooltip", async () => {
    const { user, trigger, tip } = setup();
    await user.hover(trigger);
    expect(tip.hidden).toBe(false);
    await user.hover(tip);
    expect(tip.hidden).toBe(false);
    await user.unhover(tip);
    await user.unhover(trigger);
    expect(tip.hidden).toBe(true);
  });

  it("Escape hides a tooltip opened by hover alone (WCAG 1.4.13 dismissible)", async () => {
    const { user, trigger, tip } = setup();
    await user.hover(trigger);
    expect(tip.hidden).toBe(false);
    expect(document.activeElement).not.toBe(trigger);
    await user.keyboard("{Escape}");
    expect(tip.hidden).toBe(true);
  });

  it("stays hidden after Escape when the pointer then leaves", async () => {
    const { user, trigger, tip } = setup();
    await user.tab();
    await user.hover(trigger);
    await user.keyboard("{Escape}");
    await user.unhover(trigger);
    expect(tip.hidden).toBe(true);
  });

  it("stays open while focused when the pointer leaves (WCAG 1.4.13 persistent)", async () => {
    const { user, trigger, tip } = setup();
    await user.tab();
    await user.hover(trigger);
    await user.unhover(trigger);
    expect(tip.hidden).toBe(false);
  });

  it("can show other text than the term", () => {
    render(<GlossaryTerm term="CVE" definition="An ID.">CVE IDs</GlossaryTerm>);
    expect(screen.getByRole("button", { name: "CVE IDs" })).not.toBeNull();
  });
});
