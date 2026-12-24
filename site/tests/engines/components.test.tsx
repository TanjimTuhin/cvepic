// @vitest-environment jsdom
// T15: FakeBrowser, FakeTerminal, the Fixed mode switch and the flag reveal. Text only:
// nothing the learner types (or a scenario says) is ever turned into HTML.
import { cleanup, render, screen } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { useState } from "preact/hooks";
import { afterEach, describe, expect, it, vi } from "vitest";
import FakeBrowser from "../../../engines/core/FakeBrowser";
import FakeTerminal, { type TerminalLine } from "../../../engines/core/FakeTerminal";
import { FixedModeToggle, FlagReveal } from "../../../engines/core/LabControls";
import { t } from "../../src/lib/i18n";

afterEach(cleanup);

const HTML = `<img src=x onerror="window.__pwned=1"><b>bold</b>`;

describe("FakeBrowser", () => {
  it("draws a labelled, made-up browser frame around the app", () => {
    render(
      <FakeBrowser appName="Pebble Door Panel" address="pebble.example/door">
        <p>app body</p>
      </FakeBrowser>,
    );
    const frame = screen.getByRole("region", { name: t("engine.browser.label", { app: "Pebble Door Panel" }) });
    expect(frame.textContent).toContain("pebble.example/door");
    expect(frame.textContent).toContain(t("engine.browser.notice"));
    expect(screen.getByText("app body")).toBeTruthy();
    // The address is text, never a link the learner could follow.
    expect(frame.querySelector("a")).toBeNull();
  });

  it("shows markup in the app name or address as text", () => {
    const { container } = render(<FakeBrowser appName={HTML} address={HTML} />);
    expect(container.querySelector("img, b")).toBeNull();
    expect(container.textContent).toContain(HTML);
  });
});

describe("FakeTerminal", () => {
  const lines: TerminalLine[] = [
    { kind: "input", text: "cat notes.txt" },
    { kind: "output", text: "hello" },
    { kind: "error", text: "no such file" },
    { kind: "info", text: "simulated" },
  ];

  it("shows each line as text, with kinds told apart by words, not only colour", () => {
    render(<FakeTerminal label="Door panel shell" lines={lines} />);
    const log = screen.getByRole("log", { name: "Door panel shell" });
    const items = [...log.querySelectorAll("li")].map((li) => li.textContent);
    expect(items).toEqual([
      `${t("engine.terminal.prompt")} cat notes.txt`,
      "hello",
      `${t("engine.terminal.error")} no such file`,
      `${t("engine.terminal.info")} simulated`,
    ]);
    expect(screen.getByText(t("engine.terminal.notice"))).toBeTruthy();
  });

  it("never renders a line as HTML", () => {
    const { container } = render(<FakeTerminal label="x" lines={[{ kind: "output", text: HTML }, { kind: "input", text: HTML }]} />);
    expect(container.querySelector("img, b")).toBeNull();
    expect(container.textContent).toContain(HTML);
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });

  it("has no command box without onCommand", () => {
    render(<FakeTerminal label="x" lines={[]} />);
    expect(screen.queryByRole("textbox")).toBeNull();
  });

  it("sends a typed command with the keyboard and clears the box", async () => {
    const onCommand = vi.fn();
    render(<FakeTerminal label="x" lines={[]} onCommand={onCommand} />);
    const box = screen.getByRole("textbox", { name: t("engine.terminal.commandLabel") });
    expect(box.getAttribute("maxlength")).toBe("500");
    await userEvent.type(box, "ls -la{Enter}");
    expect(onCommand).toHaveBeenCalledWith("ls -la");
    expect((box as HTMLInputElement).value).toBe("");
  });

  it("does not send an empty command", async () => {
    const onCommand = vi.fn();
    render(<FakeTerminal label="x" lines={[]} onCommand={onCommand} />);
    await userEvent.type(screen.getByRole("textbox"), "   {Enter}");
    expect(onCommand).not.toHaveBeenCalled();
  });
});

describe("FixedModeToggle", () => {
  function Harness() {
    const [fixed, setFixed] = useState(false);
    return <FixedModeToggle fixed={fixed} onChange={setFixed} />;
  }

  it("is a keyboard switch whose state is said in words", async () => {
    render(<Harness />);
    const sw = screen.getByRole("switch", { name: t("engine.fixed.label") });
    expect(sw.getAttribute("aria-checked")).toBe("false");
    expect(sw.textContent).toContain(t("engine.fixed.off"));
    sw.focus();
    await userEvent.keyboard("{Enter}");
    expect(sw.getAttribute("aria-checked")).toBe("true");
    expect(sw.textContent).toContain(t("engine.fixed.on"));
    await userEvent.keyboard(" ");
    expect(sw.getAttribute("aria-checked")).toBe("false");
    expect(screen.getByText(t("engine.fixed.help"))).toBeTruthy();
  });
});

describe("FlagReveal", () => {
  it("has an empty live region until a flag is found", () => {
    render(<FlagReveal flag={null} />);
    expect(screen.getByRole("status").textContent).toBe("");
  });

  it("shows the flag as text", () => {
    render(<FlagReveal flag="FLAG{toy-door-open}" />);
    const status = screen.getByRole("status");
    expect(status.textContent).toBe(`${t("engine.flag.found")} FLAG{toy-door-open}`);
  });
});
