// @vitest-environment jsdom
// T14: QuestionBox (short text, multiple choice, flag) with a hint button and points.
import { cleanup, render, screen, waitFor } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { useState } from "preact/hooks";
import { afterEach, describe, expect, it, vi } from "vitest";
import QuestionBox from "../../src/components/QuestionBox";
import { t } from "../../src/lib/i18n";
import { hashQuestion, type Question } from "../../src/lib/questions";

afterEach(cleanup);

const text = () =>
  hashQuestion({ id: "q1", task: "summary", kind: "text", prompt: "Which CWE?", hint: "Look at <b>facts</b>.", accept: ["CWE-79", "79"] });
const flag = () =>
  hashQuestion({ id: "q2", task: "lab", kind: "flag", prompt: "Enter the flag", hint: "It starts with FLAG.", accept: ["FLAG{made-up}"] });
const choice = () =>
  hashQuestion({
    id: "q3",
    task: "summary",
    kind: "choice",
    prompt: "Is it listed?",
    hint: "See the badge.",
    accept: ["yes"],
    options: [
      { value: "yes", label: "Yes" },
      { value: "no", label: "No" },
    ],
  });

/** QuestionBox with its solved/hint state kept like the Room keeps it. */
function Harness({ question, onSolved = () => {} }: { question: Question; onSolved?: (p: number) => void }) {
  const [solved, setSolved] = useState<number | null>(null);
  const [hint, setHint] = useState(false);
  return (
    <QuestionBox
      question={question}
      difficulty="easy"
      solvedPoints={solved}
      hintUsed={hint}
      onHint={() => setHint(true)}
      onSolved={(p) => {
        setSolved(p);
        onSolved(p);
      }}
    />
  );
}

const status = () => screen.getByRole("status");

describe("short text", () => {
  it("a wrong answer says so and can be tried again; a right one is correct", async () => {
    const user = userEvent.setup();
    const onSolved = vi.fn();
    render(<Harness question={await text()} onSolved={onSolved} />);
    const input = screen.getByRole("textbox", { name: "Which CWE?" });
    await user.type(input, "CWE-89{Enter}");
    await waitFor(() => expect(status().textContent).toContain(t("questionBox.incorrect")));
    expect(onSolved).not.toHaveBeenCalled();
    await user.clear(input);
    await user.type(input, "  cwe-79 ");
    await user.click(screen.getByRole("button", { name: t("questionBox.submit") }));
    await waitFor(() => expect(status().textContent).toContain(t("questionBox.correct", { points: 10 })));
    expect(onSolved).toHaveBeenCalledWith(10);
    expect((input as HTMLInputElement).disabled).toBe(true);
  });

  it("an empty answer is not checked", async () => {
    const user = userEvent.setup();
    const onSolved = vi.fn();
    render(<Harness question={await text()} onSolved={onSolved} />);
    await user.click(screen.getByRole("button", { name: t("questionBox.submit") }));
    await waitFor(() => expect(status().textContent).toContain(t("questionBox.empty")));
    expect(onSolved).not.toHaveBeenCalled();
  });

  it("feedback is text plus a different icon, not colour alone", async () => {
    const user = userEvent.setup();
    render(<Harness question={await text()} />);
    await user.type(screen.getByRole("textbox"), "nope{Enter}");
    await waitFor(() => expect(status().querySelector(".question-feedback-incorrect")).not.toBeNull());
    const wrongIcon = status().querySelector("svg path")!.getAttribute("d");
    await user.clear(screen.getByRole("textbox"));
    await user.type(screen.getByRole("textbox"), "79{Enter}");
    await waitFor(() => expect(status().querySelector(".question-feedback-correct")).not.toBeNull());
    expect(status().querySelector("svg path")!.getAttribute("d")).not.toBe(wrongIcon);
    expect(status().querySelector("svg")!.getAttribute("aria-hidden")).toBe("true");
  });

  it("the learner's answer is never shown back, and markup in a hint is text", async () => {
    const user = userEvent.setup();
    const { container } = render(<Harness question={await text()} />);
    await user.type(screen.getByRole("textbox"), "<img src=x onerror=alert(1)>{Enter}");
    await waitFor(() => expect(status().textContent).toContain(t("questionBox.incorrect")));
    expect(container.querySelector("img")).toBeNull();
    expect(status().textContent).not.toContain("onerror");
    await user.click(screen.getByRole("button", { name: t("questionBox.hint", { cost: 5 }) }));
    expect(container.textContent).toContain("Look at <b>facts</b>.");
    expect(container.querySelector("b")).toBeNull();
  });

  it("caps the answer length", async () => {
    render(<Harness question={await text()} />);
    expect(screen.getByRole("textbox").getAttribute("maxlength")).toBe("200");
  });
});

describe("hint and points", () => {
  it("the hint button shows the hint, costs points, then goes away", async () => {
    const user = userEvent.setup();
    const onSolved = vi.fn();
    render(<Harness question={await text()} onSolved={onSolved} />);
    expect(screen.getByText(t("questionBox.points", { points: 10 }))).toBeTruthy();
    expect(screen.queryByText("Look at <b>facts</b>.")).toBeNull();
    await user.click(screen.getByRole("button", { name: t("questionBox.hint", { cost: 5 }) }));
    expect(screen.getByText("Look at <b>facts</b>.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /hint/i })).toBeNull();
    expect(screen.getByText(t("questionBox.pointsAfterHint", { points: 5 }))).toBeTruthy();
    await user.type(screen.getByRole("textbox"), "79{Enter}");
    await waitFor(() => expect(onSolved).toHaveBeenCalledWith(5));
  });

  it("an already solved question shows its points and no input to fill", async () => {
    render(
      <QuestionBox question={await text()} difficulty="easy" solvedPoints={10} hintUsed={false} onHint={() => {}} onSolved={() => {}} />,
    );
    expect(screen.getByText(t("questionBox.solved", { points: 10 }))).toBeTruthy();
    expect((screen.getByRole("textbox") as HTMLInputElement).disabled).toBe(true);
    expect(screen.queryByRole("button", { name: /hint/i })).toBeNull();
    expect((screen.getByRole("button", { name: t("questionBox.submit") }) as HTMLButtonElement).disabled).toBe(true);
  });
});

describe("multiple choice", () => {
  it("is a radio group named by the prompt; keyboard only works", async () => {
    const user = userEvent.setup();
    const onSolved = vi.fn();
    render(<Harness question={await choice()} onSolved={onSolved} />);
    const group = screen.getByRole("group", { name: "Is it listed?" });
    expect(group.tagName).toBe("FIELDSET");
    screen.getByRole("radio", { name: "No" }).focus();
    await user.keyboard(" ");
    await user.tab();
    await user.keyboard("{Enter}");
    await waitFor(() => expect(status().textContent).toContain(t("questionBox.incorrect")));
    screen.getByRole("radio", { name: "Yes" }).focus();
    await user.keyboard(" ");
    await user.click(screen.getByRole("button", { name: t("questionBox.submit") }));
    await waitFor(() => expect(onSolved).toHaveBeenCalledWith(10));
  });

  it("nothing chosen is not checked", async () => {
    const user = userEvent.setup();
    render(<Harness question={await choice()} />);
    await user.click(screen.getByRole("button", { name: t("questionBox.submit") }));
    await waitFor(() => expect(status().textContent).toContain(t("questionBox.empty")));
  });
});

describe("flag", () => {
  it("has a flag field and checks the flag (case and spaces ignored)", async () => {
    const user = userEvent.setup();
    const onSolved = vi.fn();
    render(<Harness question={await flag()} onSolved={onSolved} />);
    const input = screen.getByRole("textbox", { name: "Enter the flag" });
    expect(input.getAttribute("placeholder")).toBe(t("questionBox.flagPlaceholder"));
    await user.type(input, "FLAG{{wrong}{Enter}");
    await waitFor(() => expect(status().textContent).toContain(t("questionBox.incorrect")));
    await user.clear(input);
    await user.type(input, " flag{{MADE-UP} {Enter}");
    await waitFor(() => expect(onSolved).toHaveBeenCalledWith(10));
  });
});
