import { useId, useState } from "preact/hooks";
import { t } from "./i18n";
import { MAX_INPUT_LENGTH } from "./runner";

export interface TerminalLine {
  kind: "input" | "output" | "error" | "info";
  text: string;
}

interface Props {
  /** Accessible name of the terminal, e.g. "Simulated server terminal". */
  label: string;
  lines: readonly TerminalLine[];
  /** When given, a command box is shown and each non-empty command is passed here. */
  onCommand?: (command: string) => void;
}

const PREFIX: Record<TerminalLine["kind"], string | null> = {
  input: "engine.terminal.prompt",
  output: null,
  error: "engine.terminal.error",
  info: "engine.terminal.info",
};

/**
 * A simulated terminal: a text log plus an optional command box. Lines are plain text; the kind
 * of a line is given by a word or prompt in front of it, not only by its colour.
 */
export default function FakeTerminal({ label, lines, onCommand }: Props) {
  const id = useId();
  const [value, setValue] = useState("");

  const submit = (e: Event) => {
    e.preventDefault();
    const command = value.trim();
    if (!command || !onCommand) return;
    onCommand(command);
    setValue("");
  };

  return (
    <div class="fake-terminal">
      <p class="fake-terminal-notice">{t("engine.terminal.notice")}</p>
      <div class="fake-terminal-log" role="log" aria-label={label} aria-live="polite" tabIndex={0}>
        <ol class="fake-terminal-lines">
        {lines.map((line, i) => {
          const prefix = PREFIX[line.kind];
          return (
            <li key={i} class={`fake-terminal-line fake-terminal-${line.kind}`}>
              {prefix ? `${t(prefix)} ` : ""}
              {line.text}
            </li>
          );
        })}
        </ol>
      </div>
      {onCommand && (
        <form class="fake-terminal-form" onSubmit={submit} noValidate>
          <label for={`${id}-cmd`} class="fake-terminal-prompt">
            <span aria-hidden="true">{t("engine.terminal.prompt")}</span>
            <span class="sr-only">{t("engine.terminal.commandLabel")}</span>
          </label>
          <input
            id={`${id}-cmd`}
            type="text"
            class="fake-terminal-input"
            maxLength={MAX_INPUT_LENGTH}
            autoComplete="off"
            autoCapitalize="off"
            spellcheck={false}
            value={value}
            onInput={(e) => setValue((e.currentTarget as HTMLInputElement).value)}
          />
          <button type="submit" class="button">
            {t("engine.terminal.run")}
          </button>
        </form>
      )}
    </div>
  );
}
