import { useId, useState } from "preact/hooks";
import FakeBrowser from "../core/FakeBrowser";
import FakeTerminal, { type TerminalLine } from "../core/FakeTerminal";
import { FixedModeToggle, FlagReveal } from "../core/LabControls";
import { t } from "../core/i18n";
import { MAX_INPUT_LENGTH, setFixed, startRun, step, type Outcome } from "../core/runner";
import { ALLOW_LIST, BASE_DIR, fakeFileKey } from "./fs";
import type { Scenario } from "../core/scenario";
import { traversalScenario } from "./lab-data";
import { traversalMatchers } from "./matchers";
import { fixedCheck, resolveDownload } from "./resolve";

/** One download request, worked out once: what the app built, opened and sent. */
interface Shown {
  value: string;
  fixed: boolean;
  outcome: Outcome;
  /** The path the app opens (vulnerable) or the normalised path it checks (fixed). */
  path: string;
  /** Text key of the file sent, or null when nothing was sent. */
  fileKey: string | null;
  refused: boolean;
}

const GOALS = [
  { key: "dots", shows: ["climbed-inside", "outside-base", "secret-file"] },
  { key: "outside", shows: ["outside-base", "secret-file"] },
  { key: "secret", shows: ["secret-file"] },
] as const;
/** The log keeps only its latest lines, so it stays short however much the learner tries. */
const MAX_LOG_LINES = 30;

const yesNo = (on: boolean) => t(on ? "engine.traversal.log.yes" : "engine.traversal.log.no");

/** Works out a request without touching any real file: the fake disk is a list in memory. */
function work(value: string, fixed: boolean, outcome: Outcome): { shown: Shown; lines: TerminalLine[] } {
  const request: TerminalLine = { kind: "input", text: t("engine.traversal.log.request", { file: value }) };
  if (fixed) {
    const c = fixedCheck(value);
    // Fixed mode refuses whatever the runner blocked, and anything not on the allow-list.
    const served = c.served && !outcome.blocked;
    const fileKey = served ? fakeFileKey(c.path) : null;
    return {
      shown: { value, fixed, outcome, path: c.path, fileKey, refused: !served },
      lines: [
        request,
        { kind: "info", text: t("engine.traversal.log.normalised", { path: c.path }) },
        { kind: "output", text: t("engine.traversal.log.inside", { answer: yesNo(c.insideBase) }) },
        { kind: "output", text: t("engine.traversal.log.listed", { answer: yesNo(c.allowed) }) },
        served
          ? { kind: "output", text: t("engine.traversal.log.sent", { path: c.path }) }
          : { kind: "error", text: t("engine.traversal.log.refused", { path: c.path }) },
      ],
    };
  }
  const r = resolveDownload(value);
  const fileKey = fakeFileKey(r.path);
  return {
    shown: { value, fixed, outcome, path: r.path, fileKey, refused: false },
    lines: [
      request,
      { kind: "output", text: t("engine.traversal.log.joined", { path: r.joined }) },
      { kind: "output", text: t("engine.traversal.log.resolved", { path: r.path }) },
      { kind: "info", text: t("engine.traversal.log.noCheck") },
      fileKey
        ? { kind: "output", text: t("engine.traversal.log.sent", { path: r.path }) }
        : { kind: "error", text: t("engine.traversal.log.missing", { path: r.path }) },
    ],
  };
}

function Result({ shown }: { shown: Shown | null }) {
  if (!shown) return <p>{t("engine.traversal.result.none")}</p>;
  if (shown.refused) return <p class="traversal-refused">{t("engine.traversal.result.refused")}</p>;
  if (!shown.fileKey) return <p class="traversal-refused">{t("engine.traversal.result.missing")}</p>;
  return (
    <>
      <p>
        <strong>{t("engine.traversal.result.sent")}</strong> <code>{shown.path}</code>
      </p>
      <p class="traversal-file">{t(`engine.traversal.files.${shown.fileKey}`)}</p>
    </>
  );
}

function PathPanel({ shown }: { shown: Shown | null }) {
  if (!shown) return <p>{t("engine.traversal.path.none")}</p>;
  return (
    <>
      <pre class="traversal-code">
        <code>
          {t("engine.traversal.path.joined")} {BASE_DIR}/<mark class="traversal-input">{shown.value}</mark>
          {"\n"}
          {shown.fixed ? t("engine.traversal.path.normalised") : t("engine.traversal.path.resolved")} {shown.path}
        </code>
      </pre>
      <p class="room-note">{t("engine.traversal.path.marked")}</p>
    </>
  );
}

/**
 * The Path Traversal lab (T18): the made-up "Thistledown Print Shop" download page. The engine
 * core decides every outcome from the scenario's named matchers; this component draws, as text,
 * the path the app builds, the simulated server log and the invented file it would send.
 */
export interface TraversalLabProps {
  /**
   * The lab's scenario: the engine default, or a Featured room's tailored one (T22). It must be
   * a validated scenario for this engine (`validateScenario` with this engine's matchers).
   */
  scenario?: Scenario;
}

export default function TraversalLab({ scenario = traversalScenario }: TraversalLabProps = {}) {
  const id = useId();
  const [run, setRun] = useState(startRun);
  const [file, setFile] = useState("");
  const [shown, setShown] = useState<Shown | null>(null);
  const [lines, setLines] = useState<TerminalLine[]>([]);
  const [seen, setSeen] = useState<string[]>([]);

  const request = (raw: string) => {
    const value = raw.slice(0, MAX_INPUT_LENGTH);
    const r = step(scenario, traversalMatchers, run, { file: value });
    const worked = work(value, run.fixed, r.outcome);
    setRun(r.run);
    setShown(worked.shown);
    setLines([...lines, ...worked.lines].slice(-MAX_LOG_LINES));
    const show = r.outcome.show;
    if (!run.fixed && show && !seen.includes(show)) setSeen([...seen, show]);
  };

  return (
    <div class="traversal-lab">
      <p>{t("engine.traversal.intro")}</p>
      <h4>{t("engine.traversal.goalsHeading")}</h4>
      <ol class="traversal-goals">
        {GOALS.map((g) => {
          const done = g.shows.some((s) => seen.includes(s));
          return (
            <li key={g.key}>
              <span>{t(`engine.traversal.goals.${g.key}`)}</span>{" "}
              <strong>({done ? t("engine.traversal.goals.done") : t("engine.traversal.goals.todo")})</strong>
            </li>
          );
        })}
      </ol>
      <p class="room-note">{t("engine.traversal.hint")}</p>
      <FixedModeToggle fixed={run.fixed} onChange={(on) => setRun(setFixed(scenario, run, on))} />
      <FakeBrowser appName={scenario.app.name} address={t("engine.traversal.address", { file })}>
        <p class="traversal-app-name">{scenario.app.name}</p>
        <p>{t("engine.traversal.welcome")}</p>
        <section class="traversal-section" aria-labelledby={`${id}-offered-h`}>
          <h5 id={`${id}-offered-h`}>{t("engine.traversal.offered.heading")}</h5>
          <ul class="traversal-offered">
            {ALLOW_LIST.map((name) => (
              <li key={name}>
                <button
                  type="button"
                  class="button button-secondary"
                  onClick={() => {
                    setFile(name);
                    request(name);
                  }}
                >
                  {t("engine.traversal.offered.get", { name })}
                </button>
              </li>
            ))}
          </ul>
        </section>
        <form
          class="traversal-form"
          noValidate
          aria-labelledby={`${id}-form-h`}
          onSubmit={(e) => {
            e.preventDefault();
            request(file);
          }}
        >
          <h5 id={`${id}-form-h`}>{t("engine.traversal.form.heading")}</h5>
          <p class="traversal-field">
            <label for={`${id}-file`}>{t("engine.traversal.form.label")}</label>
            <input
              id={`${id}-file`}
              type="text"
              class="traversal-field-input"
              maxLength={MAX_INPUT_LENGTH}
              autoComplete="off"
              autoCapitalize="off"
              spellcheck={false}
              aria-describedby={`${id}-file-help`}
              value={file}
              onInput={(e) => setFile((e.currentTarget as HTMLInputElement).value)}
            />
          </p>
          <p id={`${id}-file-help`} class="room-note">
            {t("engine.traversal.form.help")}
          </p>
          <button type="submit" class="button">
            {t("engine.traversal.form.submit")}
          </button>
        </form>
        <section class="traversal-section" aria-labelledby={`${id}-result-h`}>
          <h5 id={`${id}-result-h`}>{t("engine.traversal.result.heading")}</h5>
          <div class="traversal-result" role="status">
            <Result shown={shown} />
          </div>
        </section>
      </FakeBrowser>
      {run.fixed && (
        <section class="traversal-panel traversal-fixed" aria-labelledby={`${id}-fixed-h`}>
          <h4 id={`${id}-fixed-h`}>{t("engine.traversal.fixed.heading")}</h4>
          <ol class="traversal-steps">
            <li>{t("engine.traversal.fixed.step1")}</li>
            <li>{t("engine.traversal.fixed.step2")}</li>
            <li>{t("engine.traversal.fixed.step3")}</li>
          </ol>
          <p>
            <strong>{t("engine.traversal.fixed.allowList")}</strong>
          </p>
          <ul class="traversal-allow">
            {ALLOW_LIST.map((name) => (
              <li key={name}>
                <code>{name}</code>
              </li>
            ))}
          </ul>
          <p>{t("engine.traversal.fixed.verdict")}</p>
        </section>
      )}
      <section class="traversal-panel traversal-path" aria-labelledby={`${id}-path-h`}>
        <h4 id={`${id}-path-h`}>{t("engine.traversal.path.heading")}</h4>
        <p class="room-note">{t("engine.traversal.path.notice")}</p>
        <PathPanel shown={shown} />
      </section>
      <section class="traversal-panel" aria-labelledby={`${id}-log-h`}>
        <h4 id={`${id}-log-h`}>{t("engine.traversal.log.heading")}</h4>
        <FakeTerminal
          label={t("engine.traversal.log.label")}
          lines={lines.length ? lines : [{ kind: "info", text: t("engine.traversal.log.none") }]}
        />
      </section>
      <section class="traversal-panel" aria-labelledby={`${id}-explain-h`}>
        <h4 id={`${id}-explain-h`}>{t("engine.traversal.response.heading")}</h4>
        <div role="status">
          {shown?.outcome.explain && (
            <p class="traversal-explain">
              <strong>{t("engine.traversal.explainLabel")}</strong> <span>{shown.outcome.explain}</span>
            </p>
          )}
        </div>
      </section>
      <FlagReveal flag={run.flag} />
    </div>
  );
}
