import { useId, useRef, useState } from "preact/hooks";
import FakeBrowser from "../core/FakeBrowser";
import { FixedModeToggle, FlagReveal } from "../core/LabControls";
import { t } from "../core/i18n";
import { MAX_INPUT_LENGTH, setFixed, startRun, step, type Outcome } from "../core/runner";
import { readMarkup } from "./analyse";
import { encodeHtml } from "./encode";
import type { Scenario } from "../core/scenario";
import { xssScenario } from "./lab-data";
import { xssMatchers } from "./matchers";

type Form = "search" | "comment";
interface Shown {
  form: Form;
  value: string;
  fixed: boolean;
  outcome: Outcome;
}
interface Comment {
  id: number;
  value: string;
}

// The made-up app's page source around the learner's value. HTML here is shown as text only.
const SOURCE: Record<Form, readonly [string, string]> = {
  search: ["<p>Results for: ", "</p>"],
  comment: ["<li>", "</li>"],
};
const RECIPE_IDS = ["r1", "r2", "r3"] as const;
const SEED_COMMENTS = ["c1", "c2"] as const;
const MAX_COMMENTS = 5;
const GOALS = [
  { key: "markup", shows: ["reflected-markup", "stored-markup", "reflected-script", "stored-script"] },
  { key: "reflected", shows: ["reflected-script"] },
  { key: "stored", shows: ["stored-script"] },
] as const;
const POPUPS: Record<string, "reflected" | "stored"> = { "reflected-script": "reflected", "stored-script": "stored" };

/**
 * What a browser would show for the value, drawn by the lab as text: in the vulnerable app each
 * tag becomes a labelled text badge (the browser would read it as markup, so it is not shown
 * as typed) and script code is hidden as a browser would hide it; in the fixed app the value is
 * plain text, exactly as typed. The value never reaches the DOM as HTML.
 */
function Rendered({ value, fixed }: { value: string; fixed: boolean }) {
  if (fixed) return <span>{value}</span>;
  let inScript = false;
  return (
    <>
      {readMarkup(value).map((tok, i) => {
        if (tok.kind === "text") return inScript ? null : <span key={i}>{tok.text}</span>;
        if (tok.name === "script") inScript = !tok.closing;
        const label =
          tok.name === "script" && !tok.closing
            ? t("engine.xss.render.script")
            : t(tok.closing ? "engine.xss.render.endTag" : "engine.xss.render.tag", { name: tok.name });
        return (
          <span key={i} class="xss-tag">
            {label}
          </span>
        );
      })}
    </>
  );
}

/** The text a reader would see (tags and script code left out), for the recipe search. */
function visibleText(value: string, fixed: boolean): string {
  if (fixed) return value;
  let inScript = false;
  let out = "";
  for (const tok of readMarkup(value)) {
    if (tok.kind === "tag") {
      if (tok.name === "script") inScript = !tok.closing;
    } else if (!inScript) out += tok.text;
  }
  return out;
}

function Results({ shown }: { shown: Shown | null }) {
  if (!shown) return <p>{t("engine.xss.results.none")}</p>;
  const wanted = visibleText(shown.value, shown.fixed).trim().toLowerCase();
  const ids = wanted ? RECIPE_IDS.filter((r) => t(`engine.xss.recipes.${r}`).toLowerCase().includes(wanted)) : [];
  return (
    <>
      <p>
        <strong>{t("engine.xss.results.for")}</strong> <Rendered value={shown.value} fixed={shown.fixed} />
      </p>
      {ids.length === 0 ? (
        <p>{t("engine.xss.results.empty")}</p>
      ) : (
        <>
          <p>{t("engine.xss.results.found", { count: ids.length })}</p>
          <ul class="xss-recipes">
            {ids.map((r) => (
              <li key={r}>{t(`engine.xss.recipes.${r}`)}</li>
            ))}
          </ul>
        </>
      )}
    </>
  );
}

function Source({ shown }: { shown: Shown | null }) {
  if (!shown) return <p>{t("engine.xss.source.none")}</p>;
  const [before, after] = SOURCE[shown.form];
  return (
    <>
      <pre class="xss-source">
        <code>
          {before}
          <mark class="xss-input">{shown.fixed ? encodeHtml(shown.value) : shown.value}</mark>
          {after}
        </code>
      </pre>
      <p class="room-note">{shown.fixed ? t("engine.xss.source.encoded") : t("engine.xss.source.marked")}</p>
    </>
  );
}

/**
 * The XSS lab (T17): the made-up "Fernhollow Recipe Board" with a search page (reflected) and a
 * comment box (stored). The engine core decides every outcome from the scenario's named
 * matchers; this component only draws, as text, what a browser would do. A "script" never runs:
 * the pop-up is a box the lab draws itself.
 */
export interface XssLabProps {
  /**
   * The lab's scenario: the engine default, or a Featured room's tailored one (T22). It must be
   * a validated scenario for this engine (`validateScenario` with this engine's matchers).
   */
  scenario?: Scenario;
}

export default function XssLab({ scenario = xssScenario }: XssLabProps = {}) {
  const id = useId();
  const [run, setRun] = useState(startRun);
  const [shown, setShown] = useState<Shown | null>(null);
  const [searched, setSearched] = useState<Shown | null>(null);
  const [comments, setComments] = useState<Comment[]>([]);
  const [nextId, setNextId] = useState(1);
  const [popup, setPopup] = useState<"reflected" | "stored" | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const commentRef = useRef<HTMLTextAreaElement>(null);
  const [seen, setSeen] = useState<string[]>([]);
  const [q, setQ] = useState("");
  const [comment, setComment] = useState("");

  const submit = (form: Form) => (e: Event) => {
    e.preventDefault();
    const value = (form === "search" ? q : comment).slice(0, MAX_INPUT_LENGTH);
    const r = step(scenario, xssMatchers, run, form === "search" ? { q: value } : { comment: value });
    const now: Shown = { form, value, fixed: run.fixed, outcome: r.outcome };
    setRun(r.run);
    setShown(now);
    if (form === "search") setSearched(now);
    else {
      setComments([...comments, { id: nextId, value }].slice(-MAX_COMMENTS));
      setNextId(nextId + 1);
      setComment("");
    }
    const show = r.outcome.show;
    setPopup(!run.fixed && show && Object.hasOwn(POPUPS, show) ? POPUPS[show] : null);
    if (!run.fixed && show && !seen.includes(show)) setSeen([...seen, show]);
  };

  // The close button disappears with the pop-up: send focus back to the field that caused it,
  // so keyboard users are not dropped at the top of the page.
  const closePopup = () => {
    (popup === "stored" ? commentRef : searchRef).current?.focus();
    setPopup(null);
  };

  return (
    <div class="xss-lab">
      <p>{t("engine.xss.intro")}</p>
      <h4>{t("engine.xss.goalsHeading")}</h4>
      <ol class="xss-goals">
        {GOALS.map((g) => {
          const done = g.shows.some((s) => seen.includes(s));
          return (
            <li key={g.key} class={done ? "xss-goal-done" : undefined}>
              <span>{t(`engine.xss.goals.${g.key}`)}</span>{" "}
              <strong>({done ? t("engine.xss.goals.done") : t("engine.xss.goals.todo")})</strong>
            </li>
          );
        })}
      </ol>
      <p class="room-note">{t("engine.xss.hint")}</p>
      <FixedModeToggle fixed={run.fixed} onChange={(on) => setRun(setFixed(scenario, run, on))} />
      <FakeBrowser appName={scenario.app.name} address={t("engine.xss.address")}>
        <div aria-live="polite">
          {popup && (
            <section
              class="xss-popup"
              aria-labelledby={`${id}-popup-h`}
              onKeyDown={(e) => {
                if (e.key === "Escape") closePopup();
              }}
            >
              <h5 id={`${id}-popup-h`}>{t("engine.xss.popup.heading")}</h5>
              <p>{t(`engine.xss.popup.${popup}`)}</p>
              <p class="room-note">{t("engine.xss.popup.notice")}</p>
              <button type="button" class="button button-secondary" onClick={closePopup}>
                {t("engine.xss.popup.close")}
              </button>
            </section>
          )}
        </div>
        <p class="xss-app-name">{scenario.app.name}</p>
        <p>{t("engine.xss.welcome")}</p>
        <form class="xss-form" onSubmit={submit("search")} noValidate aria-labelledby={`${id}-search-h`}>
          <h5 id={`${id}-search-h`}>{t("engine.xss.search.heading")}</h5>
          <p class="xss-field">
            <label for={`${id}-q`}>{t("engine.xss.search.label")}</label>
            <input
              ref={searchRef}
              id={`${id}-q`}
              type="text"
              class="xss-field-input"
              maxLength={MAX_INPUT_LENGTH}
              autoComplete="off"
              autoCapitalize="off"
              spellcheck={false}
              value={q}
              onInput={(e) => setQ((e.currentTarget as HTMLInputElement).value)}
            />
          </p>
          <p class="room-note">{t("engine.xss.search.help")}</p>
          <button type="submit" class="button">
            {t("engine.xss.search.submit")}
          </button>
        </form>
        <section class="xss-section" aria-labelledby={`${id}-results-h`}>
          <h5 id={`${id}-results-h`}>{t("engine.xss.results.heading")}</h5>
          <div class="xss-results" role="status">
            <Results shown={searched} />
          </div>
        </section>
        <section class="xss-section" aria-labelledby={`${id}-comments-h`}>
          <h5 id={`${id}-comments-h`}>{t("engine.xss.comments.heading")}</h5>
          <ul class="xss-comments">
            {SEED_COMMENTS.map((c) => (
              <li key={c}>{t(`engine.xss.comments.${c}`)}</li>
            ))}
            {comments.map((c) => (
              <li key={c.id}>
                <Rendered value={c.value} fixed={run.fixed} />
              </li>
            ))}
          </ul>
        </section>
        <form class="xss-form" onSubmit={submit("comment")} noValidate aria-labelledby={`${id}-comment-h`}>
          <h5 id={`${id}-comment-h`}>{t("engine.xss.comment.heading")}</h5>
          <p class="xss-field">
            <label for={`${id}-comment`}>{t("engine.xss.comment.label")}</label>
            <textarea
              ref={commentRef}
              id={`${id}-comment`}
              class="xss-field-input"
              rows={3}
              maxLength={MAX_INPUT_LENGTH}
              autoComplete="off"
              autoCapitalize="off"
              spellcheck={false}
              value={comment}
              onInput={(e) => setComment((e.currentTarget as HTMLTextAreaElement).value)}
            />
          </p>
          <p class="room-note">{t("engine.xss.comment.help")}</p>
          <button type="submit" class="button">
            {t("engine.xss.comment.submit")}
          </button>
        </form>
      </FakeBrowser>
      <section class="xss-panel" aria-labelledby={`${id}-source-h`}>
        <h4 id={`${id}-source-h`}>{t("engine.xss.source.heading")}</h4>
        <p class="room-note">{t("engine.xss.source.notice")}</p>
        <Source shown={shown} />
      </section>
      <section class="xss-panel" aria-labelledby={`${id}-explain-h`}>
        <h4 id={`${id}-explain-h`}>{t("engine.xss.response.heading")}</h4>
        <div role="status">
          {shown?.outcome.explain && (
            <p class="xss-explain">
              <strong>{t("engine.xss.explainLabel")}</strong> <span>{shown.outcome.explain}</span>
            </p>
          )}
        </div>
      </section>
      <FlagReveal flag={run.flag} />
    </div>
  );
}
