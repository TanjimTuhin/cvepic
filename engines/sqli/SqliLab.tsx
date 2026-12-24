import { useId, useState } from "preact/hooks";
import FakeBrowser from "../core/FakeBrowser";
import { FixedModeToggle, FlagReveal } from "../core/LabControls";
import { t } from "../core/i18n";
import { MAX_INPUT_LENGTH, setFixed, startRun, step, type Outcome } from "../core/runner";
import { analyseValue } from "./analyse";
import type { Scenario } from "../core/scenario";
import { sqliScenario } from "./lab-data";
import { sqliMatchers } from "./matchers";

/** One piece of the simulated query; `input` pieces came from the learner. */
interface Piece {
  text: string;
  input?: true;
}
type Form = "search" | "login";
interface Shown {
  form: Form;
  values: string[];
  fixed: boolean;
  outcome: Outcome;
}

// The made-up app's query text. SQL here is shown as text only; nothing ever runs it.
const SEARCH_SQL = ["SELECT title, shelf FROM books WHERE hidden = 0 AND shelf = "];
const LOGIN_SQL = ["SELECT name FROM members WHERE username = ", " AND password = "];
const BOOK_IDS = ["b1", "b2", "b3", "b4", "b5"] as const;
const HIDDEN = new Set(["b5"]);
const GOALS = [
  { key: "quote", show: "error-sql-syntax" },
  { key: "allRows", show: "all-rows" },
  { key: "signIn", show: "signed-in" },
] as const;

/** The query the app builds: values pasted between quotes, or `?` placeholders in Fixed mode. */
function queryPieces(form: Form, values: string[], fixed: boolean): Piece[] {
  const parts = form === "search" ? SEARCH_SQL : LOGIN_SQL;
  return parts.flatMap((sql, i): Piece[] =>
    fixed ? [{ text: `${sql}?` }] : [{ text: `${sql}'` }, { text: values[i], input: true }, { text: "'" }],
  );
}

function BookList({ ids }: { ids: readonly string[] }) {
  if (ids.length === 0) return <p>{t("engine.sqli.result.noBooks")}</p>;
  return (
    <>
      <p>{t("engine.sqli.result.books", { count: ids.length })}</p>
      <ul class="sqli-books">
        {ids.map((id) => (
          <li key={id}>
            <span>{t(`engine.sqli.books.${id}.title`)}</span> · <span>{t(`engine.sqli.books.${id}.shelf`)}</span>
            {HIDDEN.has(id) && (
              <>
                {" "}
                <strong class="sqli-hidden">({t("engine.sqli.result.hidden")})</strong>
              </>
            )}
          </li>
        ))}
      </ul>
    </>
  );
}

/** The made-up app's answer for a result id. Unknown ids fall back to the normal answer. */
function Response({ shown }: { shown: Shown }) {
  const { form, values, fixed, outcome } = shown;
  if (outcome.show === "error-sql-syntax") return <p class="sqli-error">{t("engine.sqli.result.error")}</p>;
  if (outcome.show === "signed-in") return <p>{t("engine.sqli.result.signedIn")}</p>;
  if (form === "login") return <p>{t("engine.sqli.result.loginFailed")}</p>;
  if (outcome.show === "all-rows") return <BookList ids={BOOK_IDS} />;
  // Normal search: the books of the named shelf (the fixed app compares the whole value).
  // An added AND that is false leaves no rows at all.
  const read = fixed ? null : analyseValue(values[0]);
  const shelf = read === null ? values[0] : read.keepsAppRows ? read.literal : null;
  const wanted = shelf?.trim().toLowerCase();
  const ids = wanted === undefined ? [] : BOOK_IDS.filter((b) => !HIDDEN.has(b) && t(`engine.sqli.books.${b}.shelf`) === wanted);
  return <BookList ids={ids} />;
}

function Query({ shown }: { shown: Shown | null }) {
  if (!shown) return <p>{t("engine.sqli.query.none")}</p>;
  return (
    <>
      <pre class="sqli-query">
        <code>
          {queryPieces(shown.form, shown.values, shown.fixed).map((p, i) =>
            p.input ? (
              <mark key={i} class="sqli-input">
                {p.text}
              </mark>
            ) : (
              p.text
            ),
          )}
        </code>
      </pre>
      {shown.fixed ? (
        <>
          <p>{t("engine.sqli.query.params")}</p>
          <ol class="sqli-params">
            {shown.values.map((v, i) => (
              <li key={i}>
                {t("engine.sqli.query.param", { n: i + 1 })} <code>{v}</code>
              </li>
            ))}
          </ol>
        </>
      ) : (
        <p class="room-note">{t("engine.sqli.query.marked")}</p>
      )}
    </>
  );
}

/**
 * The SQL Injection lab (T16): the made-up "Quillmoor Library" app with a shelf search and a staff
 * sign-in. The engine core decides every outcome from the scenario's named matchers; this
 * component only draws the app, the simulated query (text, learner input marked) and the answer.
 */
export interface SqliLabProps {
  /**
   * The lab's scenario: the engine default, or a Featured room's tailored one (T22). It must be
   * a validated scenario for this engine (`validateScenario` with this engine's matchers).
   */
  scenario?: Scenario;
}

export default function SqliLab({ scenario = sqliScenario }: SqliLabProps = {}) {
  const id = useId();
  const [run, setRun] = useState(startRun);
  const [shown, setShown] = useState<Shown | null>(null);
  const [seen, setSeen] = useState<string[]>([]);
  const [q, setQ] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");

  const submit = (form: Form) => (e: Event) => {
    e.preventDefault();
    const values = (form === "search" ? [q] : [username, password]).map((v) => v.slice(0, MAX_INPUT_LENGTH));
    const inputs = form === "search" ? { q: values[0] } : { username: values[0], password: values[1] };
    const r = step(scenario, sqliMatchers, run, inputs);
    setRun(r.run);
    setShown({ form, values, fixed: run.fixed, outcome: r.outcome });
    const show = r.outcome.show;
    if (!run.fixed && show && !seen.includes(show)) setSeen([...seen, show]);
  };

  const field = (name: string, label: string, value: string, set: (v: string) => void) => (
    <p class="sqli-field">
      <label for={`${id}-${name}`}>{label}</label>
      <input
        id={`${id}-${name}`}
        type="text"
        class="sqli-field-input"
        maxLength={MAX_INPUT_LENGTH}
        autoComplete="off"
        autoCapitalize="off"
        spellcheck={false}
        value={value}
        onInput={(e) => set((e.currentTarget as HTMLInputElement).value)}
      />
    </p>
  );

  return (
    <div class="sqli-lab">
      <p>{t("engine.sqli.intro")}</p>
      <h4>{t("engine.sqli.goalsHeading")}</h4>
      <ol class="sqli-goals">
        {GOALS.map((g) => {
          const done = seen.includes(g.show);
          return (
            <li key={g.key} class={done ? "sqli-goal-done" : undefined}>
              <span>{t(`engine.sqli.goals.${g.key}`)}</span>{" "}
              <strong>({done ? t("engine.sqli.goals.done") : t("engine.sqli.goals.todo")})</strong>
            </li>
          );
        })}
      </ol>
      <p class="room-note">{t("engine.sqli.hint")}</p>
      <FixedModeToggle fixed={run.fixed} onChange={(on) => setRun(setFixed(scenario, run, on))} />
      <FakeBrowser appName={scenario.app.name} address={t("engine.sqli.address")}>
        <p class="sqli-app-name">{scenario.app.name}</p>
        <p>{t("engine.sqli.welcome")}</p>
        <form class="sqli-form" onSubmit={submit("search")} noValidate aria-labelledby={`${id}-search-h`}>
          <h5 id={`${id}-search-h`}>{t("engine.sqli.search.heading")}</h5>
          {field("q", t("engine.sqli.search.label"), q, setQ)}
          <p class="room-note">{t("engine.sqli.search.help")}</p>
          <button type="submit" class="button">
            {t("engine.sqli.search.submit")}
          </button>
        </form>
        <form class="sqli-form" onSubmit={submit("login")} noValidate aria-labelledby={`${id}-login-h`}>
          <h5 id={`${id}-login-h`}>{t("engine.sqli.login.heading")}</h5>
          {field("username", t("engine.sqli.login.username"), username, setUsername)}
          {field("password", t("engine.sqli.login.password"), password, setPassword)}
          <button type="submit" class="button">
            {t("engine.sqli.login.submit")}
          </button>
        </form>
      </FakeBrowser>
      <section class="sqli-panel" aria-labelledby={`${id}-query-h`}>
        <h4 id={`${id}-query-h`}>{t("engine.sqli.query.heading")}</h4>
        <p class="room-note">{t("engine.sqli.query.notice")}</p>
        <Query shown={shown} />
      </section>
      <section class="sqli-panel" aria-labelledby={`${id}-response-h`}>
        <h4 id={`${id}-response-h`}>{t("engine.sqli.response.heading")}</h4>
        <div class="sqli-response" role="status">
          {shown ? <Response shown={shown} /> : <p>{t("engine.sqli.response.none")}</p>}
        </div>
        {shown?.outcome.explain && (
          <p class="sqli-explain">
            <strong>{t("engine.sqli.explainLabel")}</strong> <span>{shown.outcome.explain}</span>
          </p>
        )}
      </section>
      <FlagReveal flag={run.flag} />
    </div>
  );
}
