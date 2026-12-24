import type { ComponentChildren } from "preact";
import { useId } from "preact/hooks";
import type { CveRecord } from "../../site/src/lib/data-types";
import { t } from "../core/i18n";
import { cvssMeaning, cvssMetricName } from "./cvss";
import { analystPlan, type AnalystPlan, type AnalystTaskId, type CatalogState } from "./tasks";

interface Props {
  record: CveRecord;
  /** The MITRE CWE catalog the site loaded (null = failed, "loading" = not yet). */
  catalog: CatalogState;
  /** The question boxes of one lab task (the room draws them with the T14 QuestionBox). */
  questions: (task: AnalystTaskId) => ComponentChildren;
}

function Cvss({ plan }: { plan: AnalystPlan }) {
  const { cvss } = plan;
  if (cvss.state === "not-scored") return <p>{t("engine.analyst.cvss.notScored")}</p>;
  if (cvss.state === "no-vector") return <p>{t("engine.analyst.cvss.noVector")}</p>;
  if (cvss.state === "unreadable") {
    return (
      <>
        <p>{t("engine.analyst.cvss.unreadable")}</p>
        <p>
          <code class="analyst-vector">{cvss.vector}</code>
        </p>
      </>
    );
  }
  const { version, metrics, extra } = cvss.parsed;
  return (
    <>
      <p>{t("engine.analyst.cvss.intro", { version })}</p>
      <p>
        <span class="room-label">{t("engine.analyst.cvss.vectorLabel")}</span> <code class="analyst-vector">{cvss.vector}</code>
      </p>
      <ul class="analyst-metrics" aria-label={t("engine.analyst.cvss.partsLabel")}>
        {metrics.map((m) => {
          const meaning = cvssMeaning(m);
          return (
            <li key={m.key}>
              <details class="analyst-metric">
                <summary>
                  <code>
                    {m.key}:{m.value}
                  </code>{" "}
                  <span>{cvssMetricName(m)}</span>
                </summary>
                <p>
                  <strong>{meaning.label}:</strong> <span>{meaning.text}</span>
                </p>
              </details>
            </li>
          );
        })}
      </ul>
      {extra.length > 0 && (
        <p>
          <span class="room-label">{t("engine.analyst.cvss.extra")}</span> <code class="analyst-vector">{extra.join("/")}</code>
        </p>
      )}
    </>
  );
}

function Description({ record }: { record: CveRecord }) {
  return (
    <>
      <p>{t("engine.analyst.description.intro")}</p>
      <blockquote class="room-description">{record.description}</blockquote>
    </>
  );
}

function Weakness({ plan }: { plan: AnalystPlan }) {
  const w = plan.weakness;
  switch (w.state) {
    case "none":
      return <p>{t("engine.analyst.weakness.none")}</p>;
    case "no-name":
      return <p>{t("engine.analyst.weakness.noName", { cwe: w.cwe })}</p>;
    case "loading":
      return <p role="status">{t("engine.analyst.weakness.loading")}</p>;
    case "question":
      return (
        <>
          <p>{t("engine.analyst.weakness.intro", { cwe: w.cwe })}</p>
          {w.more && <p class="room-note">{t("engine.analyst.weakness.more", { cwe: w.cwe })}</p>}
          <p class="room-note">{t("engine.analyst.weakness.family")}</p>
        </>
      );
  }
}

function Exploited({ record, plan }: { record: CveRecord; plan: AnalystPlan }) {
  return (
    <>
      <p>{record.kev ? t("engine.analyst.exploited.kevYes", { date: record.kev.added }) : t("engine.analyst.exploited.kevNo")}</p>
      <p>{plan.epss ? t("engine.analyst.exploited.epss", plan.epss) : t("engine.analyst.exploited.noEpss")}</p>
    </>
  );
}

/**
 * The Analyst Lab (T19): the hands-on lab of a room without a simulation engine. Four lab tasks
 * from the record's reliable fields; every record field is rendered as text, never as HTML.
 * A REJECTED record gets a notice and no lab.
 */
export default function AnalystLab({ record, catalog, questions }: Props) {
  const id = useId();
  const plan = analystPlan(record, catalog);
  if (!plan) return <p class="analyst-rejected">{t("engine.analyst.rejected")}</p>;
  const content: Record<AnalystTaskId, ComponentChildren> = {
    cvss: <Cvss plan={plan} />,
    description: <Description record={record} />,
    weakness: <Weakness plan={plan} />,
    exploited: <Exploited record={record} plan={plan} />,
  };
  return (
    <div class="analyst-lab">
      <p class="analyst-notice">
        <strong>{t("engine.analyst.noSimulation")}</strong>
      </p>
      {record.engineSource === "inferred" && <p class="room-note">{t("engine.analyst.inferred")}</p>}
      <p>{t("engine.analyst.intro")}</p>
      {plan.tasks.map((task) => (
        <section key={task} class="analyst-task" aria-labelledby={`${id}-${task}`} data-analyst-task={task}>
          <h4 id={`${id}-${task}`} class="analyst-task-heading">
            {t(`engine.analyst.tasks.${task}`)}
          </h4>
          {content[task]}
          {questions(task)}
        </section>
      ))}
    </div>
  );
}
