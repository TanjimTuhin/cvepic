// Analyst Lab task set (T19, DESIGN §9.2, §16.7): the hands-on lab for rooms without a
// simulation engine. Built only from the record's reliable fields: the CVSS vector, the CWE,
// KEV yes/no and the official description (plus the EPSS score, explained but not asked).
// Never versions, vendors or products. No network: the CWE catalog is passed in by the site.
//
// Questions use the T14 system: plain answers exist only here while `hashQuestion` hashes them;
// choice options carry opaque values ("choice-1", ...), so the DOM does not name the answer.
import { formatPercent } from "../../site/src/components/EpssMeter";
import type { CveRecord } from "../../site/src/lib/data-types";
import { hashQuestion, type ChoiceOption, type Question, type QuestionSpec } from "../../site/src/lib/questions";
import { t } from "../core/i18n";
import { cvssMeaning, cvssMetricName, metricValues, parseCvssVector, type CvssMetric, type CvssVersion, type ParsedCvss } from "./cvss";
import { cweChoices, type CweTable } from "./distractors";

export const ANALYST_TASKS = ["cvss", "description", "weakness", "exploited"] as const;
export type AnalystTaskId = (typeof ANALYST_TASKS)[number];

export type CvssView =
  | { state: "parsed"; vector: string; parsed: Extract<ParsedCvss, { ok: true }> }
  | { state: "not-scored" }
  | { state: "no-vector" }
  | { state: "unreadable"; vector: string };

export type WeaknessView =
  | { state: "question"; cwe: string; more: boolean }
  | { state: "loading"; cwe: string }
  | { state: "no-name"; cwe: string }
  | { state: "none" };

export interface AnalystPlan {
  tasks: readonly AnalystTaskId[];
  cvss: CvssView;
  weakness: WeaknessView;
  /** EPSS sentence values, or null when the record has no EPSS score. */
  epss: { percent: string; percentile: string } | null;
  specs: QuestionSpec[];
}

/** The catalog state the site passes in: loaded, failed (null) or still loading. */
export type CatalogState = CweTable | null | "loading";

const PLAIN_CWE = /^CWE-[1-9][0-9]{0,5}$/;

/** Choice options with opaque values, and the value of the correct one. */
function choices(labels: string[], correct: number): { options: ChoiceOption[]; accept: string[] } {
  return {
    options: labels.map((label, i) => ({ value: `choice-${i + 1}`, label })),
    accept: [`choice-${correct + 1}`],
  };
}

/** Metrics asked about in lab task 1 (Attack Vector is already asked in the room summary). */
const ASKED: Record<CvssVersion, readonly string[]> = { "2.0": ["AC", "Au"], "3.0": ["AC", "PR"], "3.1": ["AC", "PR"], "4.0": ["AC", "PR"] };

function cvssView(record: CveRecord): CvssView {
  if (!record.cvss) return { state: "not-scored" };
  const vector = record.cvss.vector;
  if (vector === null || vector === undefined || (typeof vector === "string" && vector.trim() === "")) {
    return { state: "no-vector" };
  }
  const parsed = parseCvssVector(vector);
  if (!parsed.ok) return { state: "unreadable", vector: String(vector) };
  return { state: "parsed", vector, parsed };
}

function weaknessView(record: CveRecord, catalog: CatalogState): { view: WeaknessView; spec: QuestionSpec | null } {
  const cwes = record.cwe.filter((c) => PLAIN_CWE.test(c));
  if (cwes.length === 0) return { view: { state: "none" }, spec: null };
  if (catalog === "loading") return { view: { state: "loading", cwe: cwes[0]! }, spec: null };
  const target = catalog ? cwes.find((c) => Object.hasOwn(catalog, c)) : undefined;
  const picked = catalog && target ? cweChoices(target, cwes, catalog) : null;
  if (!catalog || !target || !picked) return { view: { state: "no-name", cwe: cwes[0]! }, spec: null };
  const { options, accept } = choices(
    picked.options.map((id) => catalog[id]!.name),
    picked.options.indexOf(picked.correct),
  );
  return {
    view: { state: "question", cwe: target, more: cwes.length > 1 },
    spec: {
      id: "analyst-cwe",
      task: "lab",
      group: "weakness",
      kind: "choice",
      prompt: t("engine.analyst.weakness.prompt", { cwe: target }),
      hint: t("engine.analyst.weakness.hint", { cwe: target }),
      accept,
      options,
    },
  };
}

function metricSpec(version: CvssVersion, metric: CvssMetric, n: number): QuestionSpec {
  const values = metricValues(version, metric.key);
  const part = `${metric.key}:${metric.value}`;
  const { options, accept } = choices(
    values.map((v) => cvssMeaning({ group: metric.group, value: v }).label),
    values.indexOf(metric.value),
  );
  return {
    id: `analyst-cvss-${n}`,
    task: "lab",
    group: "cvss",
    kind: "choice",
    prompt: t("engine.analyst.cvss.prompt", { part }),
    hint: t("engine.analyst.cvss.hint", { part, name: cvssMetricName(metric) }),
    accept,
    options,
  };
}

const ATTACK_VECTORS = ["N", "A", "L", "P"] as const;
const AV_OPTION: Record<(typeof ATTACK_VECTORS)[number], string> = { N: "network", A: "adjacent", L: "local", P: "physical" };
const SOURCE_OPTIONS = ["cna", "site", "anyone", "finder"] as const;
const EXPLOITED_OPTIONS = ["kev", "none", "epss"] as const;

/**
 * The Analyst Lab of a record, or null for a REJECTED record (it has no lab). Always four lab
 * tasks; lab tasks 2 and 4 always have a question, so even a record with no CVSS and no CWE gets
 * a lab that can be finished.
 */
export function analystPlan(record: CveRecord, catalog: CatalogState): AnalystPlan | null {
  if (record.state !== "PUBLISHED") return null;
  const specs: QuestionSpec[] = [];

  // Lab task 1: the CVSS vector, part by part.
  const cvss = cvssView(record);
  if (cvss.state === "parsed") {
    const { version, metrics } = cvss.parsed;
    ASKED[version]!.forEach((key, i) => {
      const metric = metrics.find((m) => m.key === key);
      if (metric) specs.push(metricSpec(version, metric, i + 1));
    });
  }

  // Lab task 2: the official description. The attack-vector answer is checked against the
  // record's CVSS vector, never against a guess from the text.
  const source = choices(
    SOURCE_OPTIONS.map((o) => t(`engine.analyst.description.sourceOptions.${o}`)),
    SOURCE_OPTIONS.indexOf("cna"),
  );
  specs.push({
    id: "analyst-desc-source",
    task: "lab",
    group: "description",
    kind: "choice",
    prompt: t("engine.analyst.description.sourcePrompt"),
    hint: t("engine.analyst.description.sourceHint"),
    ...source,
  });
  const av = cvss.state === "parsed" ? cvss.parsed.metrics.find((m) => m.key === "AV")?.value : undefined;
  if (av && (ATTACK_VECTORS as readonly string[]).includes(av)) {
    const vectors = cvss.state === "parsed" && cvss.parsed.version === "2.0" ? (["N", "A", "L"] as const) : ATTACK_VECTORS;
    specs.push({
      id: "analyst-desc-av",
      task: "lab",
      group: "description",
      kind: "choice",
      prompt: t("engine.analyst.description.avPrompt"),
      hint: t("engine.analyst.description.avHint"),
      ...choices(
        vectors.map((v) => t(`questions.cvssAv.options.${AV_OPTION[v]}`)),
        (vectors as readonly string[]).indexOf(av),
      ),
    });
  }

  // Lab task 3: the weakness type, from the CWE and its MITRE name.
  const weakness = weaknessView(record, catalog);
  if (weakness.spec) specs.push(weakness.spec);

  // Lab task 4: exploited or not (KEV), with EPSS explained.
  specs.push({
    id: "analyst-exploited",
    task: "lab",
    group: "exploited",
    kind: "choice",
    prompt: t("engine.analyst.exploited.prompt"),
    hint: t("engine.analyst.exploited.hint"),
    ...choices(
      EXPLOITED_OPTIONS.map((o) => t(`engine.analyst.exploited.options.${o}`)),
      EXPLOITED_OPTIONS.indexOf(record.kev ? "kev" : "none"),
    ),
  });

  const epss = record.epss
    ? { percent: formatPercent(record.epss.score), percentile: formatPercent(record.epss.percentile) }
    : null;
  return { tasks: ANALYST_TASKS, cvss, weakness: weakness.view, epss, specs };
}

/** The Analyst Lab's questions, hashed for the UI (no plain answer in the result). */
export function analystQuestions(record: CveRecord, catalog: CweTable | null): Promise<Question[]> {
  return Promise.all((analystPlan(record, catalog)?.specs ?? []).map(hashQuestion));
}
