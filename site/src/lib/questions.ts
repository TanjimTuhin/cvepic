// Questions and points (T14, DESIGN §9.2, §9.4).
// Auto Room questions come only from reliable record fields: the CVE ID's year, KEV yes/no, the
// meaning of the CVSS attack vector, and the CWE ID. Never versions or vendors.
// The plain answers exist only inside `autoQuestions` while it hashes them: the Question
// objects the UI gets carry `salt` + `answers` (hex SHA-256 hashes), never an answer.
import type { CveRecord } from "./data-types";
import { hashAnswer, randomSalt } from "./answers";
import { t } from "./i18n";
import type { RoomTaskId } from "./room";

export type QuestionKind = "text" | "choice" | "flag";
export interface ChoiceOption {
  /** Compared (hashed) when chosen. */
  value: string;
  label: string;
}

interface QuestionBase {
  /** Unique in its room: lower-case letters, digits and "-". */
  id: string;
  /** The task it is asked in: an Auto Room task, or a hand-written room's task ID (T21). */
  task: RoomTaskId | (string & {});
  /** A part of the task the question belongs to (the Analyst Lab's lab tasks, T19). */
  group?: string;
  prompt: string;
  hint: string;
  salt: string;
  /** Hex sha256(salt + normalise(answer)) of every accepted answer. */
  answers: string[];
}
export type Question =
  | (QuestionBase & { kind: "text" | "flag" })
  | (QuestionBase & { kind: "choice"; options: ChoiceOption[] });

/** A question before hashing (plain accepted answers). Internal to question generation. */
export interface QuestionSpec {
  id: string;
  task: RoomTaskId;
  group?: string;
  kind: QuestionKind;
  prompt: string;
  hint: string;
  accept: string[];
  options?: ChoiceOption[];
}

export type Difficulty = "easy" | "medium" | "hard";
/** Points for a question by room difficulty (DESIGN §9.4). */
export const DIFFICULTY_POINTS: Readonly<Record<Difficulty, number>> = { easy: 10, medium: 20, hard: 30 };

/** Points lost by taking a question's hint: half its points. */
export function hintCost(difficulty: Difficulty): number {
  return Math.floor(DIFFICULTY_POINTS[difficulty] / 2);
}

export function questionPoints(difficulty: Difficulty, hintUsed: boolean): number {
  return DIFFICULTY_POINTS[difficulty] - (hintUsed ? hintCost(difficulty) : 0);
}

/** The difficulty of an Auto Room: always easy (hand-written rooms will set their own, T20–T22). */
export function roomDifficulty(): Difficulty {
  return "easy";
}

const ATTACK_VECTORS = { N: "network", A: "adjacent", L: "local", P: "physical" } as const;
export type AttackVector = (typeof ATTACK_VECTORS)[keyof typeof ATTACK_VECTORS];

/**
 * The attack vector (AV) of a CVSS v2, v3.x or v4.0 vector, or null when the vector is missing,
 * not a list of `Metric:Value` parts, or has no single valid AV part.
 */
export function cvssAttackVector(vector: string | null): AttackVector | null {
  if (!vector) return null;
  const body = vector.replace(/^\((.*)\)$/, "$1");
  const parts = body.split("/");
  if (parts.length < 2 || !parts.every((p, i) => (i === 0 && /^CVSS:[0-9.]+$/.test(p)) || /^[A-Za-z]+:[A-Za-z]+$/.test(p))) {
    return null;
  }
  const av = parts.filter((p) => p.startsWith("AV:"));
  if (av.length !== 1) return null;
  const value = av[0].slice(3);
  return Object.hasOwn(ATTACK_VECTORS, value) ? ATTACK_VECTORS[value as keyof typeof ATTACK_VECTORS] : null;
}

/** The plain CWE IDs of the record ("CWE-79"), skipping values such as "NVD-CWE-Other". */
function plainCwes(record: CveRecord): string[] {
  return record.cwe.filter((c) => /^CWE-[1-9][0-9]{0,5}$/.test(c));
}

/** The Auto Room questions of a record, with plain answers (hashed by `autoQuestions`). */
export function autoQuestionSpecs(record: CveRecord): QuestionSpec[] {
  const specs: QuestionSpec[] = [];
  const year = /^CVE-([0-9]{4})-/.exec(record.id)?.[1];
  if (year) {
    specs.push({
      id: "year",
      task: "summary",
      kind: "text",
      prompt: t("questions.year.prompt"),
      hint: t("questions.year.hint"),
      accept: [year],
    });
  }
  specs.push({
    id: "kev",
    task: "summary",
    kind: "choice",
    prompt: t("questions.kev.prompt"),
    hint: t("questions.kev.hint"),
    accept: [record.kev ? "yes" : "no"],
    options: [
      { value: "yes", label: t("questions.kev.options.yes") },
      { value: "no", label: t("questions.kev.options.no") },
    ],
  });
  const av = cvssAttackVector(record.cvss?.vector ?? null);
  if (av) {
    const part = `AV:${Object.entries(ATTACK_VECTORS).find(([, v]) => v === av)![0]}`;
    specs.push({
      id: "cvss-av",
      task: "summary",
      kind: "choice",
      prompt: t("questions.cvssAv.prompt", { part }),
      hint: t("questions.cvssAv.hint"),
      accept: [av],
      options: Object.values(ATTACK_VECTORS).map((value) => ({ value, label: t(`questions.cvssAv.options.${value}`) })),
    });
  }
  const cwes = plainCwes(record);
  if (cwes.length > 0) {
    specs.push({
      id: "cwe",
      task: "weakness",
      kind: "text",
      prompt: t("questions.cwe.prompt"),
      hint: t("questions.cwe.hint"),
      accept: cwes.flatMap((c) => [c, c.slice("CWE-".length)]),
    });
  }
  return specs;
}

/** Hash a spec's accepted answers with a fresh salt; the result holds no plain answer. */
export async function hashQuestion(spec: QuestionSpec): Promise<Question> {
  const salt = randomSalt();
  const answers = await Promise.all(spec.accept.map((a) => hashAnswer(salt, a)));
  const base = {
    id: spec.id,
    task: spec.task,
    ...(spec.group === undefined ? {} : { group: spec.group }),
    prompt: spec.prompt,
    hint: spec.hint,
    salt,
    answers,
  };
  return spec.kind === "choice" ? { ...base, kind: "choice", options: spec.options ?? [] } : { ...base, kind: spec.kind };
}

/** The Auto Room questions of a record, ready for the UI (answers hashed in the browser). */
export function autoQuestions(record: CveRecord): Promise<Question[]> {
  return Promise.all(autoQuestionSpecs(record).map(hashQuestion));
}
