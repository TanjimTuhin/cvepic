// CVSS vector parser for the Analyst Lab (T19). Reads the base metrics of CVSS v2, v3.0, v3.1
// and v4.0 vectors; other parts (temporal, threat, environmental, supplemental) are kept as text.
// Pure: no regex on untrusted input beyond fixed, linear patterns; never throws. Meanings are
// UI strings in content/i18n/en.json (engine.analyst.cvss).
import { t } from "../core/i18n";

export type CvssVersion = "2.0" | "3.0" | "3.1" | "4.0";

export interface CvssMetric {
  /** Metric abbreviation as in the vector, e.g. "AV". */
  key: string;
  /** Value letter as in the vector, e.g. "N". */
  value: string;
  /** Group of meanings the value belongs to (en.json engine.analyst.cvss.values.<group>). */
  group: string;
}

export type ParsedCvss =
  | { ok: true; version: CvssVersion; metrics: CvssMetric[]; extra: string[] }
  | { ok: false; reason: "missing" | "unknown-version" | "malformed" };

/** Base metrics per version, in the specification's order: [key, value group, allowed values]. */
const BASE: Record<CvssVersion, readonly (readonly [string, string, readonly string[]])[]> = {
  "2.0": [
    ["AV", "AV", ["L", "A", "N"]],
    ["AC", "AC2", ["H", "M", "L"]],
    ["Au", "Au", ["M", "S", "N"]],
    ["C", "CIA2", ["N", "P", "C"]],
    ["I", "CIA2", ["N", "P", "C"]],
    ["A", "CIA2", ["N", "P", "C"]],
  ],
  "3.0": [],
  "3.1": [],
  "4.0": [
    ["AV", "AV", ["N", "A", "L", "P"]],
    ["AC", "AC4", ["L", "H"]],
    ["AT", "AT", ["N", "P"]],
    ["PR", "PR", ["N", "L", "H"]],
    ["UI", "UI4", ["N", "P", "A"]],
    ["VC", "CIA", ["H", "L", "N"]],
    ["VI", "CIA", ["H", "L", "N"]],
    ["VA", "CIA", ["H", "L", "N"]],
    ["SC", "CIA", ["H", "L", "N"]],
    ["SI", "CIA", ["H", "L", "N"]],
    ["SA", "CIA", ["H", "L", "N"]],
  ],
};
const V3 = [
  ["AV", "AV", ["N", "A", "L", "P"]],
  ["AC", "AC", ["L", "H"]],
  ["PR", "PR", ["N", "L", "H"]],
  ["UI", "UI3", ["N", "R"]],
  ["S", "S", ["U", "C"]],
  ["C", "CIA", ["H", "L", "N"]],
  ["I", "CIA", ["H", "L", "N"]],
  ["A", "CIA", ["H", "L", "N"]],
] as const;
BASE["3.0"] = V3;
BASE["3.1"] = V3;

/** The value letters a metric may take in a version (for question options). */
export function metricValues(version: CvssVersion, key: string): readonly string[] {
  return BASE[version].find(([k]) => k === key)?.[2] ?? [];
}

const MAX_VECTOR_LENGTH = 300;
const PART = /^[A-Za-z]{1,4}:[A-Za-z]{1,8}$/;
const PREFIX = /^CVSS:([0-9]+\.[0-9]+)$/;

/** Parse a CVSS vector. Unknown or broken input gives `{ ok: false }`, never an exception. */
export function parseCvssVector(vector: string | null | undefined): ParsedCvss {
  if (vector === null || vector === undefined) return { ok: false, reason: "missing" };
  if (typeof vector !== "string") return { ok: false, reason: "malformed" };
  let body = vector.trim();
  if (body === "") return { ok: false, reason: "missing" };
  if (body.length > MAX_VECTOR_LENGTH) return { ok: false, reason: "malformed" };
  if (body.startsWith("(") && body.endsWith(")")) body = body.slice(1, -1);
  const parts = body.split("/");
  let version: CvssVersion;
  const prefix = PREFIX.exec(parts[0] ?? "");
  if (prefix) {
    const v = prefix[1];
    if (v !== "3.0" && v !== "3.1" && v !== "4.0") return { ok: false, reason: "unknown-version" };
    version = v;
    parts.shift();
  } else if (parts[0]?.startsWith("CVSS:")) {
    return { ok: false, reason: "malformed" };
  } else {
    version = "2.0";
  }
  const values = new Map<string, string>();
  for (const part of parts) {
    if (!PART.test(part)) return { ok: false, reason: "malformed" };
    const [key, value] = part.split(":") as [string, string];
    if (values.has(key)) return { ok: false, reason: "malformed" };
    values.set(key, value);
  }
  const metrics: CvssMetric[] = [];
  for (const [key, group, allowed] of BASE[version]) {
    const value = values.get(key);
    if (value === undefined || !allowed.includes(value)) return { ok: false, reason: "malformed" };
    metrics.push({ key, value, group });
  }
  const base = new Set(BASE[version].map(([k]) => k));
  const extra = parts.filter((p) => !base.has(p.split(":")[0] as string));
  return { ok: true, version, metrics, extra };
}

/** Display name of a metric, e.g. "Attack Vector". */
export function cvssMetricName(metric: Pick<CvssMetric, "key">): string {
  return t(`engine.analyst.cvss.metrics.${metric.key}`);
}

/** Short label and plain-words meaning of a metric's value. */
export function cvssMeaning(metric: Pick<CvssMetric, "group" | "value">): { label: string; text: string } {
  const base = `engine.analyst.cvss.values.${metric.group}.${metric.value}`;
  return { label: t(`${base}.label`), text: t(`${base}.text`) };
}
