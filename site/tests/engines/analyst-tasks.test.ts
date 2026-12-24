// T19: the Analyst Lab task set (engines/analyst/tasks.ts): four lab tasks from the record's
// reliable fields only, questions with hashed answers, graceful degradation.
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { readCweCatalog } from "../../../engines/analyst/distractors";
import { analystPlan, analystQuestions } from "../../../engines/analyst/tasks";
import { checkAnswer } from "../../src/lib/answers";
import { t } from "../../src/lib/i18n";
import type { QuestionSpec } from "../../src/lib/questions";
import { sampleRecord } from "../components/sample";

const GOLDEN = fileURLToPath(new URL("../../../pipeline/tests/golden/data/cwe.json.gz", import.meta.url));
const catalog = readCweCatalog(JSON.parse(gunzipSync(readFileSync(GOLDEN)).toString("utf8")))!;

/** An Analyst Lab record: no engine, CWE-79 (in the golden MITRE list), CVSS 3.1, in KEV. */
const rec = (over = {}) => sampleRecord({ engine: null, engineSource: null, cwe: ["CWE-79"], ...over });
const plan = (over = {}, cat: Parameters<typeof analystPlan>[1] = catalog) => analystPlan(rec(over), cat)!;
const spec = (specs: QuestionSpec[], id: string) => specs.find((s) => s.id === id)!;
const correctLabel = (s: QuestionSpec) => s.options!.find((o) => s.accept.includes(o.value))!.label;
const groupsWithQuestions = (specs: QuestionSpec[]) => new Set(specs.map((s) => s.group));

describe("analystPlan: a full record", () => {
  it("has the four lab tasks and questions in every one", () => {
    const p = plan();
    expect(p.tasks).toEqual(["cvss", "description", "weakness", "exploited"]);
    expect(p.specs.map((s) => s.id)).toEqual([
      "analyst-cvss-1",
      "analyst-cvss-2",
      "analyst-desc-source",
      "analyst-desc-av",
      "analyst-cwe",
      "analyst-exploited",
    ]);
    expect(groupsWithQuestions(p.specs)).toEqual(new Set(["cvss", "description", "weakness", "exploited"]));
    for (const s of p.specs) {
      expect(s.task).toBe("lab");
      expect(s.kind).toBe("choice");
      expect(s.accept).toHaveLength(1);
      // option values are opaque: they never name the answer
      for (const o of s.options!) expect(o.value).toMatch(/^choice-[0-9]+$/);
      expect(s.options!.filter((o) => s.accept.includes(o.value))).toHaveLength(1);
    }
  });

  it("task 1 asks the meaning of AC and PR from the vector", () => {
    const p = plan();
    expect(p.cvss.state).toBe("parsed");
    const ac = spec(p.specs, "analyst-cvss-1");
    expect(ac.prompt).toBe(t("engine.analyst.cvss.prompt", { part: "AC:L" }));
    expect(correctLabel(ac)).toBe(t("engine.analyst.cvss.values.AC.L.label"));
    expect(ac.options!.map((o) => o.label)).toEqual(["Low", "High"]);
    const pr = spec(p.specs, "analyst-cvss-2");
    expect(pr.prompt).toBe(t("engine.analyst.cvss.prompt", { part: "PR:N" }));
    expect(correctLabel(pr)).toBe(t("engine.analyst.cvss.values.PR.N.label"));
  });

  it("task 1 asks AC and Au for a v2 vector, AC and PR for v4.0", () => {
    const v2 = plan({ cvss: { score: 5, severity: "MEDIUM", vector: "AV:L/AC:M/Au:S/C:P/I:N/A:N", source: "cna" } });
    expect(spec(v2.specs, "analyst-cvss-1").prompt).toContain("AC:M");
    expect(spec(v2.specs, "analyst-cvss-2").prompt).toContain("Au:S");
    expect(correctLabel(spec(v2.specs, "analyst-desc-av"))).toBe(t("questions.cvssAv.options.local"));
    const v4 = plan({
      cvss: { score: 5, severity: "MEDIUM", vector: "CVSS:4.0/AV:P/AC:H/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", source: "cna" },
    });
    expect(correctLabel(spec(v4.specs, "analyst-cvss-2"))).toBe(t("engine.analyst.cvss.values.PR.H.label"));
    expect(correctLabel(spec(v4.specs, "analyst-desc-av"))).toBe(t("questions.cvssAv.options.physical"));
  });

  it("task 2: description source (the CNA) and attack vector checked against the CVSS field", () => {
    const p = plan();
    expect(correctLabel(spec(p.specs, "analyst-desc-source"))).toBe(t("engine.analyst.description.sourceOptions.cna"));
    expect(correctLabel(spec(p.specs, "analyst-desc-av"))).toBe(t("questions.cvssAv.options.network"));
    const adj = plan({ cvss: { score: 5, severity: "MEDIUM", vector: "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", source: "cna" } });
    expect(correctLabel(spec(adj.specs, "analyst-desc-av"))).toBe(t("questions.cvssAv.options.adjacent"));
  });

  it("task 3: the correct MITRE name is one option, once; the others are other real CWEs' names", () => {
    const s = spec(plan().specs, "analyst-cwe");
    expect(s.prompt).toBe(t("engine.analyst.weakness.prompt", { cwe: "CWE-79" }));
    expect(correctLabel(s)).toBe(catalog["CWE-79"]!.name);
    const labels = s.options!.map((o) => o.label);
    expect(labels.filter((l) => l === catalog["CWE-79"]!.name)).toHaveLength(1);
    expect(new Set(labels).size).toBe(labels.length);
    const names = new Map(Object.entries(catalog).map(([id, e]) => [e.name, id]));
    for (const l of labels) expect(names.has(l), l).toBe(true);
    expect(labels.length).toBeGreaterThanOrEqual(2);
  });

  it("task 3: with several CWEs, the question is about the first listed one and no other record CWE is a wrong answer", () => {
    const p = plan({ cwe: ["NVD-CWE-Other", "CWE-79", "CWE-74"] });
    expect(p.weakness).toEqual({ state: "question", cwe: "CWE-79", more: true });
    const s = spec(p.specs, "analyst-cwe");
    expect(s.options!.map((o) => o.label)).not.toContain(catalog["CWE-74"]!.name);
  });

  it("task 4: KEV yes / no decides the answer; EPSS is explained", () => {
    const yes = plan();
    expect(correctLabel(spec(yes.specs, "analyst-exploited"))).toBe(t("engine.analyst.exploited.options.kev"));
    expect(yes.epss).toEqual({ percent: "97.1%", percentile: "99.9%" });
    const no = plan({ kev: null, epss: null });
    expect(correctLabel(spec(no.specs, "analyst-exploited"))).toBe(t("engine.analyst.exploited.options.none"));
    expect(no.epss).toBeNull();
  });
});

describe("analystPlan: degradation", () => {
  it("no CVSS (Not scored): task 1 explains, no CVSS questions; still finishable with >= 2 question tasks", () => {
    const p = plan({ cvss: null });
    expect(p.cvss).toEqual({ state: "not-scored" });
    expect(p.specs.some((s) => s.group === "cvss" || s.id === "analyst-desc-av")).toBe(false);
    expect(p.tasks).toHaveLength(4);
    expect(groupsWithQuestions(p.specs).size).toBeGreaterThanOrEqual(2);
  });

  it("score without a vector, and a broken vector: shown as text, no questions, no crash", () => {
    expect(plan({ cvss: { score: 5, severity: "MEDIUM", vector: null, source: "adp" } }).cvss).toEqual({ state: "no-vector" });
    const broken = plan({ cvss: { score: 5, severity: "MEDIUM", vector: "CVSS:3.1/AV:Q/<b>", source: "cna" } });
    expect(broken.cvss).toEqual({ state: "unreadable", vector: "CVSS:3.1/AV:Q/<b>" });
    expect(broken.specs.some((s) => s.group === "cvss")).toBe(false);
  });

  it("no CWE: task 3 says the record does not say, and has no question", () => {
    for (const cwe of [[], ["NVD-CWE-noinfo"]]) {
      const p = plan({ cwe, cweSource: null });
      expect(p.weakness).toEqual({ state: "none" });
      expect(p.specs.some((s) => s.group === "weakness")).toBe(false);
      expect(groupsWithQuestions(p.specs).size).toBeGreaterThanOrEqual(2);
    }
  });

  it("neither CVSS nor CWE: four tasks, questions in tasks 2 and 4", () => {
    const p = plan({ cvss: null, cwe: [], cweSource: null, kev: null, epss: null });
    expect(p.tasks).toHaveLength(4);
    expect(p.specs.map((s) => s.id)).toEqual(["analyst-desc-source", "analyst-exploited"]);
  });

  it("CWE list not loaded (failed), still loading, or the CWE not in it: no weakness question", () => {
    expect(plan({}, null).weakness).toEqual({ state: "no-name", cwe: "CWE-79" });
    expect(plan({}, "loading").weakness).toEqual({ state: "loading", cwe: "CWE-79" });
    expect(plan({ cwe: ["CWE-99999"] }).weakness).toEqual({ state: "no-name", cwe: "CWE-99999" });
    expect(plan({}, null).specs.some((s) => s.group === "weakness")).toBe(false);
  });

  it("REJECTED record: no lab", () => {
    expect(analystPlan(rec({ state: "REJECTED", cvss: null, cwe: [] }), catalog)).toBeNull();
  });
});

describe("only reliable fields", () => {
  it("never uses versions, vendors or products", () => {
    const r = rec({
      affected: [{ vendor: "Zentrox Vendorname", vendorSlug: "zentrox", product: "Prodnamium", productSlug: "prodnamium", versions: "< 9.8.7-beta" }],
    });
    const text = JSON.stringify(analystPlan(r, catalog));
    for (const word of ["Zentrox", "Prodnamium", "9.8.7"]) expect(text).not.toContain(word);
    expect(text).not.toMatch(/version of|vendor|product/i);
  });

  it("record text is never put into prompts or options", () => {
    const r = rec({ description: "<script>alert(1)</script> desc", title: "<img src=x onerror=alert(1)>" });
    expect(JSON.stringify(analystPlan(r, catalog)!.specs)).not.toMatch(/<script|onerror/);
  });
});

describe("analystQuestions (hashed)", () => {
  it("carry salt + hashes only, never an accepted answer", async () => {
    const qs = await analystQuestions(rec(), catalog);
    expect(qs).toHaveLength(6);
    for (const q of qs) {
      expect(Object.keys(q).sort()).toEqual(["answers", "group", "hint", "id", "kind", "options", "prompt", "salt", "task"]);
      expect(q.answers.every((a) => /^[0-9a-f]{64}$/.test(a))).toBe(true);
      expect(JSON.stringify(q)).not.toContain('"accept"');
    }
  });

  it("the right option checks as correct, every other option as wrong", async () => {
    const specs = analystPlan(rec(), catalog)!.specs;
    const qs = await analystQuestions(rec(), catalog);
    for (const q of qs) {
      if (q.kind !== "choice") throw new Error("choice expected");
      const right = spec(specs, q.id).accept[0]!;
      for (const o of q.options) expect(await checkAnswer(q, o.value), `${q.id} ${o.value}`).toBe(o.value === right);
    }
  });

  it("a REJECTED record has no questions", async () => {
    expect(await analystQuestions(rec({ state: "REJECTED" }), catalog)).toEqual([]);
  });
});
