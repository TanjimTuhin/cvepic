// T14: Auto Room questions (src/lib/questions.ts) come only from reliable fields: the CVE year,
// KEV yes/no, the meaning of a CVSS vector part (attack vector) and the CWE ID. Never versions
// or vendors. The public question objects carry hashes only.
import { describe, expect, it } from "vitest";
import { checkAnswer } from "../src/lib/answers";
import { t } from "../src/lib/i18n";
import {
  DIFFICULTY_POINTS,
  autoQuestionSpecs,
  autoQuestions,
  cvssAttackVector,
  hintCost,
  questionPoints,
  roomDifficulty,
  type Question,
} from "../src/lib/questions";
import { sampleRecord } from "./components/sample";

const byId = <T extends { id: string }>(list: T[], id: string) => list.find((q) => q.id === id);

describe("cvssAttackVector", () => {
  it.each([
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "network"],
    ["CVSS:3.0/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "adjacent"],
    ["CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "local"],
    ["CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "physical"],
    ["AV:N/AC:L/Au:N/C:P/I:P/A:P", "network"],
    ["(AV:L/AC:M/Au:N/C:C/I:C/A:C)", "local"],
  ])("%s → %s", (vector, want) => {
    expect(cvssAttackVector(vector)).toBe(want);
  });

  it.each([null, "", "CVSS:3.1/AV:X/AC:L", "CVSS:3.1/AC:L/PR:N", "AV:N/AV:L", "garbage AV:N", "CVSS:3.1/MAV:N/AC:L"])(
    "%s → null (no question)",
    (vector) => {
      expect(cvssAttackVector(vector)).toBeNull();
    },
  );
});

describe("autoQuestionSpecs", () => {
  it("full record: year, KEV, attack vector (summary task) and CWE (weakness task)", () => {
    const specs = autoQuestionSpecs(sampleRecord());
    expect(specs.map((s) => [s.id, s.task, s.kind])).toEqual([
      ["year", "summary", "text"],
      ["kev", "summary", "choice"],
      ["cvss-av", "summary", "choice"],
      ["cwe", "weakness", "text"],
    ]);
    expect(byId(specs, "year")!.accept).toEqual(["2099"]);
    expect(byId(specs, "kev")!.accept).toEqual(["yes"]);
    expect(byId(specs, "cvss-av")!.accept).toEqual(["network"]);
    expect(byId(specs, "cwe")!.accept).toEqual(["CWE-89", "89"]);
  });

  it("not in KEV → the answer is no", () => {
    expect(byId(autoQuestionSpecs(sampleRecord({ kev: null })), "kev")!.accept).toEqual(["no"]);
  });

  it("no CVSS or no readable vector → no attack-vector question", () => {
    expect(byId(autoQuestionSpecs(sampleRecord({ cvss: null })), "cvss-av")).toBeUndefined();
    const noVector = sampleRecord({ cvss: { score: 5, severity: "MEDIUM", vector: null, source: "cna" } });
    expect(byId(autoQuestionSpecs(noVector), "cvss-av")).toBeUndefined();
  });

  it("no plain CWE ID → no CWE question; several → any of them is right", () => {
    expect(byId(autoQuestionSpecs(sampleRecord({ cwe: [] })), "cwe")).toBeUndefined();
    expect(byId(autoQuestionSpecs(sampleRecord({ cwe: ["NVD-CWE-Other"] })), "cwe")).toBeUndefined();
    expect(byId(autoQuestionSpecs(sampleRecord({ cwe: ["CWE-79", "NVD-CWE-noinfo", "CWE-20"] })), "cwe")!.accept).toEqual([
      "CWE-79",
      "79",
      "CWE-20",
      "20",
    ]);
  });

  it("never asks about versions or vendors, and no prompt gives its answer", () => {
    for (const record of [sampleRecord(), sampleRecord({ kev: null, cwe: ["CWE-22"] })]) {
      for (const s of autoQuestionSpecs(record)) {
        const text = `${s.prompt} ${s.hint}`;
        expect(text).not.toMatch(/version|vendor|product/i);
        for (const a of record.affected) {
          if (a.vendor) expect(text).not.toContain(a.vendor);
          if (a.versions.length > 3) expect(text).not.toContain(a.versions);
        }
        for (const a of s.accept.filter((x) => x.length > 2)) expect(text.toLowerCase(), s.id).not.toContain(a.toLowerCase());
      }
    }
  });

  it("choice questions offer the right answer exactly once, with labels from en.json", () => {
    for (const s of autoQuestionSpecs(sampleRecord()).filter((x) => x.kind === "choice")) {
      const values = s.options!.map((o) => o.value);
      expect(new Set(values).size).toBe(values.length);
      expect(values.filter((v) => s.accept.includes(v))).toHaveLength(1);
      for (const o of s.options!) expect(o.label.trim()).not.toBe("");
    }
    expect(byId(autoQuestionSpecs(sampleRecord()), "cvss-av")!.options!.map((o) => o.label)).toEqual([
      t("questions.cvssAv.options.network"),
      t("questions.cvssAv.options.adjacent"),
      t("questions.cvssAv.options.local"),
      t("questions.cvssAv.options.physical"),
    ]);
  });

  it("the record ID's year is the year answer (the ID text, not the published date)", () => {
    expect(byId(autoQuestionSpecs(sampleRecord({ id: "CVE-2021-41773", published: "2022-01-01" })), "year")!.accept).toEqual([
      "2021",
    ]);
  });
});

describe("autoQuestions (public objects: hashes only)", () => {
  it("has exactly the public fields; answers are 64-hex hashes; no plain answer anywhere", async () => {
    const record = sampleRecord();
    const questions = await autoQuestions(record);
    const specs = autoQuestionSpecs(record);
    expect(questions.map((q) => q.id)).toEqual(specs.map((s) => s.id));
    for (const q of questions) {
      const keys = Object.keys(q).sort();
      expect(keys).toEqual(
        q.kind === "choice"
          ? ["answers", "hint", "id", "kind", "options", "prompt", "salt", "task"]
          : ["answers", "hint", "id", "kind", "prompt", "salt", "task"],
      );
      expect(q.salt).toMatch(/^[0-9a-f]{32}$/);
      for (const h of q.answers) expect(h).toMatch(/^[0-9a-f]{64}$/);
      // Text answers must not be readable from the question object.
      const spec = byId(specs, q.id)!;
      if (q.kind !== "choice") {
        // salt and answers are checked above to be pure hex; leave them out so a
        // random hex run such as "89" cannot match a short answer by chance.
        const json = JSON.stringify({ ...q, salt: "", answers: [] }).toLowerCase();
        for (const a of spec.accept) expect(json, q.id).not.toContain(a.toLowerCase());
      }
    }
  });

  it("each accepted answer checks as correct, a wrong one does not", async () => {
    const questions = await autoQuestions(sampleRecord({ cwe: ["CWE-79", "CWE-20"] }));
    const q = (id: string) => byId(questions, id)! as Question;
    expect(await checkAnswer(q("year"), " 2099 ")).toBe(true);
    expect(await checkAnswer(q("year"), "2098")).toBe(false);
    expect(await checkAnswer(q("kev"), "yes")).toBe(true);
    expect(await checkAnswer(q("kev"), "no")).toBe(false);
    expect(await checkAnswer(q("cvss-av"), "network")).toBe(true);
    expect(await checkAnswer(q("cvss-av"), "local")).toBe(false);
    for (const a of ["cwe-79", "CWE-20", "20", "79"]) expect(await checkAnswer(q("cwe"), a), a).toBe(true);
    expect(await checkAnswer(q("cwe"), "CWE-89")).toBe(false);
  });

  it("a fresh salt per load, so hashes differ between loads", async () => {
    const [a, b] = await Promise.all([autoQuestions(sampleRecord()), autoQuestions(sampleRecord())]);
    expect(a[0].salt).not.toBe(b[0].salt);
    expect(a[0].answers[0]).not.toBe(b[0].answers[0]);
  });
});

describe("points", () => {
  it("per room difficulty, minus the hint cost", () => {
    expect(DIFFICULTY_POINTS).toEqual({ easy: 10, medium: 20, hard: 30 });
    expect(hintCost("easy")).toBe(5);
    expect(hintCost("hard")).toBe(15);
    expect(questionPoints("easy", false)).toBe(10);
    expect(questionPoints("easy", true)).toBe(5);
    expect(questionPoints("medium", true)).toBe(10);
    expect(questionPoints("hard", false)).toBe(30);
  });

  it("Auto Rooms are easy", () => {
    expect(roomDifficulty()).toBe("easy");
  });
});
