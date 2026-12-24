// @vitest-environment jsdom
// T19: the Analyst Lab in the room. Rooms with `engine: null` get it, rooms with an engine do
// not; every lab task's question gives right/wrong feedback, a hint and points through the T14
// system; degraded records still give a finishable lab; nothing from the record or the learner
// reaches the DOM as HTML; keyboard only works; axe-core finds no serious or critical issue.
import "fake-indexeddb/auto";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { gunzipSync } from "node:zlib";
import { cleanup, render, screen, waitFor, within } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import AnalystLab from "../../../engines/analyst/AnalystLab";
import Room from "../../src/components/Room";
import type { CveRecord, CweCatalog } from "../../src/lib/data-types";
import type { DataResult } from "../../src/lib/data";
import { t } from "../../src/lib/i18n";
import { clearProgressForTests, loadProgress } from "../../src/lib/progress";
import { sampleRecord } from "../components/sample";

const GOLDEN = resolve(process.cwd(), "../pipeline/tests/golden/data");
const golden = (rel: string) => JSON.parse(gunzipSync(readFileSync(join(GOLDEN, rel))).toString("utf8"));
const walk = (dir: string): string[] =>
  readdirSync(dir).flatMap((n) => (statSync(join(dir, n)).isDirectory() ? walk(join(dir, n)) : [join(dir, n)]));
const RECORDS: Record<string, CveRecord> = Object.assign(
  {},
  ...walk(join(GOLDEN, "cve")).map((f) => JSON.parse(gunzipSync(readFileSync(f)).toString("utf8"))),
);
const CATALOG: CweCatalog = golden("cwe.json.gz");
const loadCwe = async (): Promise<DataResult<CweCatalog>> => ({ ok: true, value: CATALOG });

beforeEach(async () => {
  await clearProgressForTests();
});
afterEach(() => {
  cleanup();
  history.replaceState(null, "", "/");
});

const ID = "CVE-2099-0001";
/** An Analyst Lab record: no engine, CWE-79, CVSS 3.1 AV:N/AC:L/PR:N, in KEV, with EPSS. */
const rec = (over: Partial<CveRecord> = {}) => sampleRecord({ engine: null, engineSource: null, cwe: ["CWE-79"], ...over });
const labPanel = () => document.getElementById("task-lab-panel")!;
const labTask = (task: string) => labPanel().querySelector(`[data-analyst-task="${task}"]`) as HTMLElement;
const taskList = () => screen.getByRole("navigation", { name: t("tasks.listLabel") });
const listStatus = (title: string) => within(taskList()).getByRole("link", { name: new RegExp(title) }).textContent;

async function openLab(record: CveRecord, cwe = loadCwe) {
  render(<Room record={record} loadCwe={cwe} />);
  await userEvent.setup().click(screen.getByRole("button", { name: new RegExp(t("room.tasks.labAnalyst")) }));
  await waitFor(() => expect(labPanel().querySelector(".question")).not.toBeNull());
}
async function choose(prompt: string, option: string) {
  const user = userEvent.setup();
  const group = await within(labPanel()).findByRole("group", { name: prompt });
  await user.click(within(group).getByRole("radio", { name: option }));
  await user.click(within(group.closest("form")!).getByRole("button", { name: t("questionBox.submit") }));
}
const box = (prompt: string) => within(labPanel()).getByRole("group", { name: prompt }).closest(".question") as HTMLElement;

/** Every lab question of `rec()` with its right and a wrong answer. */
const QUESTIONS = [
  {
    task: "cvss",
    prompt: t("engine.analyst.cvss.prompt", { part: "AC:L" }),
    right: t("engine.analyst.cvss.values.AC.L.label"),
    wrong: t("engine.analyst.cvss.values.AC.H.label"),
  },
  {
    task: "cvss",
    prompt: t("engine.analyst.cvss.prompt", { part: "PR:N" }),
    right: t("engine.analyst.cvss.values.PR.N.label"),
    wrong: t("engine.analyst.cvss.values.PR.H.label"),
  },
  {
    task: "description",
    prompt: t("engine.analyst.description.sourcePrompt"),
    right: t("engine.analyst.description.sourceOptions.cna"),
    wrong: t("engine.analyst.description.sourceOptions.site"),
  },
  {
    task: "description",
    prompt: t("engine.analyst.description.avPrompt"),
    right: t("questions.cvssAv.options.network"),
    wrong: t("questions.cvssAv.options.local"),
  },
  {
    task: "weakness",
    prompt: t("engine.analyst.weakness.prompt", { cwe: "CWE-79" }),
    right: CATALOG.cwes["CWE-79"]!.name,
    wrong: CATALOG.cwes["CWE-74"]!.name,
  },
  {
    task: "exploited",
    prompt: t("engine.analyst.exploited.prompt"),
    right: t("engine.analyst.exploited.options.kev"),
    wrong: t("engine.analyst.exploited.options.epss"),
  },
];

describe("which rooms get the Analyst Lab (golden fixtures)", () => {
  const noEngine = Object.values(RECORDS).filter((r) => r.state === "PUBLISHED" && r.engine === null);
  const withEngine = Object.values(RECORDS).filter((r) => r.engine !== null);

  it("the golden data has rooms of both kinds", () => {
    expect(noEngine.length).toBeGreaterThanOrEqual(3);
    expect(withEngine.length).toBeGreaterThanOrEqual(3);
  });

  it.each(noEngine.map((r) => [r.id, r] as const))("%s (engine: null) shows the Analyst Lab", async (_id, record) => {
    await openLab(record);
    const lab = labPanel().querySelector(".analyst-lab")!;
    expect(lab).not.toBeNull();
    expect(lab.textContent).toContain(t("engine.analyst.noSimulation"));
    expect(lab.querySelectorAll("[data-analyst-task]")).toHaveLength(4);
    expect(labPanel().querySelector(".sqli-lab, .xss-lab, .traversal-lab")).toBeNull();
    expect(within(taskList()).getByRole("link", { name: new RegExp(t("room.tasks.labAnalyst")) })).toBeTruthy();
  });

  it.each(withEngine.map((r) => [r.id, r] as const))("%s (with an engine) has no Analyst Lab", (_id, record) => {
    render(<Room record={record} loadCwe={loadCwe} />);
    expect(labPanel().querySelector(".analyst-lab")).toBeNull();
    expect(labPanel().textContent).not.toContain(t("engine.analyst.noSimulation"));
  });

  it("an engine room never loads the CWE list; an Analyst Lab without a CWE does not either", async () => {
    let calls = 0;
    const counting = async () => {
      calls++;
      return loadCwe();
    };
    render(<Room record={sampleRecord()} loadCwe={counting} />);
    cleanup();
    await openLab(rec({ cwe: [], cweSource: null }), counting);
    expect(calls).toBe(0);
    cleanup();
    await openLab(rec(), counting);
    expect(calls).toBe(1);
  });
});

describe("lab tasks: correct, wrong, hint, points", () => {
  it.each(QUESTIONS.map((q) => [q.task, q.prompt, q] as const))("%s: %s", async (task, prompt, q) => {
    await openLab(rec());
    // the question sits inside its own lab task
    expect(within(labTask(task)).getByRole("group", { name: prompt })).toBeTruthy();
    expect(box(prompt).textContent).toContain(t("questionBox.points", { points: 10 }));

    await choose(prompt, q.wrong);
    await waitFor(() => expect(box(prompt).textContent).toContain(t("questionBox.incorrect")));
    expect(box(prompt).querySelector(".question-feedback svg")).not.toBeNull(); // icon + text, not colour only

    await userEvent.setup().click(within(box(prompt)).getByRole("button", { name: t("questionBox.hint", { cost: 5 }) }));
    expect(box(prompt).querySelector(".question-hint")!.textContent!.length).toBeGreaterThan(20);
    expect(box(prompt).textContent).toContain(t("questionBox.pointsAfterHint", { points: 5 }));

    await choose(prompt, q.right);
    await waitFor(() => expect(box(prompt).textContent).toContain(t("questionBox.solved", { points: 5 })));
    expect(box(prompt).textContent).toContain(t("questionBox.correct", { points: 5 }));
    await waitFor(async () => {
      const id = box(prompt).getAttribute("data-question")!;
      const saved = (await loadProgress()).rooms[ID];
      expect(saved?.solved[id]).toBe(5);
      expect(saved?.hints).toContain(id);
    });
  });

  it("all lab questions right without hints: 60 points, the lab task is done", async () => {
    await openLab(rec());
    for (const q of QUESTIONS) {
      await choose(q.prompt, q.right);
      await waitFor(() => expect(box(q.prompt).textContent).toContain(t("questionBox.solved", { points: 10 })));
    }
    await waitFor(() => expect(listStatus(t("room.tasks.labAnalyst"))).toContain(t("tasks.status.done")));
    expect(document.querySelector(".room-points")!.textContent).toContain("60");
  });

  it("the room summary's questions stay in the summary; lab questions only in the lab", async () => {
    await openLab(rec());
    expect(labPanel().querySelectorAll(".question")).toHaveLength(QUESTIONS.length);
    expect(document.getElementById("task-summary-panel")!.querySelector(`[data-question^="analyst-"]`)).toBeNull();
  });
});

describe("degradation", () => {
  async function finish(record: CveRecord, expected: number) {
    await openLab(record);
    const boxes = [...labPanel().querySelectorAll(".question")];
    expect(boxes).toHaveLength(expected);
    // answer each by trying every option until it is right (the learner can always finish)
    for (const b of boxes) {
      const radios = within(b as HTMLElement).getAllByRole("radio");
      for (const r of radios) {
        if (b.textContent!.includes(t("questionBox.solved", { points: 10 }).slice(0, 6))) break;
        const user = userEvent.setup();
        await user.click(r);
        await user.click(within(b as HTMLElement).getByRole("button", { name: t("questionBox.submit") }));
        await waitFor(() => expect(b.querySelector(".question-status")!.textContent).not.toBe(t("questionBox.checking")));
      }
    }
    await waitFor(() => expect(listStatus(t("room.tasks.labAnalyst"))).toContain(t("tasks.status.done")));
  }

  it("no CVSS (Not scored): task 1 explains, the lab can be finished", async () => {
    await finish(rec({ cvss: null }), 3);
    expect(labTask("cvss").textContent).toContain(t("engine.analyst.cvss.notScored"));
    expect(labTask("cvss").querySelector(".question")).toBeNull();
  });

  it("no CWE: task 3 says the record does not say, the lab can be finished", async () => {
    await finish(rec({ cwe: [], cweSource: null }), 5);
    expect(labTask("weakness").textContent).toContain(t("engine.analyst.weakness.none"));
    expect(labTask("weakness").querySelector(".question")).toBeNull();
  });

  it("neither CVSS nor CWE: still four lab tasks and a finishable lab", async () => {
    await finish(rec({ cvss: null, cwe: [], cweSource: null, kev: null, epss: null }), 2);
    expect(labPanel().querySelectorAll("[data-analyst-task]")).toHaveLength(4);
    expect(labTask("exploited").textContent).toContain(t("engine.analyst.exploited.kevNo"));
    expect(labTask("exploited").textContent).toContain(t("engine.analyst.exploited.noEpss"));
  });

  it("a broken vector is shown as text, with no questions and no crash", async () => {
    await openLab(rec({ cvss: { score: 5, severity: "MEDIUM", vector: "CVSS:3.1/AV:N/<b>x</b>", source: "cna" } }));
    expect(labTask("cvss").textContent).toContain(t("engine.analyst.cvss.unreadable"));
    expect(labTask("cvss").querySelector("code")!.textContent).toBe("CVSS:3.1/AV:N/<b>x</b>");
    expect(labTask("cvss").querySelector("b, .question")).toBeNull();
  });

  it("the CWE list fails to load: task 3 says so and has no question", async () => {
    await openLab(rec(), async () => ({ ok: false, error: { kind: "network", path: "cwe.json.gz" } }));
    expect(labTask("weakness").textContent).toContain(t("engine.analyst.weakness.noName", { cwe: "CWE-79" }));
    expect(labTask("weakness").querySelector(".question")).toBeNull();
  });

  it("REJECTED: a rejected notice and no lab", () => {
    render(<AnalystLab record={RECORDS["CVE-2000-1248"]!} catalog={null} questions={() => null} />);
    expect(screen.getByText(t("engine.analyst.rejected"))).toBeTruthy();
    expect(document.querySelector(".analyst-lab, [data-analyst-task]")).toBeNull();
    cleanup();
    render(<Room record={RECORDS["CVE-2000-1248"]!} loadCwe={loadCwe} />);
    expect(labPanel().textContent).toContain(t("engine.analyst.rejected"));
    expect(labPanel().querySelector(".analyst-lab")).toBeNull();
  });

  it("engineSource inferred is said in the lab (defensive: inferred records normally have an engine)", () => {
    render(<AnalystLab record={rec({ engineSource: "inferred" })} catalog={null} questions={() => null} />);
    expect(document.body.textContent).toContain(t("engine.analyst.inferred"));
  });
});

describe("CVSS breakdown view", () => {
  it("lists every base metric with its meaning in a disclosure, plus other parts as text", async () => {
    await openLab(rec({ cvss: { score: 5, severity: "MEDIUM", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:P/RL:O", source: "cna" } }));
    const parts = within(labTask("cvss")).getByRole("list", { name: t("engine.analyst.cvss.partsLabel") });
    const items = within(parts).getAllByRole("listitem");
    expect(items).toHaveLength(8);
    expect(items[0]!.querySelector("summary")!.textContent).toContain("AV:N");
    expect(items[0]!.textContent).toContain(t("engine.analyst.cvss.values.AV.N.text"));
    expect(labTask("cvss").textContent).toContain("E:P/RL:O");
  });
});

describe("keyboard only, and colour is never the only signal", () => {
  it("opens a metric, answers a question and asks for a hint with the keyboard alone", async () => {
    render(<Room record={rec()} loadCwe={loadCwe} />);
    const user = userEvent.setup();
    const header = screen.getByRole("button", { name: new RegExp(t("room.tasks.labAnalyst")) });
    header.focus();
    await user.keyboard("{Enter}");
    await waitFor(() => expect(labPanel().querySelector(".question")).not.toBeNull());

    // a metric disclosure: a focusable <summary>, toggled with Enter
    const summary = labTask("cvss").querySelector("summary")!;
    expect(summary.tabIndex).toBeGreaterThanOrEqual(0);
    summary.focus();
    expect(document.activeElement).toBe(summary);

    // the first question: tab into the radio group, arrow to an option, Enter submits
    const prompt = QUESTIONS[0]!.prompt;
    const radios = within(box(prompt)).getAllByRole("radio");
    radios[0]!.focus();
    await user.keyboard(" ");
    expect((radios[0] as HTMLInputElement).checked).toBe(true);
    await user.keyboard("{Enter}");
    await waitFor(() => expect(box(prompt).textContent).toContain(t("questionBox.solved", { points: 10 })));
    expect(box(prompt).textContent).toContain(t("questionBox.correct", { points: 10 }));

    // hint button reached with Tab and pressed with Enter
    const next = QUESTIONS[1]!.prompt;
    within(box(next)).getAllByRole("radio")[0]!.focus();
    await user.tab(); // Check
    await user.tab(); // Hint
    expect(document.activeElement!.textContent).toBe(t("questionBox.hint", { cost: 5 }));
    await user.keyboard("{Enter}");
    expect(box(next).querySelector(".question-hint")).not.toBeNull();
  });

  it("every interactive element of the lab is a native, focusable control", async () => {
    await openLab(rec());
    const lab = labPanel().querySelector(".analyst-lab")!;
    for (const el of lab.querySelectorAll("button, input, summary, a, [tabindex]")) {
      expect(["BUTTON", "INPUT", "SUMMARY", "A"], el.tagName).toContain(el.tagName);
      expect((el as HTMLElement).tabIndex).toBeGreaterThanOrEqual(0);
    }
    expect(lab.querySelectorAll("[onclick], div[role=button], span[role=button]")).toHaveLength(0);
  });

  it("the lab's own styles never use colour alone: notices and states are words", () => {
    const css = readFileSync(resolve(process.cwd(), "src/styles/global.css"), "utf8");
    const rules = [...css.matchAll(/\.analyst-[a-z-]+[^{]*\{[^}]*\}/g)].map((m) => m[0]);
    expect(rules.length).toBeGreaterThan(0);
    for (const r of rules) expect(r, r).not.toMatch(/(^|[^-])color:\s*(?!var\(--text)/);
  });
});

describe("axe-core", () => {
  it("works in this test setup (control: an image without alt text is reported)", async () => {
    const { container } = render(<img src="x.png" />);
    const result = await axe.run(container);
    expect(result.violations.map((v) => v.id)).toContain("image-alt");
  });

  it("finds no serious or critical issue on an opened Analyst Lab room", async () => {
    await openLab(rec());
    // open every metric and show a hint and feedback, so all states are checked
    for (const d of labPanel().querySelectorAll("details")) d.open = true;
    await choose(QUESTIONS[0]!.prompt, QUESTIONS[0]!.wrong);
    await waitFor(() => expect(box(QUESTIONS[0]!.prompt).textContent).toContain(t("questionBox.incorrect")));
    const result = await axe.run(document.body, {
      // jsdom has no layout or colours; contrast is checked by Lighthouse and tokens.test.ts
      rules: { "color-contrast": { enabled: false } },
    });
    const bad = result.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
    expect(bad.map((v) => `${v.id}: ${v.help} (${v.nodes.length})`)).toEqual([]);
  });

  it("finds no serious or critical issue on a degraded lab (no CVSS, no CWE)", async () => {
    await openLab(rec({ cvss: null, cwe: [], cweSource: null }));
    const result = await axe.run(document.body, { rules: { "color-contrast": { enabled: false } } });
    expect(result.violations.filter((v) => v.impact === "serious" || v.impact === "critical")).toEqual([]);
  });
});

describe("no record text or learner input reaches the DOM as HTML", () => {
  const evil = "<script>alert(1)</script><img src=x onerror=alert(2)>";
  const evilCatalog = async (): Promise<DataResult<CweCatalog>> => ({
    ok: true,
    value: {
      version: "x",
      cwes: {
        ...CATALOG.cwes,
        "CWE-79": { ...CATALOG.cwes["CWE-79"]!, name: `Name ${evil}` },
        "CWE-74": { ...CATALOG.cwes["CWE-74"]!, name: `Parent ${evil}` },
      },
    },
  });

  it("description, vector and CWE names with markup are shown as text", async () => {
    await openLab(
      rec({
        description: `Desc ${evil}`,
        title: `Title ${evil}`,
        cvss: { score: 5, severity: "MEDIUM", vector: `CVSS:3.1/${evil}`, source: "cna" },
      }),
      evilCatalog,
    );
    const lab = labPanel();
    expect(lab.querySelector("script, img, [onerror]")).toBeNull();
    expect(document.querySelector("script, img, [onerror]")).toBeNull();
    expect(labTask("description").querySelector("blockquote")!.textContent).toBe(`Desc ${evil}`);
    expect(labTask("cvss").querySelector("code")!.textContent).toBe(`CVSS:3.1/${evil}`);
    const labels = [...labTask("weakness").querySelectorAll(".question-choice span")].map((s) => s.textContent);
    expect(labels).toContain(`Name ${evil}`);
  });

  it("radio values are opaque and the learner's choice is never echoed as markup", async () => {
    await openLab(rec());
    for (const r of labPanel().querySelectorAll("input[type=radio]")) {
      expect((r as HTMLInputElement).value).toMatch(/^choice-[0-9]+$/);
    }
    // no Analyst Lab question takes free text, so no learner text can be shown back at all
    expect(labPanel().querySelector("input[type=text], textarea")).toBeNull();
  });
});
