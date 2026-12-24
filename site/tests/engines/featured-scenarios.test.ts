// T22: the tailored lab scenarios of the three Featured rooms (content/featured/<id>.scenario.json).
// Each keeps the engine's made-up app and answers every input exactly as the engine's default
// scenario does (the app never pretends), only the explanations, the flag and the path to the flag
// follow the room's story. Fixed mode must block every path in every state.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { MatcherRegistry } from "../../../engines/core/matchers";
import { setFixed, startRun, step, type Inputs, type RunState } from "../../../engines/core/runner";
import { validateScenario, type Scenario } from "../../../engines/core/scenario";
import { sqliScenario } from "../../../engines/sqli/lab-data";
import { sqliMatchers } from "../../../engines/sqli/matchers";
import { traversalScenario } from "../../../engines/traversal/lab-data";
import { traversalMatchers } from "../../../engines/traversal/matchers";
import { xssScenario } from "../../../engines/xss/lab-data";
import { xssMatchers } from "../../../engines/xss/matchers";

const REPO = fileURLToPath(new URL("../../../", import.meta.url));
const read = (id: string): unknown => JSON.parse(readFileSync(join(REPO, "content", "featured", `${id}.scenario.json`), "utf8"));

interface Case {
  id: string;
  engine: string;
  matchers: MatcherRegistry;
  base: Scenario;
  flag: string;
  /** The result the flag comes with (the room's story). */
  flagShow: string;
  /** Inputs that walk start -> ... -> done, ending with the flag. */
  walk: Inputs[];
  /** Sample inputs that cover every matcher and field, plus harmless ones. */
  samples: Inputs[];
  /** One input that triggers each matcher (Fixed mode check per rule). */
  trigger: Record<string, string>;
  /** Words that must not appear in the scenario (real products, files, tricks). */
  banned: string[];
  fixedWord: RegExp;
}

const CASES: Case[] = [
  {
    id: "cve-2024-6670",
    engine: "sqli",
    matchers: sqliMatchers,
    base: sqliScenario,
    flag: "FLAG{quillmoor-open-shelf}",
    flagShow: "all-rows",
    walk: [{ q: "O'Brien" }, { q: "' OR 'a'='a" }],
    samples: [
      { q: "maps" },
      { q: "O'Brien" },
      { q: "' OR 'a'='a" },
      { q: "maps--" },
      { username: "staff", password: "guess" },
      { username: "staff'--", password: "" },
      { username: "staff", password: "' OR '1'='1" },
      { username: "it's", password: "" },
      { username: "' OR 'a'='a", password: "guess" },
    ],
    trigger: { "quote-breaks-query": "'", "always-true": "' OR 'a'='a", "comment-truncation": "x'--" },
    banned: ["whatsup", "progress", "mysql", "postgres", "oracle", "mssql", "sql server", "sqlite", "sqlmap", "union", "drop", "cve-", "http", "api", "endpoint"],
    fixedWord: /parameterised/i,
  },
  {
    id: "cve-2020-11023",
    engine: "xss",
    matchers: xssMatchers,
    base: xssScenario,
    flag: "FLAG{fernhollow-attribute-script}",
    flagShow: "stored-script",
    walk: [{ comment: "<b>hi</b>" }, { comment: "<i onmouseover=x>hi</i>" }],
    samples: [
      { q: "lemon" },
      { q: "<b>lemon</b>" },
      { q: "<script>x</script>" },
      { q: "<i onclick=x>a</i>" },
      { comment: "Nice bread" },
      { comment: "<b>hi</b>" },
      { comment: "<script>x</script>" },
      { comment: "<i onmouseover=x>hi</i>" },
      { comment: "<script onload=x></script>" },
    ],
    trigger: { "html-tag": "<b>x</b>", "script-tag": "<script>x</script>", "event-handler": "<i onclick=x>a</i>" },
    banned: ["jquery", "option", "domPurify".toLowerCase(), ".html(", "append", "prefilter", "alert(", "document.cookie", "javascript:", "cve-", "http"],
    fixedWord: /encode/i,
  },
  {
    id: "cve-2021-41773",
    engine: "traversal",
    matchers: traversalMatchers,
    base: traversalScenario,
    flag: "FLAG{thistledown-outside-the-folder}",
    flagShow: "secret-file",
    walk: [{ file: "leaflets/../price-list.txt" }, { file: "../private/staff-notes.txt" }, { file: "../vault/secret-ink-recipe.txt" }],
    samples: [
      { file: "price-list.txt" },
      { file: "leaflets/../price-list.txt" },
      { file: "../private/staff-notes.txt" },
      { file: "../vault/secret-ink-recipe.txt" },
      { file: "../../nothing.txt" },
      { file: "no-such-file.txt" },
    ],
    trigger: { "dot-dot-segment": "a/../price-list.txt", "outside-base": "../private/staff-notes.txt", "secret-file": "../vault/secret-ink-recipe.txt" },
    banned: ["apache", "httpd", "alias", "cgi", "%2e", "passwd", "/etc", "win.ini", "windows", "linux", "nginx", "http", "cve-", "bypass", "encod", "null byte", "require all"],
    fixedWord: /normalises/i,
  },
];

describe.each(CASES)("$id tailored scenario ($engine)", (c) => {
  const raw = read(c.id);
  const res = validateScenario(raw, c.matchers);
  const s = res.ok ? res.scenario : (null as unknown as Scenario);
  const play = (run: RunState, inputs: Inputs) => step(s, c.matchers, run, inputs);
  const reach = (n: number) => c.walk.slice(0, n).reduce((run, inputs) => play(run, inputs).run, startRun());
  const states = () => Object.keys(s.states);

  it("is valid for its engine and keeps the engine's made-up app", () => {
    expect(res.ok, res.ok ? "" : res.errors.join("; ")).toBe(true);
    expect(s.engine).toBe(c.engine);
    expect(s.app).toEqual(c.base.app);
    expect(s.fixedMode.toggle).toBe(true);
    expect(s.fixedMode.show).toBe(c.base.fixedMode.show);
    expect(s.fixedMode.explain).toMatch(c.fixedWord);
  });

  it("is a new scenario, not a copy of the default (story-tied explanations and its own flag)", () => {
    expect(JSON.stringify(raw)).not.toBe(JSON.stringify(c.base));
    const flags = new Set(Object.values(s.states).flatMap((st) => st.rules.flatMap((r) => (r.flag ? [r.flag] : []))));
    expect([...flags]).toEqual([c.flag]);
    const shows = new Set(Object.values(s.states).flatMap((st) => st.rules.filter((r) => r.flag).map((r) => r.show)));
    expect([...shows]).toEqual([c.flagShow]);
  });

  it("names no real product, real file, payload trick or link (fictional app only)", () => {
    const text = JSON.stringify(raw).toLowerCase();
    for (const word of c.banned) expect(text, word).not.toContain(word);
  });

  it("walks from start to done and reveals the flag at the end only", () => {
    let run = startRun();
    c.walk.forEach((inputs, i) => {
      const r = play(run, inputs);
      run = r.run;
      if (i < c.walk.length - 1) expect(run.flag, JSON.stringify(inputs)).toBeNull();
    });
    expect(run.state).toBe("done");
    expect(run.flag).toBe(c.flag);
  });

  it("in every state, every input gets the same answer as in the engine's default scenario (the app never pretends)", () => {
    const baseRun = startRun();
    for (const name of states()) {
      const run = { ...startRun(), state: name };
      for (const inputs of c.samples) {
        const mine = play(run, inputs).outcome.show;
        const theirs = step(c.base, c.matchers, baseRun, inputs).outcome.show;
        expect(mine, `${name} ${JSON.stringify(inputs)}`).toBe(theirs);
      }
    }
  });

  it("progress only moves forward, and every reachable state can still reach done", () => {
    const order = states();
    for (const name of order) {
      const run = { ...startRun(), state: name };
      for (const inputs of c.samples) expect(order.indexOf(play(run, inputs).outcome.to), `${name} ${JSON.stringify(inputs)}`).toBeGreaterThanOrEqual(order.indexOf(name));
      const finish = c.walk[c.walk.length - 1];
      expect(play(run, finish).outcome.to, name).toBe("done");
    }
  });

  it("Fixed mode blocks every path in every state: no state change, no flag", () => {
    for (const [n] of c.walk.entries()) {
      const fixed = setFixed(s, reach(n), true);
      for (const inputs of c.samples) {
        const r = play(fixed, inputs);
        expect(r.outcome.flag, JSON.stringify(inputs)).toBeNull();
        expect(r.outcome.to).toBe(fixed.state);
        if (r.outcome.blocked) expect(r.run).toBe(fixed);
      }
    }
    for (const name of states()) {
      const fixed = setFixed(s, { ...startRun(), state: name }, true);
      for (const rule of s.states[name].rules) {
        if ("any" in rule.match) continue;
        const r = play(fixed, { [rule.match.field]: c.trigger[rule.match.pattern] });
        expect(r.outcome, `${name} ${rule.match.field} ${rule.match.pattern}`).toMatchObject({ blocked: true, show: s.fixedMode.show, flag: null, to: name });
      }
    }
  });
});
