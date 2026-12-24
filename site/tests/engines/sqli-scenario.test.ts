// T16: the default SQL Injection scenario (made-up "Quillmoor Library"), state by state, and
// Fixed mode, which must block every path.
import { describe, expect, it } from "vitest";
import { setFixed, startRun, step, type Inputs, type RunState } from "../../../engines/core/runner";
import { validateScenario } from "../../../engines/core/scenario";
import { sqliMatchers } from "../../../engines/sqli/matchers";
import rawScenario from "../../../engines/sqli/scenario.json";
import { SQLI_FLAG, sqliScenario } from "../../../engines/sqli/lab-data";

const s = sqliScenario;
const play = (run: RunState, inputs: Inputs) => step(s, sqliMatchers, run, inputs);

const QUOTE = { q: "O'Brien" };
const SEARCH_ALL = { q: "' OR 'a'='a" };
const COMMENT_LOGIN = { username: "staff'--", password: "" };
const TRUE_PASSWORD = { username: "staff", password: "' OR '1'='1" };
const PLAIN_SEARCH = { q: "maps" };
const PLAIN_LOGIN = { username: "staff", password: "guess" };

/** Runs inputs from a fresh start and returns the run. */
const reach = (...steps: Inputs[]) => steps.reduce((run, inputs) => play(run, inputs).run, startRun());
const STATES: [string, Inputs[]][] = [
  ["start", []],
  ["quote-found", [QUOTE]],
  ["rows-found", [QUOTE, SEARCH_ALL]],
  ["done", [QUOTE, SEARCH_ALL, COMMENT_LOGIN]],
];

describe("sqli default scenario", () => {
  it("is valid, uses only the sqli matchers and a made-up app", () => {
    expect(validateScenario(rawScenario, sqliMatchers).ok).toBe(true);
    expect(s.engine).toBe("sqli");
    expect(s.app.name).toBe("Quillmoor Library");
    expect(Object.keys(s.states)).toEqual(["start", "quote-found", "rows-found", "done"]);
    expect(s.fixedMode.toggle).toBe(true);
    expect(SQLI_FLAG).toBe("FLAG{quillmoor-staff-desk}");
  });

  it("names no real product, database brand or exploit tool", () => {
    const text = JSON.stringify(rawScenario).toLowerCase();
    for (const word of ["mysql", "postgres", "oracle", "mssql", "sql server", "sqlite", "sqlmap", "union", "drop", "cve-", "http"]) {
      expect(text, word).not.toContain(word);
    }
  });

  it("walks start -> quote-found -> rows-found -> done and reveals the flag", () => {
    let run = startRun();
    let r = play(run, PLAIN_SEARCH);
    expect(r.outcome).toMatchObject({ show: "normal", to: "start", flag: null });
    r = play(r.run, QUOTE);
    expect(r.outcome).toMatchObject({ show: "error-sql-syntax", from: "start", to: "quote-found" });
    expect(r.outcome.explain).toMatch(/quote/i);
    r = play(r.run, SEARCH_ALL);
    expect(r.outcome).toMatchObject({ show: "all-rows", from: "quote-found", to: "rows-found", flag: null });
    expect(r.outcome.explain).toMatch(/always true/i);
    r = play(r.run, COMMENT_LOGIN);
    expect(r.outcome).toMatchObject({ show: "signed-in", from: "rows-found", to: "done", flag: SQLI_FLAG });
    expect(r.outcome.explain).toMatch(/--/);
    run = r.run;
    expect(run.flag).toBe(SQLI_FLAG);
    expect(run.visited).toEqual(["start", "quote-found", "rows-found", "done"]);
  });

  it.each(STATES)("state %s: every input shows what the made-up app would really do", (name, path) => {
    const run = reach(...path);
    expect(run.state).toBe(name);
    const show = (inputs: Inputs) => play(run, inputs).outcome.show;
    expect(show(PLAIN_SEARCH)).toBe("normal");
    expect(show(PLAIN_LOGIN)).toBe("normal");
    expect(show(QUOTE)).toBe("error-sql-syntax");
    expect(show({ username: "it's", password: "" })).toBe("error-sql-syntax");
    expect(show({ username: "staff", password: "pa'ss" })).toBe("error-sql-syntax");
    expect(show(SEARCH_ALL)).toBe("all-rows");
    expect(show(COMMENT_LOGIN)).toBe("signed-in");
    expect(show(TRUE_PASSWORD)).toBe("signed-in");
    // An always-true OR in the user name is ANDed with the password check: no sign-in.
    expect(show({ username: "' OR 'a'='a", password: "guess" })).toBe("normal");
    // -- inside the quotes is only text.
    expect(show({ q: "maps--" })).toBe("normal");
  });

  it.each(STATES)("state %s: progress only moves forward and the flag comes with signing in", (name, path) => {
    const run = reach(...path);
    const order = ["start", "quote-found", "rows-found", "done"];
    for (const inputs of [PLAIN_SEARCH, QUOTE, SEARCH_ALL, COMMENT_LOGIN, TRUE_PASSWORD]) {
      const r = play(run, inputs);
      expect(order.indexOf(r.outcome.to), JSON.stringify(inputs)).toBeGreaterThanOrEqual(order.indexOf(name));
      if (r.outcome.flag) expect(r.outcome.show).toBe("signed-in");
    }
    expect(play(run, TRUE_PASSWORD).run.flag).toBe(SQLI_FLAG);
  });

  it("the flag comes only from signing in", () => {
    const flags = Object.values(s.states).flatMap((st) => st.rules.filter((r) => r.flag).map((r) => r.show));
    expect(new Set(flags)).toEqual(new Set(["signed-in"]));
  });
});

describe("sqli Fixed mode blocks every path", () => {
  const ATTACKS: Inputs[] = [
    QUOTE,
    SEARCH_ALL,
    COMMENT_LOGIN,
    TRUE_PASSWORD,
    { username: "it's", password: "" },
    { username: "staff", password: "pa'ss" },
    { username: "' OR 1=1 --", password: "" },
    { q: "' OR TRUE --" },
  ];

  it.each(STATES)("state %s: no attack works, no state change, no flag", (name, path) => {
    const fixed = setFixed(s, reach(...path), true);
    for (const inputs of ATTACKS) {
      const r = play(fixed, inputs);
      expect(r.outcome, JSON.stringify(inputs)).toMatchObject({ show: "normal", blocked: true, flag: null, to: name });
      expect(r.outcome.explain).toMatch(/parameterised/i);
      expect(r.run).toBe(fixed);
    }
    expect(play(fixed, PLAIN_SEARCH).outcome).toMatchObject({ show: "normal", blocked: false, flag: null });
  });

  it("every rule that names a matcher is blocked", () => {
    const sample: Record<string, string> = { "quote-breaks-query": "'", "always-true": "' OR 'a'='a", "comment-truncation": "x'--" };
    for (const [name, path] of STATES) {
      const fixed = setFixed(s, reach(...path), true);
      for (const rule of s.states[name].rules) {
        if ("any" in rule.match) continue;
        const r = play(fixed, { [rule.match.field]: sample[rule.match.pattern] });
        expect(r.outcome, `${name} ${rule.match.field} ${rule.match.pattern}`).toMatchObject({ blocked: true, show: "normal", flag: null });
      }
    }
  });
});
