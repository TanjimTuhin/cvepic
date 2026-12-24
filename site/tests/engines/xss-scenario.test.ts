// T17: the default XSS scenario (made-up "Fernhollow Recipe Board"), state by state, for the
// reflected (search) and stored (comment) variants, and Fixed mode, which must block every path.
import { describe, expect, it } from "vitest";
import { setFixed, startRun, step, type Inputs, type RunState } from "../../../engines/core/runner";
import { validateScenario } from "../../../engines/core/scenario";
import { xssMatchers } from "../../../engines/xss/matchers";
import rawScenario from "../../../engines/xss/scenario.json";
import { XSS_FLAG, xssScenario } from "../../../engines/xss/lab-data";

const s = xssScenario;
const play = (run: RunState, inputs: Inputs) => step(s, xssMatchers, run, inputs);

const PLAIN_SEARCH = { q: "lemon cake" };
const PLAIN_COMMENT = { comment: "Lovely recipe, thanks!" };
const TAG_SEARCH = { q: "<b>lemon</b>" };
const TAG_COMMENT = { comment: "So <i>good</i>" };
const SCRIPT_SEARCH = { q: "<script>hello</script>" };
const HANDLER_SEARCH = { q: `<b onclick="hello">x</b>` };
const SCRIPT_COMMENT = { comment: "<script>hello</script>" };
const HANDLER_COMMENT = { comment: `<i onmouseover="hello">yum</i>` };

const reach = (...steps: Inputs[]) => steps.reduce((run, inputs) => play(run, inputs).run, startRun());
const ORDER = ["start", "markup-found", "reflected-found", "done"];
const STATES: [string, Inputs[]][] = [
  ["start", []],
  ["markup-found", [TAG_SEARCH]],
  ["reflected-found", [TAG_SEARCH, SCRIPT_SEARCH]],
  ["done", [TAG_SEARCH, SCRIPT_SEARCH, SCRIPT_COMMENT]],
];

describe("xss default scenario", () => {
  it("is valid, uses only the xss matchers and a made-up app", () => {
    expect(validateScenario(rawScenario, xssMatchers).ok).toBe(true);
    expect(s.engine).toBe("xss");
    expect(s.app.name).toBe("Fernhollow Recipe Board");
    expect(Object.keys(s.states)).toEqual(ORDER);
    expect(s.fixedMode.toggle).toBe(true);
    expect(s.fixedMode.show).toBe("encoded");
    expect(XSS_FLAG).toBe("FLAG{fernhollow-board-script}");
  });

  it("names no real product, library or attack technique beyond the concept", () => {
    const text = JSON.stringify(rawScenario).toLowerCase();
    for (const word of ["jquery", "cookie", "document.", "alert(", "fetch", "http", "cve-", "steal", "bypass", "waf", "token", "session"]) {
      expect(text, word).not.toContain(word);
    }
  });

  it("walks start -> markup-found -> reflected-found -> done and reveals the flag", () => {
    let r = play(startRun(), PLAIN_SEARCH);
    expect(r.outcome).toMatchObject({ show: "normal", to: "start", flag: null });
    r = play(r.run, TAG_SEARCH);
    expect(r.outcome).toMatchObject({ show: "reflected-markup", from: "start", to: "markup-found", flag: null });
    expect(r.outcome.explain).toMatch(/tag/i);
    r = play(r.run, SCRIPT_SEARCH);
    expect(r.outcome).toMatchObject({ show: "reflected-script", from: "markup-found", to: "reflected-found", flag: null });
    expect(r.outcome.explain).toMatch(/reflected/i);
    r = play(r.run, SCRIPT_COMMENT);
    expect(r.outcome).toMatchObject({ show: "stored-script", from: "reflected-found", to: "done", flag: XSS_FLAG });
    expect(r.outcome.explain).toMatch(/stored/i);
    expect(r.run.flag).toBe(XSS_FLAG);
    expect(r.run.visited).toEqual(ORDER);
  });

  it.each(STATES)("state %s: every input shows what the made-up app would really do", (name, path) => {
    const run = reach(...path);
    expect(run.state).toBe(name);
    const show = (inputs: Inputs) => play(run, inputs).outcome.show;
    expect(show(PLAIN_SEARCH)).toBe("normal");
    expect(show(PLAIN_COMMENT)).toBe("normal");
    expect(show({ q: "2 < 3" })).toBe("normal");
    expect(show(TAG_SEARCH)).toBe("reflected-markup");
    expect(show(TAG_COMMENT)).toBe("stored-markup");
    expect(show(SCRIPT_SEARCH)).toBe("reflected-script");
    expect(show(HANDLER_SEARCH)).toBe("reflected-script");
    expect(show(SCRIPT_COMMENT)).toBe("stored-script");
    expect(show(HANDLER_COMMENT)).toBe("stored-script");
    // An on... word outside a tag is only text, inside a tag it is markup.
    expect(show({ comment: "onclick=hello" })).toBe("normal");
    expect(show({ comment: "<b title='onclick=x'>hi</b>" })).toBe("stored-markup");
  });

  it.each(STATES)("state %s: progress only moves forward and the flag comes only with a stored script", (name, path) => {
    const run = reach(...path);
    for (const inputs of [PLAIN_SEARCH, TAG_SEARCH, TAG_COMMENT, SCRIPT_SEARCH, HANDLER_SEARCH, SCRIPT_COMMENT, HANDLER_COMMENT]) {
      const r = play(run, inputs);
      expect(ORDER.indexOf(r.outcome.to), JSON.stringify(inputs)).toBeGreaterThanOrEqual(ORDER.indexOf(name));
      if (r.outcome.flag) expect(r.outcome.show).toBe("stored-script");
    }
    expect(play(run, HANDLER_COMMENT).run.flag).toBe(XSS_FLAG);
  });

  it("the flag comes only from a stored script", () => {
    const flags = Object.values(s.states).flatMap((st) => st.rules.filter((r) => r.flag).map((r) => r.show));
    expect(new Set(flags)).toEqual(new Set(["stored-script"]));
  });

  it("covers both variants: every state has rules for the search (q) and the comment field", () => {
    for (const [name] of STATES) {
      const fields = new Set(s.states[name].rules.flatMap((r) => ("field" in r.match ? [r.match.field] : [])));
      expect(fields, name).toEqual(new Set(["q", "comment"]));
    }
  });
});

describe("xss Fixed mode blocks every path", () => {
  const ATTACKS: Inputs[] = [TAG_SEARCH, TAG_COMMENT, SCRIPT_SEARCH, HANDLER_SEARCH, SCRIPT_COMMENT, HANDLER_COMMENT];

  it.each(STATES)("state %s: no markup works, no state change, no flag", (name, path) => {
    const fixed = setFixed(s, reach(...path), true);
    for (const inputs of ATTACKS) {
      const r = play(fixed, inputs);
      expect(r.outcome, JSON.stringify(inputs)).toMatchObject({ show: "encoded", blocked: true, flag: null, to: name });
      expect(r.outcome.explain).toMatch(/encod/i);
      expect(r.run).toBe(fixed);
    }
    expect(play(fixed, PLAIN_COMMENT).outcome).toMatchObject({ show: "normal", blocked: false, flag: null });
  });

  it("every rule that names a matcher is blocked", () => {
    const sample: Record<string, string> = { "html-tag": "<b>x</b>", "script-tag": "<script>x</script>", "event-handler": "<b onclick=x>y</b>" };
    for (const [name, path] of STATES) {
      const fixed = setFixed(s, reach(...path), true);
      for (const rule of s.states[name].rules) {
        if ("any" in rule.match) continue;
        const r = play(fixed, { [rule.match.field]: sample[rule.match.pattern] });
        expect(r.outcome, `${name} ${rule.match.field} ${rule.match.pattern}`).toMatchObject({ blocked: true, show: "encoded", flag: null });
      }
    }
  });
});
