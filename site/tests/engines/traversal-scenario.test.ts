// T18: the default Path Traversal scenario (made-up "Thistledown Print Shop"), state by state,
// and Fixed mode, which must block every path.
import { describe, expect, it } from "vitest";
import { setFixed, startRun, step, type Inputs, type RunState } from "../../../engines/core/runner";
import { validateScenario } from "../../../engines/core/scenario";
import { TRAVERSAL_FLAG, traversalScenario } from "../../../engines/traversal/lab-data";
import { traversalMatchers } from "../../../engines/traversal/matchers";
import rawScenario from "../../../engines/traversal/scenario.json";

const s = traversalScenario;
const play = (run: RunState, inputs: Inputs) => step(s, traversalMatchers, run, inputs);

const PLAIN = { file: "price-list.txt" };
const MISSING = { file: "no-such-leaflet.txt" };
const INSIDE_DOTS = { file: "leaflets/../price-list.txt" };
const OUTSIDE = { file: "../private/staff-notes.txt" };
const OUTSIDE_MISSING = { file: "../../nothing-here.txt" };
const SECRET = { file: "../vault/secret-ink-recipe.txt" };
const SECRET_LONG = { file: "leaflets/../../vault/./secret-ink-recipe.txt" };

const reach = (...steps: Inputs[]) => steps.reduce((run, inputs) => play(run, inputs).run, startRun());
const ORDER = ["start", "dots-found", "escaped", "done"];
const STATES: [string, Inputs[]][] = [
  ["start", []],
  ["dots-found", [INSIDE_DOTS]],
  ["escaped", [INSIDE_DOTS, OUTSIDE]],
  ["done", [INSIDE_DOTS, OUTSIDE, SECRET]],
];

describe("traversal default scenario", () => {
  it("is valid, uses only the traversal matchers and a made-up app", () => {
    expect(validateScenario(rawScenario, traversalMatchers).ok).toBe(true);
    expect(s.engine).toBe("traversal");
    expect(s.app.name).toBe("Thistledown Print Shop");
    expect(Object.keys(s.states)).toEqual(ORDER);
    expect(s.fixedMode.toggle).toBe(true);
    expect(s.fixedMode.show).toBe("refused");
    expect(s.fixedMode.explain).toMatch(/normalis/i);
    expect(s.fixedMode.explain).toMatch(/allow-list/i);
    expect(TRAVERSAL_FLAG).toBe("FLAG{thistledown-secret-ink}");
  });

  it("names no real product, server, operating system file or bypass trick", () => {
    const text = JSON.stringify(rawScenario).toLowerCase();
    for (const word of ["passwd", "/etc", "win.ini", "windows", "linux", "apache", "nginx", "http", "cve-", "bypass", "encod", "%2e", "null byte", "cgi"]) {
      expect(text, word).not.toContain(word);
    }
  });

  it("walks start -> dots-found -> escaped -> done and reveals the flag", () => {
    let r = play(startRun(), PLAIN);
    expect(r.outcome).toMatchObject({ show: "normal", to: "start", flag: null });
    r = play(r.run, INSIDE_DOTS);
    expect(r.outcome).toMatchObject({ show: "climbed-inside", from: "start", to: "dots-found", flag: null });
    expect(r.outcome.explain).toMatch(/\.\./);
    r = play(r.run, OUTSIDE);
    expect(r.outcome).toMatchObject({ show: "outside-base", from: "dots-found", to: "escaped", flag: null });
    expect(r.outcome.explain).toMatch(/outside/i);
    r = play(r.run, SECRET);
    expect(r.outcome).toMatchObject({ show: "secret-file", from: "escaped", to: "done", flag: TRAVERSAL_FLAG });
    expect(r.run.flag).toBe(TRAVERSAL_FLAG);
    expect(r.run.visited).toEqual(ORDER);
  });

  it.each(STATES)("state %s: every input shows what the made-up app would really do", (name, path) => {
    const run = reach(...path);
    expect(run.state).toBe(name);
    const show = (inputs: Inputs) => play(run, inputs).outcome.show;
    expect(show(PLAIN)).toBe("normal");
    expect(show(MISSING)).toBe("normal");
    expect(show({ file: "..." })).toBe("normal");
    expect(show(INSIDE_DOTS)).toBe("climbed-inside");
    expect(show(OUTSIDE)).toBe("outside-base");
    expect(show(OUTSIDE_MISSING)).toBe("outside-base");
    expect(show(SECRET)).toBe("secret-file");
    expect(show(SECRET_LONG)).toBe("secret-file");
  });

  it.each(STATES)("state %s: progress only moves forward and the flag comes only with the secret file", (name, path) => {
    const run = reach(...path);
    for (const inputs of [PLAIN, MISSING, INSIDE_DOTS, OUTSIDE, OUTSIDE_MISSING, SECRET, SECRET_LONG]) {
      const r = play(run, inputs);
      expect(ORDER.indexOf(r.outcome.to), JSON.stringify(inputs)).toBeGreaterThanOrEqual(ORDER.indexOf(name));
      if (r.outcome.flag) expect(r.outcome.show).toBe("secret-file");
    }
    expect(play(run, SECRET_LONG).run.flag).toBe(TRAVERSAL_FLAG);
  });

  it("the flag comes only from the secret file", () => {
    const flags = Object.values(s.states).flatMap((st) => st.rules.filter((r) => r.flag).map((r) => r.show));
    expect(new Set(flags)).toEqual(new Set(["secret-file"]));
  });
});

describe("traversal Fixed mode blocks every path", () => {
  const ATTACKS: Inputs[] = [INSIDE_DOTS, OUTSIDE, OUTSIDE_MISSING, SECRET, SECRET_LONG];

  it.each(STATES)("state %s: no path works, no state change, no flag", (name, path) => {
    const fixed = setFixed(s, reach(...path), true);
    for (const inputs of ATTACKS) {
      const r = play(fixed, inputs);
      expect(r.outcome, JSON.stringify(inputs)).toMatchObject({ show: "refused", blocked: true, flag: null, to: name });
      expect(r.run).toBe(fixed);
    }
    expect(play(fixed, PLAIN).outcome).toMatchObject({ show: "normal", blocked: false, flag: null });
  });

  it("every rule that names a matcher is blocked", () => {
    const sample: Record<string, string> = { "dot-dot-segment": "a/../b", "outside-base": "../x", "secret-file": SECRET.file };
    for (const [name, path] of STATES) {
      const fixed = setFixed(s, reach(...path), true);
      for (const rule of s.states[name].rules) {
        if ("any" in rule.match) continue;
        const r = play(fixed, { [rule.match.field]: sample[rule.match.pattern] });
        expect(r.outcome, `${name} ${rule.match.field} ${rule.match.pattern}`).toMatchObject({ blocked: true, show: "refused", flag: null });
      }
    }
  });
});
