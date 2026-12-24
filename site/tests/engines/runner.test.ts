// T15: the state machine runner, flag reveal and Fixed mode, on the toy scenario.
import { describe, expect, it } from "vitest";
import { MAX_INPUT_LENGTH, setFixed, startRun, step, type RunState } from "../../../engines/core/runner";
import { validateScenario, type Scenario } from "../../../engines/core/scenario";
import { toyJson, toyMatchers } from "./toy";

function toy(): Scenario {
  const res = validateScenario(toyJson(), toyMatchers);
  if (!res.ok) throw new Error(res.errors.join("\n"));
  return res.scenario;
}

const play = (s: Scenario, run: RunState, code: string) => step(s, toyMatchers, run, { code });

describe("runner on the toy scenario", () => {
  it("starts in the start state with no flag", () => {
    const run = startRun();
    expect(run).toEqual({ state: "start", fixed: false, flag: null, visited: ["start"] });
  });

  it("reaches every state and reveals the flag", () => {
    const s = toy();
    let run = startRun();

    let r = play(s, run, "hello");
    expect(r.outcome).toMatchObject({ show: "door-shut", explain: null, flag: null, blocked: false, from: "start", to: "start" });
    run = r.run;

    r = play(s, run, "Knock knock");
    expect(r.outcome).toMatchObject({ show: "door-ajar", from: "start", to: "ajar", flag: null });
    expect(r.outcome.explain).toMatch(/knock/);
    run = r.run;

    r = play(s, run, "open up");
    expect(r.outcome).toMatchObject({ show: "door-ajar", to: "ajar" });
    run = r.run;

    r = play(s, run, "please");
    expect(r.outcome).toMatchObject({ show: "vault-open", to: "done", flag: "FLAG{toy-door-open}", blocked: false });
    run = r.run;

    expect(run.state).toBe("done");
    expect(run.flag).toBe("FLAG{toy-door-open}");
    expect([...run.visited].sort()).toEqual(Object.keys(s.states).sort());
  });

  it("does nothing in a state with no matching rule, and keeps the flag", () => {
    const s = toy();
    let run = startRun();
    run = play(s, run, "knock").run;
    run = play(s, run, "please").run;
    const r = play(s, run, "knock please");
    expect(r.outcome).toMatchObject({ show: null, explain: null, flag: null, from: "done", to: "done" });
    expect(r.run.flag).toBe("FLAG{toy-door-open}");
  });

  it("does not change the run it was given", () => {
    const s = toy();
    const run = startRun();
    play(s, run, "knock");
    expect(run.state).toBe("start");
    expect(Object.isFrozen(run)).toBe(true);
  });

  it("fails in Fixed mode: same inputs, no state change, no flag", () => {
    const s = toy();
    let run = setFixed(s, startRun(), true);
    expect(run.fixed).toBe(true);

    let r = play(s, run, "knock");
    expect(r.outcome).toMatchObject({ show: "door-shut", blocked: true, flag: null, from: "start", to: "start" });
    expect(r.outcome.explain).toBe(s.fixedMode.explain);
    run = r.run;

    r = play(s, run, "hello");
    expect(r.outcome).toMatchObject({ show: "door-shut", blocked: false, to: "start" });

    // Even from a state reached before the switch, the flag rule is blocked.
    let vuln = startRun();
    vuln = play(s, vuln, "knock").run;
    vuln = setFixed(s, vuln, true);
    r = play(s, vuln, "please");
    expect(r.outcome).toMatchObject({ show: "door-shut", blocked: true, flag: null, to: "ajar" });
    expect(r.run.flag).toBeNull();
    expect(r.run.state).toBe("ajar");
  });

  it("switching Fixed mode off again lets the vulnerable app answer", () => {
    const s = toy();
    let run = setFixed(s, startRun(), true);
    run = setFixed(s, run, false);
    expect(play(s, run, "knock").outcome.to).toBe("ajar");
  });

  it("ignores the switch when the scenario has no Fixed mode toggle", () => {
    const raw = toyJson() as { fixedMode: { toggle: boolean } };
    raw.fixedMode.toggle = false;
    const res = validateScenario(raw, toyMatchers);
    if (!res.ok) throw new Error("toy");
    expect(setFixed(res.scenario, startRun(), true).fixed).toBe(false);
  });

  it("treats a missing or non-text field as empty input", () => {
    const s = toy();
    const run = startRun();
    expect(step(s, toyMatchers, run, {}).outcome.show).toBe("door-shut");
    expect(step(s, toyMatchers, run, { code: 42 as never }).outcome.show).toBe("door-shut");
    expect(step(s, toyMatchers, run, Object.create({ code: "knock" })).outcome.show).toBe("door-shut");
  });

  it("only looks at the first MAX_INPUT_LENGTH characters", () => {
    const s = toy();
    const run = startRun();
    const long = "x".repeat(MAX_INPUT_LENGTH) + "knock";
    expect(play(s, run, long).outcome.to).toBe("start");
    expect(play(s, run, "knock" + "x".repeat(MAX_INPUT_LENGTH)).outcome.to).toBe("ajar");
  });

  it("a run in an unknown state does nothing", () => {
    const s = toy();
    const r = step(s, toyMatchers, { state: "gone", fixed: false, flag: null, visited: [] }, { code: "knock" });
    expect(r.outcome.show).toBeNull();
    expect(r.run.state).toBe("gone");
  });
});
