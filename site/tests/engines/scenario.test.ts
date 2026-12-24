// T15: the scenario validator (DESIGN §8.1). Hand-written: no Ajv, which needs `new Function`.
// The same fixtures are checked against scenario.schema.json by pytest.
import { describe, expect, it } from "vitest";
import { validateScenario } from "../../../engines/core/scenario";
import { invalidFixtures, toyJson, toyMatchers } from "./toy";

const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x));
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

describe("validateScenario", () => {
  it("accepts the toy scenario and returns a frozen copy", () => {
    const raw = toyJson();
    const res = validateScenario(raw, toyMatchers);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.scenario.app.name).toBe("Pebble Door Panel");
    expect(Object.keys(res.scenario.states)).toEqual(["start", "ajar", "done"]);
    expect(Object.isFrozen(res.scenario)).toBe(true);
    expect(Object.isFrozen(res.scenario.states.start.rules[0])).toBe(true);
    (raw as Any).app.name = "changed";
    expect(res.scenario.app.name).toBe("Pebble Door Panel");
  });

  it.each(invalidFixtures())("rejects the shared invalid fixture %s", (_name, doc) => {
    const res = validateScenario(doc, toyMatchers);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.errors.length).toBeGreaterThan(0);
  });

  const bad: [string, (s: Any) => void][] = [
    ["a goto to a missing state", (s) => (s.states.start.rules[0].goto = "nowhere")],
    ["a matcher name the engine does not have", (s) => (s.states.start.rules[0].match.pattern = "always-true")],
    ["a match with both any and a pattern", (s) => (s.states.start.rules[1].match = { any: true, field: "code", pattern: "says-knock" })],
    ["a match with a field but no pattern", (s) => (s.states.start.rules[0].match = { field: "code" })],
    ["a rule with no match", (s) => delete s.states.start.rules[0].match],
    ["a rule with no show", (s) => delete s.states.start.rules[0].show],
    ["an empty explain", (s) => (s.states.start.rules[0].explain = "")],
    ["an over-long explain", (s) => (s.states.start.rules[0].explain = "x".repeat(501))],
    ["a non-string explain", (s) => (s.states.start.rules[0].explain = { html: "<b>" })],
    ["an empty app name", (s) => (s.app.name = "")],
    ["a non-boolean toggle", (s) => (s.fixedMode.toggle = "yes")],
    ["unknown fixedMode keys", (s) => (s.fixedMode.code = "x")],
    ["rules that are not an array", (s) => (s.states.start.rules = {})],
    ["a state with extra keys", (s) => (s.states.done.onEnter = "x")],
    ["a regex-looking matcher name", (s) => (s.states.start.rules[0].match.pattern = "a|b")],
    ["an upper-case state name", (s) => (s.states.Start = { rules: [] })],
    ["too many states", (s) => {
      for (let i = 0; i < 50; i++) s.states[`s${i}`] = { rules: [] };
    }],
    ["too many rules", (s) => (s.states.done.rules = Array.from({ length: 51 }, () => ({ match: { any: true }, show: "x" })))],
    ["a flag with spaces", (s) => (s.states.ajar.rules[0].flag = "FLAG{a b}")],
    ["an engine id with a slash", (s) => (s.engine = "../sqli")],
  ];

  it.each(bad)("rejects %s", (_name, mutate) => {
    const s = clone(toyJson());
    mutate(s);
    expect(validateScenario(s, toyMatchers).ok).toBe(false);
  });

  it("names the problem in the error text", () => {
    const s = clone(toyJson()) as Any;
    s.states.start.rules[0].goto = "nowhere";
    const res = validateScenario(s, toyMatchers);
    expect(res.ok ? [] : res.errors.join("\n")).toMatch(/states\.start\.rules\[0\]\.goto/);
  });

  it("does not take inherited properties as fields", () => {
    const proto = clone(toyJson()) as Any;
    const s = Object.create(proto);
    expect(validateScenario(s, toyMatchers).ok).toBe(false);
  });
});
