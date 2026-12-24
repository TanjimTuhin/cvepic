// The lab state machine. Pure functions over frozen values: the UI keeps a RunState and
// replaces it with the one step() returns.
import type { MatcherRegistry } from "./matchers";
import { START_STATE, type Rule, type Scenario } from "./scenario";

/** Inputs longer than this are cut before matching (the UI boxes use the same limit). */
export const MAX_INPUT_LENGTH = 500;

export interface RunState {
  readonly state: string;
  readonly fixed: boolean;
  /** The flag once revealed; it stays revealed for the rest of the run. */
  readonly flag: string | null;
  /** States entered so far, in order, each once. */
  readonly visited: readonly string[];
}

export interface Outcome {
  /** Id of the simulated result to draw, or null when no rule matched (nothing happens). */
  readonly show: string | null;
  /** Plain text for the learner, or null. */
  readonly explain: string | null;
  /** The flag revealed by this step, or null. */
  readonly flag: string | null;
  /** True when Fixed mode stopped a rule that names a weakness matcher. */
  readonly blocked: boolean;
  readonly from: string;
  readonly to: string;
}

export type Inputs = Readonly<Record<string, unknown>>;

const freezeRun = (run: RunState): RunState => Object.freeze({ ...run, visited: Object.freeze([...run.visited]) });

export function startRun(): RunState {
  return freezeRun({ state: START_STATE, fixed: false, flag: null, visited: [START_STATE] });
}

/** Turns Fixed mode on or off. A scenario without the toggle always runs the vulnerable app. */
export function setFixed(scenario: Scenario, run: RunState, on: boolean): RunState {
  if (!scenario.fixedMode.toggle) return run;
  return freezeRun({ ...run, fixed: on });
}

function inputValue(inputs: Inputs, field: string): string {
  const value = Object.hasOwn(inputs, field) ? inputs[field] : undefined;
  return typeof value === "string" ? value.slice(0, MAX_INPUT_LENGTH) : "";
}

function matches(rule: Rule, matchers: MatcherRegistry, inputs: Inputs): boolean {
  if ("any" in rule.match) return true;
  return matchers.test(rule.match.pattern, inputValue(inputs, rule.match.field));
}

/**
 * Applies the first rule of the current state that matches the inputs.
 * Fixed mode: a rule that names a weakness matcher is blocked (the fixed app's answer is shown
 * instead); an `any` rule still shows its result. No state change and no flag in Fixed mode.
 */
export function step(
  scenario: Scenario,
  matchers: MatcherRegistry,
  run: RunState,
  inputs: Inputs,
): { run: RunState; outcome: Outcome } {
  const from = run.state;
  const nothing = { show: null, explain: null, flag: null, blocked: false, from, to: from };
  const state = Object.hasOwn(scenario.states, from) ? scenario.states[from] : undefined;
  const rule = state?.rules.find((r) => matches(r, matchers, inputs));
  if (!rule) return { run, outcome: Object.freeze(nothing) };

  if (run.fixed) {
    const blocked = !("any" in rule.match);
    const outcome = blocked
      ? { ...nothing, show: scenario.fixedMode.show, explain: scenario.fixedMode.explain, blocked: true }
      : { ...nothing, show: rule.show, explain: rule.explain ?? null };
    return { run, outcome: Object.freeze(outcome) };
  }

  const to = rule.goto ?? from;
  const flag = rule.flag ?? null;
  const next = freezeRun({
    ...run,
    state: to,
    flag: run.flag ?? flag,
    visited: run.visited.includes(to) ? run.visited : [...run.visited, to],
  });
  return { run: next, outcome: Object.freeze({ show: rule.show, explain: rule.explain ?? null, flag, blocked: false, from, to }) };
}
