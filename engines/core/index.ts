// Engine core (T15): scenario format, matcher registry, runner and the shared lab UI.
export { createMatcherRegistry, type Matcher, type MatcherRegistry } from "./matchers";
export { validateScenario, START_STATE, type Match, type Rule, type Scenario, type State, type ValidationResult } from "./scenario";
export { MAX_INPUT_LENGTH, setFixed, startRun, step, type Inputs, type Outcome, type RunState } from "./runner";
export { default as FakeBrowser } from "./FakeBrowser";
export { default as FakeTerminal, type TerminalLine } from "./FakeTerminal";
export { FixedModeToggle, FlagReveal } from "./LabControls";
