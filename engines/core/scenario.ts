// Lab scenario format (DESIGN §8.1) and its validator. scenario.schema.json describes the same
// format for authors and the pipeline tests; this hand-written check is what runs in the browser
// (schema libraries such as Ajv compile with `new Function`, which the CSP and CLAUDE.md forbid).
import { isId } from "./ids";
import type { MatcherRegistry } from "./matchers";

export const FLAG_PATTERN = /^FLAG\{[A-Za-z0-9_-]{1,64}\}$/;
export const MAX_NAME_LENGTH = 80;
export const MAX_TEXT_LENGTH = 500;
export const MAX_STATES = 50;
export const MAX_RULES = 50;
/** Every scenario starts in this state. */
export const START_STATE = "start";

export type Match = { readonly any: true } | { readonly field: string; readonly pattern: string };

export interface Rule {
  readonly match: Match;
  /** Id of the simulated result the engine draws (e.g. "login-failed"). Never text or HTML. */
  readonly show: string;
  /** Plain text shown to the learner. */
  readonly explain?: string;
  readonly goto?: string;
  readonly flag?: string;
}

export interface State {
  readonly rules: readonly Rule[];
}

export interface Scenario {
  readonly engine: string;
  readonly app: { readonly name: string; readonly view: string };
  readonly states: Readonly<Record<string, State>>;
  readonly fixedMode: { readonly toggle: boolean; readonly show: string; readonly explain: string };
}

export type ValidationResult = { ok: true; scenario: Scenario } | { ok: false; errors: string[] };

type Obj = Record<string, unknown>;

const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const own = (o: Obj, key: string): unknown => (Object.hasOwn(o, key) ? o[key] : undefined);
const isText = (v: unknown, max: number): v is string => typeof v === "string" && v.length >= 1 && v.length <= max;

function keysOnly(o: Obj, allowed: readonly string[], path: string, errors: string[]): void {
  for (const key of Object.keys(o)) {
    if (!allowed.includes(key)) errors.push(`${path}: unknown key ${JSON.stringify(key)}`);
  }
}

function checkMatch(m: unknown, path: string, matchers: MatcherRegistry, errors: string[]): Match | null {
  if (!isObj(m)) {
    errors.push(`${path}: must be an object`);
    return null;
  }
  if (Object.hasOwn(m, "any")) {
    const before = errors.length;
    keysOnly(m, ["any"], path, errors);
    if (m.any !== true) errors.push(`${path}.any: must be true`);
    return errors.length === before ? { any: true } : null;
  }
  keysOnly(m, ["field", "pattern"], path, errors);
  const field = own(m, "field");
  const pattern = own(m, "pattern");
  if (!isId(field)) errors.push(`${path}.field: must be a kebab-case id`);
  if (!isId(pattern)) errors.push(`${path}.pattern: must name a matcher (kebab-case id), not a regex or code`);
  else if (!matchers.has(pattern)) errors.push(`${path}.pattern: the engine has no matcher ${JSON.stringify(pattern)}`);
  return isId(field) && isId(pattern) ? { field, pattern } : null;
}

/**
 * Checks an untrusted, already JSON-parsed scenario. On success returns a deep, frozen copy
 * that holds only known keys; nothing from the input object is kept by reference.
 */
export function validateScenario(input: unknown, matchers: MatcherRegistry): ValidationResult {
  const errors: string[] = [];
  if (!isObj(input)) return { ok: false, errors: ["scenario: must be a JSON object"] };
  keysOnly(input, ["engine", "app", "states", "fixedMode"], "scenario", errors);

  const engine = own(input, "engine");
  if (!isId(engine)) errors.push("engine: must be a kebab-case id");

  const app = own(input, "app");
  let appOut: Scenario["app"] | null = null;
  if (!isObj(app)) errors.push("app: must be an object");
  else {
    keysOnly(app, ["name", "view"], "app", errors);
    const name = own(app, "name");
    const view = own(app, "view");
    if (!isText(name, MAX_NAME_LENGTH)) errors.push(`app.name: must be text of 1-${MAX_NAME_LENGTH} characters`);
    if (!isId(view)) errors.push("app.view: must be a kebab-case id");
    if (isText(name, MAX_NAME_LENGTH) && isId(view)) appOut = { name, view };
  }

  const fixed = own(input, "fixedMode");
  let fixedOut: Scenario["fixedMode"] | null = null;
  if (!isObj(fixed)) errors.push("fixedMode: must be an object");
  else {
    keysOnly(fixed, ["toggle", "show", "explain"], "fixedMode", errors);
    const toggle = own(fixed, "toggle");
    const show = own(fixed, "show");
    const explain = own(fixed, "explain");
    if (typeof toggle !== "boolean") errors.push("fixedMode.toggle: must be true or false");
    if (!isId(show)) errors.push("fixedMode.show: must be a kebab-case id");
    if (!isText(explain, MAX_TEXT_LENGTH)) errors.push(`fixedMode.explain: must be text of 1-${MAX_TEXT_LENGTH} characters`);
    if (typeof toggle === "boolean" && isId(show) && isText(explain, MAX_TEXT_LENGTH)) fixedOut = { toggle, show, explain };
  }

  const states = own(input, "states");
  const statesOut: Record<string, State> = Object.create(null);
  if (!isObj(states)) errors.push("states: must be an object");
  else {
    const names = Object.keys(states);
    if (names.length > MAX_STATES) errors.push(`states: at most ${MAX_STATES} states`);
    if (!names.includes(START_STATE)) errors.push(`states: must have a "${START_STATE}" state`);
    for (const name of names) {
      if (!isId(name)) {
        errors.push(`states: state name ${JSON.stringify(name)} must be a kebab-case id`);
        continue;
      }
      const path = `states.${name}`;
      const state = states[name];
      if (!isObj(state)) {
        errors.push(`${path}: must be an object`);
        continue;
      }
      keysOnly(state, ["rules"], path, errors);
      const rules = own(state, "rules");
      if (!Array.isArray(rules)) {
        errors.push(`${path}.rules: must be an array`);
        continue;
      }
      if (rules.length > MAX_RULES) errors.push(`${path}.rules: at most ${MAX_RULES} rules`);
      const rulesOut: Rule[] = [];
      rules.forEach((rule: unknown, i: number) => {
        const rp = `${path}.rules[${i}]`;
        if (!isObj(rule)) {
          errors.push(`${rp}: must be an object`);
          return;
        }
        keysOnly(rule, ["match", "show", "explain", "goto", "flag"], rp, errors);
        if (!Object.hasOwn(rule, "match")) errors.push(`${rp}.match: required`);
        const match = Object.hasOwn(rule, "match") ? checkMatch(rule.match, `${rp}.match`, matchers, errors) : null;
        const show = own(rule, "show");
        if (!isId(show)) errors.push(`${rp}.show: must be a kebab-case id`);
        const out: { -readonly [K in keyof Rule]: Rule[K] } = { match: match ?? { any: true }, show: String(show) };
        if (Object.hasOwn(rule, "explain")) {
          if (!isText(rule.explain, MAX_TEXT_LENGTH)) errors.push(`${rp}.explain: must be text of 1-${MAX_TEXT_LENGTH} characters`);
          else out.explain = rule.explain;
        }
        if (Object.hasOwn(rule, "goto")) {
          const target = rule.goto;
          if (!isId(target) || !Object.hasOwn(states, target)) errors.push(`${rp}.goto: must name a state of this scenario`);
          else out.goto = target;
        }
        if (Object.hasOwn(rule, "flag")) {
          if (typeof rule.flag !== "string" || !FLAG_PATTERN.test(rule.flag)) errors.push(`${rp}.flag: must look like FLAG{letters-digits_-}`);
          else out.flag = rule.flag;
        }
        rulesOut.push(Object.freeze({ ...out, match: Object.freeze(out.match) }));
      });
      statesOut[name] = Object.freeze({ rules: Object.freeze(rulesOut) });
    }
  }

  if (errors.length || !appOut || !fixedOut || !isId(engine)) return { ok: false, errors };
  return {
    ok: true,
    scenario: Object.freeze({
      engine,
      app: Object.freeze(appOut),
      states: Object.freeze(statesOut),
      fixedMode: Object.freeze(fixedOut),
    }),
  };
}
