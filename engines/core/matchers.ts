// Named matchers: the only place where a lab decides whether an input "matches".
// Scenarios name a matcher (e.g. "quote-breaks-query"); they never carry a regex or code.
import { isId } from "./ids";

/** Decides whether one learner input shows the weakness. Pure: no side effects. */
export type Matcher = (value: string) => boolean;

export interface MatcherRegistry {
  has(name: string): boolean;
  /** Runs the named matcher. An unknown name, or a matcher that throws, never matches. */
  test(name: string, value: string): boolean;
  names(): readonly string[];
}

/** Builds a frozen registry from an engine's matchers. Names must be kebab-case ids. */
export function createMatcherRegistry(entries: Record<string, Matcher>): MatcherRegistry {
  const map = new Map<string, Matcher>();
  for (const [name, fn] of Object.entries(entries)) {
    if (!isId(name)) throw new Error(`matcher name must be kebab-case: ${JSON.stringify(name)}`);
    if (typeof fn !== "function") throw new Error(`matcher ${name} must be a function`);
    map.set(name, fn);
  }
  const names = Object.freeze([...map.keys()].sort());
  return Object.freeze({
    has: (name: string) => map.has(name),
    test: (name: string, value: string) => {
      const fn = map.get(name);
      if (!fn) return false;
      try {
        return fn(value) === true;
      } catch {
        return false;
      }
    },
    names: () => names,
  });
}
