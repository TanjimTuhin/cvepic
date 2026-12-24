// The SQL Injection engine's named matchers (scenarios name them; they hold no regex or code).
// Each reads one value with the toy query reader in analyse.ts.
import { createMatcherRegistry } from "../core/matchers";
import { analyseValue } from "./analyse";

export const sqliMatchers = createMatcherRegistry({
  /** A quote ends the app's text early and leaves a query that no longer reads correctly. */
  "quote-breaks-query": (value) => !analyseValue(value).valid,
  /** The value closes the text and ORs in a condition that is always true. */
  "always-true": (value) => {
    const a = analyseValue(value);
    return a.valid && a.alwaysTrue;
  },
  /** The value closes the text and "--" turns the rest of the query into a comment. */
  "comment-truncation": (value) => {
    const a = analyseValue(value);
    return a.valid && a.comment;
  },
});
