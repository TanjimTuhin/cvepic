// The Path Traversal engine's default scenario (DESIGN 8.1), checked once when the module loads.
// No UI here, so the site's question code can read the flag without loading the lab.
import { validateScenario, type Scenario } from "../core/scenario";
import { traversalMatchers } from "./matchers";
import raw from "./scenario.json";

function load(): Scenario {
  const res = validateScenario(raw, traversalMatchers);
  // The scenario ships with the code and is tested; a broken one must fail loudly in tests.
  if (!res.ok) throw new Error(`traversal scenario is invalid: ${res.errors.join("; ")}`);
  return res.scenario;
}

export const traversalScenario: Scenario = load();

/** The flag the scenario reveals (one flag per lab). */
export const TRAVERSAL_FLAG: string = (() => {
  const flags = new Set(Object.values(traversalScenario.states).flatMap((s) => s.rules.flatMap((r) => (r.flag ? [r.flag] : []))));
  if (flags.size !== 1) throw new Error("traversal scenario must reveal exactly one flag");
  return [...flags][0];
})();
