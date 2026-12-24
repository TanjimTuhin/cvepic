# xss

Cross-site scripting simulation engine (T17) for the made-up "Fernhollow Recipe Board" app
(recipe search = reflected, comment box = stored).

- `analyse.ts`: a toy, one-pass reader of how a browser would split a value into text and tags
  (tag name, attribute names). No regex, nothing is parsed into the DOM, nothing executes.
- `encode.ts`: HTML output encoding (`&`, `<`, `>`, `"`, `'`), the fix Fixed mode shows.
- `matchers.ts`: the named matchers `html-tag`, `script-tag`, `event-handler`.
- `scenario.json`: the default scenario (states `start` → `markup-found` → `reflected-found` → `done`;
  the flag comes only from a stored script).
- `lab-data.ts`: the validated scenario and its flag. `XssLab.tsx`: the lab UI. The learner's input
  is only ever rendered as text: tags become labelled text badges, a "script" shows a pop-up the lab
  draws itself, and the simulated page source is shown as text with the learner's part marked.

Tests: `site/tests/engines/xss-*.test.ts(x)`.
