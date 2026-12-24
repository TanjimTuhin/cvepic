# sqli

SQL Injection simulation engine (T16) for the made-up "Quillmoor Library" app (shelf search + staff sign-in).

- `analyse.ts`: a toy, one-pass reader of a value as the app pastes it between quotes (`''` escape,
  `--` comment, OR/AND, TRUE/FALSE, `=`; anything else is a syntax error). No regex, nothing executes.
- `matchers.ts`: the named matchers `quote-breaks-query`, `always-true`, `comment-truncation`.
- `scenario.json`: the default scenario (states `start` → `quote-found` → `rows-found` → `done`).
- `lab-data.ts`: the validated scenario and its flag. `SqliLab.tsx`: the lab UI (simulated query as
  text with the learner's part marked; Fixed mode shows a parameterised query and its values apart).

Tests: `site/tests/engines/sqli-*.test.ts(x)`.
