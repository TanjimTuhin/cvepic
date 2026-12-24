# core

Engine core (T15), shared by every simulation engine:

- `scenario.ts` + `scenario.schema.json`: the lab scenario format (DESIGN §8.1) and its validator.
  Scenarios only **name** matchers; no regex or code. The validator is hand-written (no Ajv: it needs `new Function`).
- `matchers.ts`: the named matcher registry each engine fills with its own matchers.
- `runner.ts`: the state machine (`startRun`, `step`, `setFixed`), flag reveal and Fixed mode.
- `FakeBrowser.tsx`, `FakeTerminal.tsx`, `LabControls.tsx`: text-only lab UI (Preact).
- `fixtures/`: a toy scenario and invalid scenarios, used by the tests only.

Lint (`engines/eslint.config.js`, run by `npm --prefix site run lint`) bans network APIs, `eval`/`Function`
and `document.cookie` here. Tests live in `site/tests/engines/`.
