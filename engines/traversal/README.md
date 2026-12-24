# traversal

Path Traversal simulation engine (T18) for the made-up "Thistledown Print Shop" download page
(`thistledown.example/download?file=…`).

- `fs.ts`: the fake disk, held in memory. Only invented files under `/thistledown/` (a downloads
  folder, a private folder, a vault); file texts live in `content/i18n/en.json`
  (`engine.traversal.files`). Also the fixed app's allow-list of offered downloads.
- `resolve.ts`: a toy, regex-free path resolver: the vulnerable app joins the value onto its
  downloads folder and works out `.`/`..` steps (`/` is the only separator, nothing is decoded);
  the fixed app normalises, checks the result is inside the downloads folder, and checks the
  exact name against the allow-list.
- `matchers.ts`: the named matchers `dot-dot-segment`, `outside-base`, `secret-file`.
- `scenario.json`: the default scenario (states `start` → `dots-found` → `escaped` → `done`;
  the flag comes only from the vault's secret file). Fixed mode refuses every such path.
- `lab-data.ts`: the validated scenario and its flag. `TraversalLab.tsx`: the lab UI (FakeBrowser
  page, the path the app builds with the learner's part marked, a FakeTerminal server log with
  the joined, resolved or normalised path, and the fixed app's checks and allow-list).

Tests: `site/tests/engines/traversal-*.test.ts(x)`.
