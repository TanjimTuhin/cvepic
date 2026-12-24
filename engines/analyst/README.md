# analyst

Analyst Lab (T19): the hands-on lab for every room without a simulation engine (`engine: null`).
Same lint rules as the other engines (no network, no `eval`, text rendering only).

- `cvss.ts`: parses CVSS v2, v3.0, v3.1 and v4.0 vectors (base metrics + their meaning; other parts kept as text). Unknown or broken vectors are `{ ok: false }`, never an exception.
- `distractors.ts`: weakness-type choices from the MITRE CWE catalog (`cwe.json.gz`, passed in by the site): the record's CWE once, plus up to three real CWEs from the same family.
- `tasks.ts`: the four lab tasks (CVSS breakdown, official description, weakness type, exploited or not) and their questions, from reliable fields only (never versions or vendors). Answers are hashed with the T14 system.
- `AnalystLab.tsx`: the lab UI. The room (site) draws the question boxes and keeps progress.
