# Autopilot report

## Status when the autopilot stopped (2026-12-24)

- **Done (DONE in PLAN, CI green):** T09, T10, T11, T12, T13, T14, T15, T16, T17, T18, T19, T20, T23, T24.
- **Waiting for you (WAITING FOR HUMAN):**
  - **T21** Fundamentals rooms + Beginner path: check the facts, open every source, and judge the language (checklist under T21 in `docs/PLAN.md`).
  - **T22** Three Featured Rooms: check facts and dates, open the sources, and go through the §9.6 checklist (under T22 in `docs/PLAN.md`).
  - **T25** Deploy: the workflow is built and tested, and it is **not live**. Go-live steps are below.
- **Blocked:** none.

### How to go live (T25), exactly
1. GitHub → *Settings → Pages → Build and deployment → Source*: **GitHub Actions**.
2. `gh variable set CVEPIC_DEPLOY --body true` (or *Settings → Secrets and variables → Actions → Variables*). Until this is set, the `deploy` job is skipped on every run.
3. *Settings → Code security*: enable **Private vulnerability reporting** (the security contact links point there).
4. *Actions → Deploy → Run workflow* (or push, or wait for Daily data at 03:17 UTC), then `gh run watch`. Both jobs must be green.
5. Open https://tanjimtuhin.github.io/cvepic/ and check: the footer date, a KEV room (`/cvepic/room/CVE-2021-44228/`), a non-KEV room opened from Explore, and `/cvepic/.well-known/security.txt`. Then go through the DESIGN §12 list under T25 in `docs/PLAN.md`, plus the beginner test.

### How to view the site locally
```
npm --prefix site ci
# Git Bash (PowerShell: $env:CVEPIC_DATA_DIR="../pipeline/tests/golden/data"; npm --prefix site run build)
CVEPIC_DATA_DIR=../pipeline/tests/golden/data npm --prefix site run build
npm --prefix site run serve      # http://127.0.0.1:4321/  (sample data: 15 CVEs)
```
For live editing: `npm --prefix site run dev` (http://localhost:4321/, add `/dev/components/` for the component gallery).
For real data: `python -m pipeline.run fetch` and `python -m pipeline.run build` (about 15 min), then build with `CVEPIC_DATA_DIR=../build/data`.

## Start check

- Daily data run 51561992590: **success** (2026-12-24). T07 was already DONE; started at T09.

## Decisions for the owner

- T09: own small JSON-Schema→TS type generator (`npm --prefix site run gen:types`) instead of a new dependency.
- T09: the site checks only the outer shape of data files, not the full JSON Schema (Ajv uses `new Function`, banned by CLAUDE.md/CSP); the pipeline validate step checks every file fully.
- T09: data base URL from `PUBLIC_DATA_BASE_URL` at build time, default `<base>/data/`; 10 MB cap on decompressed files; 404 = not-found, other HTTP errors = network.

- T10: CveCard takes its link from the caller (room URL scheme is T13's choice); FactsPanel shows 10 products/references then "Show all (N)"; KEV badge is neutral with a red outline so it differs from Critical.
- T10: `/dev/components` is only added under `astro dev` (never in the production build) and is `noindex`.

- T11: Home links to `/explore/?q=` and `/explore/?kev=1` (T12 must accept both) and `/paths/beginner/` (T21). "Today's count" from DESIGN §7.1 left out: `meta.json` has no such total. Home also shows the "For learning only…" line under the search box.

- **T12 changed the data format:** search index rows gained a 6th column `engine` (needed for the weakness-type and "has simulation" filters). Kept inside `schemaVersion` 1 because nothing has shipped yet (same precedent as DESIGN §16.8); DESIGN.md §6 index line updated. Any data format change after T25 ships must bump `schemaVersion`. Please confirm.
- T12: no CWE-ID filter (index carries engine only); vendor filter is "name contains"; `?kev=1` shows exploited CVEs from loaded years (newest 2 first, more on request); "has simulation" = an engine is mapped.

- **T13: non-pre-rendered rooms are served by `404.html`** (GitHub Pages serves it for any missing path), so every room keeps its `/room/<id>/` URL. Those pages return HTTP 404 and are `noindex`; only KEV and Featured rooms are static HTML for search engines (DESIGN §7.4 trade-off).
- T13: the build reads data from `CVEPIC_DATA_DIR`; unset = no static rooms; set but broken = build fails. CI builds with the committed golden sample. T25 must set it to the day's `build/data` (~1,500 KEV pages, not yet tried at full size).

- T14: "answers never in plain text in built JS" is met by hashing record-derived answers in the browser with a per-load random salt; the answers are still visible on the page (the room teaches reading the record), so hashing is not a security boundary. Please confirm this reading of the criterion.
- T14: every Auto Room is "easy" (10 points/question); a hint costs half; question-less tasks count as done when opened; Import merges (best points kept) instead of replacing; navbar gained a "My progress" link. No "delete all progress" button yet. Hand-written rooms need an answer-hash tool (T20 `content:hash`).

- T15: in Fixed mode every matcher rule is blocked and the scenario's fixed-mode text is shown; inputs cut to 500 chars; scenarios start in state `start`; flags match `FLAG{[A-Za-z0-9_-]{1,64}}`. The engines lint ban also covers `EventSource`, `sendBeacon`, dynamic `import()`, aliases of `window`/`globalThis` and `Reflect.get`. Page navigation (`location.href`, `window.open`) is not banned (outside the ticket list).
- T15: `site` lint/tsconfig/vite now also cover `../engines`; engine tests live in `site/tests/engines/`.

- **Engine flags are shown, not asked.** Scenario flags are plain text in the scenario JSON (DESIGN §8.1), so a flag QuestionBox would break T14's "no plain answers in built JS" rule. Labs show the flag with FlagReveal; the lab task earns no points.
- T16: DESIGN §8.1's "insert the CVE's product name into the default scenario" was left out so labs stay fully fictional (ethics rule). Toy app: "Quillmoor Library" on `quillmoor.example`. Two known toy simplifications in sign-in logic (see T16 review note); no security impact.

- T17: the toy tag reader deliberately ignores HTML comments, entities and `javascript:` URLs, to stay on the concept and away from bypass tricks. Toy app: "Fernhollow Recipe Board" on `fernhollow.example`.

- T18: on purpose only `/` is a separator and nothing is decoded (no encoding/OS tricks); the fixed app compares exact names against an allow-list. Toy app: "Thistledown Print Shop" on `thistledown.example`.

- **T19 added a data file:** the pipeline now writes `cwe.json.gz` (MITRE CWE names, kind, status, view-1000 parents; ~28 KB gzipped) with its own schema, validated and counted in the deploy size. Added inside `schemaVersion` 1 (nothing shipped yet). Needed for weakness-type questions and same-family distractors.
- T19: rooms whose engine has no lab yet (cmdi, auth-idor, ssrf…, ~18% of rooms) show the "simulation coming" placeholder, not the Analyst Lab, as the criterion says ("rooms with an engine do not"). You may prefer the Analyst Lab as a fallback for those.
- T19: Task 2 asks "who writes the official description" (CNA) plus the attack vector checked against the CVSS AV part. CVSS questions are easy (value labels). axe runs in jsdom without the contrast rule; Lighthouse covers contrast but the golden data has no static Analyst Lab room.

- T20: added `yaml` 2.9.1 (pinned, dev-only; already installed via Astro/Vite) for frontmatter. Scripts run with Node's built-in TypeScript stripping (Node ≥ 22.18). Every room type (not only Featured) must cite a source. Content rooms live at `/<fundamentals|concepts|featured>/<id>/`. No online link check — you open sources during review.

- T21: new path file format `content/paths/<id>.yaml`; the 3 Featured CVEs on the Beginner path link to their Auto Rooms until T22 ships; no `/paths/` index page yet (the navbar "Paths" link still 404s). Fundamentals pages carry answer hashes in their HTML (by design, writing guide §3).
- T21 review changed facts from the draft: CISA revoked BOD 22-01 on 2026-06-10 and replaced it with **BOD 26-04** (found on cisa.gov); `first.org/epss/model` is a 404, so it now cites the EPSS FAQ. cve.org pages could not be fetched (JavaScript app), so please open each one yourself.

- T22: Featured labs reuse each engine's fictional app (Quillmoor / Fernhollow / Thistledown); tailoring is in the flag path and explanations, not a new UI. Room URLs are `/featured/cve-2024-6670/` etc. Three "Good practice" detection bullets are labelled advice without a source — please judge. Left out on purpose: the bulletin's PoC mention, the internal component name, any endpoints/parameters/encodings/payloads.

- **T23, action for you:** GitHub private vulnerability reporting is **off** on the repo, so the "Report a vulnerability" link (About, `SECURITY.md`, `security.txt`) 404s for others until you enable it (Settings → Code security). No settings were changed. `security.txt` is served at `/cvepic/.well-known/` (Pages project sites cannot serve the domain root); its `Expires` (2027-12-01) must be renewed yearly.
- T23: licences stated as already in README/DESIGN (MIT code, CC BY 4.0 `content/`); About is linked from the footer only.

- T24: Playwright Chromium would not download on this PC, so local e2e runs use installed Chrome via `PW_CHANNEL=chrome`; CI uses Playwright's Chromium (green). Fonts are now preloaded at the top of `<body>` (fixed layout shift that put performance at 0.82–0.88). Home and `/me` still shift ~0.13 when data loads (scores ≥ 0.95).

- **T25:** the deploy job is gated by the repository variable `CVEPIC_DEPLOY == 'true'` (not set). It is the only job in any workflow with `pages: write`/`id-token: write`. Pages is also disabled. The base path comes from `CVEPIC_BASE` (default `/<repo>/`). The footer "last updated" is read from `meta.json.gz` at build time.
- T25: Deploy reuses the Daily data artifact only if `pipeline/` and `pyproject.toml` are unchanged since the commit that built it; otherwise it runs the pipeline (about 20 min). A full-size local build gave 453,546 records, 1,880 pages (1,867 static rooms) and 156 MB in total, 16% of the Pages limit.

## Ticket summaries

### T09 — Data client library · DONE
- `site/src/lib/data.ts`: typed getters returning `{ok,value}|{ok,error}`, gzip or plain JSON, cache, path checks; 161 site tests green.
- Review found one bug (non-array `cves` in vendor files) and fixed it with a test.
- Commits 5efa7c2, af90e9c.

### T10 — Core components · DONE
- 10 components in `site/src/components/` with tests (text label beside every colour, keyboard tests); dev-only `/dev/components` page.
- Review fixed GlossaryTerm Escape/hover dismissal (WCAG 1.4.13) with 3 tests; 219 site tests green.
- Commits a4c7459, faec3c2.

### T11 — Home page · DONE
- Home: no-JS search form to Explore, `HomeData` island (stats, Featured row, recently exploited) with per-section friendly empty/error messages.
- Review fixed the JS budget check (missed backtick imports and inline scripts); Home ≈ 42 KB JS, 239 site tests green.
- Commits e194e82, f71c6db.

### T12 — Explore page: search and filters · DONE
- `/explore/` island: CVE ID jump, MiniSearch 7.3.0 (pinned) over year indexes (newest first, more on demand), 6 filters, URL state + Back/Forward, paging; Explore ≈ 65 KB JS.
- Review found no code bugs; corrected the schemaVersion reasoning in docs. 329 site tests, 1216 pipeline tests green.
- Commits 2858c16, 84bc4b5.

### T13 — Room page (Auto Room) · DONE
- `/room/<id>/`: header badges, six Auto Room tasks, Facts, ethics notice; static rooms for KEV/Featured, client rooms via `404.html`; not-found and rejected states.
- Review fixed a lab placeholder string that promised a version question (forbidden by T19). 422 site tests green.
- Commits d0824c5, ae45466.

### T14 — Questions, answers and progress · DONE
- QuestionBox (text / multiple choice / flag), salted SHA-256 answers, hints and points, progress in IndexedDB (`idb-keyval`), `/me` with Export/Import.
- Review fixed an import merge that could exceed limits and wipe saved progress (test first). 528 site tests green.
- Commits 8d9aeb0, f86f6da. CI went red once from a flaky test (random hex salt contained "89"); fixed on attempt 1 in "T14: fix flaky hash test in CI".

### T15 — Engine core · DONE
- `engines/core/`: scenario schema + hand-written validator (no Ajv), named matcher registry, state-machine runner with flag + Fixed mode, text-only FakeBrowser/FakeTerminal/LabControls.
- Review closed two lint-ban bypasses (global aliases, `Reflect.get`). 631 site tests, 1230 pipeline tests green.
- Commits ce9e745, 7ea55dc.

### T16 — SQL Injection engine · DONE
- `engines/sqli/`: fictional library app, regex-free toy query reader, 3 named matchers, 4-state scenario, simulated query view; Fixed mode shows a parameterised query. CWE-89 rooms show the lab.
- Review: no code problems; added the SQLi room to Lighthouse CI (accessibility 1.0) and ran a one-off axe check on the lab (0 violations). 675 site tests green.
- Commits 4484634, 4bcd68f.

### T17 — XSS engine · DONE
- `engines/xss/`: fictional recipe board with reflected (search) and stored (comments) cases, regex-free tag reader, drawn fake pop-up, Fixed mode shows encoded output; a DOM test proves no input becomes HTML. CWE-79 rooms show the lab.
- Review fixed pop-up focus return / Escape (accessibility). 720 site tests green; Lighthouse 1.0 on the XSS room.
- Commits 7f3f740, ed2f2b4.

### T18 — Path Traversal engine · DONE
- `engines/traversal/`: fictional print-shop download page, in-memory disk of 5 invented files, regex-free resolver, FakeTerminal server log; Fixed mode shows normalisation + base-dir + allow-list checks. CWE-22 rooms show the lab.
- Review: no problems found, no changes. 765 site tests, 1234 pipeline tests green.
- Commit b83dd9c.

### T19 — Analyst Lab · DONE
- `engines/analyst/`: CVSS v2/v3.0/v3.1/v4.0 parser with plain meanings, 4 tasks from reliable fields only, same-family CWE distractors, degradation and REJECTED handling; T14 hashing/hints/points; axe-core tests.
- Review fixed a wrong CVSS v4.0 AC meaning. 916 site tests, 1239 pipeline tests green.
- Commits 25d5254, 6bef2d4.

### T20 — Content system · DONE
- Markdown room format with YAML frontmatter, `content:check` (frontmatter, links, answers, sources, no raw HTML, exploit-host list), `content:hash`, Featured/Concept templates, `docs/writing-guide.md`; check runs in CI.
- Review fixed two checker false negatives (wrapped links, missing `--content` folder). 948 site tests green.
- Commits cd97df4, 3cddebe. CI went red from a flaky jsdom teardown error (Preact effect cleanup after globals removed); attempt 1 failed, attempt 2 fixed it with a Vitest end-of-file wait (`site/tests/setup-flush-effects.ts`).

### T21 — Fundamentals rooms and Beginner path · WAITING FOR HUMAN
- 4 rooms in `content/fundamentals/` rendered at `/fundamentals/<id>/` with a safe Markdown renderer (no raw HTML), questions via QuestionBox/progress; `/paths/beginner/` lists 4 rooms + 3 Featured CVEs.
- Review checked sources online and fixed 4 content problems (dead EPSS link, BOD 22-01 → 26-04, two CVSS wordings). Owner checklist is under T21 in `docs/PLAN.md`.
- Commits aed556a, e186e66.

### T22 — Three Featured Rooms · WAITING FOR HUMAN
- `content/featured/` rooms for CVE-2024-6670, CVE-2020-11023, CVE-2021-41773 (8 tasks, ASCII diagram, fictional vulnerable/fixed pseudocode, tailored scenario, timeline, quiz) at `/featured/<id>/`; Home, Beginner path and Auto Rooms link to them.
- Review: ethics pass; dates/versions verified against CVE API, CISA KEV feed, Apache/Progress/jQuery advisories; one wording fix. Owner checklist under T22 in `docs/PLAN.md`.
- Commits 4b2a606, 7dcdef1.

### T23 — About, legal and security pages · DONE
- `/about/` (how it works, four sources with terms links, verbatim CWE notice, ethics notice, trademark line, licences), shared source list in footer, `SECURITY.md`, RFC 9116 `security.txt`.
- Review fixed an inaccurate "word for word" claim about descriptions. 1109 site tests green.
- Commits e26a41e, 858c037.

### T24 — End-to-end, accessibility and performance checks · DONE
- Playwright (25 tests: main learner flow, theme, mobile, axe on 5 pages × 2 themes + 4 labs, external requests blocked), local static server, Lighthouse on 14 pages (perf ≥ 0.90, a11y ≥ 0.95, script ≤ 200 KB); new `browser` CI job.
- Review: no problems; added more server traversal tests. CI run 51623541441 green on the first try.
- Commits 7b3cc25, d4f4b08.

### T25 — Deploy to GitHub Pages · WAITING FOR HUMAN
- `deploy.yml` (push, after Daily data, manual) builds site + real data under `/cvepic/`, validates data and size, and uploads the Pages artifact; the `deploy` job stays gated and was skipped on every run.
- Review: gate verified; fixed the T08 build test so it builds in production mode. The first Deploy build was red (the artifact predated T12's index format); fixed on attempt 1. Deploy run 51630095133 is green with the deploy job skipped.
- Commits 2066627, b6c4425, plus "T25: rebuild data when the artifact predates the pipeline code".
