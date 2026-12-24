# PLAN.md — CVEpiC build tickets

How to use this file:

- Claude Code does **one ticket per session**, in order, unless a ticket says it can run in parallel.
- Each ticket has: Goal, Depends on, Build, Do not, Acceptance criteria, and sometimes Human check.
- Status values: `TODO`, `IN PROGRESS`, `DONE`, `BLOCKED`, `WAITING FOR HUMAN`.
- `GATE` tickets stop the project until the owner approves.
- Phases 2 to 5 are listed at the end in outline. They get detailed tickets after the MVP ships.

---

## Phase 0 — Setup and Data Spike

### T00 — Repository bootstrap
Status: DONE · Depends on: nothing

**Goal:** an empty but well-shaped repository that CI can run on.

**Build**
- Folder layout from `CLAUDE.md` with placeholder `README.md` in each folder.
- Root `README.md`: one-paragraph description, how to run, data attribution.
- `LICENSE` (MIT, for code) and `content/LICENSE` (CC BY 4.0, for content).
- `.gitignore` (Python, Node, `/data`, `/site/dist`, `.env`).
- `.github/workflows/ci.yml`: runs on pull requests and pushes to `main`; jobs for
  `pytest` and `npm test` that pass on an empty project. Actions pinned to SHAs, `permissions: contents: read`.
- `.editorconfig`, Python `pyproject.toml` (ruff + pytest config).

**Do not:** create the Astro app yet (T08), or any pipeline code (T02).

**Acceptance criteria**
- [x] Layout matches `CLAUDE.md`
- [x] CI workflow runs green on a pushed branch
- [x] No action is referenced by tag only

---

### T01 — Data Spike (throwaway) · HUMAN REVIEW · GATE
Status: DONE · Depends on: T00

**Goal:** measure the real data so later decisions rest on numbers, not guesses.

**Build** a throwaway script in `spike/` (it will be deleted later) that downloads the latest
CVE List V5 baseline, CISA KEV JSON, EPSS CSV and the MITRE CWE list, and writes
`docs/spike-report.md` with tables for:

1. Total CVE records; count by year; count by state (PUBLISHED / REJECTED).
2. Raw size, and estimated size of a trimmed record (fields from DESIGN §6), before and after gzip,
   for all CVEs. Compare to a 1 GB static-site limit.
3. Share of CVEs with at least one CWE; share with "noinfo/Other" style CWE; top 25 CWEs with counts.
4. Coverage if we build engines for: (a) CWE-89, 79, 22; (b) plus 78/77, 287/639/862;
   (c) plus 918, 502/917, 787/120/125, 416. Use direct CWE matches only, then also via CWE parents.
5. Share of CVEs with a CVSS score, split by source (CNA vs other).
6. Vendor names: number of distinct raw vendor strings; top 100 vendors; examples of the same
   vendor written several ways.
7. KEV count, KEV CVEs per CWE, EPSS coverage.
8. Average number of new or changed records per day over the last 30 days (from release deltas or `dateUpdated`).
9. A recommended engine order and a hosting verdict (GitHub Pages enough or not), with reasons.
10. A shortlist: 2 well-documented KEV CVEs each for SQL Injection, XSS and Path Traversal
    (candidates for Featured Rooms), with links to the official advisories.

**Do not:** write production code, add tests, or commit downloaded data.

**Acceptance criteria**
- [x] `docs/spike-report.md` contains all 10 sections with numbers and the date of the data
- [x] The script is under `spike/` and documented in two lines at the top

**Human check (owner)**
- [x] Read the report. Approve or change: engine order, hosting, Featured Room CVEs.
- [x] Update `docs/DESIGN.md` where the numbers change a decision, then set T01 to DONE.
  (Owner decisions recorded in DESIGN §16.)

---

## Phase 1 — MVP

### Data pipeline

### T02 — Pipeline skeleton and record schema
Status: DONE · Depends on: T01

**Goal:** the data contract everything else builds on.

**Build**
- `pipeline/schema/cve.schema.json` (JSON Schema) for the record in DESIGN §6, with `schemaVersion: 1`.
- `pipeline/models.py` (dataclasses or TypedDict) matching the schema.
- `pipeline/run.py` with subcommands `fetch`, `build`, `all`, and a `--sample` flag that uses
  `pipeline/tests/fixtures/` instead of the network.
- 10–15 real CVE JSON 5 records copied into fixtures, chosen to include: no CWE, several CWEs,
  no CVSS, CVSS from CNA, HTML in description, REJECTED record, very long description, KEV entry.

**Acceptance criteria**
- [x] A schema test validates a hand-written valid record and rejects 5 invalid ones
- [x] `python -m pipeline.run --sample all` runs end to end (steps may be stubs)

---

### T03 — Fetch CVE List V5 with incremental updates
Status: DONE · Depends on: T02

**Build**
- Download the daily baseline zip on first run; afterwards apply hourly/daily delta zips.
- Keep a small state file (last processed release) that CI will store in Actions cache.
- Retry with backoff; fail loudly on a corrupt zip.

**Acceptance criteria**
- [x] Unit tests with recorded small zip fixtures (no network in tests)
- [x] Running twice with no new release downloads nothing the second time

---

### T04 — Fetch KEV, EPSS and CWE
Status: DONE · Depends on: T02 · Can run in parallel with T03

**Build** fetchers for CISA KEV (JSON), FIRST EPSS (daily CSV, gzip), MITRE CWE list (with
parent relations). Each returns a dict keyed by CVE ID or CWE ID.

**Acceptance criteria**
- [x] Parsers tested against fixture files
- [x] Missing or failed source = clear error, not silent empty data

---

### T05 — Normalize and clean
Status: DONE · Depends on: T03, T04

**Build**
- Merge sources into one record per CVE (DESIGN §6). Skip REJECTED records from rooms but keep
  them in the index with state shown.
- CVSS selection (DESIGN §16.5): CNA score, else ADP score, else `cvss: null` (the site shows
  "Not scored"); record `source` = `"cna"` | `"adp"`. No NVD.
- **CWE sources (DESIGN §16.8):** take the CNA's CWE IDs; if the CNA gives none, take the ADP (CISA)
  CWE IDs. Set `cweSource` = `"cna"` | `"adp"`, or null when no CWE is found.
- Strip all HTML/markup from text fields; collapse whitespace; cap description length for the index only.
- **Exploit references (DESIGN §16.4):** drop every reference tagged `exploit`, and every link whose
  host is on a small denylist of known exploit/PoC hosting sites (e.g. exploit-db.com,
  packetstormsecurity.com). The denylist is a data file in `pipeline/` with its own tests.
  Store `https://` only: rewrite `http://` to `https://`, then de-duplicate (owner decision after T05).
- Vendor names (owner decision after T05, replaces "no suffix stripping"): rule = lowercase; remove
  ™ ® and punctuation (`,` `.`); remove trailing legal suffixes (inc, llc, ltd, limited, pvt,
  corporation, corp, co, gmbh, ag, se, ab, plc, sa, bv); collapse spaces. Group by a match key that
  also removes spaces, hyphens, dots and a leading `@`. Display name = the most common original
  spelling in the group over the whole data set. `pipeline/vendor_aliases.yaml` only for what the
  rule cannot catch (renames). A must-not-merge test list (e.g. intel/intelbras, hp/hpe,
  apple/applet) must never merge. Products: same display rule, grouped per vendor. Each affected
  entry carries `vendorSlug` / `productSlug` = the group match key made URL-safe (a-z, 0-9, hyphens);
  vendor pages and URLs (`/vendor/{vendorSlug}`) use the slug, never the display name.
- Title: use the CNA title if present, else the first sentence of the description (max 120 chars).

**Acceptance criteria**
- [x] Every fixture produces a record that passes the schema
- [x] Test: HTML/script in a description comes out as plain text
- [x] Test: two vendor spellings in fixtures map to one vendor
- [x] Test: a reference tagged `exploit` and a link to a denylisted host are both dropped;
      an official advisory link on a similar-looking host is kept (no false positive)
- [x] Test: a record with no CNA or ADP score gets `cvss: null`; ADP-only gets `source: "adp"`
- [x] Test: CNA CWEs win over ADP CWEs (`cweSource: "cna"`); CVE-2023-34362 (no CNA CWE, CISA
      gives CWE-89) gets `cwe: ["CWE-89"]`, `cweSource: "adp"`; a record with neither gets
      `cwe: []`, `cweSource: null`

---

### T05b — Filter exploit-detail references
Status: DONE · Depends on: T05 · Owner decision after T05 (2026-12-24)

**Goal:** drop links that give step-by-step exploit detail on hosts T05 had to keep, because the
same hosts also carry official notices (CLAUDE.md: never link exploit or PoC code).

**Build** (rules by host **and path**, in a tested data file next to `exploit_hosts.txt`):
- `huntr.com`: drop bounty/report pages (they contain reproduction steps).
- `hackerone.com`: drop report pages (`/reports/…`).
- `seclists.org`: drop Full Disclosure (`/fulldisclosure/…`); keep oss-security (`/oss-sec/…`)
  and other lists.
- `github.com` (**decided by URL path only**, owner decision 2026-12-24):
  - keep `github.com/advisories/…`;
  - keep `github.com/<owner>/<repo>/…` only when the path after the repo is `commit/…`, `pull/…`,
    `issues/…`, `releases/…` or `security/advisories/…`;
  - drop every other `github.com` repo link (repo root, `blob/…`, `tree/…`, anything else);
  - drop a repository whose **name** (in the path) says poc/exploit (e.g. `CVE-2021-41773-PoC`),
    whatever the path type.
- `gist.github.com`: all links dropped (already on the T05 host denylist; keep it there).
- Same rules apply after the http → https rewrite; the result is still de-duplicated.

**Owner decisions (2026-12-24), replacing the open questions:**
- **No GitHub API calls**, and no other network calls: the rules use only the URL. So there is no
  repository description check and no matching of a repository to the "affected project": a kept
  path type is kept for any repository whose name does not say poc/exploit.

**Owner decisions at the start of T05b (2026-12-24):** (A) `huntr.dev`, huntr's old domain, gets the
same rule; (B) `raw.githubusercontent.com` and `gist.githubusercontent.com` are dropped (like `blob/`
and gists), `www.github.com` follows the `github.com` rules, other `*.github.com` hosts are untouched;
(C) `compare/` is also kept; (D) name words `poc`, `pocs`, `exploit`, `exploits`, `exp` (whole words,
split on `-_.` and camelCase); (E) named-repo drop list starting with `rapid7/metasploit-framework`;
(F) Full Disclosure also under `/lists/fulldisclosure/`; (G) HackerOne `/bugs` report viewer too;
(H) huntr/HackerOne have no official advisories in the data: a HackerOne program page (real) and a
huntr non-bounty path (synthetic) are tested as kept.

**Owner decisions after T05b (2026-12-24), on the known gaps:** (1) a repository whose name is or
contains a CVE ID (case-insensitive, e.g. `CVE-2021-24807`) is a PoC repository: all its links are
dropped, issues and commits too; (2) `gitlab.com` and `bitbucket.org` get the same path rules: keep
issues, merge/pull requests, commits, tags/releases and security advisories; drop repo root, blob,
tree, raw and snippets, and repositories whose name says poc/exploit or is a CVE ID; (3) personal
blogs: gap accepted, recorded in DESIGN §10; (4) `securitylab.github.com` advisories stay kept.

**Do not:** fetch the linked pages; call the GitHub API; change the T05 host denylist; touch the site.

**Acceptance criteria**
- [x] Tests use real reference URLs copied from real CVE records (fixture records added if needed)
      for each rule: huntr report, HackerOne report, Full Disclosure post (dropped), oss-security
      post (kept), GitHub `advisories` / `commit` / `pull` / `issues` / `releases` /
      `security/advisories` links (kept), a GitHub repo root, `blob` and `tree` link, a PoC-named
      repository (even its commit link) and a gist (dropped)
- [x] Test: no network or GitHub API call is made (URL rules only)
- [x] No false positive: an official advisory on each of these hosts is kept
- [x] Log entry reports how many references the new rules drop on the real data, per rule

---

### T06 — CWE→engine map and file generation
Status: DONE · Depends on: T05

**Build**
- `engines/cwe-map.json`: CWE ID → engine name, using CWE parents (from T04) as fallback.
  The file is hand-maintained and committed; the pipeline only reads it (DESIGN §15.6).
- Mapping order: the record's `cwe` list (CNA first, else ADP, as chosen in T05; DESIGN §16.8)
  → `engineSource: "cwe"`; else a CWE parent → `"cwe-parent"`; else keyword inference → `"inferred"`.
- **Engine inference (DESIGN §16.6):** if no CWE or CWE parent maps to an engine, infer one from
  clear keywords in the description ("SQL injection", "cross-site scripting"/"XSS",
  "path traversal"/"directory traversal"). Every record gets
  `engineSource` = `"cwe"` | `"cwe-parent"` | `"inferred"` (null when `engine` is null).
  Keep the keyword rules in a small data file, case-insensitive and on word boundaries.
  A description that names several classes infers nothing.
- Generate the static files in DESIGN §6, stored as `.json.gz`: shards
  `/data/cve/{year}/{number // 500}.json.gz`, `/data/index/{year}.json.gz`,
  `/data/vendor/{vendorSlug}.json.gz`, `/data/lists/{kev,recent,featured}.json.gz`,
  `/data/stats/trends.json.gz`, `/data/meta.json.gz`.
- A pure function `shardPath(cveId)` written in Python AND mirrored later in TypeScript (T09);
  put 20 test cases in a shared JSON file both test suites read.

**Acceptance criteria**
- [x] Sample build output under `build/data/` matches a golden snapshot
- [x] Size budgets (DESIGN §16.2), enforced by a test: each shard ≤ 2.5 MB raw and ≤ 0.8 MB gzip;
      each index file ≤ 1 MB gzip, with large years split into parts (`/data/index/{year}-{n}.json.gz`)
- [x] Inference tests, including false positives: e.g. "not vulnerable to SQL injection",
      "fixes a previous XSS issue in another component", a product name containing "xss", and a
      description naming two classes. None of these may infer an engine.
- [x] A CWE match always wins over inference; `engineSource` is correct in every fixture
- [x] Log entry reports engine coverage on the real data in three steps: **CNA CWEs only**,
      **+ ADP CWEs**, **+ inferred** (share of published CVEs with an engine, per engine and in total)

**Owner decisions at the start of T06 (2026-12-24):** (A) `engines/cwe-map.json` maps all nine
planned engines (spike names `sqli`, `xss`, `traversal`, `cmdi`, `auth-idor`, `memory-overflow`,
`uaf`, `ssrf`, `deserialization`) with the DESIGN §8.2 core CWEs; parents do the rest; (B) only the
three MVP classes are inferred, the other six are detect-only (a description naming two classes
infers nothing); (C) rejected records are in the shards only; (D) Featured IDs in
`pipeline/featured.txt`; (E) lists: all KEV newest first, 100 most recent, the 3 Featured; (F) trends
per published year; (G) the sample build output is committed as the golden snapshot (test data);
(H) `shardPath` ID rule: uppercase, year ≥ 1999, no leading zero past 4 digits, not 0000.

**Owner decisions during T06 (2026-12-24), after the first real build put `cve/2020/1.json` at
2.74 MB raw:** (1) shards hold 500 numbers (`number // 500`); (2) every data file is pre-gzipped
(`.json.gz`), the raw budgets stay, T07 measures the bytes deployed, T09 decompresses with
`DecompressionStream` or parses plain JSON when the gzip magic is missing; (3) no `xss` inference
when the description names XXE, "XML external entity" or "XML injection"; (4) vendor files have the
shard budget and are split by year when over it; (5) placeholder vendors (`n/a`, `unknown`,
`unspecified`, `none`, `-`, …) become `vendor`/`vendorSlug` null with no vendor file; the site
shows "Vendor not specified" (added to the T05 vendor rules, schema v1 updated in place).

---

### T07 — Validate step and daily data workflow
Status: DONE · Depends on: T06

**Build**
- `validate`: every output file (`.json.gz`, checked after decompression) passes its schema; total
  CVE count not lower than yesterday's minus 0.5%; `meta.json.gz` date is today. Any failure exits
  non-zero.
- Size check (DESIGN §16.2): measures the **bytes actually deployed** (the stored `.json.gz` files,
  plus anything else in the deploy), not the uncompressed JSON. **Warn** when over 800 MB (a GitHub
  Actions warning annotation, job still green); **fail** when over 900 MB.
- `.github/workflows/daily-data.yml`: scheduled daily (and manual trigger), restores cache,
  runs `pipeline.run all`, uploads `build/data` as an artifact. Deploy comes in T25.

**Acceptance criteria**
- [x] Workflow runs green from a manual trigger on the real data
- [x] A deliberately broken file makes validation fail (test)
- [x] Tests: 799 MB passes quietly, 801 MB warns, 901 MB fails

**Owner notes and defaults at T07 (2026-12-24):** schedule around 03:00 UTC → cron `17 3 * * *`
(off the busy top of the hour); a fresh start (first run, gap over 7 days, baseline over 30 days)
whose latest release has no baseline (`…_at_end_of_day`) falls back to the newest listed release
that has one and applies the deltas from there; yesterday's count is the last validated run's,
kept in `.cache/last-count.json` (no file or an unreadable one: the check is skipped with a
notice); MB = 1,000,000 bytes.

---

### Site foundation

### T08 — Astro site scaffold and design system
Status: DONE · Depends on: T00 · Can run in parallel with T02–T07

**Build**
- Astro (static output) + Preact + Tailwind + TypeScript in `site/`.
- Design tokens (DESIGN §7.3): dark default + light toggle (saved in localStorage), severity colours
  that pass WCAG AA on both themes, self-hosted Inter + JetBrains Mono.
- `content/i18n/en.json` + a tiny `t('key')` helper; no hard-coded UI strings.
- Base layout: Navbar (logo, Explore, Paths, Trends, search slot, progress slot), Footer with
  data attribution and "last updated" slot, skip-to-content link.
- CSP and security headers via meta tag where possible; document what GitHub Pages cannot set.
- Vitest + Testing Library set up.

**Do not:** build real pages yet; a placeholder Home is enough.

**Acceptance criteria**
- [x] `npm run build` produces a static site; Lighthouse accessibility ≥ 95 on the placeholder
- [x] Theme toggle works and is keyboard accessible (test)
- [x] ESLint forbids `innerHTML`/`dangerouslySetInnerHTML`/`eval` (rule test)

---

### T09 — Data client library
Status: DONE · Depends on: T06, T08

**Build** `site/src/lib/data.ts`: `shardPath`, `getCve(id)`, `getIndex(year)`, `getList(name)`,
`getMeta()`, `getVendor(slug)` (one file, or the per-year files of a split vendor); in-memory
cache; typed results generated from the JSON Schema; configurable `DATA_BASE_URL` (so data can
later move to Cloudflare R2). Uses the shared test-case file from T06.
- Data files are `.json.gz` (owner decision at T06): fetch the bytes; if they start with the gzip
  magic `1f 8b`, decompress with `DecompressionStream("gzip")`, otherwise (a server already
  decompressed them) parse them as plain JSON.
- A `vendor` of `null` is shown as "Vendor not specified", a `product` of `null` as "Product not
  specified" (strings in `content/i18n/en.json`).

**Acceptance criteria**
- [x] Shared `shardPath` cases pass in TypeScript too
- [x] Unknown or malformed CVE ID returns a typed "not found", never throws to the UI
- [x] Tests: a gzip file and the same JSON served already decompressed both load; a corrupt
      gzip returns a typed error, never throws to the UI

---

### T10 — Core components
Status: DONE · Depends on: T08

**Build** SeverityBadge, KevBadge, EpssMeter, RoomTypeLabel (Auto / Featured), CveCard,
ProgressBar, TaskList, TaskPanel (accordion), Facts panel, GlossaryTerm (hover/focus tooltip).
A simple `/dev/components` page showing all of them (excluded from production build).

**Acceptance criteria**
- [x] Each component has a test; colour is never the only signal (text label present)
- [x] All interactive parts work with keyboard only

---

### T11 — Home page
Status: DONE · Depends on: T09, T10

**Build** DESIGN §7.1 Home: big search box (goes to Explore with query), stats from `meta.json`,
Featured rooms row, "recently exploited" row from `kev.json`, learning paths row (Beginner only for now).

**Acceptance criteria**
- [x] Works with sample data; loads under 200 KB JS
- [x] Empty/failed data shows a friendly message, not a blank page

---

### T12 — Explore page: search and filters
Status: DONE · Depends on: T09, T10

**Build** `/explore`: exact CVE ID jump; keyword search with MiniSearch over the year indexes
(load newest years first, more on demand); filters: year, severity, CWE/engine, vendor, KEV, "has simulation";
URL query reflects state (shareable); pagination.

**Acceptance criteria**
- [x] Typing a full CVE ID goes straight to its room
- [x] Filter combinations tested; back button restores state

---

### T13 — Room page (Auto Room)
Status: DONE · Depends on: T09, T10, T05b

**Build** `/room/[id]`: header with badges; TaskList left, TaskPanel centre, Facts right
(stacked on mobile); Auto Room template tasks from DESIGN §9.2; lab task shows a placeholder until
engines exist; ethics notice; official references.
Static pre-render at build time for Featured rooms and all KEV CVEs; other IDs use one client-rendered page.

**Acceptance criteria**
- [x] A KEV CVE room is present as static HTML in the build (SEO)
- [x] Any other valid ID renders client-side; invalid ID shows a "not found" room
- [x] CVE description is rendered as text (test with a fixture containing `<script>`)
- [x] No score shows "Not scored"; an ADP score is labelled as from ADP (tests)
- [x] When `engineSource` is `"inferred"`, the room says the weakness type was inferred from the
      description (test)

---

### T14 — Questions, answers and progress
Status: DONE · Depends on: T13

**Build**
- QuestionBox types: short text, multiple choice, flag. (Spot-the-bug and ordering come in Phase 2.)
- Answers stored as `sha256(salt + normalise(answer))`; normalise = trim, lowercase, collapse spaces.
- Auto Room questions only from reliable fields: CWE ID, a CVSS vector part meaning, KEV yes/no, CVE year.
- Hint button; points per room difficulty minus hint cost.
- Progress in IndexedDB; `/me` page with completed rooms and Export/Import JSON.

**Acceptance criteria**
- [x] Correct/incorrect feedback tested; answers never appear in plain text in the built JS
- [x] Progress survives reload; import of a malformed file is rejected safely

---

### Simulation engines

### T15 — Engine core
Status: DONE · Depends on: T10

**Build** in `engines/core/`: scenario JSON schema (DESIGN §8.1), state machine runner, named
matcher registry (no regex or code inside scenarios), flag reveal, **Fixed mode** toggle;
`FakeBrowser` and `FakeTerminal` UI components (pure simulation, text rendering only);
ESLint rule banning `fetch`, `XMLHttpRequest`, `WebSocket`, `eval`, `Function`, `document.cookie` in `engines/`.

**Acceptance criteria**
- [x] A toy scenario test reaches every state, reveals the flag, and fails in Fixed mode
- [x] The ESLint ban is tested

---

### T16 — SQL Injection engine
Status: DONE · Depends on: T15

**Build** engine + default scenario: fictional login form and search box; matchers for
"quote breaks the query", "always-true condition", "comment truncation"; shows the simulated query
text so the learner sees what changed; Fixed mode shows a parameterised query.
All content is about the fictional app only.

**Acceptance criteria**
- [x] Scenario tests for each state; Fixed mode blocks every path
- [x] Room for a CVE mapped to CWE-89 shows this lab

### T17 — XSS engine
Status: DONE · Depends on: T15 · Can run in parallel with T16

**Build** fictional comment box / search page. The learner's input is **never** rendered as real HTML:
the engine detects patterns and shows a simulated result (e.g. a fake pop-up drawn by the component).
Fixed mode shows output encoding.

**Acceptance criteria**
- [x] Test proves no learner input reaches the DOM as HTML
- [x] Reflected and stored variants covered

### T18 — Path Traversal engine
Status: DONE · Depends on: T15 · Can run in parallel with T16

**Build** fictional file-download page + fake file system in memory; `../` style matchers;
FakeTerminal shows the resolved path; Fixed mode shows path normalisation and an allow-list.

**Acceptance criteria**
- [x] Scenario tests; fake file system contains only invented files

### T19 — Analyst Lab (core MVP experience)
Status: DONE · Depends on: T13, T14

**Goal:** the hands-on lab for every room without an engine: about 7 in 10 rooms (spike report,
DESIGN §16.7). It is core MVP work, built and tested to the same standard as an engine.

**Build** in `engines/analyst/` (same lint rules as `engines/`: no network, no `eval`, text rendering only):
- A task set generated from the record's **reliable fields only** (DESIGN §9.2): the CVSS vector,
  the CWE, KEV yes/no, the CVE year, and the official description. Never versions or vendor names.
- **Task 1, CVSS vector breakdown:** an interactive view of each metric (AV, AC, PR, UI, S/C/I/A,
  and the v4.0 equivalents) with its meaning; questions such as "what does AV:N mean here?".
  CVSS v2, v3.0, v3.1 and v4.0 vectors are parsed; an unknown or broken vector is shown as text
  with no questions, never a crash.
- **Task 2, read the official description:** find facts in the description shown as plain text
  (e.g. weakness type, attack vector); answers are checked against fields, not free text guesses.
- **Task 3, identify the weakness type:** multiple choice built from the CWE (and its name from
  the MITRE CWE list), with plausible distractors from the same CWE family. If the record has no
  CWE, the task explains that the CVE record does not say, and skips the question.
- **Task 4, exploited or not:** KEV status and EPSS, explained in plain words, with one question.
- A clear, honest notice: "No simulation exists yet for this type of weakness."
  When `engineSource` is `"inferred"`, the room says the type was inferred from the description.
- Graceful degradation: a record with no CVSS ("Not scored"), no CWE, or neither still gets a
  complete, finishable lab with at least two tasks.
- Hints, points and progress use the T14 system; all UI text from `content/i18n/en.json`.

**Do not:** invent facts not in the record, link anything but the record's official references,
or ask questions about versions or vendors.

**Acceptance criteria**
- [x] Rooms with `engine: null` show the Analyst Lab; rooms with an engine do not (fixture tests)
- [x] Every task type has tests for correct answer, wrong answer, hint, and points
- [x] CVSS parser tests: valid v2/v3.0/v3.1/v4.0 vectors, plus malformed and missing vectors
- [x] Degradation tests: no CVSS, no CWE, neither, REJECTED record; each lab is finishable
      (REJECTED shows a "rejected" notice and no lab)
- [x] Distractor tests: the correct CWE is always one option, appears once, and every
      distractor is a different real CWE
- [x] Generated answers never appear in plain text in the built JS (same check as T14)
- [x] All interactive parts work with keyboard only; colour is never the only signal
- [x] axe-core finds no serious or critical issue on an Analyst Lab room
- [x] No learner input or record text reaches the DOM as HTML (test with a `<script>` fixture)
- [x] The engines ESLint ban applies to `engines/analyst/` (rule test)

---

### Content

### T20 — Content system
Status: DONE · Depends on: T13

**Build** Markdown room format with frontmatter (tasks, questions with hashed answers, difficulty,
sources, scenario reference); `content/templates/` for Featured and Concept rooms;
`npm run content:check` that validates frontmatter, broken links, every question has an answer,
every Featured room cites sources; `docs/writing-guide.md` and the review checklist from DESIGN §9.6.
A tiny CLI `npm run content:hash "answer"` for authors.

**Acceptance criteria**
- [x] A broken sample room fails `content:check` with a clear message

### T21 — Fundamentals rooms and Beginner path · HUMAN REVIEW
Status: WAITING FOR HUMAN · Depends on: T20

**Build** 4 rooms: What is a CVE; Reading a CVSS score; CWE and weakness types; KEV and EPSS.
Beginner path page listing them plus the 3 Featured rooms. Sources linked for every fact.

**Human check (owner)**
- [ ] Facts correct, language simple, every source opens

**For the owner to check** (open each page locally: `npm --prefix site run dev`, then the URL; open every source link)
- `content/fundamentals/what-is-a-cve.md` → `/fundamentals/what-is-a-cve/`
  - Facts: CVE Program mission wording; one CVE ID + one CVE Record per vulnerability; ID = `CVE-<year>-<4 or more digits>`; year = year reserved or made public, **not** discovery year (FAQs); CNAs assign IDs and publish records, many vendors/researchers/national teams are CNAs; CNA fills in the record incl. the description (Process page); record holds description, affected products/versions, references; states Reserved / Published / Rejected (Glossary).
  - Sources: https://www.cve.org/About/Overview · https://www.cve.org/About/Process · https://www.cve.org/ProgramOrganization/CNAs · https://www.cve.org/ResourcesSupport/FAQs · https://www.cve.org/ResourcesSupport/Glossary · https://www.cve.org/CVERecord?id=CVE-2021-41773
  - Questions: names one specific vulnerability; year of CVE-2021-41773 = 2021; year meaning; short name CNA (also accepts "CNAs", "CVE Numbering Authority/Authorities"); state Rejected.
- `content/fundamentals/reading-a-cvss-score.md` → `/fundamentals/reading-a-cvss-score/`
  - Facts: CVSS is an open standard owned and managed by FIRST; v4.0 newest, v3.1 still common; 0.0–10.0; ratings None 0.0, Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0 (v3.1 and v4.0); v3.1 metric letters AV (N/A/L/P), AC (L/H), PR (N/L/H), UI (N/R), C/I/A (H/L/N); example vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (scope `S` deliberately not explained); v4.0 spec: Base score "reflects the severity"; consumers "should enrich the Base metrics with Threat and Environmental metric values" for risk (room paraphrases this; checked online in review); "owned and managed by FIRST" is cited to the v3.1 spec (the FIRST CVSS page says "published standard").
  - Sources: https://www.first.org/cvss/ · https://www.first.org/cvss/v4.0/specification-document · https://www.first.org/cvss/v3.1/specification-document
  - Questions: highest score 10 (or 10.0); 7.5 = High; AV:N = network; PR:N = no privileges; Base score measures severity.
- `content/fundamentals/cwe-and-weakness-types.md` → `/fundamentals/cwe-and-weakness-types/`
  - Facts: CWE = community-developed list of software and hardware weakness types, run by MITRE; CVE = one vulnerability, CWE = a type, many CVEs share one CWE (FAQ); CWE-79 XSS, CWE-89 SQL Injection, CWE-22 Path Traversal (one-line plain explanations); CWE Top 25 exists; abstraction levels Pillar > Class > Base > Variant with one-line meanings (Glossary).
  - Sources: https://cwe.mitre.org/about/index.html · https://cwe.mitre.org/about/faq.html · https://cwe.mitre.org/documents/glossary/index.html · https://cwe.mitre.org/data/definitions/79.html · https://cwe.mitre.org/data/definitions/89.html · https://cwe.mitre.org/data/definitions/22.html · https://cwe.mitre.org/top25/index.html
  - Questions: which names a type (CWE-22); SQL Injection = 89 (or CWE-89); Path Traversal = 22 (or CWE-22); broadest level = Pillar.
- `content/fundamentals/kev-and-epss.md` → `/fundamentals/kev-and-epss/`
  - Facts: CISA = US Cybersecurity and Infrastructure Security Agency, keeps the KEV catalog; three KEV criteria (CVE ID, reliable evidence of active exploitation, clear remediation guidance); BOD 26-04 (June 2026; revokes and replaces BOD 22-01) requires US federal civilian agencies to fix KEV entries by a due date; CISA "strongly recommends all organizations review and monitor the KEV catalog" (KEV criteria page); EPSS (FIRST) = probability 0–1 of exploitation in the wild in the next 30 days, updated daily; percentile: "A vulnerability at the 90th percentile has a higher EPSS score than 90% of all scored vulnerabilities" (EPSS FAQ).
  - Sources: https://www.cisa.gov/known-exploited-vulnerabilities-catalog · https://www.cisa.gov/known-exploited-vulnerabilities · https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk · https://www.first.org/epss/ · https://www.first.org/epss/faq
  - Questions: KEV means reliable evidence of exploitation; agency CISA (or full name); EPSS 0.02 = estimated 2% in 30 days; 30 days (or "30 days"); KEV is evidence, not an estimate.
- `content/paths/beginner.yaml` → `/paths/beginner/`: the 4 rooms above, then CVE-2024-6670, CVE-2020-11023, CVE-2021-41773 (linked to their Auto Rooms at `/room/<id>/` until T22's Featured rooms exist). Path title and summary wording.
- Review (online check): the FIRST, CISA and MITRE CWE sources were opened and support the claims. The cve.org pages (Overview, Process, CNAs, FAQs, Glossary, CVE Record) are a JavaScript app the review could not read: please open each and confirm the CVE facts above.
- All rooms: language simple enough for a beginner (short sentences; every new word explained); the "For learning only" notice shows on each room page; no exploit content; each question has exactly one right answer.

### T22 — Three Featured Rooms · HUMAN REVIEW
Status: WAITING FOR HUMAN · Depends on: T16, T17, T18, T20, owner-approved CVE list from T01

**Approved CVEs (DESIGN §16.3):** CVE-2024-6670 (SQLi), CVE-2020-11023 (XSS), CVE-2021-41773 (Path Traversal).

**Build** one Featured Room per MVP engine using the approved CVEs: story, affected versions,
how the weakness works (diagram + simplified vulnerable vs fixed code in a **fictional** snippet),
simulation scenario tailored to the story, timeline, detection, fix, quiz.
No exploit code, payloads or attack steps against the real product; official advisories only.

**Human check (owner)**
- [ ] Facts and dates match the sources; simulation teaches the concept; review checklist passes

**For the owner to check** (open each page locally: `npm --prefix site run dev`, then the URL; open every source link). Facts below were checked online during T22 against the Apache, Progress, jQuery (GitHub advisory + blog + upgrade guide), CISA KEV and Progress product pages, and against the CVE Records as stored in `pipeline/tests/fixtures/cves/` (cve.org itself is a JavaScript app; please open it).
- `content/featured/cve-2024-6670.md` → `/featured/cve-2024-6670/` (lab: `content/featured/cve-2024-6670.scenario.json`)
  - Facts: WhatsUp Gold = Progress network monitoring software; bulletin published 2024-08-16; official description quoted as in the CVE Record ("…retrieve the users encrypted password", no apostrophe, as in the record); single-user condition is from the bulletin (and the KEV text), **not** in the CVE description; CNA = Progress Software, CVSS 3.1 9.8 Critical; affected = versions before 2024.0.0 (Windows), fixed 2024.0.0 (note: the record's version entry starts at 2023.1.0 while its description says "versions released before 2024.0.0"; the room follows the description and bulletin); dates: ID reserved 2024-07-10, record published 2024-08-29, KEV added 2024-09-16, KEV due 2024-10-07; bulletin has a "Potential Indicators of Compromise" section (the room points to it, lists none); CISA required action = apply vendor mitigations; CWE-89 mitigations = parameterised queries, least privilege.
  - Sources: https://www.cve.org/CVERecord?id=CVE-2024-6670 · https://community.progress.com/s/article/WhatsUp-Gold-Security-Bulletin-August-2024 · https://www.progress.com/network-monitoring · https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2024-6670 · https://cwe.mitre.org/data/definitions/89.html
  - Not used on purpose: the bulletin's note that a proof of concept was published (not linked), the CNA title's internal component name, any endpoint or parameter.
  - Lab: Quillmoor Library; flag `FLAG{quillmoor-open-shelf}` comes from making the shelf search list every row **without signing in** (story: unauthenticated data read); sign-in bypasses still work but give no flag.
- `content/featured/cve-2020-11023.md` → `/featured/cve-2020-11023/` (lab: `content/featured/cve-2020-11023.scenario.json`)
  - Facts: official description quoted from the CVE Record; affected ≥ 1.0.3 < 3.5.0, fixed 3.5.0 (advisory GHSA-jpcq-cgw6-v4j6); CNA = GitHub, CVSS 3.1 6.9 Medium; dates: ID reserved 2020-03-30, jQuery 3.5.0 released 2020-04-10 (blog), advisory and record published 2020-04-29, KEV added 2025-01-23, KEV due 2025-02-13; KEV note that it may affect products that include the component; the advisory describes a workaround (room names none); upgrade guide warns that restoring old behaviour loses the fix; CWE-79 mitigations (encode/insert as text, CSP).
  - Sources: https://www.cve.org/CVERecord?id=CVE-2020-11023 · https://github.com/jquery/jquery/security/advisories/GHSA-jpcq-cgw6-v4j6 · https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/ · https://jquery.com/upgrade-guide/3.5/ · https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2020-11023 · https://cwe.mitre.org/data/definitions/79.html
  - Lab: Fernhollow Recipe Board; flag `FLAG{fernhollow-attribute-script}` comes only from a **saved comment with an event attribute** (story: filtering script elements / sanitising is not enough); a script element in a comment is explained but gives no flag. No jQuery code, no option-element markup, no payload in the room or lab. Review: the Lab text now says the lab uses a general HTML feature, not the details of the jQuery CVE (so the event-attribute lesson is not read as the CVE's mechanism).
- `content/featured/cve-2021-41773.md` → `/featured/cve-2021-41773/` (lab: `content/featured/cve-2021-41773.scenario.json`)
  - Facts: official description quoted from the CVE Record / Apache page; affects 2.4.49 only; first fix 2.4.50 incomplete → CVE-2021-42013 (2.4.49 and 2.4.50); fixed for both in 2.4.51; Apache rating "critical"; CNA record has no CVSS, CISA ADP gives CVSS 3.1 7.5 High; KEV: known ransomware use; dates: reported 2021-09-29, fix committed 2021-10-01, 2.4.50 released 2021-10-04, record published 2021-10-05, CVE-2021-42013 reported 2021-10-06, 2.4.51 released 2021-10-07, KEV added 2021-11-03, KEV due 2021-11-17; CISA required action = apply updates per vendor; CWE-22 mitigations (normalise, check base folder, allow-list).
  - Sources: https://www.cve.org/CVERecord?id=CVE-2021-41773 · https://www.cve.org/CVERecord?id=CVE-2021-42013 · https://httpd.apache.org/security/vulnerabilities_24.html · https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2021-41773 · https://cwe.mitre.org/data/definitions/22.html
  - Lab: Thistledown Print Shop; flag `FLAG{thistledown-outside-the-folder}` from the vault file outside the downloads folder (as the default, but explanations tied to "outside the folders the server meant to share" and deny-by-default). No real paths, encodings, CGI or server file names.
- Links: Beginner path now lists the three Featured rooms (`/featured/<id>/`); Home's Featured row links a Featured CVE to its Featured room; the static Auto Room of each CVE (`/room/<id>/`) shows "Open the Featured room"; each Featured room links back to its Auto Room ("data room").
- All rooms (§9.6 checklist): every fact has an official source link; each question has exactly one right answer (hashes verified in `site/tests/featured-rooms.test.ts`); language simple, new words explained (CNA, CVSS, KEV, normalise, sanitise, event attribute — no glossary exists yet); no working exploit or payload against real software; simulation app names are fictional; the "For learning only" notice shows on each page; `content:check` passes. Also judge: does each lab teach the concept, and is the "Good practice" advice (not sourced, marked as advice) fine?

### T23 — About, legal and security pages
Status: DONE · Depends on: T08

**Build** About page (how it works, data sources with attribution and terms links, ethics notice,
"not affiliated with" note, and the CVE trademark line from CLAUDE.md), `SECURITY.md`, `site/public/.well-known/security.txt`, licence notes.

**Acceptance criteria**
- [x] All four data sources attributed in footer and About

---

### Quality and launch

### T24 — End-to-end, accessibility and performance checks
Status: DONE · Depends on: T11–T19

**Build** Playwright tests for: Home → search → room → lab → answer → progress saved; theme toggle;
mobile viewport. axe-core on Home, Explore, Room. Lighthouse CI budgets (performance ≥ 90,
accessibility ≥ 95, room JS < 200 KB). Add to `ci.yml`.

**Acceptance criteria**
- [x] All checks green in CI (CI run 51623541441: site, e2e + axe + Lighthouse, pytest + ruff all success)

### T25 — Deploy to GitHub Pages · GATE (MVP done)
Status: WAITING FOR HUMAN · Depends on: T07, T24

**Build** `deploy.yml`: on push to `main` and after the daily data job, build site + data and
deploy with the official Pages actions (pinned). Data is not committed. Show "last updated" from `meta.json`.
Email notification on failure is GitHub's default; document it in README.

**Acceptance criteria**
- [ ] Live site works on `<username>.github.io/<repo>` with real data
- [ ] Every item of the MVP Definition of Done (DESIGN §12) is checked

**Human check (owner)**
- [ ] Ask one beginner to finish a Featured Room alone; note what confused them
- [ ] Approve the MVP. Phase 2 tickets get written after this.

**Built so far (2026-12-24):** `deploy.yml` builds and checks the full site on every push to
`main`, after each successful Daily data run and by hand, and uploads the Pages artifact, but
its `deploy` job is skipped until the repository variable `CVEPIC_DEPLOY` is `true`. Pages is
not enabled yet; nothing has been published. The two criteria above can only be checked live.

**Go-live steps for the owner**
1. GitHub → repo → *Settings → Pages → Build and deployment → Source*: **GitHub Actions**.
2. *Settings → Secrets and variables → Actions → Variables → New repository variable*:
   `CVEPIC_DEPLOY` = `true` (or `gh variable set CVEPIC_DEPLOY --body true`).
3. *Settings → Code security → Private vulnerability reporting*: **Enable** (T23: the security
   contact links there and 404s until then).
4. *Actions → Deploy → Run workflow* on `main` (or `gh workflow run deploy.yml`), or push, or wait
   for the next Daily data run (03:17 UTC). Watch it: `gh run watch`. Both jobs must be green.
5. Open <https://tanjimtuhin.github.io/cvepic/>: Home stats and the footer date show today's
   data; a KEV room (e.g. `/cvepic/room/CVE-2021-44228/`) loads as a static page; a non-KEV CVE
   from Explore opens through the 404 room loader; `/cvepic/.well-known/security.txt` loads.
6. Next morning: the Daily data run is followed by a Deploy run and the footer date moves on.
7. Then go through the MVP Definition of Done (DESIGN §12) below and tick the criteria.

**MVP Definition of Done (DESIGN §12): state from the repository, 2026-12-24**
- [ ] Every published CVE can be found in search and opens as a room: built (T12 search index
      for all years, T13 static KEV/Featured rooms + 404 room loader for all others); **check live**.
- [ ] Data updates daily by itself; an email comes on failure: Daily data green (T07, run
      51561992590) and Deploy follows it; GitHub emails on failure by default (README);
      **check live** (one green day, and your Actions notification setting).
- [ ] SQL Injection, XSS, Path Traversal engines tested, with Fixed mode: done in the repo (T16–T18 DONE, CI green).
- [ ] 3 Featured Rooms, 4 Fundamentals rooms and the Beginner path passed the review checklist:
      **waiting for you** (T21, T22 WAITING FOR HUMAN).
- [ ] Analyst Lab works on CVEs with no engine: done in the repo (T19 DONE); check one live.
- [ ] Progress is kept in the browser; export/import works: done in the repo (T14, T24 e2e); check once live.
- [ ] All CI tests pass, Lighthouse ≥ 90, CSP on: green in CI (T24); **check live** (CSP meta
      present on the live pages, no console CSP errors).
- [ ] Monthly cost 0: public repo, GitHub-hosted runners and Pages are free; no paid service
      is used. **Check** *Settings → Billing* shows no charges after a week.
- [ ] A new learner finished a Featured Room without help: **you** (Human check above).

---

## Phase 2 — Learning (outline, detailed after MVP)
- Engines: **Command Injection first** (DESIGN §16.1), then Auth Bypass / IDOR, Log analysis (Defender)
- Concept Rooms for every engine; question types: spot-the-bug, ordering, log search
- Learning paths: Web Vulnerabilities, Defender; badges, streak, "CVE of the Day"
- Remaining fundamentals rooms (HTTP basics, Linux terminal simulation, reading an advisory, ...)

## Phase 3 — Breadth
- Engines: SSRF, Deserialization/Injection, Buffer Overflow (memory view)
- Vendor pages, Trends page (charts), Log4Shell Featured Room, CVE of the Week posts
- Paths: Auth and Access, Exploited in the Wild

## Phase 4 — Accounts and Bangla (still free)
- Cloudflare Workers + D1: GitHub login, server-checked answers, leaderboard
- `bn.json` UI translation, Hind Siliguri font, translated Featured and Fundamentals rooms

## Phase 5 — VPS (optional, paid)
- Load the same JSON into SQLite/PostgreSQL, FastAPI, real Docker labs per learner

---

## Log
<!-- Claude Code adds 2–4 lines per finished ticket here: date, ticket, what was built, what was left out. -->
- 2026-12-23 · T00 · Repo bootstrap: folder layout with placeholder READMEs, root README (attribution + trademark), MIT + CC BY 4.0 licences, .gitignore, .editorconfig, pyproject.toml (ruff + pytest), ci.yml (actions pinned to SHAs, `contents: read`). Tests check layout and workflow pinning/permissions.
  CI ran green on GitHub (commit d30b4ae, both jobs). `site/package.json` is a placeholder test script until T08. Copyright holder set to "CVEpiC contributors" (owner can change). PLAN/HOW-TO/DESIGN moved into `docs/`; rebased onto GitHub's auto "Initial commit".
- 2026-12-23 · T01 · Data spike: `spike/spike.py` (stdlib only) measured the 2026-12-23 CVE List V5 baseline, KEV 2026.12.22, EPSS 2026-12-23 and CWE v5.1, and wrote `docs/spike-report.md` (sections 1–8 generated, 9–10 by hand). No downloaded data committed; the downloads (~1.5 GB) stayed outside the repo.
  Key results: 452,778 records; data 550 MB raw (55% of the Pages limit); MVP engines cover 13.2%; 44% of CVEs have no CWE. Not measured: real Pages deploy time. Found for T05: CVE references include `exploit`-tagged links that must be filtered.
- 2026-12-23 · T01 · Owner approved (DESIGN §16): engine order (MVP SQLi/XSS/Traversal; Phase 2 starts with Command Injection), Pages hosting with size budgets (pre-gzip + `DecompressionStream`, then R2), Featured CVEs, no NVD. Updated tickets: T05 (exploit-reference denylist, "Not scored"), T06 (budgets, inferred engines + `engineSource`), T07 (800/900 MB), T13 (labels), T19 (Analyst Lab rewritten as core work), T22 (CVEs). T01 DONE.
- 2026-12-23 · T02 · `pipeline/schema/cve.schema.json` (schemaVersion 1, DESIGN §6 + `engineSource`, nullable cvss/kev/epss, https-only references, strict fields), matching `pipeline/models.py` (sync tested), `pipeline/run.py` (fetch/build/all, `--sample`; build is a stub). 13 real CVE JSON 5 fixtures with a manifest whose feature claims are tested (15 invalid-record cases in the schema test).
  Left out: KEV membership of fixtures is only declared (6 tests skip until the T04 KEV fixture). Noted: spike report §10 labels CVE-2021-41773 and CVE-2019-5418 scores "CNA" but both are ADP-only.
- 2026-12-24 · T03 · `pipeline/sources/cvelist.py`: release-tag parsing, pure `plan_updates()` (same release = no download; same day = hourly delta; later day = end-of-day deltas + today's; first run, gap > 7 days or baseline > 30 days = fresh baseline), store = inner baseline zip + delta overlay + small `state.json`, all assets downloaded and CRC/size/JSON-checked before any is applied. `pipeline/sources/http.py`: https-only client, 5 tries with 1/2/4/8 s backoff on network errors, 429 and 5xx, atomic downloads. `run.py fetch` is real now (`--cache-dir`, default `.cache/`, git-ignored); a corrupt zip or network failure exits 1.
  Tests use small zips built by `fixtures/cvelist/make_fixtures.py` plus a recorded release JSON; a conftest fixture blocks all sockets. Checked against live releases: tag/asset names, and the baseline holds one `cves.zip`. Left out: no full real fetch was run (T07 runs it in CI); if the latest release is an end-of-day one with no baseline asset, a first run fails clearly (rerun later). KEV/EPSS/CWE are T04.
  Self-review fixes: refuse redirects to plain `http://`; stop a download once it passes the listed asset size; malformed release JSON is a clear `FetchError`, not a traceback. Noted for T07: unauthenticated GitHub API calls (60/hour per IP) fail as a plain HTTP 403 when rate-limited.
- 2026-12-24 · T04 · `pipeline/sources/{kev,epss,cwe}.py` + shared `feed.py` (download → parse → replace cached file; capped size; every error starts with the source name, nothing falls back to old data). KEV → `{added, due}`, EPSS → `{score, percentile}` (both match the schema), CWE → `{name, kind, status, usage, parents}` with parents from `ChildOf` in view 1000, as in the spike. Built-in XML parser; any DOCTYPE/ENTITY is refused (owner OK, no `defusedxml`). `run.py fetch` runs all four sources; CWE is fetched every run (2 MB; owner OK). T02's 6 skipped `kev` fixture checks now run.
  Fixtures are cut-down real files of 2026-12-23. Full real files parse cleanly: KEV 1,867, EPSS 433,425, CWE 1,479 entries (985 weaknesses, 431 groupings, 63 views; no dangling parents). Noted: CWE 5.x calls categories "groupings" (the spike read only `<Categories>`; the parser reads both). The T03 fixture builder stores zips uncompressed (harmless, test-only).
  Self-review fixes: the DOCTYPE/ENTITY guard could be bypassed with UTF-16 XML (byte scan only); expat now refuses any DOCTYPE/entity in any encoding, and unreadable encodings are a clear error. EPSS has an unzipped-size cap (gzip bomb). EPSS `score_date`, KEV `catalogVersion` and the CWE `Version` must match their known formats (they reach `meta.json`). The CWE fixture now carries MITRE's copyright designation and licence, as the CWE Terms of Use require of every copy. **For T23:** the site will show CWE names, also a copy, so the About page must reproduce the same notice.
- 2026-12-24 · T05 · `pipeline/normalize.py` turns a CVE JSON 5 record + KEV + EPSS into a schema-v1 record: CVSS = CNA's newest version, else first ADP with a score, else null (severity computed from the score when missing); CWE = CNA, else ADP; dates trimmed to the day; REJECTED kept with its reason and no scores. `clean.py`: owner option B (formatting tags removed, other tags shown as `‹option›`, no markup can survive; `< 102.2` kept), title = CNA title else first sentence, both max 120; `index_description` (300) for T06. `references.py` + `exploit_hosts.txt` (10 owner-approved hosts, label-boundary match, `exploit`/`x_refsource_EXPLOIT-DB` tags dropped, https only). `vendors.py` + `vendor_aliases.yaml` (20 owner-approved aliases, no suffix stripping). `build` normalises and schema-checks every record; files come in T06. `pyyaml` is now a runtime dependency.
  Left out: `engine`/`engineSource`/`featured` stay null/false until T06. Not run on the full real CVE List (the 710 MB store is not downloaded here; T07 runs it in CI). Open for later: more vendor aliases need the real data (spike lists spellings only for its top 15); `huntr.com`, `hackerone.com`, `seclists.org` and PoC repos on `github.com` are not filtered (owner decision; revisit per path).
- 2026-12-24 · T05 follow-up (owner decisions) · `http://` references are now rewritten to `https://` and de-duplicated, not dropped (CLAUDE.md, DESIGN §6, tests; CVE-2020-11023 keeps 66 of 132, CVE-2021-41773 keeps 26 of 59). Added ticket T05b (exploit-detail references; T13 depends on it). First real local run: fetch 232 s (757 MB cache), build 199 s, 453,546 records (433,963 published, 19,583 rejected), all schema-valid; compact JSON of all records 540.5 MB (101.1 MB gzip). 29,381 raw vendor spellings give 27,551 vendors; about 1,051 groups still split, mostly by company suffixes (`, inc.`, `corporation`, `llc`) and spacing (`wp chill`/`wpchill`). This is for a later alias ticket. No data committed.
- 2026-12-24 · T05 follow-up 2 (owner decisions) · Vendor normalisation rule replaces "no suffix stripping": `vendors.py` (`vendor_name` rule, `vendor_key` match key, `VendorNames` display = most common original spelling over the data set, ties alphabetical); `build` now makes two passes (count spellings, then normalise): real build 319 s (was 199 s), 453,546 records, all schema-valid. `vendor_aliases.yaml` cut to 8 renames the rule cannot catch (zoom, mariadb, hcl software, sap_se, jenkins project, qnap systems, unisoc). Must-not-merge list (16 pairs) tested; all 11 that occur in the real data stay apart. Real data: 27,551 → 26,463 vendor groups; groups still split by the T05 measuring key 1,051 → 48 (left: underscores like `andy_moyle`, trailing `/`, brackets, mojibake, apostrophes). Vendor display names now keep their case (e.g. `Microsoft`); products stay lowercase. T05b: owner answers written in (URL path only, no GitHub API).
- 2026-12-24 · T05 follow-up 3 (owner decisions) · Each `affected` entry now has `vendorSlug` / `productSlug` (schema v1 updated in place; nothing shipped): the group match key made URL-safe; a key that is only a-z 0-9 is its own slug (96.8% of vendors), any other gets a readable base plus 8 hex of its SHA-256 so it cannot collide; the build stops if two groups share a slug. Slugs depend on the key only, so they survive a change of the most common spelling (tested). Products use the vendor display rule (most common spelling, case kept, per vendor; no legal-suffix rule). Real data: 26,463 vendor groups, 26,463 slugs, 0 collisions; build 290 s, 453,546 records, all schema-valid; groups still split 1,051 → 48.
- 2026-12-24 · T05b · `pipeline/exploit_paths.yaml` (tested rules) + `references.exploit_detail_rule`, applied in `filter_references` after the http rewrite and host denylist; URL only (percent-decoded, `..` resolved, case-insensitive), no network. Real data (433,963 published records, 1,410,824 references left by T05): drops 56,737 (4.0%) in 43,461 records: GitHub path type 41,600 · Full Disclosure 8,820 · huntr.dev 1,622 · HackerOne 1,597 · PoC/exploit-named repo 1,463 · huntr.com 923 · raw.githubusercontent.com 589 · named repo (Metasploit) 97 · gist.githubusercontent.com 26. Fixture CVE-2020-11023 now keeps 65 of 132 (an `advisory-database/blob/` link; its GHSA page stays).
  Left out / known gaps: researcher repos named after a CVE (e.g. `CVE-2021-24807`) are dropped only when the link is not a kept type (their `issues/` links stay); PoC code on other hosts (personal blogs, GitLab, Bitbucket) is not filtered; `securitylab.github.com/research/` write-ups are kept.
- 2026-12-24 · T05b follow-up (owner decisions) · CVE-ID-named repositories (`references.CVE_NAME_RE`) and GitLab/Bitbucket path rules; `exploit_paths.yaml` now has one `forges` section (github, gitlab, bitbucket). GitLab: the project path ends at `/-/` (or, in old links, at the first type word), so subgroups work; kept `issues`, `work_items` (GitLab's new name for issues), `merge_requests`, `commit`, `tags`, `releases`. Bitbucket kept: `issues`, `pull-requests`, `commits` and old forms `issue`, `pull-request`, `changeset`. Neither host has a repository security-advisory page type in the data. Real data: T05b now drops 57,678 (4.1%, was 56,737) in 43,947 records; 941 newly dropped (GitLab path type 867, GitLab CVE-named 28, Bitbucket path type 26, GitHub CVE-named 20); nothing newly kept. Per rule: GitHub path type 39,410 · Full Disclosure 8,820 · GitHub CVE-named 1,935 · GitHub PoC-named 1,736 · huntr.dev 1,622 · HackerOne 1,597 · huntr.com 923 · GitLab path type 867 · raw.githubusercontent.com 589 · Metasploit 99 · GitLab CVE-named 28 · gist.githubusercontent.com 26 · Bitbucket path type 26 (name rules are now checked before the path type, so some GitHub links moved from path type to the name rules).
  Note: 598 records lose their `gitlab.com/gitlab-org/cves/-/blob/…json` link (GitLab's copy of the CVE record itself, a blob); all 598 keep at least one other reference, 93 of them no other gitlab-org link (they keep e.g. the Wireshark advisory). Personal blogs: accepted gap (DESIGN §10).
- 2026-12-24 · T06 · `engines/cwe-map.json` (9 engines, DESIGN §8.2 core CWEs; read-only for the pipeline), `pipeline/engines.py` (first mapped CWE → `cwe`; else nearest mapped view-1000 ancestor → `cwe-parent`, ambiguous distance skipped; else `engine_keywords.yaml` inference for sqli/xss/traversal only → `inferred`), `pipeline/generate.py` (all files `.json.gz`; shards `number // 500`; index parts; vendor files split by year over budget; lists, trends, meta; budgets stop the build and a failed build leaves the earlier one untouched), `pipeline/featured.txt`, shared `shard-path-cases.json` (20), golden snapshot of the sample build (compared after decompression). Placeholder vendors (`n/a`, `unknown`, …) → `vendor`/`vendorSlug` null (T05 rules; schema v1 in place). Fixtures +2 real records (CVE-2021-22674 CWE-23 → `cwe-parent`; CVE-2021-24869 → `inferred`); CWE fixture + CWE-23.
  Real data (cache of 2026-12-24): 453,546 records (433,963 published), all schema-valid, build 6 m 38 s. First build failed the budget (`cve/2020/1.json` 2.74 MB raw, Microsoft affected lists) → owner decisions 1–5. Now 27,734 files, **100.8 MB deployed** (gzip) / 649.6 MB raw: shards 1,239 files 86.6 MB deployed (largest 1.80 MB raw / 361 KB gzip), index 34 files 11.2 MB (2024 and 2025 in 2 parts, 2026 in 4; largest 835 KB gzip), vendor 26,456 files 2.8 MB (largest 378 KB raw, none split), lists 0.1 MB. 169,610 published records (39.1%) name no vendor.
  Engine coverage (share of published CVEs) — CNA CWEs only / + ADP CWEs / + inferred: xss 7.0 / 7.9 / 13.1%; auth-idor 6.1 / 7.1 / 7.1%; memory-overflow 4.6 / 6.0 / 6.0%; sqli 2.8 / 3.3 / 5.6%; traversal 1.7 / 2.0 / 3.1%; cmdi 1.6 / 1.9 / 1.9%; uaf 1.3 / 1.7 / 1.7%; ssrf 0.9 / 0.9 / 0.9%; deserialization 0.7 / 0.8 / 0.8%; **MVP three 11.5 / 13.2 / 21.8%**; **all nine 26.7 / 31.7 / 40.2%**. Final `engineSource`: cwe 113,465, cwe-parent 23,903, inferred 37,272 (1,273 of them have CWEs that map to nothing). A random sample of 156 inferred records read by hand: all clear after the XML-attack rule.
  Left out / for later: index files have no raw budget (largest index part 3.67 MB raw, 835 KB gzip); product placeholders (`n/a` products) are kept as product names; the schemas for the non-record files come with T07's validate step. (The index raw budget and the product placeholders are closed in the follow-up below; the other-file schemas stay with T07.)
- 2026-12-24 · T06 follow-up (owner decisions) · Index files get the shard raw budget too (2.5 MB raw, still 1 MB gzip); a year over either is split into more equal parts (tested with a year that is 4 MB raw but small gzip). Placeholder products use the vendor placeholder list (`is_placeholder`): `product`/`productSlug` null, "Product not specified" on the site (schema v1 in place; T09 updated). Real data: 27,742 files, 100.7 MB deployed / 648.0 MB raw, build 9 m 20 s; every file re-read and checked: all gzip, none over budget. Largest shard 1.80 MB raw / 361 KB gzip; largest index part 2.38 MB raw / 506 KB gzip (2021–2023 in 2 parts, 2024–2025 in 3, 2026 in 7); largest vendor file 378 KB raw. 145,930 of 433,963 published records (33.6%) have an affected entry with no product named. Engine coverage unchanged (40.2% all nine, 21.8% MVP three).
- 2026-12-24 · T07 · `pipeline/validate.py` + `python -m pipeline.run validate` (`all` = fetch → build → validate, one build date): every `.json.gz` must be gzip JSON that passes its schema (new `index`, `vendor`, `lists`, `trends`, `meta` schemas; shards record by record against the record schema, each under its own ID in its own shard); meta date = today, meta index list = index files present, meta total = shard records; any other file is an error. Record count may not fall > 0.5% below `.cache/last-count.json` (written only after a pass; missing/unreadable → skipped with a notice). Deploy size = stored bytes of `--deploy-dir` (default `--out`): > 800 MB `::warning`, > 900 MB `::error` + exit 1. CVE List fetch: a fresh start whose latest release has no baseline falls back to the newest listed release with one (≤ 7 days back) and records that release's date as the baseline date. `.github/workflows/daily-data.yml`: 03:17 UTC + manual, `contents: read`, no secrets/token, SHA-pinned (cache v6.1.0, upload-artifact v7.0.2 added), new cache key per run, uploads `build/data` (7 days).
  Real data (cache of 2026-12-24): validate passes on the T06 build — 27,742 files, 453,546 records, 100.7 MB deployed, 5 m 07 s. First manual run (run 51561992590, 2026-12-24, commit 1732b64, empty cache): **green in 20 m 43 s**. Steps: set up + checkout + Python 2 s, install 5 s, cache restore 0 s (miss, first run), fetch + build + validate 20 m 01 s, artifact upload 15 s, cache save 7 s. Cache saved: `pipeline-cache-51561992590`, 706.2 MB. Artifact `data`: 104.7 MB (zip of the 100.7 MB of `.json.gz` files). Per-phase times inside the pipeline step are not shown: job logs need a signed-in API call. A later run with a warm cache should spend most of its time on build + validate.
  Notes for later tickets (not changed in T07): (1) T25 must run `validate --deploy-dir <site build>` on the full deploy (site + data), since the daily job measures `build/data` only; T25's text still says `meta.json` (now `meta.json.gz`). (2) GitHub turns off scheduled workflows in a public repo after 60 days with no repo activity; a long quiet spell needs a manual re-enable. (3) Each run saves a new ~706 MB cache entry; GitHub evicts the oldest past the 10 GB repo limit, so about 14 entries remain.
- 2026-12-24 · T08 · `site/`: Astro 7 (static) + Preact + Tailwind 4 + TypeScript; dark default with a light toggle (Preact island, `aria-pressed`, saved in localStorage; blocking `/theme.js` in `<head>` applies it before paint); tokens in `src/styles/global.css` (text, link, focus and four severity colours, each ≥ 4.5:1 on both themes, tested); self-hosted Inter + JetBrains Mono (latin, OFL 1.1); `content/i18n/en.json` + `t()` (missing key throws; test checks every used key and that page text comes only from en.json); BaseLayout with skip link, Navbar (logo, Explore, Paths, Trends, search/progress slots), Footer (4 sources, trademark, last-updated slot); placeholder Home. ESLint bans innerHTML/outerHTML/insertAdjacentHTML/srcdoc/dangerouslySetInnerHTML/`set:html`/document.write/eval/Function (13 cases tested). `SECURITY.md` added. CI site job: Node 24, lint + test + build + Lighthouse. 100 Vitest tests; Lighthouse on the placeholder: accessibility 100, best practices 100.
  CSP (owner OK at planning): Astro's island loader is inline, so Astro's `security.csp` writes the `<meta>` with CLAUDE.md's directives plus `sha256-` hashes in `script-src` and a `style-src 'self'` + hash (never `'unsafe-inline'`); the build test checks every inline script/style against the hashes. Astro puts the meta at the end of `<head>`, so `/theme.js` and `/favicon.svg` (same origin) load before it (tested, documented). Base path stays `/` (all links use `BASE_URL`; T25 sets it).
  Left out / notes: `npm audit` reports 9 advisories (2 high) in build-time HTML/SVG parsers pulled in by Astro and @astrojs/preact (denial of service on crafted input; nothing ships to the browser); the only fix offered is a downgrade to Astro 5, so not applied. Nav links to Explore/Paths/Trends 404 until T11/T12 and later.
- 2026-12-24 · T08 review fixes · The OFL 1.1 licence texts now ship with the self-hosted fonts (`/fonts/Inter-OFL.txt`, `/fonts/JetBrainsMono-OFL.txt`; build test). **For T23:** link them from the About page. ESLint ban widened: `setHTMLUnsafe`, `parseHTMLUnsafe`, `createContextualFragment`, and `Function` reached via `window`/`globalThis`/`self` (105 Vitest tests). Outside the plan's file list: `public/favicon.svg` (a missing favicon gave a Lighthouse console 404).
- 2026-12-24 · T09 · `site/src/lib/data.ts`: `shardPath` (BigInt, exact; the 20 shared cases pass), `getCve`, `getIndex` (joins the parts meta lists), `getList`, `getMeta`, `getVendor` (joins a split vendor's year files, oldest first), `vendorLabel`/`productLabel` ("Vendor/Product not specified" in en.json). Every call returns `{ ok, value } | { ok: false, error }` with `not-found` (reason `invalid-id`/`invalid-slug`/`invalid-year`/`invalid-name`/`no-file`/`no-record`), `network` or `corrupt`, never throws. gzip magic → `DecompressionStream`, else plain JSON; 10 MB decompressed cap; in-memory promise cache per client (failures not kept); `createDataClient({ baseUrl, fetch })`, default base `PUBLIC_DATA_BASE_URL` or `${BASE_URL}data/`. File paths taken from meta/vendor files must match their own `index/{year}` / `vendor/{slug}/` pattern.
  Types: `site/scripts/gen-data-types.mjs` (`npm --prefix site run gen:types`) writes `src/lib/data-types.ts` from `pipeline/schema/*.json`; a test fails when it is stale. Only outer shapes are checked at runtime (Ajv needs `new Function`, banned by the CSP); the pipeline validates fully before deploy. 160 Vitest tests (55 new, golden sample build served through a fake fetch).
- 2026-12-24 · T10 · Preact components in `site/src/components/`: SeverityBadge ("Not scored" for null), KevBadge, EpssMeter (native `<meter>`), RoomTypeLabel, CveCard (fits an index row; caller passes `href`), ProgressBar (native `<progress>`), TaskList (links to `#task-{id}`, `aria-current`), TaskPanel (APG accordion: Enter/Space, arrows, Home/End), FactsPanel (affected, CVSS + CNA/ADP source, CWE, EPSS, KEV, timeline, https-only reference links, "Show all" past 10), GlossaryTerm (APG tooltip: hover/focus, Escape, stays on hover). Every colour repeats a text label; no style attributes. `t()` gains `{name}` placeholders (one pass, missing value throws). Strings in en.json; CSS in global.css (tested tokens only).
  `/dev/components` = `src/dev/components.astro` (made-up data, `noindex`), injected by `src/lib/dev-pages.ts` on `astro dev` only; build test checks no `dev/` output. 216 Vitest tests (56 new). Left out: TaskPanel is uncontrolled (T13 may need to open a task from TaskList/URL hash); glossary text source is T20.
- 2026-12-24 · T11 · Home (`src/pages/index.astro`): plain GET search form → `/explore/?q=` (works without JS), ethics line, `HomeData` Preact island (`client:load`) with stats from `meta.json.gz` (published, KEV, data date), Featured row (`lists/featured`) and "Recently exploited" row (newest 6 of `lists/kev`, link to `/explore/?kev=1`), each section with its own loading / empty / failed message (`role="status"`); static Beginner path card (`/paths/beginner/`). Tests: golden sample data, empty lists, 404/500/network/invalid/wrong-shape, a throwing client, titles as text; build test sums every JS file `index.html` can reach (scripts, islands, static and dynamic imports, inline scripts): about 42 KB raw < 200 KB. 239 Vitest tests (23 new); Lighthouse accessibility 100.
  Left out / notes: DESIGN's "today's count" (meta has no such total; not derived from the capped recent list); footer "last updated" stays for T25. `/explore/?kev=1` and `/paths/beginner/` 404 until T12/T21 (T12 should accept `q` and `kev=1`). Island tests serve plain JSON (jsdom's Blob has no `stream()`; gzip is covered in `data.test.ts`). Lighthouse best-practices 0.96 locally only because `dist/` has no `/data/` (console 404).
- 2026-12-24 · T12 · `/explore/` (`src/pages/explore/index.astro`, `Explore` island, `src/lib/explore.ts`): a full CVE ID (any case, typed or in `?q=` from Home) goes to `/room/<id>/` (`location.replace` from the URL); keyword search with MiniSearch 7.3.0 (ID/title/vendor, every word, prefixes, typos in words of 5+ letters); filters year, severity (incl. Not scored), weakness type (engine), vendor name contains, KEV, has simulation; URL query = state (validated, fixed order; `pushState` per change, Back/Forward via `popstate`); 20 per page; newest 2 years first, "Search older years too" adds 2 more, a year filter loads only that year. Only valid CVE IDs become links; index text rendered as text.
  Index rows gained a 6th column `engine` (owner-type decision: the filters need it; `generate.py`, `index.schema.json`, golden refreshed, `data-types.ts` regenerated; no `schemaVersion` bump: `meta.json` `schemaVersion` covers every data file, index included, but nothing has shipped yet, so v1 is changed in place as in DESIGN §16.8). Tests: 52 lib + 25 island (golden data) + 4 page + build (Explore CSP checks, JS ≈ 66 KB < 200 KB); Lighthouse accessibility 1.0 on `/explore/` (added to `lighthouserc.json`). 329 Vitest tests, 1216 pytest.
  Left out / notes: no CWE-ID filter (index carries the engine only); "has simulation" = an engine is mapped (labs come with the engine tickets); vendor filter matches the display name, not the slug; `?kev=1` shows KEV CVEs of the loaded years (older years on request).
- 2026-12-24 · T12 review · No code problems found (CVE ID jump, filters, Back, URL validation, text-only rendering, MiniSearch 7.3.0 pinned with no eval). Corrected the reason for not bumping `schemaVersion` (Log above, DESIGN §6): the index format is versioned by `meta.json` `schemaVersion`; it stays 1 only because no data has been deployed (owner precedent §16.8). After T25 ships, any data file format change must bump it.
- 2026-12-24 · T13 · `/room/<id>/`: `Room` island (ID h1, title, severity/KEV/EPSS/room-type badges, "Score from ADP" label, ethics notice, TaskList | TaskPanel | Facts, stacked below 64rem) with the six Auto Room tasks (`src/lib/room.ts`): official description as text, affected, weakness type (+ "inferred from the description" / parent-CWE notes, MITRE CWE links), lab placeholder (Simulation or Analyst Lab), detect/fix (vendor fix + MITRE CWE mitigations), https-only references. TaskPanel got an optional controlled mode (TaskList click and `#task-<id>` open a task). Progress (all tasks "Not started") is T14.
  Static rooms: `pages/room/[id].astro` pre-renders every KEV + Featured CVE of the data folder named by **`CVEPIC_DATA_DIR`** at build time (`src/lib/build-data.ts`, T09 client over files; unset = none; unreadable or a listed ID without a record = build fails). Other IDs (decision): `pages/404.astro` hosts `ClientRoom`, because GitHub Pages serves `404.html` for any missing path, so every room keeps the `/room/<id>/` URL (HTTP status 404, `noindex`); it shows loading / room / "Room not found" / rejected / failed, else "Page not found". CI build and the build test use the golden sample data (6 static rooms); Lighthouse now also checks a room and 404.html (accessibility 1.0). JS: static room and 404 page well under 200 KB (build test). 422 Vitest tests (93 new).
  Left out / for later: **T25 must build with `CVEPIC_DATA_DIR` pointing at the day's `build/data`** (not tried on the full real data: about 1,500 KEV pages); Featured rooms use the Auto template until their hand-written content exists; the mobile task list is stacked, not folded; Concept Room links wait for those rooms.
- 2026-12-24 · T14 · `QuestionBox` (short text, multiple choice as a radio fieldset, flag; Check + Hint buttons; feedback = text + check/cross icon in a `role="status"`; learner input never echoed) on `src/lib/answers.ts` (`normaliseAnswer` trim/lowercase/collapse spaces, `hashAnswer` = hex SHA-256 of salt + normalised answer via SubtleCrypto, 200-char cap) and `src/lib/questions.ts` (Auto Room questions: ID year, KEV yes/no, meaning of the CVSS `AV:` part (v2/v3.x/v4.0; unreadable vector = no question), CWE ID (any listed plain CWE, with or without "CWE-"); never versions/vendors; points easy 10 / medium 20 / hard 30, hint costs half; Auto Rooms are easy). Room: questions under Summary and Weakness, task status (done = all questions solved, or opened for tasks without questions; open = in progress), ProgressBar, room points, "Room complete". `src/lib/progress.ts`: IndexedDB via `idb-keyval` 6.3.0 (one key, validated on read, merged on load), export file `{format:"cvepic-progress",version:1,exported,rooms}`, import size-capped (1 MB, checked before reading), strict shape (exact keys, CVE-ID / question-ID patterns, Object.prototype names refused, whole-number points 0–1000, known task IDs, real dates), rebuilt from known fields and merged (nothing removed). `/me` (`MyProgress` island, `noindex`, nav link "My progress"): total points, completed and in-progress rooms, Export/Import. 527 Vitest tests (105 new; fake-indexeddb 6.2.9 dev-only); Lighthouse accessibility 1.0 on `/me/` (added) and the room.
  How "no plain answers in the built JS" holds: Auto Room answers are facts of the record, so they are never in the code or the static HTML: questions are generated in the browser, every answer is hashed at once with a random per-load salt, and the question objects the UI holds carry only `salt` + hashes (tested: exact keys, no text answer in the JSON). The build test checks that no typed answer (year, CWE IDs) of any of the 6 static rooms is a literal in any built JS file, and that room/404 HTML has no prompts, salts, hashes or question elements. Honest limits: the answers are also shown on the same page (Facts panel, badges) because the room teaches reading the record, and choice answers can be worked out from the record by the code that builds them; hashing stops reading an answer key, not deduction. Small answer spaces (yes/no, years) are not secret from brute force; nothing here is a security boundary (no accounts, no leaderboard).
  Decisions / left out: Auto Room difficulty = easy; hint cost = half the points; tasks without questions count as done when opened (T19 adds Analyst Lab questions to the lab task); import merges (best points, all hints) rather than replaces; no "delete all progress" button and no badges/streak (Phase 2). Hand-written rooms (T20–T22) will need a way to produce `hashAnswer` values for their answers (not built here).
- 2026-12-24 · T15 · `engines/core/`: `scenario.ts` (DESIGN §8.1 types + hand-written validator, no Ajv; returns a frozen copy with known keys only; goto targets and matcher names checked) and `scenario.schema.json` (same fixtures checked by pytest/jsonschema and Vitest); `matchers.ts` (frozen named registry; unknown or throwing matcher = no match); `runner.ts` (pure `startRun`/`step`/`setFixed`; first matching rule wins; flag kept once revealed; inputs cut at 500 chars; Fixed mode blocks every rule that names a matcher, no state change, no flag); `FakeBrowser`, `FakeTerminal` (`role="log"`, line kinds by prefix words), `FixedModeToggle` (`role="switch"`, state in words), `FlagReveal` (live region); strings under `engine.*` in en.json.
  Lint: `engines/eslint.config.js` = site rules + ban on fetch/XMLHttpRequest/WebSocket/EventSource/importScripts/sendBeacon/eval/Function/document.cookie (also via window/globalThis/self and `["…"]`) and dynamic `import()`; `npm run lint` = `eslint . ../engines && astro check` (tsconfig includes `../engines`, preact resolved from site via `paths` + Vite `resolve.dedupe`). Tests in `site/tests/engines/` (96 Vitest, 14 pytest): 624 Vitest, 1230 pytest.
  Left out: no real engine and no lab wired into rooms (T16–T19); `show` ids are drawn by each engine; the flag is shown as plain text and checked via QuestionBox when an engine wires it up.
- 2026-12-24 · T16 · `engines/sqli/`: made-up "Quillmoor Library" (shelf search + staff sign-in) in a FakeBrowser; `analyse.ts` = one-pass toy reader of `'<value>'` (`''` escape, standard `--` comment only, OR/AND with SQL precedence, TRUE/FALSE, `=`; anything else = syntax error; no regex, nothing runs); matchers `quote-breaks-query`, `always-true`, `comment-truncation`; `scenario.json` start → quote-found → rows-found → done (every state answers as the toy app really would; flag only on signing in via comment truncation or an always-true password); the simulated query is shown as text with the learner's part marked (underline + bold), Fixed mode shows `?` placeholders with the values listed apart and blocks every path (tested per state and per rule). Room task 4 shows the lab when `engine === "sqli"` (golden CVE-2024-6670 in Room and the static build); other engines keep the placeholder. 675 Vitest, 1232 pytest (default scenario checked against the schema); all JS of the built site ≈ 120 KB.
  Decisions / left out: the flag is shown by `FlagReveal`, **not** asked in a QuestionBox: the flag lives in the scenario JSON (DESIGN §8.1), so a flag question would put a plain answer in the built JS (T14's tested rule); the lab task stays "done when opened" and earns no points. Lab state is not saved across reloads. DESIGN §8.1's "Auto Room inserts the CVE's product name" is not done (the lab stays fully made-up). App texts live in en.json (`engine.sqli`), lab explanations in the scenario (T15 design); SQL text is code in `SqliLab.tsx`.
- 2026-12-24 · T17 · `engines/xss/`: made-up "Fernhollow Recipe Board" (`fernhollow.example`, recipe search = reflected, comment box = stored) in a FakeBrowser; `analyse.ts` = one-pass, regex-free toy tag reader (text/tag tokens, attribute names; an unfinished tag swallows the rest, so it stays linear); `encode.ts` = HTML output encoding; matchers `html-tag`, `script-tag`, `event-handler`; `scenario.json` start → markup-found → reflected-found → done (flag only from a stored script). `XssLab.tsx` draws tags as labelled text badges, a "script" as a fake pop-up the lab draws itself (closable by keyboard), and the simulated page source as text with the learner's part marked; Fixed mode shows the encoded source and plain text, blocks every path (tested per state and per rule) and mentions CSP. A test renders 12 markup shapes in both fields and both modes and asserts only the lab's own elements/attributes exist, no `on*` attributes, no `<` in attribute values, the literal text is shown, nothing runs. Room task 4 shows the lab for `engine === "xss"` (golden CVE-2020-11023 in Room, build and lighthouserc; a11y 100). 719 Vitest, 1233 pytest; Room island ≈ 52 KB, all built JS ≈ 139 KB.
  Decisions / left out: same as T16 (flag shown by `FlagReveal`, not asked; lab state not saved; no CVE product name in the lab). The toy reader ignores HTML comments, entities, `javascript:` URLs and other contexts (attribute, URL, script) on purpose: the lab teaches the concept, not bypasses. Up to 5 learner comments are kept in memory; Fixed mode applies to saved comments too, because encoding happens when the page is drawn.
- 2026-12-24 · T18 · `engines/traversal/`: made-up "Thistledown Print Shop" download page (`thistledown.example/download?file=…`) in a FakeBrowser; `fs.ts` = in-memory fake disk of 5 invented files under `/thistledown/` (downloads, private, vault; texts in en.json) + the fixed app's allow-list; `resolve.ts` = regex-free join + normalise (`/` only separator, `.`/`..` steps, never above `/`, nothing decoded); matchers `dot-dot-segment`, `outside-base`, `secret-file`; `scenario.json` start → dots-found → escaped → done (flag only from the vault file). `TraversalLab.tsx` shows the built path with the learner's part marked and a FakeTerminal server log (joined + resolved path); Fixed mode shows normalised path, inside-folder check, allow-list check and the allow-list, refuses every path not offered and blocks every rule (tested per state and per rule). Tests check the fake disk holds exactly the invented paths and no well-known real system/server file names. Room task 4 shows the lab for `engine === "traversal"` (golden CVE-2021-41773 in Room and build tests; Lighthouse a11y 1.0 on that room). 765 Vitest, 1234 pytest; Room island ≈ 65 KB, well under 200 KB (no lazy loading needed).
  Decisions / left out: same as T16/T17 (flag shown by `FlagReveal`, not asked; lab state not saved; no CVE product name in the lab). On purpose no encoding, backslash, absolute-path or OS-specific tricks: the lab teaches the concept (input joined into a path) and the fix (normalise, check base folder, allow-list). The fixed app's allow-list compares the exact name, so even `leaflets/../price-list.txt` is refused. All static golden rooms now have a lab, so the "placeholder" tests use a `uaf` sample record.
- 2026-12-24 · T19 · `engines/analyst/`: `cvss.ts` (v2/v3.0/v3.1/v4.0 base metrics + meanings; other parts kept as text; missing/unknown/broken = no questions, never throws), `distractors.ts` (record CWE once + up to 3 real, non-deprecated weaknesses: siblings, children, parents, parents' siblings, then by distance, lone CWEs fall back to top-level ones; real MITRE 5.1 list: all 1,416 entries get 4 options), `tasks.ts` (4 lab tasks: CVSS breakdown asks AC + PR/Au; description asks who writes it (the CNA) and the attack vector checked against the CVSS AV; MITRE name of the CWE; KEV evidence vs EPSS estimate; opaque `choice-N` option values, hashed via T14; never versions/vendors), `AnalystLab.tsx` (native `<details>` per metric, "No simulation exists yet…" notice, inferred note, REJECTED notice). Room: lab task = Analyst Lab for `engine: null`, questions grouped per lab task (`Question.group`), points/hints/progress from T14. axe-core 4.14.1 (dev, pinned) runs in Vitest/jsdom on the opened lab (contrast left to Lighthouse). 915 Vitest, 1239 pytest; all built JS ≈ 173 KB, Lighthouse a11y 1.0 on every listed page.
  Decision (CWE names/families): the pipeline now also writes `cwe.json.gz` (MITRE names, kind, status, view-1000 parents; `cwe.schema.json`, validated, golden refreshed, ≈ 28 KB gzip on real data), loaded by the site only for an Analyst Lab room that names a CWE; no data committed, `schemaVersion` 1 changed in place (nothing shipped, §16.8 precedent; DESIGN §6 updated). Left out: no static Analyst Lab room in the golden build (all 6 KEV/Featured rooms have engines), so Lighthouse does not see the lab (axe in jsdom does); rooms whose engine has no lab yet (cmdi, auth-idor, ssrf, …, ≈ 18% of rooms) keep the placeholder, not the Analyst Lab; the fixed "who writes the description" question's answer is necessarily in the code (like T14 choice answers, it can be deduced).
- 2026-12-24 · T20 · Room format = YAML frontmatter (`format: 1`, id = file name, type = folder, difficulty, `cve`/`engine`/`scenario` (Featured: all three, DESIGN §9.2 task order), sources, tasks → questions with `salt` + T14 `hashAnswer` hashes) + a Markdown body with one `##` section per task. `site/scripts/content/check.ts` + `npm run content:check` (strict keys, no YAML aliases, every question answered, choice = exactly one option hashes to an answer, every room cites ≥ 1 https source, no raw HTML, links: https + well-formed + not on `pipeline/exploit_hosts.txt`, relative `.md` files and `#task-<id>` resolve, site routes known; no network) and `npm run content:hash -- "answer"` (Node type stripping, imports T14's `answers.ts`, never prints the plain answer). Templates `content/templates/{featured,concept}.md` (valid, checked), fixtures `site/tests/fixtures/content/{valid,broken}`, `docs/writing-guide.md` (format, ethics rules, DESIGN §9.6 checklist), CI step. 946 Vitest (31 new; the broken room fails with 6 path + line messages, the CLI exits 1), 1239 pytest.
  Decisions: `yaml` 2.9.1 (already in the tree via Astro/Vite) pinned as a devDependency; every room type must cite a source (not only Featured); room pages will be `/<fundamentals|concepts|featured>/<id>/` (the checker accepts those links; T21/T22 must render them there, with `room.ethics`, without raw HTML); checker messages are developer output, not UI strings, so not in en.json. Left out: no rendering of content rooms (T21/T22), no online link check (owner opens sources in review), no path/glossary file format (T21), exploit *path* rules (`exploit_paths.yaml`) not applied to room links, only the host list.
  Review fixes: links whose text wraps onto the next line are now checked (were skipped); `--content` with a missing folder exits 2 (it passed with "0 rooms OK"; relative paths resolve from `site/` under `npm --prefix site`). Note for T21/T22: the checker treats bare `www.host` as text; the room renderer must not GFM-autolink it.
- 2026-12-24 · T21 · 4 Fundamentals rooms (`content/fundamentals/`, hashed questions, official cve.org / FIRST / MITRE CWE / CISA sources) at `/fundamentals/<id>/` and the Beginner path (`content/paths/beginner.yaml`, new path format) at `/paths/beginner/`. Safe Markdown subset → text-node tree → Preact (`src/lib/markdown.ts`, `RoomText`; never raw HTML, no bare-URL autolinks); the build runs the content:check rules on every room (`src/lib/content.ts`); `ContentRoom` island reuses TaskList/TaskPanel/QuestionBox; progress keys `<folder>/<id>` (store + import accept them; /me lists them by title); content:check accepts `/paths/<id>/` links. 1012 Vitest, 1239 pytest; Lighthouse a11y 1.0 on the new pages. WAITING FOR HUMAN (checklist under the ticket).
- 2026-12-24 · T21 review · Sources checked online. Fixed: `first.org/epss/model` was a dead link (404), now the EPSS FAQ, and the percentile wording follows the FAQ ("higher than"); BOD 22-01 was revoked by BOD 26-04 (June 2026), so the KEV room now cites BOD 26-04; CVSS v4.0 risk sentence and "owned and managed by FIRST" reworded to match their sources. All 19 answer hashes verified against the intended answers. Note (out of scope): `pipeline/tests/fixtures/feeds/kev.json` and any later text naming BOD 22-01 are fixture data, left as is.
  Decisions / left out: Featured CVEs link to their Auto Rooms at `/room/<id>/` until T22; the path page shows no per-room progress and there is no `/paths/` index yet (nav link still 404s; DESIGN puts `/paths` in Phase 2); every body link to an external site must also be in `sources` (tested on real content, not enforced by content:check); room answer hashes are in the page props by design (writing guide §3), unlike Auto Rooms.
- 2026-12-24 · T22 · 3 Featured rooms (`content/featured/cve-2024-6670|cve-2020-11023|cve-2021-41773.md`: 8 tasks, 9 hashed questions each, official sources only) with a tailored scenario each (`<id>.scenario.json`: same made-up app and same answer per input as the engine default, tested; story-tied explanations, own flag and flag path; Fixed mode blocks every rule in every state). `/featured/<id>/` = `FeaturedRoom` island (ContentRoom + the engine Lab with the room's scenario, re-validated in the browser; labs got an optional `scenario` prop); `content.ts` validates the scenario at build time and adds `featuredRoomHrefs`; Beginner path, Home Featured row and static Auto Rooms link to the Featured rooms (Auto Rooms stay). 1085 Vitest, 1243 pytest; Lighthouse a11y/best practices 1.0 on the 3 pages. WAITING FOR HUMAN (checklist under the ticket).
  Decisions / left out: labs keep the engines' existing fictional apps and UI (a new fictional UI per room would be new engine views; not built); lab task has no question (flag shown, not asked, T16 rule), so its flag is in the page props; no glossary entries (no glossary format yet); the 404-page client Auto Room has no Featured link (static Auto Rooms do).
- 2026-12-24 · T23 · `/about/` (static, strings in `about.*` of en.json): how it works (daily pipeline → static JSON → browser simulations, progress in IndexedDB, official text kept separate), the four sources each with source + terms link (CVE Program Terms of Use, `cisagov/kev-data` CC0 1.0, EPSS FAQ attribution request, CWE Terms of Use + MITRE's copyright designation and licence verbatim, as T04 noted), ethics notice, exact trademark line + not-affiliated note, licences (MIT, CC BY 4.0 for `content/`, data under sources' terms, OFL files for Inter/JetBrains Mono), security reporting. `src/lib/sources.ts` shared with the footer, which gains an About link. `SECURITY.md` extended (report URL, scope); `public/.well-known/security.txt` (RFC 9116: Contact = GitHub advisory form, Expires 2027-12-01, Policy, `en`; no Canonical). About in CSP, external-link, JS-budget build tests and `lighthouserc.json` (accessibility 1.0, best practices 1.0). 1109 Vitest tests, 1243 pytest.
  Left out / for the owner: GitHub private vulnerability reporting is **off** on the repo (API: `enabled: false`), so the report link 404s for others until it is turned on (Settings → Code security). A Pages project site serves the file at `/cvepic/.well-known/security.txt`, not at the domain root RFC 9116 tools check (documented in SECURITY.md); renew `Expires` yearly. The cve.org terms page renders by script only, so its URL was confirmed through the cvelistV5 README, not the page text.
- 2026-12-24 · T24 · Playwright 1.66.1 + @axe-core/playwright 4.14.1 (`npm run e2e`, `tests/e2e/`): Home → search → Explore (year filter) → room → Simulation Lab used → wrong then right answer → solved after reload and listed on `/me`; theme toggle persists across reload/pages; Pixel 7: no sideways scroll on 7 pages, nav/theme/search/room question usable by touch; axe (WCAG 2.2 AA + best practice) on Home/Explore/Auto/Featured/`/me` in both themes and with 4 labs open: no serious/critical. Every request off localhost is aborted and fails the test. Site served by `scripts/serve.ts` (no deps; dist + golden data at `/data/`, 404.html like Pages; unit-tested incl. traversal).
  LHCI now runs on that server, 3 runs median, filesystem upload: performance ≥ 0.90, accessibility ≥ 0.95, `resource-summary:script:size` ≤ 200 KB on 14 pages. Real problem found and fixed: web-font swap shifted the page (CLS up to 0.38, perf 0.82); Inter 400/600/700 are now preloaded at the top of `<body>` (after the CSP meta; build-tested). ci.yml: new `browser` job (chromium only, `--with-deps`, no new actions, `contents: read`). Verified locally (all green); **CI confirmation pending push**.
  Left out / notes: Home and `/me` still have CLS ≈ 0.13 from data loading in (scores ≥ 0.95, not fixed); no Playwright browser cache in CI (would need a new action); locally the Playwright Chromium download stalled, so local runs used `PW_CHANNEL=chrome`.
- 2026-12-24 · T25 plan · `.github/workflows/deploy.yml` (push to main, Daily data `workflow_run` success, manual): build job gets the newest unexpired `data` artifact of a successful Daily data run (else runs the pipeline), builds the site with `CVEPIC_DATA_DIR` and base `/<repo>/` (new `CVEPIC_BASE`, default `/`), copies data to `dist/data/`, validates data + deploy size of the whole site, uploads the Pages artifact (hidden files on, for `.well-known/`). Deploy job gated on repo variable `CVEPIC_DEPLOY == 'true'` (unset now, Pages off: nothing deploys). Footer "last updated" from `meta.json.gz` at build time. Tests first (workflow rules in pytest, base + footer in Vitest); full-size local build from `.cache`; README go-live steps. Status WAITING FOR HUMAN (live checks).
- 2026-12-24 · T25 · `.github/workflows/deploy.yml` as planned: top-level `permissions: {}`; `build` (`contents: read`, `actions: read`, automatic token only) finds the newest unexpired `data` artifact (the triggering run after Daily data; else the newest successful run), falls back to `pipeline.run all` with a restore-only cache, builds with `CVEPIC_DATA_DIR=../build/data` and `CVEPIC_BASE` (`vars.CVEPIC_BASE` or `/<repo>/`), copies data to `dist/data/`, runs `validate --deploy-dir site/dist`, warns on data older than 2 days, uploads the Pages artifact (`include-hidden-files` for `.well-known/`, 1 day); `deploy` (`pages`/`id-token: write`, `environment: github-pages`) only `if: vars.CVEPIC_DEPLOY == 'true'`; concurrency `pages`, never cancelled. New pins verified against the action repos: download-artifact v8.0.2, cache/restore v6.1.0, upload-pages-artifact v5.0.1, deploy-pages v5.0.1. `src/lib/base.ts` (`siteBase`, validated) sets Astro `base`; footer shows `<time>` of `meta.json.gz` `updated` at build time (`loadDataUpdated`; build fails if meta is unreadable). README: Deploy section, failure emails, go-live steps. Tests: 8 new workflow tests (gate, permissions, triggers, steps), `siteBase`/`loadDataUpdated` units, footer date on every built page, and a second build with base `/cvepic/` (every same-site URL and CSS `url()` starts with the base). 1141 Vitest, 1253 pytest.
  Full-size local run (real `.cache` of 2026-12-24): pipeline build 453,546 records, 27,743 files, 101.1 MB; site build with that data and base `/cvepic/` 20 s, 1,880 pages (1,867 static rooms); validate of the whole deploy 171 s: 29,657 files, 156.3 MB (16% of the 1 GB Pages limit). Not done: no deploy (owner gate; Pages off), so the live criteria stay open. Found: Vitest puts `BASE_URL=/`, `NODE_ENV=test` etc. into `process.env`, which a child `astro build` inherits (the existing T08 build test builds in dev JSX mode with local paths in the JS); the new base build strips them, the old one is unchanged (out of scope).
