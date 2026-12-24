# CLAUDE.md — CVEpiC

Read this file at the start of every session. It is the standing brief for this repository.

## What we are building

CVEpiC is a free, TryHackMe-style learning website with one "room" for every published CVE.
Hands-on labs run **entirely in the browser as simulations** (fake app + fake terminal).
There is **no running server and no paid service**: a daily GitHub Actions pipeline turns
public data into static JSON files, and the static site (GitHub Pages) reads them.

Audience: students and researchers, security professionals, the general public.
Full design: `docs/DESIGN.md` (exported from the design doc). Work plan: `docs/PLAN.md`.

## How we work (non-negotiable)

1. **One ticket per session.** Open `docs/PLAN.md`, do only the ticket you were given.
   Do not start the next ticket, even if it looks small.
2. **Test first.** For every behaviour: write a failing test, make it pass, refactor.
3. **Definition of done = the ticket's acceptance criteria**, all checked, and
   `npm test` / `pytest` / lint all green. Show the command output as evidence.
4. When done: tick the ticket's checkboxes in `docs/PLAN.md`, set its status to `DONE`,
   add a 2–4 line note under "Log" (what was built, anything left out), then make
   **one commit** named `T<nn>: <title>`. Then stop and summarise for the human.
5. If a ticket is unclear, contradicts the design, or needs a decision only the owner can
   make: **stop and ask**. Do not guess on scope, data sources, or licences.
6. Tickets marked `HUMAN REVIEW` end with a list of things for the owner to check.
   Stop there; never mark them DONE yourself.
7. Keep changes inside the ticket's scope. Note other problems in the Log instead.

## Stack

| Part | Choice |
| --- | --- |
| Data pipeline | Python 3.12, `pytest`, `jsonschema`, `requests` |
| Site | Astro (static output) + Preact islands + Tailwind CSS + TypeScript |
| Search | MiniSearch, in the browser, over prebuilt index files |
| Progress storage | IndexedDB (via `idb-keyval`), export/import as JSON |
| Tests | pytest, Vitest + Testing Library, Playwright + axe-core, Lighthouse CI |
| Hosting / CI | GitHub Pages, GitHub Actions (public repo = free) |

Do not add other frameworks, databases, paid APIs or AI APIs. Ask first if you think one is needed.

## Repository layout

```
pipeline/      Python data pipeline (sources/, tests/fixtures/, vendor_aliases.yaml)
engines/       Simulation engines in TypeScript (core/, sqli/, xss/, traversal/, analyst/, cwe-map.json)
content/       Markdown rooms: fundamentals/, concepts/, featured/, templates/, paths/, glossary/, i18n/
site/          Astro site (src/pages, components, layouts, lib) and its tests
docs/          DESIGN.md, PLAN.md, spike-report.md, writing guide
.github/workflows/  ci.yml, daily-data.yml, deploy.yml
```

## Data rules

- Sources: CVE List V5 (github.com/CVEProject/cvelistV5), CISA KEV, FIRST EPSS, MITRE CWE.
  Attribute all four in the footer and About page.
- Never commit generated data (`/data` build output) to git. It is built in CI and deployed.
- CVSS: prefer the CNA's score; fall back to other ADP/NVD scores only if present. Record which.
- Treat every field from a source as **untrusted text**: strip HTML in the pipeline,
  render as text in the site. Reference links: stored as `https://` only; rewrite `http://`
  to `https://`, then de-duplicate (other schemes are dropped).
- Every record carries `schemaVersion`. Changing the schema = bump it and update the JSON Schema.

## Security rules for the site itself

- No `innerHTML`, `dangerouslySetInnerHTML`, `eval`, `new Function` anywhere in the site.
- Strict CSP: `default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'`.
  No inline scripts. No third-party scripts or fonts from CDNs (self-host fonts).
- Simulation engines must not call `fetch`, `XMLHttpRequest`, `WebSocket`, `eval`, or touch
  `document.cookie`. An ESLint rule enforces this for `engines/`.
- GitHub Actions: pin every action to a commit SHA, set minimal `permissions`, no secrets.

## Content and ethics rules (apply to code AND content)

- This is an educational site. Simulations teach the **concept** of a weakness class
  inside **fictional apps** (invented names, invented UI).
- Never write or link working exploit code, proof-of-concept code, or step-by-step attack
  instructions against real software or a real CVE. Link official advisories and patches only.
- Every room shows: "For learning only. Trying this on systems you do not own or have
  permission to test is illegal."
- Every factual claim in a hand-written room links to an official source.
- No real company logos or famous vulnerability logos.
- Footer and About must say: "CVE is a registered trademark of The MITRE Corporation.
  CVEpiC is not affiliated with MITRE or the CVE Program."

## Language

UI and content are English for now. **All UI strings live in `content/i18n/en.json`**
from day one (no hard-coded UI text in components), so Bangla (`bn.json`) can be added later.

## Commands (fill in as tickets create them)

```
pip install -e ".[dev]"          # pipeline dev tools (in a venv)
pytest pipeline/                 # pipeline tests
ruff check .                     # Python lint
python -m pipeline.run --sample all  # run pipeline on fixtures
python -m pipeline.run fetch     # real fetch of all 4 sources into .cache/ (first run ~720 MB)
python -m pipeline.run build     # normalise, map engines, write static files to build/data/
python -m pipeline.run validate  # check build/data: schemas, today's date, record count, deploy size
python -m pipeline.run all       # fetch + build + validate (what the daily workflow runs)
python -m pipeline.run --sample build --out pipeline/tests/golden/data --date 2026-12-24
                                 # refresh the golden snapshot after an intended change
npm --prefix site ci             # install site deps (Node >= 22.23; CI uses 24)
npm --prefix site run dev        # local site
npm --prefix site run lint       # ESLint on site/ + engines/ (innerHTML/eval ban; engines: no network/cookies) + astro check
npm --prefix site test           # unit tests (Vitest; also builds once and checks the output)
npm --prefix site run build      # static build
CVEPIC_DATA_DIR=../build/data npm --prefix site run build  # + static KEV/Featured rooms from that data
npm --prefix site run serve      # serve site/dist on 127.0.0.1:4321, golden data at /data/ (CVEPIC_DATA_DIR overrides)
npx --prefix site playwright install chromium   # once, for e2e (or run e2e with PW_CHANNEL=chrome)
npm --prefix site run e2e        # Playwright + axe-core on the built site (build with the golden data first)
npm --prefix site run lhci       # Lighthouse CI on the built site (perf >= 90, a11y >= 95, JS <= 200 KB)
npm --prefix site run content:check  # check hand-written rooms in content/ (no network)
npm --prefix site run content:hash -- "answer" ["other answer"]  # salt + answer hashes for a question
npm --prefix site run gen:types  # regenerate site/src/lib/data-types.ts after a JSON Schema change
```
