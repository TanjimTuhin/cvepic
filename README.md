# CVEpiC

CVEpiC is a free, TryHackMe-style learning website with one "room" for every published CVE.
Hands-on labs run entirely in the browser as simulations of fictional apps; nothing attacks
real software. A daily GitHub Actions pipeline turns public vulnerability data into static
JSON files, and a static site on GitHub Pages reads them. There is no server and no paid service.

> For learning only. Trying this on systems you do not own or have permission to test is illegal.

## How to run

Requirements: Python 3.12, Node.js 20 or newer.

```sh
python -m venv .venv
.venv/bin/pip install -e ".[dev]"       # Windows: .venv\Scripts\pip install -e ".[dev]"
pytest pipeline/                        # pipeline tests
ruff check .                            # Python lint
npm --prefix site test                  # site tests (placeholder until T08)
```

More commands are listed in `CLAUDE.md` as later tickets add them. The build plan is in `docs/PLAN.md`.

## Deploy

Two workflows publish the site; no data is ever committed to git.

1. **Daily data** (`.github/workflows/daily-data.yml`, 03:17 UTC and by hand) fetches the four
   sources, builds `build/data/` and validates it, then uploads it as the artifact `data` (kept 7 days).
2. **Deploy** (`.github/workflows/deploy.yml`) runs on every push to `main`, after each successful
   Daily data run, and by hand. Its `build` job downloads the newest `data` artifact (or runs
   the pipeline itself if none is left, or if `pipeline/` changed since that artifact was built), builds the site with that data (`CVEPIC_DATA_DIR`, so
   every KEV and Featured CVE gets a static room and the footer shows the data date) under the
   base path `/<repo>/`, copies the data to `dist/data/`, checks the data and the size of the
   whole site (warning over 800 MB, failure over 900 MB; the Pages limit is 1 GB) and uploads the
   Pages artifact. Its `deploy` job publishes that artifact with `actions/deploy-pages`.

**The deploy job runs only when the repository variable `CVEPIC_DEPLOY` is `true`.** Without
it, every run builds and checks the site but publishes nothing.

When a workflow run fails, GitHub emails the person who triggered it (for scheduled runs: the
person who last changed the schedule) by default. Check *Settings → Notifications → Actions*
on your GitHub account if you do not get these emails.

### Going live (owner, once)

1. *Settings → Pages → Build and deployment → Source*: choose **GitHub Actions**.
2. Turn on the deploy job: *Settings → Secrets and variables → Actions → Variables → New
   repository variable*, name `CVEPIC_DEPLOY`, value `true`
   (or `gh variable set CVEPIC_DEPLOY --body true`).
3. *Settings → Code security*: enable **Private vulnerability reporting** (the security
   contact in `SECURITY.md` and `/.well-known/security.txt` points there).
4. *Actions → Deploy → Run workflow* (or push to `main`, or wait for the next Daily data run).
5. Open <https://tanjimtuhin.github.io/cvepic/> and check it (`docs/PLAN.md`, T25).

To stop publishing, set `CVEPIC_DEPLOY` to anything else (or delete it); to take the site down,
*Settings → Pages → Unpublish*. On a custom domain, set the repository variable `CVEPIC_BASE`
to `/` (the default base is `/<repo>/`).

## Data sources and attribution

CVEpiC is built from these public sources:

- **CVE List V5**: the CVE Program, <https://github.com/CVEProject/cvelistV5>
- **CISA Known Exploited Vulnerabilities (KEV) Catalog**: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
- **FIRST Exploit Prediction Scoring System (EPSS)**: <https://www.first.org/epss/>
- **MITRE Common Weakness Enumeration (CWE)**: <https://cwe.mitre.org/>

CVE is a registered trademark of The MITRE Corporation.
CVEpiC is not affiliated with MITRE or the CVE Program.

## Licence

Code is under the MIT licence (`LICENSE`). Written content in `content/` is under
CC BY 4.0 (`content/LICENSE`). Data from the sources above stays under each source's own terms.
