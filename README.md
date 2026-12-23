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
