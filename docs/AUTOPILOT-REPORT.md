# Autopilot report

_Status summary is written here when the autopilot stops._

## Start check

- Daily data run 51561992590: **success** (2026-12-24). T07 was already DONE; started at T09.

## Decisions for the owner

- T09: own small JSON-Schema→TS type generator (`npm --prefix site run gen:types`) instead of a new dependency.
- T09: the site checks only the outer shape of data files, not the full JSON Schema (Ajv uses `new Function`, banned by CLAUDE.md/CSP); the pipeline validate step checks every file fully.
- T09: data base URL from `PUBLIC_DATA_BASE_URL` at build time, default `<base>/data/`; 10 MB cap on decompressed files; 404 = not-found, other HTTP errors = network.

## Ticket summaries

### T09 — Data client library · DONE
- `site/src/lib/data.ts`: typed getters returning `{ok,value}|{ok,error}`, gzip or plain JSON, cache, path checks; 161 site tests green.
- Review found one bug (non-array `cves` in vendor files) and fixed it with a test.
- Commits 5efa7c2, af90e9c.
