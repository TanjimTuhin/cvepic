# fixtures

Small recorded source files used by tests instead of the network.

- `cves/`: 13 real CVE JSON 5 records from CVE List V5, copied unchanged. `cves/manifest.json`
  says why each one was chosen. CVE records are provided under the
  [CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse).
- `cvelist/`: small zips shaped like the real cvelistV5 release assets (baseline zip-in-zip,
  hourly delta, end-of-day delta, plus broken ones), built from `cves/` by
  `cvelist/make_fixtures.py` (re-run it to rebuild them byte for byte).
  `release_real_1700Z.json` is a trimmed copy of a real GitHub release API response.
