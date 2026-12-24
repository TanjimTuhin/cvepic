# fixtures

Small recorded source files used by tests instead of the network.

- `cves/`: 15 real CVE JSON 5 records from CVE List V5, copied unchanged. `cves/manifest.json`
  says why each one was chosen. CVE records are provided under the
  [CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse).
- `cvelist/`: small zips shaped like the real cvelistV5 release assets (baseline zip-in-zip,
  hourly delta, end-of-day delta, plus broken ones), built from `cves/` by
  `cvelist/make_fixtures.py` (re-run it to rebuild them byte for byte).
  `release_real_1700Z.json` is a trimmed copy of a real GitHub release API response.
- `feeds/`: cut-down copies of the real files of 2026-12-23, entries copied unchanged and
  rebuilt by `feeds/make_fixtures.py` from a real download:
  - `kev.json`: [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
    catalog 2026.12.23, the 7 entries for the fixture CVEs plus CVE-2021-44228
    (`count` set to 7 to match).
  - `epss.csv.gz`: [FIRST EPSS](https://www.first.org/epss/) scores of 2026-12-23, rows for the
    12 fixture CVEs that have a score plus CVE-1999-0001. The two records added in T06
    (CVE-2021-22674, CVE-2021-24869) have no row: the EPSS file was not re-cut, so they also test
    a CVE without an EPSS score.
  - `cwec.xml.zip`: [MITRE CWE](https://cwe.mitre.org/) v5.1: the fixture CVEs' CWEs and their
    view-1000 ancestors, CWE-1187 (deprecated), grouping CWE-264 and view 1000. The
    [CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html) require every copy to carry
    MITRE's copyright designation and licence: they are in an XML comment at the top of the file
    and in `CWE-NOTICE.txt`.
