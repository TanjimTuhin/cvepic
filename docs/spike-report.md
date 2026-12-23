# Data spike report (T01)

Throwaway measurements of the real data, made by `spike/spike.py`. Sections 9 and 10 are written by hand from these numbers.

<!-- generated:start -->
## Data used

| Source | Version / date |
| --- | --- |
| CVE List V5 baseline | `2026-12-23_all_CVEs_at_midnight.zip.zip` (newest record `dateUpdated` 2026-12-23T00:00:10Z) |
| CISA KEV | catalog 2026.12.22 (1,863 entries) |
| FIRST EPSS | `#model_version:v2026.06.15,score_date:2026-12-23T12:00:20Z` (433,425 scores) |
| MITRE CWE | CWE list v5.1 |
| Report generated | 2026-12-23 17:25 UTC |

## 1. CVE records

Total records: **452,778**

| State | Count | Share |
| --- | --- | --- |
| PUBLISHED | 433,205 | 95.7% |
| REJECTED | 19,573 | 4.3% |

By year of the CVE ID (all states):

| Year | Count |
| --- | --- |
| 1999 | 1,579 |
| 2000 | 1,243 |
| 2001 | 1,556 |
| 2002 | 2,393 |
| 2003 | 1,556 |
| 2004 | 2,707 |
| 2005 | 4,770 |
| 2006 | 7,145 |
| 2007 | 6,580 |
| 2008 | 7,179 |
| 2009 | 5,054 |
| 2010 | 5,251 |
| 2011 | 4,900 |
| 2012 | 5,946 |
| 2013 | 6,836 |
| 2014 | 9,011 |
| 2015 | 8,788 |
| 2016 | 10,658 |
| 2017 | 17,116 |
| 2018 | 17,823 |
| 2019 | 17,692 |
| 2020 | 21,146 |
| 2021 | 23,506 |
| 2022 | 27,645 |
| 2023 | 31,522 |
| 2024 | 39,393 |
| 2025 | 45,779 |
| 2026 | 117,994 |
| 2027 | 10 |

## 2. Size

| Measure | Raw | gzip |
| --- | --- | --- |
| Raw CVE JSON 5 files (as published) | 3,788.4 MB | — |
| Trimmed records (DESIGN §6) in 658 shards of ≤1000 IDs | 490.8 MB | 95.0 MB |
| Search index (`/data/index/{year}.json`: id, 80-char title, vendor, severity, KEV) | 59.6 MB | 12.4 MB |
| Largest single shard | 2.3 MB | 0.7 MB |
| Largest single year index | 15.9 MB | 3.6 MB |
| **Shards + index total** | **550.4 MB** | **107.4 MB** |

Against the 1 GB published-site limit: shards + index use **55.0%** of it at raw size. GitHub Pages counts files as stored (it gzips responses itself but does not serve pre-gzipped files with `Content-Encoding`), so the raw figure is the one that counts against the limit; the gzip figure is what a learner downloads.


## 3. CWE coverage (PUBLISHED records only)

| Measure | Count | Share of published |
| --- | --- | --- |
| Published records | 433,205 | 100% |
| At least one CWE ID (CNA or ADP) | 243,427 | 56.2% |
| At least one CWE ID from the CNA | 198,052 | 45.7% |
| Problem type given as text only (e.g. "NVD-CWE-noinfo", "n/a") | 168,846 | 39.0% |
| CWE IDs present but all Discouraged/Prohibited for mapping (categories, views, "Other"-style pillars) | 34,104 | 7.9% |

Top 25 CWEs (records may count under several):

| # | CWE | Name | Records | Share | MITRE mapping usage |
| --- | --- | --- | --- | --- | --- |
| 1 | CWE-79 | Improper Neutralization of Input During Web Page Generation | 33,400 | 7.7% | Allowed |
| 2 | CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | 14,335 | 3.3% | Allowed |
| 3 | CWE-862 | Missing Authorization | 12,001 | 2.8% | Allowed-with-Review |
| 4 | CWE-284 | Improper Access Control | 8,672 | 2.0% | Discouraged |
| 5 | CWE-416 | Use After Free | 7,553 | 1.7% | Allowed |
| 6 | CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | 7,374 | 1.7% | Allowed-with-Review |
| 7 | CWE-125 | Out-of-bounds Read | 6,846 | 1.6% | Allowed |
| 8 | CWE-352 | Cross-Site Request Forgery | 6,633 | 1.5% | Allowed |
| 9 | CWE-787 | Out-of-bounds Write | 6,453 | 1.5% | Allowed-with-Review |
| 10 | CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | 6,405 | 1.5% | Discouraged |
| 11 | CWE-20 | Improper Input Validation | 6,187 | 1.4% | Discouraged |
| 12 | CWE-78 | Improper Neutralization of Special Elements used in an OS Command | 5,608 | 1.3% | Allowed |
| 13 | CWE-74 | Improper Neutralization of Special Elements in Output Used by a Downstream Component | 5,392 | 1.2% | Discouraged |
| 14 | CWE-94 | Improper Control of Generation of Code | 5,269 | 1.2% | Allowed-with-Review |
| 15 | CWE-863 | Incorrect Authorization | 5,140 | 1.2% | Allowed-with-Review |
| 16 | CWE-122 | Heap-based Buffer Overflow | 4,613 | 1.1% | Allowed |
| 17 | CWE-121 | Stack-based Buffer Overflow | 4,487 | 1.0% | Allowed |
| 18 | CWE-918 | Server-Side Request Forgery | 4,154 | 1.0% | Allowed |
| 19 | CWE-639 | Authorization Bypass Through User-Controlled Key | 3,934 | 0.9% | Allowed |
| 20 | CWE-119 | Improper Restriction of Operations within the Bounds of a Memory Buffer | 3,844 | 0.9% | Discouraged |
| 21 | CWE-400 | Uncontrolled Resource Consumption | 3,824 | 0.9% | Discouraged |
| 22 | CWE-306 | Missing Authentication for Critical Functionality | 3,675 | 0.8% | Allowed |
| 23 | CWE-434 | Unrestricted Upload of File with Dangerous Type | 3,420 | 0.8% | Allowed |
| 24 | CWE-502 | Deserialization of Untrusted Data | 3,337 | 0.8% | Allowed |
| 25 | CWE-120 | Buffer Copy without Checking Size of Input | 3,329 | 0.8% | Allowed-with-Review |

## 4. Engine coverage (PUBLISHED records)

Direct = the record names that CWE. Via parents = the record's CWE, or any ancestor through `ChildOf` in CWE view 1000 (Research Concepts), is in the set.

| Engine set | Direct | Share | Via parents | Share |
| --- | --- | --- | --- | --- |
| (a) CWE-89, 79, 22 | 55,087 | 12.7% | 57,171 | 13.2% |
| (b) (a) + 78/77, 287/639/862 | 81,941 | 18.9% | 96,420 | 22.3% |
| (c) (b) + 918, 502/917, 787/120/125, 416 | 113,264 | 26.1% | 137,071 | 31.6% |

Per engine:

| Engine | CWEs | Direct | Share | Via parents | Share |
| --- | --- | --- | --- | --- | --- |
| xss | CWE-79 | 33,400 | 7.7% | 34,307 | 7.9% |
| auth-idor | CWE-287, CWE-639, CWE-862 | 18,965 | 4.4% | 30,925 | 7.1% |
| memory-overflow | CWE-787, CWE-120, CWE-125 | 16,344 | 3.8% | 25,865 | 6.0% |
| sqli | CWE-89 | 14,335 | 3.3% | 14,347 | 3.3% |
| cmdi | CWE-78, CWE-77 | 8,006 | 1.8% | 8,561 | 2.0% |
| uaf | CWE-416 | 7,553 | 1.7% | 7,553 | 1.7% |
| traversal | CWE-22 | 7,374 | 1.7% | 8,539 | 2.0% |
| ssrf | CWE-918 | 4,154 | 1.0% | 4,154 | 1.0% |
| deserialization | CWE-502, CWE-917 | 3,429 | 0.8% | 3,429 | 0.8% |

## 5. CVSS (PUBLISHED records)

The CVE List carries CNA scores and ADP scores (mostly CISA-ADP). It does not carry NVD's own scores, so "other" below means ADP.

| Source | Records | Share |
| --- | --- | --- |
| CNA | 208,399 | 48.1% |
| none | 176,069 | 40.6% |
| ADP only | 48,737 | 11.3% |

Newest CVSS version used per record:

| Version | Records | Share |
| --- | --- | --- |
| cvssV3_1 | 139,728 | 32.3% |
| cvssV4_0 | 53,181 | 12.3% |
| cvssV3_1 (ADP) | 48,733 | 11.2% |
| cvssV3_0 | 15,366 | 3.5% |
| cvssV2_0 | 124 | 0.0% |
| cvssV4_0 (ADP) | 4 | 0.0% |

## 6. Vendor names (CNA `affected.vendor`, PUBLISHED)

| Measure | Count |
| --- | --- |
| Distinct raw vendor strings | 29,245 |
| Distinct after simple normalising (lowercase, drop punctuation, Inc/Corp/Ltd…) | 26,470 |
| Normalised names with 2+ raw spellings | 2,368 |

Examples of one vendor written several ways (top 15 by records):

| Normalised | Raw spellings (records) |
| --- | --- |
| linux | `Linux` (22,057); `linux` (2) |
| microsoft | `Microsoft` (14,701); `Microsoft Corporation` (865); `microsoft` (60); `Microsoft, Inc` (1) |
| google | `Google` (9,229); `Google Inc.` (960); `Google LLC` (64); `google` (4) |
| oracle | `Oracle Corporation` (9,609); `Oracle` (224) |
| ibm | `IBM` (6,521); `IBM Corporation` (288) |
| cisco | `Cisco` (3,456); `cisco` (2) |
| redhat | `Red Hat` (3,053); `Red Hat, Inc.` (73); `RedHat` (11); `redhat` (4); `Redhat` (1); `RED HAT` (1) |
| mozilla | `Mozilla` (2,807); `mozilla` (3) |
| dell | `Dell` (2,248); `Dell Inc.` (2); `dell` (1) |
| sourcecodester | `SourceCodester` (2,118); `Sourcecodester` (3) |
| siemens | `Siemens` (1,739); `Siemens AG` (135); `siemens` (6) |
| jenkinsproject | `Jenkins project` (1,064); `Jenkins Project` (588) |
| sapse | `SAP SE` (778); `SAP_SE` (722) |
| huawei | `Huawei` (1,454); `HUAWEI` (5); `huawei` (1) |
| codeprojects | `code-projects` (1,398); `codeprojects` (24) |

Top 100 vendors (after normalising):

| # | Vendor (most common spelling) | Records | Spellings |
| --- | --- | --- | --- |
| 1 | Linux | 22,059 | 2 |
| 2 | Microsoft | 15,627 | 4 |
| 3 | Google | 10,257 | 4 |
| 4 | Oracle Corporation | 9,833 | 2 |
| 5 | IBM | 6,809 | 2 |
| 6 | Adobe | 5,517 | 1 |
| 7 | Apple | 4,988 | 1 |
| 8 | Apache Software Foundation | 3,571 | 1 |
| 9 | Cisco | 3,458 | 2 |
| 10 | Red Hat | 3,143 | 6 |
| 11 | Qualcomm, Inc. | 3,012 | 1 |
| 12 | Mozilla | 2,810 | 2 |
| 13 | Dell | 2,251 | 3 |
| 14 | SourceCodester | 2,121 | 2 |
| 15 | Siemens | 1,880 | 3 |
| 16 | Jenkins project | 1,652 | 2 |
| 17 | Samsung Mobile | 1,506 | 1 |
| 18 | SAP SE | 1,500 | 2 |
| 19 | Huawei | 1,460 | 3 |
| 20 | code-projects | 1,422 | 2 |
| 21 | NVIDIA | 1,261 | 4 |
| 22 | GitLab | 1,258 | 1 |
| 23 | MediaTek, Inc. | 1,192 | 1 |
| 24 | Fortinet | 1,135 | 2 |
| 25 | Juniper Networks | 1,089 | 2 |
| 26 | D-Link | 956 | 4 |
| 27 | Tenda | 859 | 1 |
| 28 | Hewlett Packard Enterprise (HPE) | 846 | 1 |
| 29 | JetBrains | 829 | 1 |
| 30 | Foxit | 777 | 2 |
| 31 | itsourcecode | 767 | 2 |
| 32 | PHPGurukul | 724 | 1 |
| 33 | Drupal | 711 | 1 |
| 34 | Unisoc (Shanghai) Technologies Co., Ltd. | 678 | 1 |
| 35 | OpenClaw | 674 | 2 |
| 36 | TOTOLINK | 605 | 4 |
| 37 | QNAP Systems Inc. | 595 | 1 |
| 38 | Campcodes | 591 | 3 |
| 39 | HCL Software | 581 | 2 |
| 40 | Mattermost | 548 | 1 |
| 41 | Trend Micro | 517 | 3 |
| 42 | AMD | 509 | 1 |
| 43 | Splunk | 493 | 3 |
| 44 | MongoDB | 479 | 5 |
| 45 | HackerOne | 470 | 1 |
| 46 | F5 | 469 | 1 |
| 47 | Elastic | 456 | 1 |
| 48 | Atlassian | 433 | 1 |
| 49 | Eclipse Foundation | 423 | 1 |
| 50 | Lenovo | 421 | 1 |
| 51 | Ivanti | 419 | 2 |
| 52 | WWBN | 409 | 1 |
| 53 | tensorflow | 403 | 2 |
| 54 | Palo Alto Networks | 384 | 1 |
| 55 | Huawei Technologies Co., Ltd. | 381 | 2 |
| 56 | FreeRDP | 368 | 1 |
| 57 | frappe | 368 | 2 |
| 58 | Hewlett Packard Enterprise | 367 | 1 |
| 59 | openemr | 363 | 3 |
| 60 | Synology | 360 | 1 |
| 61 | siyuan-note | 353 | 1 |
| 62 | Progress Software | 352 | 2 |
| 63 | Spring | 338 | 2 |
| 64 | FFmpeg | 326 | 3 |
| 65 | discourse | 323 | 2 |
| 66 | zephyrproject | 319 | 1 |
| 67 | Schneider Electric | 318 | 2 |
| 68 | Rockwell Automation | 313 | 2 |
| 69 | ImageMagick | 312 | 1 |
| 70 | Wikimedia Foundation | 309 | 1 |
| 71 | nextcloud | 308 | 3 |
| 72 | Canonical | 304 | 3 |
| 73 | VMware | 304 | 3 |
| 74 | xwiki | 290 | 1 |
| 75 | PDF-XChange | 283 | 2 |
| 76 | Hitachi | 279 | 1 |
| 77 | MISP | 277 | 2 |
| 78 | Intel Corporation | 276 | 2 |
| 79 | TYPO3 | 271 | 2 |
| 80 | Autodesk | 265 | 1 |
| 81 | SUSE | 262 | 2 |
| 82 | Tanium | 262 | 1 |
| 83 | TP-Link Systems Inc. | 262 | 4 |
| 84 | HP Inc. | 259 | 5 |
| 85 | AWS | 259 | 2 |
| 86 | unspecified | 259 | 1 |
| 87 | Devolutions | 255 | 1 |
| 88 | Gitea | 252 | 1 |
| 89 | getgrav | 251 | 2 |
| 90 | SolarWinds | 244 | 1 |
| 91 | ABB | 239 | 2 |
| 92 | vim | 239 | 2 |
| 93 | [UNKNOWN] | 239 | 1 |
| 94 | ThemeREX | 239 | 4 |
| 95 | WatchGuard | 234 | 1 |
| 96 | n8n-io | 229 | 1 |
| 97 | Delta Electronics | 228 | 1 |
| 98 | Wireshark Foundation | 227 | 1 |
| 99 | SonicWall | 225 | 1 |
| 100 | NETGEAR | 223 | 2 |

## 7. KEV and EPSS

| Measure | Count | Share |
| --- | --- | --- |
| KEV catalog entries | 1,863 |  |
| KEV entries found as PUBLISHED CVE records | 1,863 | 100.0% |
| EPSS scores in today's file | 433,425 |  |
| PUBLISHED records with an EPSS score | 433,205 | 100.0% |

KEV CVEs per CWE (from the CVE records, top 20):

| CWE | Name | KEV CVEs |
| --- | --- | --- |
| (no CWE) |  | 215 |
| CWE-787 | Out-of-bounds Write | 135 |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Command | 124 |
| CWE-416 | Use After Free | 108 |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | 89 |
| CWE-502 | Deserialization of Untrusted Data | 78 |
| CWE-94 | Improper Control of Generation of Code | 76 |
| CWE-20 | Improper Input Validation | 73 |
| CWE-306 | Missing Authentication for Critical Functionality | 52 |
| CWE-287 | Improper Authentication | 49 |
| CWE-119 | Improper Restriction of Operations within the Bounds of a Memory Buffer | 49 |
| CWE-843 | Access of Resource Using Incompatible Type | 42 |
| CWE-77 | Improper Neutralization of Special Elements used in a Command | 39 |
| CWE-284 | Improper Access Control | 36 |
| CWE-79 | Improper Neutralization of Input During Web Page Generation | 35 |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | 35 |
| CWE-918 | Server-Side Request Forgery | 30 |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | 30 |
| CWE-863 | Incorrect Authorization | 25 |
| CWE-59 | Improper Link Resolution Before File Access | 24 |

## 8. Daily change rate (cvelistV5 `deltaLog.json`, last 30 days)

| Measure (unique CVE IDs per UTC day) | Average | Min | Max |
| --- | --- | --- | --- |
| New | 752 | 75 | 2756 |
| Updated | 1,971 | 5 | 7730 |
| New or updated | 2,382 | 163 | 8238 |

Based on 29 full days, 2026-11-24 to 2026-12-22.


## Raw data for section 10 (KEV CVEs per MVP engine)

Links are only CNA references tagged `vendor-advisory` or `patch`, `https://`, with known exploit/PoC hosts removed.


**sqli**: 35 KEV CVEs. Top 8 by number of advisory links:

| CVE | Vendor | Title | CVSS | KEV added | Advisory links |
| --- | --- | --- | --- | --- | --- |
| CVE-2021-44026 | n/a | Roundcube before 1.3.17 and 1.4.x before 1.4.12 is prone to a potential SQL injection via  | 9.8 | 2023-06-22 | 3 |
| CVE-2026-114625 | arista networks | Security Advisory 0199 | 9.9 | 2026-10-23 | 1 |
| CVE-2023-46748 | f5 | BIG-IP Configuration utility authenticated SQL injection vulnerability | 8.8 | 2023-10-31 | 1 |
| CVE-2024-9465 | palo alto networks | Expedition: SQL Injection Leads to Firewall Admin Credential Disclosure | 9.2 | 2024-11-14 | 1 |
| CVE-2026-60137 | wordpress | WordPress < 7.0.2 - Facilitated SQL Injection via author__not_in in WP_Query | 5.9 | 2026-07-21 | 1 |
| CVE-2026-72898 | metabase | Metabase SQL injection via password reset endpoint | 10 | 2026-08-11 | 1 |
| CVE-2024-6670 | progress software corporation | WhatsUp Gold HasErrors SQL Injection Authentication Bypass Vulnerability | 9.8 | 2024-09-16 | 1 |
| CVE-2024-43468 | microsoft | Microsoft Configuration Manager Remote Code Execution Vulnerability | 9.8 | 2026-02-12 | 1 |

**xss**: 35 KEV CVEs. Top 8 by number of advisory links:

| CVE | Vendor | Title | CVSS | KEV added | Advisory links |
| --- | --- | --- | --- | --- | --- |
| CVE-2020-11023 | jquery | Potential XSS vulnerability in jQuery | 6.9 | 2025-01-23 | 6 |
| CVE-2020-35730 | n/a | An XSS issue was discovered in Roundcube Webmail before 1.2.13, 1.3.x before 1.3.16, and 1 | 6.1 | 2023-06-22 | 2 |
| CVE-2020-3580 | cisco | Cisco Adaptive Security Appliance Software and Firepower Threat Defense Software Web Servi | 6.1 | 2021-11-03 | 1 |
| CVE-2025-4123 | grafana | A cross-site scripting (XSS) vulnerability exists in Grafana caused by combining a client  | 7.6 | 2026-12-16 | 1 |
| CVE-2026-42897 | microsoft | Microsoft Exchange Server Spoofing Vulnerability | 8.1 | 2026-05-15 | 1 |
| CVE-2026-145693 | microsoft | Microsoft Exchange Server Spoofing Vulnerability | 9.3 | 2026-12-07 | 1 |
| CVE-2024-43573 | microsoft | Windows MSHTML Platform Spoofing Vulnerability | 6.5 | 2024-10-08 | 1 |
| CVE-2013-5223 | n/a | Multiple cross-site scripting (XSS) vulnerabilities in D-Link DSL-2760U Gateway (Rev. E1)  | 5.4 | 2022-03-25 | 0 |

**traversal**: 89 KEV CVEs. Top 8 by number of advisory links:

| CVE | Vendor | Title | CVSS | KEV added | Advisory links |
| --- | --- | --- | --- | --- | --- |
| CVE-2019-5418 | rails | There is a File Content Disclosure vulnerability in Action View <5.2.2.1, <5.1.6.2, <5.0.7 | 7.5 | 2025-07-07 | 5 |
| CVE-2021-41773 | apache software foundation | Path traversal and file disclosure vulnerability in Apache HTTP Server 2.4.49 | 7.5 | 2021-11-03 | 4 |
| CVE-2021-42013 | apache software foundation | Path Traversal and Remote Code Execution in Apache HTTP Server 2.4.49 and 2.4.50 (incomple | 9.8 | 2021-11-03 | 4 |
| CVE-2020-11652 | n/a | An issue was discovered in SaltStack Salt before 2019.2.4 and 3000 before 3000.2. The salt | 6.5 | 2021-11-03 | 3 |
| CVE-2026-66384 | jfrog | Authenticated users may write data outside the intended Docker cache path | 5.3 | 2026-08-27 | 2 |
| CVE-2021-40444 | microsoft | Microsoft MSHTML Remote Code Execution Vulnerability | 8.8 | 2021-11-03 | 1 |
| CVE-2025-6218 | rarlab | RARLAB WinRAR Directory Traversal Remote Code Execution Vulnerability | 7.8 | 2025-12-09 | 1 |
| CVE-2025-61884 | oracle corporation | Vulnerability in the Oracle Configurator product of Oracle E-Business Suite (component: Ru | 7.5 | 2025-10-20 | 1 |
<!-- generated:end -->
## 9. Recommendation

### What the numbers say

- **Most rooms will be Analyst Lab rooms, whatever we build.** 43.8% of published CVEs have
  no CWE ID at all, and another 7.9% only have CWEs that MITRE discourages for mapping
  (CWE-284, 20, 200, 74…). Even all nine planned engines (set c) reach only 31.6% via parents.
  The MVP trio reaches 13.2%. So T19 (Analyst Lab) is not a fallback. It is the main
  experience for about 7 of 10 rooms and deserves the same polish as an engine.
- **Parents matter for some engines, not others.** Auth/IDOR grows from 4.4% to 7.1% and
  memory from 3.8% to 6.0% via parents. SQLi, SSRF and UAF don't grow at all. `cwe-map.json`
  should list child CWEs explicitly (e.g. CWE-23..36 for traversal), with parents as a
  build-time fallback, as section 15.6 already says.
- **The CVSS rule in CLAUDE.md works.** 48.1% have a CNA score and 11.3% an ADP score only.
  40.6% have no score at all, so the site must handle "no score" calmly. There are no NVD
  scores in this data. Adding them would mean a fifth source, which is an owner decision.
- **Vendor names are messy, but the mess is concentrated.** 29,245 raw strings become 26,470
  after simple normalising. The top vendors have 2–6 spellings each (Red Hat has 6). Seeding
  `vendor_aliases.yaml` from the top 100 table plus the normaliser covers most records.
  Some "vendors" are placeholders (`n/a`, `unspecified`, `[UNKNOWN]`) and should map to none.
- **KEV and EPSS join perfectly.** 100% of KEV entries and 100% of published CVEs match.

### Recommended engine order

| Order | Engine | Why |
| --- | --- | --- |
| 1–3 (MVP, keep) | XSS, SQLi, Path Traversal | XSS is the biggest single class (7.7%). All three are web concepts a beginner can see in a fake browser, and each has well-documented KEV CVEs (section 10). |
| 4 | **Command Injection** (CWE-78/77) | **The top KEV class among the planned engines** (about 160 KEV CVEs: 124 for CWE-78 plus 39 for CWE-77, minus any overlap; versus 35 each for XSS and SQLi). It reuses the FakeTerminal from Path Traversal. Suggest it goes first in Phase 2. |
| 5 | Auth Bypass / IDOR | The second-largest by count (7.1% via parents). |
| 6 | Deserialization / Injection | 78 KEV CVEs for CWE-502, but only 0.8% of all CVEs. |
| 7 | Memory: overflow, then use-after-free | Large (6.0% + 1.7%) and the most exploited in KEV (CWE-787: 135, CWE-416: 108). But it's the hardest to teach honestly in a browser, so it stays late. |
| 8 | SSRF | Smallest of the set (1.0%). |

Worth considering later, not in the plan today: CWE-94 code injection (76 KEV), CWE-434
file upload, CWE-352 CSRF (1.5% of CVEs).

### Hosting verdict: GitHub Pages is enough for the MVP, with limits to watch

| Limit (GitHub docs) | Our number | Verdict |
| --- | --- | --- |
| Published site ≤ 1 GB (counted at raw size; Pages does not serve our own pre-gzipped files) | Data 550 MB raw. Plus about 1,863 pre-rendered KEV room pages: at roughly 30 KB each (a guess), about 60 MB. **About 610 MB, 61%.** | OK now |
| Growth | 2026 so far has 117,994 IDs, 2.6× 2025. At roughly 1.1 KB per trimmed record, that is about 130–150 MB a year at today's rate. | Reaches 1 GB in about **3 years**, or sooner if growth keeps rising |
| Deploy ≤ 10 minutes; artifact under 10 GB (1 GB recommended) | Tarball about 610 MB raw, about 110 MB gzip | Probably OK. **Not measured**: measure in T07/T25 |
| Bandwidth 100 GB/month (soft) | Room shard about 0.15 MB gzip on average (max 0.7). The 2026 index is **3.6 MB gzip**. | The index is the risk: about 28k searches of the newest year a month |

What this means for later tickets (owner to approve):
1. **Size budgets for T06:** shard ≤ 2.5 MB raw / 0.8 MB gzip. Index file ≤ 1 MB gzip, so
   large years get split into parts (e.g. `/data/index/2026-1.json`), loading newest first.
2. **T07 validate:** fail if the total deploy is over 900 MB, warn over 800 MB.
3. **Move shards to Cloudflare R2** (DESIGN §6) when the 800 MB warning fires. The client
   already takes a `DATA_BASE_URL` (T09), so it's a config change.
4. **Ways to shrink records if needed:** cap `references` to the most useful 10 and
   `affected.versions` to a short summary.

One oddity to note: deltaLog shows an average of 752 new records a day over the last 30
days, more than double this year's average (118k ÷ 357 days ≈ 330 a day). Either volume is
rising fast, or "new" also counts reserved IDs from earlier years being published. It
doesn't change the verdict, but it makes the growth figure above optimistic.

## 10. Featured Room shortlist

All six candidates below are in CISA KEV, have a CWE matching their engine in the CVE record,
and have an official advisory from the vendor or project. Links are official advisories and
release notes only. I left out every reference tagged `exploit` and every exploit or
proof-of-concept site.

| Engine | CVE | Product (CNA record) | CVSS (source) | KEV added | Official sources | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| SQLi | [CVE-2023-46748](https://www.cve.org/CVERecord?id=CVE-2023-46748) | F5 BIG-IP Configuration utility | 8.8 (CNA) | 2023-10-31 | [F5 K000137365](https://my.f5.com/manage/s/article/K000137365) | Authenticated SQLi in an admin UI. Clear, single-class story. |
| SQLi | [CVE-2024-6670](https://www.cve.org/CVERecord?id=CVE-2024-6670) | Progress WhatsUp Gold | 9.8 (CNA) | 2024-09-16 | [Progress bulletin, Aug 2024](https://community.progress.com/s/article/WhatsUp-Gold-Security-Bulletin-August-2024) | SQLi leading to authentication bypass. Fits the "always-true condition" lesson. |
| XSS | [CVE-2020-11023](https://www.cve.org/CVERecord?id=CVE-2020-11023) | jQuery | 6.9 (CNA) | 2025-01-23 | [jQuery advisory GHSA-jpcq-cgw6-v4j6](https://github.com/jquery/jquery/security/advisories/GHSA-jpcq-cgw6-v4j6), [jQuery 3.5 upgrade guide](https://jquery.com/upgrade-guide/3.5/) | A library, not one app: good for "why updating dependencies matters". Very well documented. |
| XSS | [CVE-2025-4123](https://www.cve.org/CVERecord?id=CVE-2025-4123) | Grafana | 7.6 (CNA) | 2026-12-16 | [Grafana advisory](https://grafana.com/security/security-advisories/cve-2025-4123/), [Grafana security release blog](https://grafana.com/blog/2025/05/23/grafana-security-release-medium-and-high-severity-security-fixes-for-cve-2025-4123-and-cve-2025-3580/) | Also tagged CWE-601 (open redirect), so the story is less pure than jQuery's. |
| Traversal | [CVE-2021-41773](https://www.cve.org/CVERecord?id=CVE-2021-41773) | Apache HTTP Server 2.4.49 | 7.5 (ADP, CISA) | 2021-11-03 | [Apache httpd 2.4 vulnerabilities page](https://httpd.apache.org/security/vulnerabilities_24.html) | The textbook path-normalisation bug, with a clear timeline (it was followed by CVE-2021-42013 when the first fix was incomplete). |
| Traversal | [CVE-2019-5418](https://www.cve.org/CVERecord?id=CVE-2019-5418) | Ruby on Rails Action View | 7.5 (ADP, CISA) | 2025-07-07 | [Rails release announcement](https://weblog.rubyonrails.org/2019/3/13/Rails-4-2-5-1-5-1-6-2-have-been-released/) | File content disclosure in a framework. Note: its CVE record also lists an exploit-db link, which the site must never show (T05 should filter `exploit`-tagged references). |

**Alternates**
- **SQLi:** [CVE-2024-9465](https://www.cve.org/CVERecord?id=CVE-2024-9465) (Palo Alto
  Expedition, [PAN-SA-2024-0010](https://security.paloaltonetworks.com/PAN-SA-2024-0010)).
- **SQLi:** [CVE-2023-34362](https://www.cve.org/CVERecord?id=CVE-2023-34362) (MOVEit
  Transfer). Famous and well documented, but **its CVE record has no CWE**, so it would need
  a manual engine mapping in its Featured Room frontmatter.
- **XSS:** [CVE-2020-35730](https://www.cve.org/CVERecord?id=CVE-2020-35730) (Roundcube).
  Same problem: no CWE in its record.

**My suggestion for the three MVP rooms:** CVE-2024-6670 (SQLi), CVE-2020-11023 (XSS) and
CVE-2021-41773 (Traversal). Each has a single clear weakness, an official vendor or project
advisory, and a fix that is easy to show in a fictional "vulnerable vs fixed" snippet.
**The owner decides.**

**One finding that affects later tickets:** CVE records can include references tagged
`exploit` or pointing to exploit sites (seen on CVE-2019-5418, CVE-2021-41773 and
CVE-2024-9465). CLAUDE.md forbids linking those. T05 should drop references tagged
`exploit` and known exploit hosts. This is noted here rather than built, because it is
outside T01.
