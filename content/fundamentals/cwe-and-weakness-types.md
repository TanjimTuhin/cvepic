---
format: 1
id: cwe-and-weakness-types
type: fundamentals
title: CWE and weakness types
summary: Learn what CWE is, how a weakness type differs from a CVE, three common weakness types, and why some CWE entries are broad and others narrow.
difficulty: easy
sources:
  - title: MITRE CWE — About CWE
    url: https://cwe.mitre.org/about/index.html
  - title: MITRE CWE — Frequently Asked Questions
    url: https://cwe.mitre.org/about/faq.html
  - title: MITRE CWE — Glossary
    url: https://cwe.mitre.org/documents/glossary/index.html
  - title: CWE-79 (MITRE)
    url: https://cwe.mitre.org/data/definitions/79.html
  - title: CWE-89 (MITRE)
    url: https://cwe.mitre.org/data/definitions/89.html
  - title: CWE-22 (MITRE)
    url: https://cwe.mitre.org/data/definitions/22.html
  - title: MITRE CWE — Top 25 Most Dangerous Software Weaknesses
    url: https://cwe.mitre.org/top25/index.html
tasks:
  - id: what-it-is
    title: What CWE is
  - id: cve-vs-cwe
    title: CVE and CWE are different
    questions:
      - id: which-is-type
        kind: choice
        prompt: Which of these names a type of weakness?
        hint: Weakness types have IDs that start with "CWE-".
        salt: 8a69474436dcf9eb27dad37cdfa39c15
        answers:
          - 735bc3ee1b781747cf01829ae575e54f4e050555b7a6a29e8b99cedb53868464
        options:
          - value: choice-1
            label: CVE-2021-41773
          - value: choice-2
            label: CWE-22
          - value: choice-3
            label: CVSS:3.1/AV:N
  - id: three-types
    title: Three common weakness types
    questions:
      - id: sqli-id
        kind: text
        prompt: What is the CWE ID of SQL Injection? (The number is enough.)
        hint: Look at the list in this task.
        salt: 853a0023a46ba141ac4c04a36c92e16d
        answers:
          - 87a00e6e92dc987923bb1738658dc89b2327c59910da8de901525b4ac8053a48
          - 8c2984e99ae6438d2e444f5d88a1633cdd254ed5c35eff8ccc75c57c9aa3471b
      - id: traversal-id
        kind: text
        prompt: What is the CWE ID of Path Traversal? (The number is enough.)
        hint: Look at the list in this task.
        salt: e609a5c6031e0ec3e9a1677e790ff2c5
        answers:
          - fbc92b7e9787b5e19eea4f1dba1c78512968dfc2b4066835ad76eae8c2929ddf
          - 87f1407b0f3e6eba66d2b77b40338ead6cd93e212867ccf74d8f91db418492dd
  - id: broad-and-narrow
    title: Broad and narrow weaknesses
    questions:
      - id: broadest
        kind: choice
        prompt: Which kind of CWE entry is the broadest (most general)?
        hint: It holds up the others, like the pillar of a building.
        salt: 2f9367e3173b18a7158c8a238985ed6e
        answers:
          - 9e452803bcca976ef92717f472bbd809abd664632579b9464d9293a5a3a8f270
        options:
          - value: choice-1
            label: Pillar
          - value: choice-2
            label: Base
          - value: choice-3
            label: Variant
---

A CVE tells you **which** problem exists in which product. CWE tells you **what kind** of
mistake caused it. Knowing the kind helps you understand, find and fix many problems at once.

## What CWE is

**CWE** stands for Common Weakness Enumeration. It is a list of common types of software and
hardware **weaknesses**, made by a community and run by MITRE
([About CWE](https://cwe.mitre.org/about/index.html)).

A **weakness** is a kind of mistake in design or code that can lead to a vulnerability.
Each weakness type has an ID such as `CWE-79` and its own page with a description, examples,
and ways to prevent and detect it.

## CVE and CWE are different

- A **CVE** is one real vulnerability in specific products, for example `CVE-2021-41773`.
- A **CWE** is a **type** of weakness, for example `CWE-22`. Many CVEs can share one CWE.

The CWE FAQ explains how the two lists fit together
([CWE FAQ](https://cwe.mitre.org/about/faq.html)). Many CVE Records name the CWE of their
problem. On CVEpiC, each CVE room shows that CWE in its weakness task, with a link to the
MITRE page.

## Three common weakness types

These three types are the ones CVEpiC's simulation labs teach, in made-up apps:

- `CWE-79`: **Cross-site Scripting (XSS)**. A web page includes text from a user without making
  it safe first, so the browser may run it as code
  ([CWE-79](https://cwe.mitre.org/data/definitions/79.html)).
- `CWE-89`: **SQL Injection**. An app builds a database command from user input without making
  it safe first, so the input can change the command
  ([CWE-89](https://cwe.mitre.org/data/definitions/89.html)).
- `CWE-22`: **Path Traversal**. An app builds a file path from user input without limiting it
  to the right folder, so the input can reach files outside it
  ([CWE-22](https://cwe.mitre.org/data/definitions/22.html)).

MITRE also publishes a list of the weakness types behind the most serious recent
vulnerabilities, the CWE Top 25
([CWE Top 25](https://cwe.mitre.org/top25/index.html)).

## Broad and narrow weaknesses

CWE entries are not all at the same level. Some are very general and some are very specific
([CWE glossary](https://cwe.mitre.org/documents/glossary/index.html)):

1. **Pillar**: the most general kind, at the top.
2. **Class**: still general, not tied to one language or technology.
3. **Base**: specific enough to point to a way to find or prevent it.
4. **Variant**: the most specific, often tied to one language or technology.

A narrow entry has a broader **parent**. When a record names a CWE that CVEpiC has no lab for,
the room may use a lab for a parent instead, and says so.

Next: [KEV and EPSS](kev-and-epss.md), two ways to see which vulnerabilities attackers use.
