---
format: 1
id: kev-and-epss
type: fundamentals
title: KEV and EPSS
summary: Learn how the CISA KEV catalog shows which vulnerabilities attackers have really used, how EPSS estimates which ones they may use soon, and how both add to CVSS.
difficulty: easy
sources:
  - title: CISA — Known Exploited Vulnerabilities Catalog
    url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - title: CISA — Reducing the Significant Risk of Known Exploited Vulnerabilities (KEV criteria)
    url: https://www.cisa.gov/known-exploited-vulnerabilities
  - title: CISA — Binding Operational Directive 26-04
    url: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk
  - title: FIRST — Exploit Prediction Scoring System (EPSS)
    url: https://www.first.org/epss/
  - title: FIRST — EPSS Frequently Asked Questions
    url: https://www.first.org/epss/faq
tasks:
  - id: kev
    title: "CISA KEV: exploited for real"
    questions:
      - id: kev-means
        kind: choice
        prompt: What does it mean when a CVE is in the KEV catalog?
        hint: The K and E stand for "Known Exploited".
        salt: 2131c89f2221d88e9b3170a9bf21bbc9
        answers:
          - 110d1f1dbf065e65ff3c99abba59ae689c1e4eb8f25eb9ee34448ea89d95fb77
        options:
          - value: choice-1
            label: Its CVSS score is 10.0
          - value: choice-2
            label: There is reliable evidence that attackers have used it
          - value: choice-3
            label: Nobody has fixed it yet
      - id: kev-owner
        kind: text
        prompt: Which US agency runs the KEV catalog? (The short name is enough.)
        hint: Four letters; it is in the catalog's name on this page.
        salt: e5a03dbd0fec7613dd3b24d3cca467f4
        answers:
          - a731e91bb12c4333cc27bb3dbcbd8f3e73d3a3ee178c86c8d329f66be5c15a7f
          - 94ecf343cfa12382b3bedc8084d7dc76efb0b7d8d7dae3a2e074eafbe750c430
  - id: epss
    title: "EPSS: a chance, not a fact"
    questions:
      - id: epss-means
        kind: choice
        prompt: A CVE has an EPSS score of 0.02. What does that mean?
        hint: EPSS is a probability between 0 and 1. Multiply by 100 to get a percentage.
        salt: 06742f224f6eb48c9933c6f4fbcae4db
        answers:
          - c31e4877e63c2261a9e4d59e49d338bc58f73badf73ec6339f1a01e2ac58196c
        options:
          - value: choice-1
            label: Its severity is 2 out of 10
          - value: choice-2
            label: It has been exploited 2 times
          - value: choice-3
            label: An estimated 2% chance of exploitation activity in the next 30 days
      - id: epss-days
        kind: text
        prompt: How many days ahead does an EPSS score look?
        hint: About one month.
        salt: 715733d575e790670efb52c96883670b
        answers:
          - deeb60379520d9b8a7f3d4f6ab6768116419d74dcce4e4ffd510fd056b348138
          - 9514013bd322e654ccf8dfd96456ac2d33aea0ab6fd87eeff309ecc8da7536ee
  - id: together
    title: Using CVSS, KEV and EPSS together
    questions:
      - id: evidence
        kind: choice
        prompt: Which of the three is evidence of past attacks, not an estimate?
        hint: Only one of them is a list of things that already happened.
        salt: 80dd8308da2ee4562c457471f6600062
        answers:
          - 2bbb6005df23622094c56db029ef80c35e0611bff16197e18a444fb77a7aae4d
        options:
          - value: choice-1
            label: KEV
          - value: choice-2
            label: EPSS
          - value: choice-3
            label: CVSS
---

There are many thousands of CVEs, and nobody can fix them all at once. Two free public sources
help defenders decide what to fix first: the **KEV catalog** and **EPSS**.

## CISA KEV: exploited for real

**CISA** is the US Cybersecurity and Infrastructure Security Agency. It keeps the
**Known Exploited Vulnerabilities (KEV) catalog**: a list of vulnerabilities that attackers
have really used ([KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)).

CISA adds a vulnerability to the catalog only when
([KEV criteria](https://www.cisa.gov/known-exploited-vulnerabilities)):

1. it has a CVE ID,
2. there is reliable evidence that it has been actively exploited, and
3. there is clear guidance on how to fix it, such as an update from the vendor.

US federal civilian agencies must fix the vulnerabilities in the catalog by a due date. A
**directive** is an order that these agencies must follow. Since June 2026 the order is Binding
Operational Directive 26-04, which replaced the older BOD 22-01
([BOD 26-04](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk)).
Many other organizations use the list too. On CVEpiC, a room of a CVE in the catalog shows an
**Exploited** badge.

## EPSS: a chance, not a fact

**EPSS** is the Exploit Prediction Scoring System, from FIRST. It estimates the probability
that a vulnerability will be exploited in the wild
([FIRST EPSS](https://www.first.org/epss/)).

- The score is a number from **0** to **1**. A score of `0.02` means an estimated 2% chance.
- It looks at the **next 30 days**, and the scores are updated **every day**
  ([EPSS FAQ](https://www.first.org/epss/faq)).
- A **percentile** compares one CVE with the others. A CVE at the 90th percentile has a higher
  EPSS score than 90% of all scored CVEs
  ([EPSS FAQ](https://www.first.org/epss/faq)).

EPSS is an estimate made by a model from data. It can be wrong, and it changes over time.

## Using CVSS, KEV and EPSS together

Each source answers a different question:

- **CVSS**: how severe would it be? (See [Reading a CVSS score](reading-a-cvss-score.md).)
- **KEV**: have attackers already used it? This is evidence of past attacks.
- **EPSS**: how likely is it to be used soon? This is an estimate.

CISA strongly recommends that all organizations watch the KEV catalog and fix the
vulnerabilities in it first
([KEV criteria](https://www.cisa.gov/known-exploited-vulnerabilities)). No single number
tells the whole story, so look at all three.

You have finished the Fundamentals rooms. Now try a room about a real CVE, starting with the
[Beginner path](/paths/beginner/) or [Explore](/explore/).
