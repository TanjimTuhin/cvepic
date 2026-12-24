---
format: 1
id: sample-featured
type: featured
title: Sample Featured Room
summary: A test fixture for content:check. Not a real room.
difficulty: medium
cve: CVE-2024-6670
engine: sqli
scenario: engines/sqli/scenario.json
sources:
  - title: CVE-2024-6670 (CVE Record)
    url: https://www.cve.org/CVERecord?id=CVE-2024-6670
tasks:
  - id: what-happened
    title: What happened
    questions:
      - id: year
        kind: text
        prompt: In which year was this CVE ID reserved?
        hint: Look at the middle part of the ID.
        salt: 5f1c2a9e7b3d4c8a9e0f1a2b3c4d5e6f
        answers:
          - 057f1710b1f15f7030d27abe13381cd68b54f007e828273eeb00413522b58868
  - id: who-is-affected
    title: Who is affected
  - id: how-it-works
    title: How it works
  - id: lab
    title: Simulation Lab
  - id: timeline
    title: Timeline
  - id: detection
    title: How to detect it
  - id: fix
    title: How to fix it
  - id: quiz
    title: Quiz
    questions:
      - id: weakness
        kind: choice
        prompt: Which weakness type is this?
        hint: The lab is about database queries.
        salt: a1b2c3d4e5f60718293a4b5c6d7e8f90
        answers:
          - 37eb8811ae564eda64402de543d39539386883cb8f8d4a0dcd68dc29aad4ff62
        options:
          - value: choice-1
            label: Cross-site scripting
          - value: choice-2
            label: SQL injection
---

Intro text before the first task is allowed.

## What happened

The record is on the [CVE website](https://www.cve.org/CVERecord?id=CVE-2024-6670).
See also the [auto room](/room/CVE-2024-6670/) and the [basics](../fundamentals/sample-basics.md).
Code like `<b>` in a code span is fine.

## Who is affected

Text.

## How it works

```html
<p>Fenced code may contain tags.</p>
```

## Simulation Lab

Go back to [the start](#task-what-happened).

## Timeline

Text.

## How to detect it

Text.

## How to fix it

Text.

## Quiz

Text.
