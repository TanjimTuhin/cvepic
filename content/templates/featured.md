---
# Featured Room template (DESIGN §9.2). Copy to content/featured/<room-id>.md, then replace every
# placeholder. Read docs/writing-guide.md first. Check with: npm --prefix site run content:check
format: 1
id: featured                # = the file name without .md (lower-case letters, digits, hyphens)
type: featured
title: Room title (product and weakness, plain words)
summary: One or two plain sentences on what the learner will understand at the end.
difficulty: medium          # easy | medium | hard (points per question: 10 / 20 / 30)
cve: CVE-0000-0000          # the room's CVE ID
engine: sqli                # an engine from engines/cwe-map.json
scenario: engines/sqli/scenario.json   # the lab: the engine's scenario, or a tailored copy in content/featured/
sources:                    # official sources only (CVE record, vendor advisory, patch, CISA, MITRE)
  - title: CVE Record (replace with this CVE's record page)
    url: https://www.cve.org/
tasks:                      # exactly these 8 tasks, in this order; one "## <title>" section each below
  - id: what-happened
    title: What happened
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
      # Make salt + answers with: npm --prefix site run content:hash -- "<answer>"
      # Never write a plain answer in this file.
      - id: example-text
        kind: text
        prompt: A short-answer question (the answer is "example answer").
        hint: A hint that helps without giving the answer away.
        salt: c0ffee00c0ffee00c0ffee00c0ffee00
        answers:
          - 03722ceffeeccf08d2378b86014a0207298466be0dc75b60ff7e0e586d1ae152
      # For a choice question, hash the right option's value:
      # npm --prefix site run content:hash -- "choice-1"
      - id: example-choice
        kind: choice
        prompt: A multiple-choice question (the right option is the first).
        hint: A hint.
        salt: c0ffee00c0ffee00c0ffee00c0ffee01
        answers:
          - 709edd2d87df0ae6f81c8b5959a69bb2a28892bf94e76285838fedede35c8bc5
        options:
          - value: choice-1
            label: The right answer
          - value: choice-2
            label: A believable wrong answer
          - value: choice-3
            label: Another believable wrong answer
---

One short paragraph that says what this room is about. The site shows the ethics notice
("For learning only…") on every room; do not remove or reword it.

## What happened

The story in plain words: what the weakness was and why it mattered. Every fact links to an
official source, for example the [CVE Record](https://www.cve.org/).

## Who is affected

Affected and fixed versions, copied from the vendor advisory and linked to it.

## How it works

How the weakness class works, with a diagram (an image file in content/) and a simplified
vulnerable and fixed snippet of a **made-up** app. Never the real product's code, a payload or
attack steps against the real product.

```text
Fictional vulnerable snippet here, then the fixed version.
```

## Simulation Lab

What the learner tries in the lab (a made-up app) and what they should notice.
The weakness is explained in the [How it works](#task-how-it-works) task.

## Timeline

Dates from official sources only: reported, fixed, published, added to the KEV catalogue.

## How to detect it

What defenders look for (logs, version checks, vendor guidance), linked to official guidance.

## How to fix it

The vendor's fix (update to a fixed version) and the general defence for the weakness class.

## Quiz

A few questions that check understanding, not memory of numbers.
