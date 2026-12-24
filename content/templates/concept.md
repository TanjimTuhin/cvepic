---
# Concept Room template (one weakness class, one engine). Copy to content/concepts/<room-id>.md,
# then replace every placeholder. Read docs/writing-guide.md first.
# Check with: npm --prefix site run content:check
format: 1
id: concept                 # = the file name without .md
type: concept
title: Weakness class name (for example, SQL Injection)
summary: One or two plain sentences on what the learner will understand at the end.
difficulty: easy            # easy | medium | hard
engine: xss                 # an engine from engines/cwe-map.json
scenario: engines/xss/scenario.json    # optional: the lab's scenario
sources:                    # official sources only (MITRE CWE, OWASP, vendor or standards documents)
  - title: CWE-79 (MITRE)
    url: https://cwe.mitre.org/data/definitions/79.html
tasks:                      # suggested order; one "## <title>" section each below
  - id: what-it-is
    title: What it is
  - id: how-it-works
    title: How it works
  - id: lab
    title: Simulation Lab
  - id: detection
    title: How to detect it
  - id: fix
    title: How to fix it
  - id: quiz
    title: Quiz
    questions:
      # Make salt + answers with: npm --prefix site run content:hash -- "<answer>"
      - id: example-text
        kind: text
        prompt: A short-answer question (the answer is "example answer").
        hint: A hint that helps without giving the answer away.
        salt: c0ffee00c0ffee00c0ffee00c0ffee00
        answers:
          - 03722ceffeeccf08d2378b86014a0207298466be0dc75b60ff7e0e586d1ae152
---

One short paragraph that says what this weakness class is and who should care.

## What it is

A plain definition, linked to the MITRE entry, for example
[CWE-79](https://cwe.mitre.org/data/definitions/79.html).

## How it works

The idea in a diagram and a simplified snippet of a **made-up** app (vulnerable, then fixed).

## Simulation Lab

What the learner tries in the lab and what they should notice.

## How to detect it

Signs defenders look for, linked to official guidance.

## How to fix it

The general defences for this class, linked to official guidance.

## Quiz

Questions that check understanding.
