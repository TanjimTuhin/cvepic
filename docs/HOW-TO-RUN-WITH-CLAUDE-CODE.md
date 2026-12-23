# How to build this site with Claude Code

## 1. One-time setup

1. Create a free GitHub account and a new **public** repository, e.g. `cvepic`
   (public = GitHub Actions and Pages are free).
2. Clone it to your computer and copy these files in:
   - `CLAUDE.md` → repository root
   - `docs/PLAN.md` → `docs/`
   - `docs/HOW-TO-RUN-WITH-CLAUDE-CODE.md` → `docs/`
   - The design document → export it from Claude as Markdown and save as `docs/DESIGN.md`
3. Install: Git, Python 3.12, Node.js 20 or newer, Claude Code.
4. Commit and push these files.
5. In the repository settings → Pages → Source: **GitHub Actions** (needed from T25).

## 2. The loop for every ticket

```
1. Open a terminal in the repo and start Claude Code:   claude
2. Paste the TICKET PROMPT below, with the ticket number.
3. Let it work. Answer its questions if it stops to ask.
4. When it says it is done, run the REVIEW PROMPT.
5. Look at the result yourself (run the site, read the diff).
6. If good:  git push   (then check CI is green on GitHub)
7. Type  /clear  to start the next ticket with a clean context.
```

Never ask for several tickets in one session. Small steps keep mistakes small.

## 3. Prompts to copy

### First session only

```
Read CLAUDE.md, docs/DESIGN.md and docs/PLAN.md fully.
Do not write any code yet.
Tell me in 10 lines or fewer: what we are building, the rules you must follow,
and anything in the plan that looks unclear or contradictory.
```

### TICKET PROMPT (use for every ticket, change the number)

```
Read CLAUDE.md and docs/PLAN.md. Do ticket T02 only.

Before coding: list the files you will create or change and the tests you will write,
then wait for my "go".
While coding: test first; keep to the ticket's scope; follow every rule in CLAUDE.md.
When done: show me the test and lint output, tick the acceptance criteria in docs/PLAN.md,
add the Log entry, make one commit "T02: <title>", then stop.
If anything is unclear or needs my decision, stop and ask instead of guessing.
```

### REVIEW PROMPT (after each ticket)

```
Review your own work on this ticket as a strict senior reviewer:
1. Does every acceptance criterion really pass? Show evidence.
2. Any security problem (XSS, unsafe HTML, secrets, unpinned actions, network calls in engines)?
3. Anything outside the ticket's scope that you changed?
4. Anything that breaks the content and ethics rules in CLAUDE.md?
List problems only. Fix the real ones, then show the test output again.
```

### HUMAN REVIEW tickets (T01, T21, T22, T25)

After Claude Code stops, read what it produced. Then either:

```
I reviewed T22. Change these things: <your list>. Then mark it DONE.
```

or

```
I reviewed T22 and approve it. Mark it DONE and commit.
```

### If something breaks

```
CI is failing on <job>. Here is the error: <paste>.
Find the root cause before changing anything. Explain it, then fix it with a test that
would have caught it.
```

### Moving to Phase 2 (after T25 is approved)

```
The MVP is live. Read docs/DESIGN.md and the Phase 2 outline in docs/PLAN.md.
Write detailed Phase 2 tickets in the same format as Phase 1 (T26 onward),
in docs/PLAN.md. Do not write code. Stop for my approval.
```

## 4. Order and parallel work

```
T00 → T01 (GATE: you approve the spike report)
      → pipeline:   T02 → T03 + T04 → T05 → T06 → T07
      → site:       T08 → T10 → T09 (needs T06) → T11, T12, T13 → T14
      → engines:    T15 → T16, T17, T18 → T19
      → content:    T20 → T21, T22 (needs engines)
      → T23 any time after T08
      → T24 → T25 (GATE: MVP done)
```

The pipeline track and the site track can be worked on in alternating sessions,
but still one ticket per session.

## 5. Tips

- If Claude Code proposes a new library or service, ask "is there a free way without it?"
- Keep `docs/DESIGN.md` true: if a decision changes, update it in the same ticket.
- Every few tickets, run the site locally and click through it like a learner would.
