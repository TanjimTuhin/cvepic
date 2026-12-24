---
description: Do one ticket from docs/PLAN.md
argument-hint: T07 [extra notes]
---
Read CLAUDE.md, docs/DESIGN.md and docs/PLAN.md.
Ticket and extra notes: $ARGUMENTS
Do only the ticket named first. Treat any words after it as extra instructions for this ticket.

Before coding: list the files you will create or change and the tests you will write,
then wait for my "go".
While coding: test first; keep to the ticket's scope; follow every rule in CLAUDE.md.
When done: show me the test and lint output, tick the acceptance criteria in docs/PLAN.md,
add the Log entry, make one commit "<ticket>: <title>", push, then stop.
If anything is unclear or needs my decision, stop and ask instead of guessing.
