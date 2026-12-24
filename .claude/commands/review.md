---
description: Strict self-review of the current ticket
---
Review your own work on this ticket as a strict senior reviewer:
1. Does every acceptance criterion really pass? Show evidence.
2. Any security problem (XSS, unsafe HTML, secrets, unpinned actions, network calls in engines)?
3. Anything outside the ticket's scope that you changed?
4. Anything that breaks the content and ethics rules in CLAUDE.md?
List problems only. Fix the real ones, then show the test output again.
If you fixed anything, commit "<ticket>: review fixes" and push.
