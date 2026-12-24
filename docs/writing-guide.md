# Writing guide for CVEpiC rooms

This guide is for anyone who writes a hand-written room: Fundamentals (Level 0), Concept
(Level 1) or Featured (Level 2). Auto Rooms are built from the data and need no file.
Read `CLAUDE.md` (Content and ethics rules) and DESIGN §9 first.

## 1. Where rooms live

| Folder | Room type (`type:`) | Template |
| --- | --- | --- |
| `content/fundamentals/` | `fundamentals` | none (follow §3) |
| `content/concepts/` | `concept` | `content/templates/concept.md` |
| `content/featured/` | `featured` | `content/templates/featured.md` |

One room = one Markdown file. The file name (without `.md`) is the room ID: lower-case
letters, digits and single hyphens, for example `what-is-a-cve.md`.
A Featured room's tailored lab scenario may live next to it, for example
`content/featured/<room-id>.scenario.json`.

## 2. The room format

A room starts with YAML frontmatter between two `---` lines, then the Markdown body.

```yaml
---
format: 1                       # always 1 for now
id: what-is-a-cve               # = file name
type: fundamentals              # fundamentals | concept | featured (must match the folder)
title: What is a CVE?
summary: One or two plain sentences.
difficulty: easy                # easy | medium | hard (10 / 20 / 30 points a question)
cve: CVE-2021-41773             # Featured rooms only (required there)
engine: traversal               # an engine in engines/cwe-map.json (Concept + Featured: required)
scenario: engines/traversal/scenario.json   # a .json under engines/ or content/ (Featured: required)
sources:                        # every room: at least one official source, https:// only
  - title: CVE-2021-41773 (CVE Record)
    url: https://www.cve.org/CVERecord?id=CVE-2021-41773
tasks:
  - id: what-happened
    title: What happened
    questions:
      - id: year                # unique in the room
        kind: text              # text | choice | flag
        prompt: The question.
        hint: A hint (taking it costs half the points).
        salt: <from content:hash>
        answers:
          - <from content:hash>
---
```

Rules the checker enforces (`npm --prefix site run content:check`):

- No unknown keys, no YAML anchors or aliases.
- **Featured rooms** have exactly the eight DESIGN §9.2 tasks in this order:
  `what-happened`, `who-is-affected`, `how-it-works`, `lab`, `timeline`, `detection`, `fix`, `quiz`;
  plus `cve`, `engine`, `scenario` and at least one source.
- **Concept rooms** name an `engine`. Every room cites at least one source.
- The scenario file exists, is JSON and is for the room's engine. (A Vitest test also validates
  it with the engine's matchers.)
- **Every question has an answer**: a 32-hex `salt` and at least one 64-hex hash in `answers`.
  A choice question has 2 to 8 options, and **exactly one** option's `value` hashes to an answer.
- The body has **one `## ` section per task, in the same order, headed with the task's title**.
  Text before the first `##` is an introduction. No `#` heading (the title comes from the
  frontmatter); use `###` inside a task.

## 3. Making answer hashes

Never write a plain answer in a room file. Hash it:

```
npm --prefix site run content:hash -- "the answer" "another accepted spelling"
```

This prints `salt:` and `answers:` lines to paste into the question. Answers are compared
trimmed, in lower case, with runs of spaces made one (T14's `checkAnswer`), so `CVE-2024-6670`
and `cve-2024-6670` are the same answer. To add an accepted answer to an existing question,
reuse its salt: `npm --prefix site run content:hash -- --salt <salt> "new answer"`.
For a choice question, hash the right option's `value` (for example `choice-2`).
Hashing hides the answer from casual reading of the page's files; it is not a security
boundary, so do not rely on it for anything secret.

## 4. Writing the body

- Plain Markdown only. **No raw HTML** (the checker refuses `<tag>` outside code). Put code in
  `` `code` `` or a fenced block. The site never passes room text through as raw HTML.
- Links:
  - External links: `https://` only, a real host name, no user names or ports. `http://`,
    `javascript:`, `mailto:` and other schemes are refused. Exploit and PoC sites
    (`pipeline/exploit_hosts.txt`) are refused.
  - Other rooms: a relative path to the file (`../concepts/sql-injection.md`) or the site page
    (`/concepts/sql-injection/`), optionally with `#task-<task id>`.
  - Same room: `#task-<task id>`.
  - Site pages: `/`, `/explore/`, `/me/`, `/room/<CVE ID>/`, `/paths/<path id>/` (a file in `content/paths/`).
  - Images: files in `content/` only (`.png`, `.jpg`, `.webp`, `.svg`), with useful alt text.
    No external images, no logos (see §5).
- The checker does not fetch links (no network in CI). Open every source yourself before review.
- Use simple English: short sentences, one idea each. Explain every new word, or add it to the
  glossary (`content/glossary/`).

## 5. Content and ethics rules (from CLAUDE.md, non-negotiable)

- This is an educational site. Labs teach the **concept** of a weakness class inside
  **fictional apps** with invented names and invented UI. Never the real product's name, UI
  or code in a lab or snippet.
- **Never** write or link working exploit code, proof-of-concept code, payloads, or
  step-by-step attack instructions against real software or a real CVE. Link official
  advisories and patches only (CVE Record, vendor advisory or patch, CISA, MITRE, FIRST).
  No links to public PoCs, exploit write-ups or exploit databases.
- **Every factual claim links to an official source**, and each source is listed in `sources`.
- Every room shows: "For learning only. Trying this on systems you do not own or have
  permission to test is illegal." The room page shows this notice from
  `content/i18n/en.json` (`room.ethics`); do not remove or reword it.
- No real company logos or famous vulnerability logos.
- Show a CVE's official description as it is, and keep our own explanation clearly separate.
- UI text (buttons, labels, notices) lives in `content/i18n/en.json`, not in room files.
- Content is licensed CC BY 4.0 (`content/LICENSE`).

## 6. Review checklist (DESIGN §9.6)

The owner checks every hand-written room against this list before merging. Copy it into the
pull request and tick each item.

- [ ] Every fact has a link to an official source
- [ ] Each question's answer is correct, and there is only one right answer
- [ ] The language is simple; unfamiliar words are in the glossary
- [ ] No working exploit or payload against real software
- [ ] The simulation's app name is fictional
- [ ] The "For learning only" notice is present
- [ ] `npm --prefix site run content:check` passes

## 7. Process (DESIGN §9.6)

1. Write the room as a Markdown file in `content/` (start from a template).
2. Run `npm --prefix site run content:check` and fix every message.
3. Open a pull request; the owner reviews it with the checklist above.
4. When the pull request is merged, the site is deployed automatically.
