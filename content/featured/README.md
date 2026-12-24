# featured

Featured rooms (DESIGN §9.1 Level 2, §9.2 template) about selected, well-documented CVEs (T22).
One room = `<room id>.md` (start from `content/templates/featured.md`), rendered at
`/featured/<room id>/`. Its tailored lab scenario lives next to it as `<room id>.scenario.json`:
it must be valid for the room's engine (checked at build time and by the tests), keep the
engine's made-up app, and give every input the same answer as the engine's default scenario;
only the explanations, the flag and the path to the flag follow the room's story.

| Room | CVE | Engine |
| --- | --- | --- |
| `cve-2024-6670` | CVE-2024-6670 | sqli |
| `cve-2020-11023` | CVE-2020-11023 | xss |
| `cve-2021-41773` | CVE-2021-41773 | traversal |
