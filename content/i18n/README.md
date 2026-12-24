# i18n

All UI strings, one JSON file per language. `en.json` is the only one for now; `bn.json`
(Bangla) comes later with the same keys. The site reads them with `t("group.key")`
(`site/src/lib/i18n.ts`); a missing key fails the build.
