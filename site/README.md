# site

CVEpiC static site: Astro (static output) + Preact islands + Tailwind CSS + TypeScript.
Needs Node 22.23 or later (CI uses Node 24).

```
npm ci              # install
npm run dev         # local site at http://localhost:4321
npm run lint        # ESLint (incl. the innerHTML/eval ban) + astro check
npm test            # Vitest (also builds the site once and checks the output)
npm run build       # static build into dist/
CVEPIC_DATA_DIR=../build/data npm run build   # same, plus a static room for every KEV/Featured CVE in that data
npm run lhci        # Lighthouse CI on dist/ (accessibility >= 95); set CHROME_PATH if Chrome is not found
```

- UI text lives in `../content/i18n/en.json`; use `t("key")` from `src/lib/i18n.ts`.
  Never hard-code UI text in components.
- Design tokens (colours, fonts) are in `src/styles/global.css`. Contrast is tested.
- No inline scripts or styles: see `../SECURITY.md`.
