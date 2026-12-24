# Security

## Reporting a problem

If you find a security problem in the CVEpiC site or its data pipeline, please report it
privately through GitHub's "Report a vulnerability" button on this repository's Security tab.
Do not open a public issue. CVEpiC does not run any server, so reports are usually about the
static site, the build pipeline or the GitHub Actions workflows.

- Report form: <https://github.com/TanjimTuhin/cvepic/security/advisories/new>
  (GitHub private vulnerability reporting). There is no e-mail contact.
- Please include the page or file, what you saw, and how to see it again. You can expect a
  first answer through the advisory thread; fixes are made in the public repository once ready.
- In scope: the CVEpiC site, its build and data pipeline, and its GitHub Actions workflows.
  Not in scope: vulnerabilities in other software (report those to the vendor or a CVE
  Numbering Authority), and the data sources themselves (report to the CVE Program, CISA,
  FIRST or MITRE).

CVEpiC is a learning site. It does not contain, and will not accept, working exploit code
for real software.

### security.txt

The site ships `/.well-known/security.txt` (RFC 9116) with the same contact and this policy.
The site is a GitHub Pages *project* site (`https://tanjimtuhin.github.io/cvepic/`), so the
file is served at `/cvepic/.well-known/security.txt`, not at the domain root where RFC 9116
tools look; GitHub Pages cannot serve the root `/.well-known/` for a project site. It has no
`Canonical` field until the final URL is fixed. Its `Expires` date (2027-12-01) must be
renewed before it passes.

## How the site is protected

- **Content-Security-Policy** on every page:
  `default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'`.
  Astro adds `sha256-` hashes to `script-src` and a `style-src 'self'` with hashes for the
  few inline scripts and styles it must emit (the loader for interactive "islands").
  `'unsafe-inline'` and `'unsafe-eval'` are never used. `site/tests/build.test.ts` checks the
  built pages: every inline script and style must match a hash in the policy.
- No third-party scripts, styles or fonts. Inter and JetBrains Mono are self-hosted
  (SIL Open Font Licence 1.1; the licence texts are served from `/fonts/`).
- No `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `setHTMLUnsafe`,
  `createContextualFragment`, `dangerouslySetInnerHTML`, Astro
  `set:html`, `document.write`, `eval` or `new Function` in the site. ESLint enforces this
  (`site/eslint.config.js`, tested in `site/tests/eslint-rules.test.ts`).
- Data from public sources is treated as untrusted text: HTML is stripped in the pipeline and
  the site renders it as text.
- `Referrer-Policy: strict-origin-when-cross-origin` (as a `<meta>` tag).

## What GitHub Pages cannot do

GitHub Pages cannot send custom HTTP headers, so the CSP is a `<meta http-equiv>` tag.
This is accepted for the MVP (DESIGN §15.3). It means:

- **`frame-ancestors` is not enforced.** Browsers ignore it in a `<meta>` CSP, so other sites
  can put CVEpiC pages in a frame (clickjacking). The site has no login, no accounts and no
  actions with side effects, so the risk is low.
- **No `X-Content-Type-Options`, `Strict-Transport-Security`, `Permissions-Policy` or
  `Cross-Origin-*` headers** can be set by us. GitHub Pages serves HTTPS and redirects HTTP
  when "Enforce HTTPS" is on (to check at deploy, T25).
- **A `<meta>` CSP only covers what comes after it.** Astro writes the tag at the end of
  `<head>`; the only resources before it are our own `/favicon.svg` and `/theme.js`
  (same origin, fixed paths). The build test checks this.
- A `<meta>` CSP cannot use `report-uri` / `report-to`, so violations are not reported.

If the site later moves to a host that can send headers (e.g. Cloudflare), the same policy
should be sent as real headers, with `frame-ancestors 'none'` added.
