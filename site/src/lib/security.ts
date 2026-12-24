// Content-Security-Policy for every page (CLAUDE.md):
//   default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'
// GitHub Pages cannot send headers, so Astro writes it as a <meta> tag. Astro adds
// a sha256 hash to script-src / style-src for each inline script or style it has
// to emit (the island loader); 'unsafe-inline' is never used. See SECURITY.md.
export const CSP_DIRECTIVES: `${"default-src" | "object-src" | "base-uri"} ${string}`[] = [
  "default-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
];
export const CSP_SCRIPT_SRC = ["'self'"];
export const CSP_STYLE_SRC = ["'self'"];
export const REFERRER_POLICY = "strict-origin-when-cross-origin";
