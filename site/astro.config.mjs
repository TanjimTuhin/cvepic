// @ts-check
import { defineConfig } from "astro/config";
import preact from "@astrojs/preact";
import tailwindcss from "@tailwindcss/vite";
import { searchForWorkspaceRoot } from "vite";
import { fileURLToPath } from "node:url";
import { devPages } from "./src/lib/dev-pages.ts";
import { CSP_DIRECTIVES, CSP_SCRIPT_SRC, CSP_STYLE_SRC } from "./src/lib/security.ts";
import { siteBase } from "./src/lib/base.ts";

// Static output only. Nothing may be inlined into the HTML: the CSP
// (script-src 'self', no 'unsafe-inline') would block it. See SECURITY.md.
export default defineConfig({
  output: "static",
  // "/" locally; the deploy workflow sets CVEPIC_BASE=/<repo>/ for GitHub Pages (T25).
  base: siteBase(process.env.CVEPIC_BASE),
  trailingSlash: "always",
  // devPages(): /dev/components on `astro dev` only, never in the build.
  integrations: [preact(), devPages()],
  // Astro writes the CSP <meta> itself and adds a sha256 hash for each inline
  // script/style it must emit (the island loader). Never 'unsafe-inline'.
  security: {
    csp: {
      algorithm: "SHA-256",
      directives: CSP_DIRECTIVES,
      scriptDirective: { resources: CSP_SCRIPT_SRC },
      styleDirective: { resources: CSP_STYLE_SRC },
    },
  },
  build: {
    inlineStylesheets: "never",
  },
  vite: {
    plugins: [tailwindcss()],
    build: {
      assetsInlineLimit: 0,
    },
    // engines/ lives outside site/: resolve its preact imports from site/node_modules.
    resolve: {
      dedupe: ["preact"],
    },
    // UI strings live in ../content/i18n and labs in ../engines; let the dev server read them.
    server: {
      fs: {
        allow: [
          searchForWorkspaceRoot(process.cwd()),
          fileURLToPath(new URL("../content", import.meta.url)),
          fileURLToPath(new URL("../engines", import.meta.url)),
        ],
      },
    },
  },
});
