// ESLint for the site. The security ban below enforces CLAUDE.md: no innerHTML,
// dangerouslySetInnerHTML, eval or new Function anywhere in the site.
// tests/eslint-rules.test.ts checks each banned form.
import { defineConfig } from "eslint/config";
import js from "@eslint/js";
import tseslint from "typescript-eslint";
import astro from "eslint-plugin-astro";
import globals from "globals";

export const HTML_SINKS = [
  "innerHTML",
  "outerHTML",
  "insertAdjacentHTML",
  "srcdoc",
  "setHTMLUnsafe",
  "parseHTMLUnsafe",
  "createContextualFragment",
];
export const msg = "Forbidden by CLAUDE.md: never build HTML from strings; render text instead.";

export const securityRules = {
  "no-eval": "error",
  "no-implied-eval": "error",
  "no-new-func": "error",
  "no-restricted-globals": ["error", { name: "eval", message: msg }],
  "no-restricted-properties": [
    "error",
    ...HTML_SINKS.map((property) => ({ property, message: msg })),
    { object: "document", property: "write", message: msg },
    { object: "document", property: "writeln", message: msg },
    { object: "window", property: "eval", message: msg },
    { object: "globalThis", property: "eval", message: msg },
    { object: "window", property: "Function", message: msg },
    { object: "globalThis", property: "Function", message: msg },
    { object: "self", property: "Function", message: msg },
  ],
  "no-restricted-syntax": [
    "error",
    ...HTML_SINKS.map((name) => ({
      selector: `MemberExpression[computed=true][property.value="${name}"]`,
      message: msg,
    })),
    { selector: "CallExpression[callee.name='Function']", message: msg },
    { selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']", message: msg },
    {
      selector: "JSXAttribute[name.namespace.name='set'][name.name.name='html']",
      message: msg,
    },
  ],
  "astro/no-set-html-directive": "error",
};

// Shared with engines/eslint.config.js, which adds the engines-only network/cookie ban.
export const baseConfig = defineConfig(
  { ignores: ["dist/", ".astro/", ".lighthouseci/", "node_modules/", "playwright-report/", "test-results/"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  ...astro.configs.recommended,
  {
    languageOptions: { globals: { ...globals.browser, ...globals.node } },
    rules: securityRules,
  },
);

export default defineConfig(
  ...baseConfig,
  {
    files: ["public/**/*.js"],
    languageOptions: { sourceType: "script" },
  },
);
