// ESLint for engines/: the site's rules (no HTML from strings, no eval / new Function) plus a ban
// on everything that reaches the network, runs strings as code or touches cookies (CLAUDE.md).
// Run by `npm --prefix site run lint`; site/tests/engines/eslint-engines.test.ts checks each form.
import { baseConfig, securityRules } from "../site/eslint.config.js";

const msg = "Forbidden in engines/ by CLAUDE.md: simulations never use the network, eval/Function or cookies.";
const NETWORK = ["fetch", "XMLHttpRequest", "WebSocket", "EventSource", "importScripts"];
const CODE = ["eval", "Function"];
const BANNED_GLOBALS = [...NETWORK, ...CODE];
const GLOBAL_OBJECTS = ["window", "globalThis", "self", "top", "parent", "frames"];
const BANNED_MEMBERS = [...BANNED_GLOBALS, "sendBeacon", "cookie"];

const [, ...siteProperties] = securityRules["no-restricted-properties"];
const [, ...siteSyntax] = securityRules["no-restricted-syntax"];

const engineRules = {
  "no-restricted-globals": ["error", ...BANNED_GLOBALS.map((name) => ({ name, message: msg }))],
  "no-restricted-properties": [
    "error",
    ...siteProperties,
    ...GLOBAL_OBJECTS.flatMap((object) => BANNED_GLOBALS.map((property) => ({ object, property, message: msg }))),
    { property: "cookie", message: msg },
    { property: "sendBeacon", message: msg },
  ],
  "no-restricted-syntax": [
    "error",
    ...siteSyntax,
    ...BANNED_MEMBERS.map((name) => ({
      selector: `MemberExpression[computed=true][property.value="${name}"]`,
      message: msg,
    })),
    { selector: "ImportExpression", message: msg },
    // `const g = globalThis; g.fetch(...)` would dodge the member bans above: no aliases of the global object.
    ...["VariableDeclarator > Identifier.init", "AssignmentExpression > Identifier.right"].map((node) => ({
      selector: `${node}[name=/^(${GLOBAL_OBJECTS.join("|")})$/]`,
      message: msg,
    })),
    // Reflect.get(globalThis, "fetch"), Reflect.get(document, "cookie") and the like.
    {
      selector: `CallExpression[callee.object.name="Reflect"] > Literal[value=/^(${BANNED_MEMBERS.join("|")})$/]`,
      message: msg,
    },
  ],
};

export default [
  ...baseConfig,
  {
    files: ["**/*.{js,mjs,ts,tsx}"],
    rules: engineRules,
  },
];
