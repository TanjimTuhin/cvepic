// T15: engines/ may not reach the network, run strings as code or touch cookies (CLAUDE.md).
// engines/eslint.config.js adds this ban on top of the site's HTML/eval ban.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ESLint } from "eslint";
import { describe, expect, it } from "vitest";

const engines = fileURLToPath(new URL("../../../engines", import.meta.url));
const site = fileURLToPath(new URL("../..", import.meta.url));
const eslint = new ESLint({ cwd: engines });

async function errors(code: string, file = "x.ts", dir = "core"): Promise<string[]> {
  const [res] = await eslint.lintText(code, { filePath: `${engines}/${dir}/${file}` });
  return res.messages.filter((m) => m.severity === 2).map((m) => m.message);
}

const BANNED: [string, string][] = [
  ["fetch()", "fetch('/x');\nexport {};"],
  ["window.fetch", "window.fetch('/x');\nexport {};"],
  ["globalThis.fetch", "globalThis.fetch('/x');\nexport {};"],
  ["self.fetch", "self.fetch('/x');\nexport {};"],
  ['globalThis["fetch"]', "globalThis['fetch']('/x');\nexport {};"],
  ["fetch passed as a value", "export const f = fetch;"],
  ["new XMLHttpRequest", "export const x = new XMLHttpRequest();"],
  ["window.XMLHttpRequest", "export const x = new window.XMLHttpRequest();"],
  ["new WebSocket", "export const w = new WebSocket('wss://x.invalid');"],
  ["globalThis.WebSocket", "export const w = new globalThis.WebSocket('wss://x.invalid');"],
  ["new EventSource", "export const e = new EventSource('/x');"],
  ["navigator.sendBeacon", "navigator.sendBeacon('/x');\nexport {};"],
  ["eval", "eval('1');\nexport {};"],
  ["window.eval", "window.eval('1');\nexport {};"],
  ["new Function", "export const f = new Function('return 1');"],
  ["Function()", "export const f = Function('return 1');"],
  ["Function as a value", "export const F = Function;"],
  ["globalThis.Function", "export const f = globalThis.Function('return 1');"],
  ["document.cookie read", "export const c = document.cookie;"],
  ["document.cookie write", "document.cookie = 'a=1';\nexport {};"],
  ['document["cookie"]', "export const c = document['cookie'];"],
  ["const g = globalThis; g.fetch", "const g = globalThis;\ng.fetch('/x');\nexport {};"],
  ["const w = window (alias)", "export const w = window;"],
  ["assigning self to a variable", "let s: unknown = null;\nexport const set = () => {\n  s = self;\n};\nexport const get = () => s;"],
  ["const { fetch } = globalThis", "const { fetch: f } = globalThis;\nf('/x');\nexport {};"],
  ['Reflect.get(globalThis, "fetch")', "export const f = Reflect.get(globalThis, 'fetch');"],
  ['Reflect.get(document, "cookie")', "export const c = Reflect.get(document, 'cookie');"],
  ['setTimeout("code")', "setTimeout('1 + 1', 1);\nexport {};"],
  ["innerHTML (site ban still applies)", "document.body.innerHTML = 'a';\nexport {};"],
  ["dangerouslySetInnerHTML (site ban still applies)", "export const A = () => <div dangerouslySetInnerHTML={{ __html: 'a' }} />;"],
];

describe("ESLint engines ban", () => {
  it.each(BANNED)("forbids %s", async (name, code) => {
    expect(await errors(code, name.includes("dangerously") ? "x.tsx" : "x.ts")).not.toEqual([]);
  });

  // T19: the Analyst Lab lives in engines/analyst/ and gets the same ban.
  it.each(BANNED)("forbids %s in engines/analyst/", async (name, code) => {
    expect(await errors(code, name.includes("dangerously") ? "x.tsx" : "x.ts", "analyst")).not.toEqual([]);
  });

  it.each([
    ["plain logic", "export const f = (s: string) => s.includes(\"'\");"],
    ["a local named cookie", "export const cookie = { name: 'x' };"],
    ["JSX text", "export const A = ({ s }: { s: string }) => <p>{s}</p>;"],
  ])("allows %s", async (_name, code) => {
    expect(await errors(code, "x.tsx")).toEqual([]);
  });

  it("the whole engines folder lints clean", async () => {
    const results = await eslint.lintFiles(["."]);
    const problems = results.flatMap((r) => r.messages.map((m) => `${r.filePath}:${m.line} ${m.message}`));
    expect(results.some((r) => r.filePath.endsWith("runner.ts"))).toBe(true);
    expect(results.some((r) => /analyst[\\/]tasks\.ts$/.test(r.filePath))).toBe(true);
    expect(problems).toEqual([]);
  });

  it("the site lint command also lints engines/", () => {
    const pkg = JSON.parse(readFileSync(`${site}/package.json`, "utf-8"));
    expect(pkg.scripts.lint).toMatch(/eslint \. \.\.\/engines\b/);
  });

  it("astro check (in the lint command) type-checks engines/", () => {
    const tsconfig = JSON.parse(readFileSync(`${site}/tsconfig.json`, "utf-8").replace(/^\s*\/\/.*$/gm, ""));
    expect(tsconfig.include).toContain("../engines/**/*");
  });

  it("the site itself may still use fetch (its data client needs it)", async () => {
    const siteLint = new ESLint({ cwd: site });
    const [res] = await siteLint.lintText("fetch('/x');\nexport {};", { filePath: `${site}/src/x.ts` });
    expect(res.messages.filter((m) => m.severity === 2)).toEqual([]);
  });
});
