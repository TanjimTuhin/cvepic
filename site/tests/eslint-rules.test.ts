import { fileURLToPath } from "node:url";
import { ESLint } from "eslint";
import { describe, expect, it } from "vitest";

const cwd = fileURLToPath(new URL("..", import.meta.url));
const eslint = new ESLint({ cwd });

async function errors(code: string, file: string): Promise<string[]> {
  const [res] = await eslint.lintText(code, { filePath: `${cwd}/src/${file}` });
  return res.messages.filter((m) => m.severity === 2).map((m) => m.message);
}

const BANNED: [string, string, string][] = [
  ["innerHTML assignment", "x.ts", "const el = document.body; el.innerHTML = 'a';\nexport {};"],
  ["innerHTML read", "x.ts", "export const s = document.body.innerHTML;"],
  ["innerHTML computed", "x.ts", "document.body['innerHTML'] = 'a';\nexport {};"],
  ["outerHTML", "x.ts", "document.body.outerHTML = 'a';\nexport {};"],
  ["insertAdjacentHTML", "x.ts", "document.body.insertAdjacentHTML('beforeend', 'a');\nexport {};"],
  ["document.write", "x.ts", "document.write('a');\nexport {};"],
  ["eval", "x.ts", "eval('1');\nexport {};"],
  ["window.eval", "x.ts", "window.eval('1');\nexport {};"],
  ["new Function", "x.ts", "export const f = new Function('return 1');"],
  ["Function()", "x.ts", "export const f = Function('return 1');"],
  ["setHTMLUnsafe", "x.ts", "document.body.setHTMLUnsafe('a');\nexport {};"],
  ["createContextualFragment", "x.ts", "export const f = new Range().createContextualFragment('a');"],
  ["Document.parseHTMLUnsafe", "x.ts", "export const d = Document.parseHTMLUnsafe('a');"],
  ["window.Function", "x.ts", "export const f = new window.Function('return 1');"],
  ["globalThis.Function", "x.ts", "export const f = globalThis.Function('return 1');"],
  ["setTimeout with a string", "x.ts", "setTimeout('alert(1)', 1);\nexport {};"],
  ["dangerouslySetInnerHTML", "x.tsx", "export const A = () => <div dangerouslySetInnerHTML={{ __html: 'a' }} />;"],
  ["set:html in Astro", "x.astro", "---\nconst a = 'x';\n---\n<div set:html={a} />\n"],
];

describe("ESLint security ban", () => {
  it.each(BANNED)("forbids %s", async (_name, file, code) => {
    expect(await errors(code, file)).not.toEqual([]);
  });

  it.each([
    ["textContent", "x.ts", "document.body.textContent = 'a';\nexport {};"],
    ["JSX text", "x.tsx", "export const A = ({ s }: { s: string }) => <div>{s}</div>;"],
    ["set:text in Astro", "x.astro", "---\nconst a = 'x';\n---\n<div set:text={a} />\n"],
    ["setTimeout with a function", "x.ts", "setTimeout(() => {}, 1);\nexport {};"],
  ])("allows %s", async (_name, file, code) => {
    expect(await errors(code, file)).toEqual([]);
  });

  it("the whole site lints clean", async () => {
    const results = await eslint.lintFiles(["."]);
    const problems = results.flatMap((r) => r.messages.map((m) => `${r.filePath}:${m.line} ${m.message}`));
    expect(problems).toEqual([]);
  });
});
