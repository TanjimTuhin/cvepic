import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { contrastRatio } from "../src/lib/contrast";

const css = readFileSync(new URL("../src/styles/global.css", import.meta.url), "utf8");

/** Read the `--name: #hex;` variables inside the block whose selector is given. */
function themeVars(selector: string): Record<string, string> {
  const start = css.indexOf(`${selector} {`);
  expect(start, `block ${selector} missing`).toBeGreaterThanOrEqual(0);
  const body = css.slice(start, css.indexOf("}", start));
  const vars: Record<string, string> = {};
  for (const m of body.matchAll(/--([a-z0-9-]+):\s*(#[0-9a-fA-F]{3,6})\s*;/g)) {
    vars[m[1]] = m[2];
  }
  return vars;
}

const THEMES = {
  dark: themeVars(':root[data-theme="dark"]'),
  light: themeVars(':root[data-theme="light"]'),
};
const SEVERITIES = ["critical", "high", "medium", "low"];
const TEXT = ["text", "text-muted", "link"];
const BACKGROUNDS = ["bg", "surface"];

describe.each(Object.entries(THEMES))("%s theme tokens", (_name, v) => {
  it("defines every token", () => {
    const needed = [
      ...TEXT,
      ...BACKGROUNDS,
      "border",
      "focus",
      ...SEVERITIES.flatMap((s) => [`sev-${s}-bg`, `sev-${s}-fg`, `sev-${s}-text`]),
    ];
    for (const n of needed) expect(v[n], `--${n}`).toBeDefined();
  });

  it.each(TEXT.flatMap((t) => BACKGROUNDS.map((b) => [t, b])))(
    "%s on %s is at least 4.5:1",
    (t, b) => {
      expect(contrastRatio(v[t], v[b])).toBeGreaterThanOrEqual(4.5);
    },
  );

  it.each(SEVERITIES)("%s badge text on its badge is at least 4.5:1", (s) => {
    expect(contrastRatio(v[`sev-${s}-fg`], v[`sev-${s}-bg`])).toBeGreaterThanOrEqual(4.5);
  });

  it.each(SEVERITIES.flatMap((s) => BACKGROUNDS.map((b) => [s, b])))(
    "%s severity text on %s is at least 4.5:1",
    (s, b) => {
      expect(contrastRatio(v[`sev-${s}-text`], v[b])).toBeGreaterThanOrEqual(4.5);
    },
  );

  it.each(BACKGROUNDS)("focus ring on %s is at least 3:1", (b) => {
    expect(contrastRatio(v.focus, v[b])).toBeGreaterThanOrEqual(3);
  });
});

describe("theme default", () => {
  it("dark is the default theme on <html>", () => {
    // The base layout sets data-theme="dark"; light only comes from the toggle.
    const layout = readFileSync(new URL("../src/layouts/BaseLayout.astro", import.meta.url), "utf8");
    expect(layout).toMatch(/<html[^>]*data-theme="dark"/);
  });
});
