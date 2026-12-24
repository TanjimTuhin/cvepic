// The theme script in public/ runs before the page draws. Run it in a jsdom
// window, as the browser would, and check the theme it picks.
import { readFileSync } from "node:fs";
import { runInContext } from "node:vm";
import { JSDOM } from "jsdom";
import { describe, expect, it } from "vitest";
import { THEME_KEY } from "../src/lib/theme";

const script = readFileSync(new URL("../public/theme.js", import.meta.url), "utf8");

function run(setup: (w: Window) => void = () => {}): string | null {
  const dom = new JSDOM('<!doctype html><html data-theme="dark"><head></head></html>', {
    url: "https://example.test/",
    runScripts: "outside-only",
  });
  setup(dom.window as unknown as Window);
  runInContext(script, dom.getInternalVMContext());
  return dom.window.document.documentElement.getAttribute("data-theme");
}

describe("public/theme.js", () => {
  it("uses the same storage key as the toggle", () => {
    expect(script).toContain(JSON.stringify(THEME_KEY));
  });
  it("applies a saved light theme", () => {
    expect(run((w) => w.localStorage.setItem(THEME_KEY, "light"))).toBe("light");
  });
  it("applies a saved dark theme", () => {
    expect(run((w) => w.localStorage.setItem(THEME_KEY, "dark"))).toBe("dark");
  });
  it("defaults to dark with nothing saved", () => {
    expect(run()).toBe("dark");
  });
  it("ignores an invalid saved value", () => {
    expect(run((w) => w.localStorage.setItem(THEME_KEY, "pink\" onload=x"))).toBe("dark");
  });
  it("defaults to dark when storage throws", () => {
    const theme = run((w) => {
      Object.defineProperty(w, "localStorage", {
        get() {
          throw new Error("SecurityError");
        },
      });
    });
    expect(theme).toBe("dark");
  });
});
