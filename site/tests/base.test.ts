// T25: the site base path. GitHub Pages serves a project site under /<repo>/, so the deploy
// build sets CVEPIC_BASE; local builds and tests keep "/".
import { describe, expect, it } from "vitest";
import { siteBase } from "../src/lib/base";

describe("siteBase", () => {
  it('defaults to "/"', () => {
    expect(siteBase(undefined)).toBe("/");
    expect(siteBase("")).toBe("/");
    expect(siteBase("  ")).toBe("/");
  });

  it.each([
    ["/", "/"],
    ["/cvepic/", "/cvepic/"],
    ["/cvepic", "/cvepic/"],
    ["/a/b-c_d.e/", "/a/b-c_d.e/"],
  ])("%s -> %s", (value, want) => {
    expect(siteBase(value)).toBe(want);
  });

  it.each(["cvepic/", "//evil.test/", "https://x.test/", "/a b/", "/../", "/a/../b/", '/"x/', "/a?b/", "/a#b/"])(
    "refuses %s",
    (value) => {
      expect(() => siteBase(value)).toThrow(/CVEPIC_BASE/);
    },
  );
});
