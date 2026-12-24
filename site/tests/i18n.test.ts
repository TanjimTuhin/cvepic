import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import en from "../../content/i18n/en.json";
import { t } from "../src/lib/i18n";

function leaves(obj: unknown, prefix = ""): [string, unknown][] {
  if (obj === null || typeof obj !== "object") return [[prefix, obj]];
  return Object.entries(obj).flatMap(([k, v]) => leaves(v, prefix ? `${prefix}.${k}` : k));
}

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? files(p) : [p];
  });
}

describe("t()", () => {
  it("resolves nested keys", () => {
    expect(t("nav.explore")).toBe("Explore");
    expect(t("footer.sources.kev")).toBe(en.footer.sources.kev);
  });
  it("throws on a missing key", () => {
    expect(() => t("nav.nope")).toThrow(/nav\.nope/);
    expect(() => t("")).toThrow();
  });
  it("throws when the key names a group, not a string", () => {
    expect(() => t("nav")).toThrow(/nav/);
  });
});

describe("en.json", () => {
  it("every value is a non-empty string", () => {
    for (const [key, value] of leaves(en)) {
      expect(typeof value, key).toBe("string");
      expect((value as string).trim(), key).not.toBe("");
    }
  });

  it("every t('…') key used in src/ exists", () => {
    const src = fileURLToPath(new URL("../src", import.meta.url));
    const used = new Set<string>();
    for (const f of files(src)) {
      if (!/\.(astro|tsx?|jsx?)$/.test(f)) continue;
      for (const m of readFileSync(f, "utf8").matchAll(/\bt\(\s*["']([^"']+)["']/g)) used.add(m[1]);
    }
    expect(used.size).toBeGreaterThan(0);
    for (const key of used) expect(() => t(key), key).not.toThrow();
  });
});
