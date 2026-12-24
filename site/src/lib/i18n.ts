// All UI text comes from content/i18n/<lang>.json. English only for now.
import en from "../../../content/i18n/en.json";

type Tree = { [key: string]: string | Tree };
export type Vars = Record<string, string | number>;

const strings: Tree = en;

/**
 * Look up a UI string by dotted key, e.g. t("nav.explore"). A missing key throws.
 * `{name}` placeholders are filled from `vars` in one pass (a filled value is never
 * read again); a placeholder with no value throws. The result is plain text: render
 * it as text, never as HTML.
 */
export function t(key: string, vars?: Vars): string {
  let node: string | Tree | undefined = strings;
  for (const part of key.split(".")) {
    node = typeof node === "object" ? node[part] : undefined;
  }
  if (typeof node !== "string") throw new Error(`i18n: no string for key "${key}"`);
  return node.replace(/\{([a-zA-Z0-9_]+)\}/g, (_, name: string) => {
    const value = vars?.[name];
    if (value === undefined) throw new Error(`i18n: no value for {${name}} in "${key}"`);
    return String(value);
  });
}
