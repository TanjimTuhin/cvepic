// All UI text comes from content/i18n/<lang>.json. English only for now.
import en from "../../../content/i18n/en.json";

type Tree = { [key: string]: string | Tree };

const strings: Tree = en;

/** Look up a UI string by dotted key, e.g. t("nav.explore"). A missing key throws. */
export function t(key: string): string {
  let node: string | Tree | undefined = strings;
  for (const part of key.split(".")) {
    node = typeof node === "object" ? node[part] : undefined;
  }
  if (typeof node !== "string") throw new Error(`i18n: no string for key "${key}"`);
  return node;
}
