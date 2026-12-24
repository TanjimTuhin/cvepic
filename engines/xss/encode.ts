// Output encoding for HTML text and quoted attribute values: the fix the lab teaches. The fixed
// made-up app runs every value through this before it goes into the page, so the browser reads
// it as text. A character loop, no regex.

const ENTITIES: Readonly<Record<string, string>> = Object.freeze({
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
});

/** Encodes &, <, >, " and ' as HTML entities; every other character stays as it is. */
export function encodeHtml(value: string): string {
  let out = "";
  for (const c of value) out += Object.hasOwn(ENTITIES, c) ? ENTITIES[c] : c;
  return out;
}
