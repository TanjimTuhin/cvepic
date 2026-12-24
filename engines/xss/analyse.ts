// A toy reader of how a browser would read a value if the made-up app pasted it into its page as
// HTML. It only splits the value into text and tags (name + attribute names); it never builds,
// parses into the DOM or runs anything. One pass over the characters, no regex: no input can make
// it slow (ReDoS). Like a browser, a tag left unfinished at the end (no ">", or an open quote)
// swallows the rest, so no later tag is read; the toy shows that rest as plain text.
// Comments, entities and the many special cases of real HTML are out of scope.

export interface Attr {
  /** Lower-case attribute name. */
  readonly name: string;
  /** True when the attribute was given a value with "=". */
  readonly hasValue: boolean;
}

export type Token =
  | { readonly kind: "text"; readonly text: string }
  | {
      readonly kind: "tag";
      /** The exact characters of the tag, as typed. */
      readonly raw: string;
      /** Lower-case tag name. */
      readonly name: string;
      readonly closing: boolean;
      /** Attributes of an opening tag (a closing tag's attributes mean nothing: always empty). */
      readonly attrs: readonly Attr[];
    };

const isLetter = (c: string) => (c >= "a" && c <= "z") || (c >= "A" && c <= "Z");
const isSpace = (c: string) => c === " " || c === "\t" || c === "\n" || c === "\r" || c === "\f";
const isNameChar = (c: string) => c !== "" && !isSpace(c) && c !== ">" && c !== "/" && c !== "=" && c !== "<";

type TagRead = { end: number; name: string; closing: boolean; attrs: Attr[] };

/**
 * Reads a tag that starts at value[start] === "<". "text" = the "<" is only text;
 * "unfinished" = the value ends inside the tag.
 */
function readTag(value: string, start: number): TagRead | "text" | "unfinished" {
  let i = start + 1;
  const closing = value[i] === "/";
  if (closing) i++;
  if (!isLetter(value[i] ?? "")) return "text";
  const nameStart = i;
  while (i < value.length && isNameChar(value[i])) i++;
  const name = value.slice(nameStart, i).toLowerCase();
  const attrs: Attr[] = [];
  while (i < value.length) {
    const c = value[i];
    if (c === ">") return { end: i + 1, name, closing, attrs: closing ? [] : attrs };
    if (isSpace(c) || c === "/") {
      i++;
      continue;
    }
    // An attribute name (a stray "=" or "<" is taken as one character of a name).
    const attrStart = i;
    i++;
    while (i < value.length && isNameChar(value[i])) i++;
    const attrName = value.slice(attrStart, i).toLowerCase();
    while (i < value.length && isSpace(value[i])) i++;
    let hasValue = false;
    if (value[i] === "=") {
      hasValue = true;
      i++;
      while (i < value.length && isSpace(value[i])) i++;
      const q = value[i];
      if (q === '"' || q === "'") {
        const close = value.indexOf(q, i + 1);
        if (close === -1) return "unfinished"; // an open quote: the tag never ends
        i = close + 1;
      } else {
        while (i < value.length && !isSpace(value[i]) && value[i] !== ">") i++;
      }
    }
    attrs.push({ name: attrName, hasValue });
  }
  return "unfinished"; // no ">": not a finished tag
}

/** Splits a value into text and tag tokens. Joining text and raw gives back the exact value. */
export function readMarkup(value: string): Token[] {
  const tokens: Token[] = [];
  let text = "";
  let i = 0;
  while (i < value.length) {
    const tag = value[i] === "<" ? readTag(value, i) : "text";
    if (tag === "unfinished") {
      text += value.slice(i);
      break;
    }
    if (tag === "text") {
      text += value[i];
      i++;
      continue;
    }
    if (text) tokens.push({ kind: "text", text });
    text = "";
    tokens.push({ kind: "tag", raw: value.slice(i, tag.end), name: tag.name, closing: tag.closing, attrs: tag.attrs });
    i = tag.end;
  }
  if (text) tokens.push({ kind: "text", text });
  return tokens;
}
