// A toy reader for the made-up library app's queries. It reads one value the way the app pastes
// it into its query, between single quotes: '<value>'. Nothing is executed; there is no real SQL
// engine. The reader is hand-written and makes one pass over the text (no regex, so no ReDoS).
//
// Toy grammar after the app's text ends:   rest := { (OR | AND) cond } [ "--" comment ]
//                                          cond := TRUE | FALSE | operand "=" operand
//                                          operand := 'text' (with '' as an escaped quote) | digits
// Anything else (an unknown word, ";", an open quote, ...) is a syntax error in the toy.

export interface Analysis {
  /** The whole query still reads correctly. */
  readonly valid: boolean;
  /** The value ended the app's text early and added query parts of its own. */
  readonly injected: boolean;
  /** An OR added a group of conditions that is always true, so every row matches. */
  readonly alwaysTrue: boolean;
  /** A "--" comment cut off the rest of the query. */
  readonly comment: boolean;
  /** Every condition the value ANDed onto the app's own conditions is true (none added = true). */
  readonly keepsAppRows: boolean;
  /** The text the app's quotes now hold (escaped quotes read back as one quote). */
  readonly literal: string;
}

type Token =
  | { kind: "text"; value: string }
  | { kind: "number"; value: string }
  | { kind: "word"; value: string }
  | { kind: "equals" }
  | { kind: "comment" };

const isDigit = (c: string) => c >= "0" && c <= "9";
const isLetter = (c: string) => (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || c === "_";
const isSpace = (c: string) => c === " " || c === "\t" || c === "\n" || c === "\r";

/** Reads a quoted text starting after its opening quote. Returns its value and the next index, or null when it never closes. */
function readText(s: string, start: number): { value: string; next: number } | null {
  let value = "";
  let i = start;
  while (i < s.length) {
    if (s[i] === "'") {
      if (s[i + 1] === "'") {
        value += "'";
        i += 2;
        continue;
      }
      return { value, next: i + 1 };
    }
    value += s[i];
    i += 1;
  }
  return null;
}

/** Splits the query after the app's text into toy tokens, or null on a syntax error. */
function tokenise(s: string, start: number): Token[] | null {
  const tokens: Token[] = [];
  let i = start;
  while (i < s.length) {
    const c = s[i];
    if (isSpace(c)) {
      i += 1;
    } else if (c === "-" && s[i + 1] === "-") {
      tokens.push({ kind: "comment" });
      return tokens;
    } else if (c === "'") {
      const text = readText(s, i + 1);
      if (!text) return null;
      tokens.push({ kind: "text", value: text.value });
      i = text.next;
    } else if (c === "=") {
      tokens.push({ kind: "equals" });
      i += 1;
    } else if (isDigit(c)) {
      let j = i;
      while (j < s.length && isDigit(s[j])) j += 1;
      tokens.push({ kind: "number", value: s.slice(i, j) });
      i = j;
    } else if (isLetter(c)) {
      let j = i;
      while (j < s.length && (isLetter(s[j]) || isDigit(s[j]))) j += 1;
      tokens.push({ kind: "word", value: s.slice(i, j).toUpperCase() });
      i = j;
    } else {
      return null;
    }
  }
  return tokens;
}

const isOperand = (t: Token | undefined): t is Extract<Token, { value: string }> =>
  t !== undefined && (t.kind === "text" || t.kind === "number");
const isWord = (t: Token | undefined, word: string) => t !== undefined && t.kind === "word" && t.value === word;

/** Reads `rest` by the toy grammar. Returns null on a syntax error. */
function readRest(tokens: Token[]): { alwaysTrue: boolean; comment: boolean; keepsAppRows: boolean } | null {
  // The app's own conditions form the first group, so they are never "always true" by themselves.
  let groupTrue = true;
  let inAddedGroup = false;
  let alwaysTrue = false;
  let keepsAppRows = true;
  let i = 0;
  while (i < tokens.length && tokens[i].kind !== "comment") {
    const joiner = tokens[i];
    let value: boolean;
    if (isWord(joiner, "OR")) {
      if (inAddedGroup && groupTrue) alwaysTrue = true;
      inAddedGroup = true;
      groupTrue = true;
    } else if (!isWord(joiner, "AND")) {
      return null;
    }
    const first = tokens[i + 1];
    if (isWord(first, "TRUE") || isWord(first, "FALSE")) {
      value = isWord(first, "TRUE");
      i += 2;
    } else if (isOperand(first) && tokens[i + 2]?.kind === "equals" && isOperand(tokens[i + 3])) {
      value = first.value === (tokens[i + 3] as Extract<Token, { value: string }>).value;
      i += 4;
    } else {
      return null;
    }
    if (inAddedGroup) groupTrue = groupTrue && value;
    else keepsAppRows = keepsAppRows && value;
  }
  if (inAddedGroup && groupTrue) alwaysTrue = true;
  return { alwaysTrue, comment: i < tokens.length, keepsAppRows };
}

const INVALID = (literal: string): Analysis =>
  Object.freeze({ valid: false, injected: true, alwaysTrue: false, comment: false, keepsAppRows: false, literal });

/** Reads `value` as the made-up app pastes it into its query: '<value>'. */
export function analyseValue(value: string): Analysis {
  const query = `'${value}'`;
  const text = readText(query, 1);
  if (!text) return INVALID(value);
  if (text.next === query.length) {
    return Object.freeze({ valid: true, injected: false, alwaysTrue: false, comment: false, keepsAppRows: true, literal: text.value });
  }
  const tokens = tokenise(query, text.next);
  const rest = tokens && readRest(tokens);
  if (!rest) return INVALID(text.value);
  return Object.freeze({ valid: true, injected: true, ...rest, literal: text.value });
}
