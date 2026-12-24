// A small, safe Markdown subset for hand-written rooms (T21). It turns Markdown into a plain
// tree of text nodes that components render as Preact elements: nothing is ever passed through
// as raw HTML (text that looks like HTML stays text), and bare URLs or `www.` hosts are never
// turned into links. Supported: paragraphs, `###` headings, `-`/`*` and `1.` lists (one level),
// `>` quotes, fenced code, `code`, **strong**, *emphasis*, [links](target), <https://autolinks>.
// Room sections (`##`) are split off first with `splitSections`.

export type Inline =
  | { type: "text"; text: string }
  | { type: "code"; text: string }
  | { type: "strong"; children: Inline[] }
  | { type: "em"; children: Inline[] }
  | { type: "link"; href: string; external: boolean; children: Inline[] };

export type Block =
  | { type: "paragraph"; children: Inline[] }
  | { type: "heading"; children: Inline[] }
  | { type: "list"; ordered: boolean; items: Inline[][] }
  | { type: "quote"; children: Inline[] }
  | { type: "code"; text: string };

/** Where a link target points, or null to show only the link text. */
export type LinkResolver = (target: string) => { href: string; external: boolean } | null;

const FENCE = /^ {0,3}(`{3,}|~{3,})/;

/** Text before the first `##` heading, then one section per `##` heading (code fences respected). */
export function splitSections(body: string): { intro: string; sections: { title: string; body: string }[] } {
  const lines = body.replace(/\r\n?/g, "\n").split("\n");
  const intro: string[] = [];
  const sections: { title: string; lines: string[] }[] = [];
  let fence: string | null = null;
  for (const line of lines) {
    const f = FENCE.exec(line);
    if (fence !== null) {
      if (f && f[1][0] === fence[0] && f[1].length >= fence.length && line.trim() === f[1]) fence = null;
    } else if (f) {
      fence = f[1];
    } else {
      const heading = /^ {0,3}##\s+(.*?)\s*#*\s*$/.exec(line);
      if (heading) {
        sections.push({ title: heading[1], lines: [] });
        continue;
      }
    }
    (sections.length > 0 ? sections[sections.length - 1].lines : intro).push(line);
  }
  return { intro: intro.join("\n"), sections: sections.map((s) => ({ title: s.title, body: s.lines.join("\n") })) };
}

function pushText(out: Inline[], text: string) {
  if (text === "") return;
  const last = out[out.length - 1];
  if (last && last.type === "text") last.text += text;
  else out.push({ type: "text", text });
}

/** Index of the `]` that closes the `[` at `open`, or -1. */
function closingBracket(s: string, open: number): number {
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    if (s[i] === "\\") i++;
    else if (s[i] === "[") depth++;
    else if (s[i] === "]" && --depth === 0) return i;
  }
  return -1;
}

/** Index of the `)` that closes a link target starting after `(` at `open` (one level of nesting), or -1. */
function closingParen(s: string, open: number): number {
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    if (s[i] === "(") depth++;
    else if (s[i] === ")" && --depth === 0) return i;
    else if (s[i] === "\n") return -1;
  }
  return -1;
}

/** Inline Markdown → text nodes. */
export function parseInline(src: string, resolve: LinkResolver): Inline[] {
  const out: Inline[] = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (c === "\\" && i + 1 < src.length && /[!-/:-@[-`{-~]/.test(src[i + 1])) {
      pushText(out, src[i + 1]);
      i += 2;
      continue;
    }
    if (c === "`") {
      const run = /^`+/.exec(src.slice(i))![0];
      const end = src.indexOf(run, i + run.length);
      if (end > 0) {
        out.push({ type: "code", text: src.slice(i + run.length, end).trim() });
        i = end + run.length;
        continue;
      }
      pushText(out, run);
      i += run.length;
      continue;
    }
    if (c === "*") {
      const marker = src.startsWith("**", i) ? "**" : "*";
      const end = src.indexOf(marker, i + marker.length);
      if (end > i + marker.length) {
        const children = parseInline(src.slice(i + marker.length, end), resolve);
        out.push(marker === "**" ? { type: "strong", children } : { type: "em", children });
        i = end + marker.length;
        continue;
      }
      pushText(out, marker);
      i += marker.length;
      continue;
    }
    if (c === "[") {
      const close = closingBracket(src, i);
      if (close > 0 && src[close + 1] === "(") {
        const end = closingParen(src, close + 1);
        if (end > 0) {
          const target = src.slice(close + 2, end).trim().replace(/^<(.*)>$/, "$1");
          const children = parseInline(src.slice(i + 1, close), resolve);
          const link = resolve(target);
          if (link) out.push({ type: "link", href: link.href, external: link.external, children });
          else {
            for (const child of children) {
              if (child.type === "text") pushText(out, child.text);
              else out.push(child);
            }
          }
          i = end + 1;
          continue;
        }
      }
    }
    if (c === "<") {
      const auto = /^<(https:\/\/[^\s<>]+)>/.exec(src.slice(i));
      if (auto) {
        const link = resolve(auto[1]);
        if (link) out.push({ type: "link", href: link.href, external: link.external, children: [{ type: "text", text: auto[1] }] });
        else pushText(out, auto[1]);
        i += auto[0].length;
        continue;
      }
    }
    pushText(out, c);
    i++;
  }
  return out;
}

const BULLET = /^ {0,3}[-*+]\s+(.*)$/;
const NUMBER = /^ {0,3}\d{1,9}[.)]\s+(.*)$/;
const HEADING = /^ {0,3}#{3,6}\s+(.*?)\s*#*\s*$/;
const QUOTE = /^ {0,3}>\s?(.*)$/;

/** Block Markdown (one room section) → blocks. */
export function parseBlocks(src: string, resolve: LinkResolver): Block[] {
  const lines = src.replace(/\r\n?/g, "\n").split("\n");
  const blocks: Block[] = [];
  const inline = (text: string) => parseInline(text, resolve);
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line.trim() === "") {
      i++;
      continue;
    }
    const fence = FENCE.exec(line);
    if (fence) {
      const code: string[] = [];
      i++;
      while (i < lines.length) {
        const f = FENCE.exec(lines[i]);
        if (f && f[1][0] === fence[1][0] && f[1].length >= fence[1].length && lines[i].trim() === f[1]) break;
        code.push(lines[i]);
        i++;
      }
      i++;
      blocks.push({ type: "code", text: code.join("\n") });
      continue;
    }
    const heading = HEADING.exec(line);
    if (heading) {
      blocks.push({ type: "heading", children: inline(heading[1]) });
      i++;
      continue;
    }
    const list = BULLET.test(line) ? BULLET : NUMBER.test(line) ? NUMBER : null;
    if (list) {
      const items: string[] = [];
      while (i < lines.length && lines[i].trim() !== "") {
        const item = list.exec(lines[i]);
        if (item) items.push(item[1]);
        else if (/^\s+\S/.test(lines[i]) && items.length > 0) items[items.length - 1] += ` ${lines[i].trim()}`;
        else break;
        i++;
      }
      blocks.push({ type: "list", ordered: list === NUMBER, items: items.map(inline) });
      continue;
    }
    if (QUOTE.test(line)) {
      const quoted: string[] = [];
      while (i < lines.length && QUOTE.test(lines[i])) quoted.push(QUOTE.exec(lines[i++])![1].trim());
      blocks.push({ type: "quote", children: inline(quoted.join(" ")) });
      continue;
    }
    const para: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() !== "" &&
      !FENCE.test(lines[i]) &&
      !HEADING.test(lines[i]) &&
      !BULLET.test(lines[i]) &&
      !NUMBER.test(lines[i]) &&
      !QUOTE.test(lines[i])
    ) {
      para.push(lines[i].trim());
      i++;
    }
    blocks.push({ type: "paragraph", children: inline(para.join(" ")) });
  }
  return blocks;
}
