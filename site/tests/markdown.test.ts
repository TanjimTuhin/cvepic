// T21: the safe Markdown subset used for hand-written rooms (src/lib/markdown.ts).
import { describe, expect, it } from "vitest";
import { parseBlocks, parseInline, splitSections, type LinkResolver } from "../src/lib/markdown";

const keep: LinkResolver = (target) => ({ href: target, external: target.startsWith("https://") });

describe("parseInline", () => {
  it("plain text stays text, including angle brackets and HTML-looking text", () => {
    expect(parseInline("a <script>alert(1)</script> b", keep)).toEqual([{ type: "text", text: "a <script>alert(1)</script> b" }]);
  });

  it("code spans, strong and emphasis", () => {
    expect(parseInline("use `x < y` and **bold** and *soft*", keep)).toEqual([
      { type: "text", text: "use " },
      { type: "code", text: "x < y" },
      { type: "text", text: " and " },
      { type: "strong", children: [{ type: "text", text: "bold" }] },
      { type: "text", text: " and " },
      { type: "em", children: [{ type: "text", text: "soft" }] },
    ]);
  });

  it("links go through the resolver; an unresolved link is only its text", () => {
    expect(parseInline("see [the **CVE** site](https://www.cve.org/) now", keep)).toEqual([
      { type: "text", text: "see " },
      { type: "link", href: "https://www.cve.org/", external: true, children: [{ type: "text", text: "the " }, { type: "strong", children: [{ type: "text", text: "CVE" }] }, { type: "text", text: " site" }] },
      { type: "text", text: " now" },
    ]);
    expect(parseInline("[bad](javascript:alert(1))", () => null)).toEqual([{ type: "text", text: "bad" }]);
  });

  it("does not turn bare URLs or www. hosts into links", () => {
    for (const s of ["go to https://example.com now", "or www.example.com"]) {
      expect(parseInline(s, keep)).toEqual([{ type: "text", text: s }]);
    }
  });

  it("<https://...> autolinks are links (through the resolver)", () => {
    expect(parseInline("<https://www.first.org/epss/>", keep)).toEqual([
      { type: "link", href: "https://www.first.org/epss/", external: true, children: [{ type: "text", text: "https://www.first.org/epss/" }] },
    ]);
  });

  it("backslash escapes and unclosed markers are kept as text", () => {
    expect(parseInline("a \\*b\\* **c", keep)).toEqual([{ type: "text", text: "a *b* **c" }]);
    expect(parseInline("[not a link] (x)", keep)).toEqual([{ type: "text", text: "[not a link] (x)" }]);
  });
});

describe("parseBlocks", () => {
  it("paragraphs, ### headings, lists, quotes and fenced code", () => {
    const md = [
      "First line",
      "second line.",
      "",
      "### A heading",
      "",
      "- one",
      "- two",
      "  continued",
      "",
      "1. first",
      "2. second",
      "",
      "> quoted",
      "",
      "```",
      "<b>not html</b>",
      "```",
    ].join("\n");
    expect(parseBlocks(md, keep)).toEqual([
      { type: "paragraph", children: [{ type: "text", text: "First line second line." }] },
      { type: "heading", children: [{ type: "text", text: "A heading" }] },
      { type: "list", ordered: false, items: [[{ type: "text", text: "one" }], [{ type: "text", text: "two continued" }]] },
      { type: "list", ordered: true, items: [[{ type: "text", text: "first" }], [{ type: "text", text: "second" }]] },
      { type: "quote", children: [{ type: "text", text: "quoted" }] },
      { type: "code", text: "<b>not html</b>" },
    ]);
  });

  it("a raw HTML line is a paragraph of text", () => {
    expect(parseBlocks("<img src=x onerror=alert(1)>", keep)).toEqual([
      { type: "paragraph", children: [{ type: "text", text: "<img src=x onerror=alert(1)>" }] },
    ]);
  });
});

describe("splitSections", () => {
  it("splits on ## headings outside code fences", () => {
    const body = "Intro text.\n\n## One\n\nA\n\n```\n## not a heading\n```\n\n## Two\nB\n";
    expect(splitSections(body)).toEqual({
      intro: "Intro text.\n",
      sections: [
        { title: "One", body: "\nA\n\n```\n## not a heading\n```\n" },
        { title: "Two", body: "B\n" },
      ],
    });
  });
});
