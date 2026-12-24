// T17: the XSS engine's toy markup reader, its output encoder and its three named matchers.
// The reader is hand-written and linear (no regex), so no input can make it slow (ReDoS).
import { describe, expect, it } from "vitest";
import { readMarkup } from "../../../engines/xss/analyse";
import { encodeHtml } from "../../../engines/xss/encode";
import { xssMatchers } from "../../../engines/xss/matchers";

const m = (name: string, value: string) => xssMatchers.test(name, value);

describe("readMarkup (how a browser would read the value if the app pasted it into the page)", () => {
  it("plain text is one text token", () => {
    for (const v of ["lemon cake", "2 < 3 and 5 > 4", "a <3 b", "<", "< b>", "x<", "<>", "</>", "<1>"]) {
      expect(readMarkup(v), v).toEqual([{ kind: "text", text: v }]);
    }
    expect(readMarkup("")).toEqual([]);
  });

  it("reads a tag: lower-case name, attribute names and whether each has a value", () => {
    expect(readMarkup("I <b>love</b> it")).toEqual([
      { kind: "text", text: "I " },
      { kind: "tag", raw: "<b>", name: "b", closing: false, attrs: [] },
      { kind: "text", text: "love" },
      { kind: "tag", raw: "</b>", name: "b", closing: true, attrs: [] },
      { kind: "text", text: " it" },
    ]);
    expect(readMarkup(`<SPAN Title="hi there" data-x=1 hidden>`)).toEqual([
      {
        kind: "tag",
        raw: `<SPAN Title="hi there" data-x=1 hidden>`,
        name: "span",
        closing: false,
        attrs: [
          { name: "title", hasValue: true },
          { name: "data-x", hasValue: true },
          { name: "hidden", hasValue: false },
        ],
      },
    ]);
  });

  it("a '>' inside a quoted attribute value does not end the tag", () => {
    const tokens = readMarkup(`<i title='a > b'>x`);
    expect(tokens[0]).toMatchObject({ kind: "tag", name: "i", attrs: [{ name: "title", hasValue: true }] });
    expect(tokens[1]).toEqual({ kind: "text", text: "x" });
  });

  it("an unfinished tag (no '>', or an open quote) stays text", () => {
    for (const v of ["<b", "<b class='x>", `<i title="open`, "hello <em"]) {
      expect(readMarkup(v).every((t) => t.kind === "text"), v).toBe(true);
      expect(readMarkup(v).map((t) => (t.kind === "text" ? t.text : "")).join(""), v).toBe(v);
    }
  });

  it("joining every token's text gives back the exact input", () => {
    for (const v of ["a<b>c</b>d", "<i>x", "1 < 2 <u>y</u>", `<p a="1" b='2' c=3>z`]) {
      expect(readMarkup(v).map((t) => (t.kind === "text" ? t.text : t.raw)).join(""), v).toBe(v);
    }
  });

  it("stays fast on long hostile input (linear, no backtracking)", () => {
    const evil = ["<a ".repeat(20000), `<b title="`.repeat(20000), "<".repeat(50000), "<b x".repeat(20000)];
    const start = performance.now();
    for (const v of evil) readMarkup(v);
    expect(performance.now() - start).toBeLessThan(1000);
  });
});

describe("encodeHtml (output encoding for HTML text)", () => {
  it("turns the five special characters into entities and leaves other text alone", () => {
    expect(encodeHtml(`<b title="x">Tom & Jo's</b>`)).toBe("&lt;b title=&quot;x&quot;&gt;Tom &amp; Jo&#39;s&lt;/b&gt;");
    expect(encodeHtml("plain text 123")).toBe("plain text 123");
    expect(encodeHtml("")).toBe("");
  });

  it("encodes & first, so an entity typed by the learner stays visible as typed", () => {
    expect(encodeHtml("&lt;")).toBe("&amp;lt;");
  });

  it("encoded text never contains markup", () => {
    for (const v of ["<script>", "<b>", `" onclick="x`, "</p>"]) {
      expect(readMarkup(encodeHtml(v)).every((t) => t.kind === "text"), v).toBe(true);
    }
  });
});

describe("xss matchers", () => {
  it("are exactly html-tag, script-tag and event-handler", () => {
    expect(xssMatchers.names()).toEqual(["event-handler", "html-tag", "script-tag"]);
  });

  it("html-tag: any finished tag the browser would read as markup", () => {
    for (const v of ["<b>bold</b>", "<i>", "</p>", "hi <u>there"]) expect(m("html-tag", v), v).toBe(true);
    for (const v of ["lemon cake", "2 < 3", "<b", "a <3 b", ""]) expect(m("html-tag", v), v).toBe(false);
  });

  it("script-tag: an opening script element, any letter case", () => {
    for (const v of ["<script>x</script>", "<SCRIPT>", "hi <script type='text/plain'>"]) expect(m("script-tag", v), v).toBe(true);
    for (const v of ["script", "<scripts>", "</script>", "<script", "<b>script</b>"]) expect(m("script-tag", v), v).toBe(false);
  });

  it("event-handler: a tag with an on... attribute that has a value", () => {
    for (const v of [`<b onclick="x">hi</b>`, "<i ONMOUSEOVER=y>", `<span title="t" onfocus='z'>`]) {
      expect(m("event-handler", v), v).toBe(true);
    }
    for (const v of ["onclick=x", "<b on=x>", "<b onclick>", "<b title='onclick=x'>", "</b onclick=x>", "<b data-onclick=x>"]) {
      expect(m("event-handler", v), v).toBe(false);
    }
  });
});
