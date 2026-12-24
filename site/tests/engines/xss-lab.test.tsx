// @vitest-environment jsdom
// T17: the XSS lab UI. A made-up recipe board in a FakeBrowser with a search (reflected) and a
// comment box (stored). The learner's input never reaches the DOM as HTML: the lab only draws
// what a browser *would* do, as text, and Fixed mode shows the encoded text.
import { cleanup, render, screen } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import XssLab from "../../../engines/xss/XssLab";
import { XSS_FLAG } from "../../../engines/xss/lab-data";
import { t } from "../../src/lib/i18n";

afterEach(() => {
  cleanup();
  delete (window as unknown as { __xssRan?: number }).__xssRan;
});

const lab = () => document.querySelector(".xss-lab") as HTMLElement;
const searchBox = () => screen.getByRole("textbox", { name: t("engine.xss.search.label") });
const commentBox = () => screen.getByRole("textbox", { name: t("engine.xss.comment.label") });
const source = () => document.querySelector(".xss-source") as HTMLElement;
const results = () => document.querySelector(".xss-results") as HTMLElement;
const comments = () => document.querySelector(".xss-comments") as HTMLElement;
const popup = () => document.querySelector(".xss-popup");
const goal = (n: number) => document.querySelectorAll(".xss-goals li")[n] as HTMLElement;

// typing via userEvent treats "{" and "[" as key names: paste the raw text instead.
async function typeInto(box: HTMLElement, text: string) {
  const user = userEvent.setup();
  await user.clear(box);
  if (text) {
    box.focus();
    await user.paste(text);
  }
}
async function search(text: string) {
  await typeInto(searchBox(), text);
  await userEvent.setup().click(screen.getByRole("button", { name: t("engine.xss.search.submit") }));
}
async function post(text: string) {
  await typeInto(commentBox(), text);
  await userEvent.setup().click(screen.getByRole("button", { name: t("engine.xss.comment.submit") }));
}
async function toggleFixed() {
  await userEvent.setup().click(screen.getByRole("switch", { name: t("engine.fixed.label") }));
}

// Every element and attribute the lab itself draws. Anything else would have come from the input.
const ALLOWED_TAGS = new Set(["DIV", "SECTION", "P", "SPAN", "STRONG", "MARK", "CODE", "PRE", "H4", "H5", "OL", "UL", "LI", "FORM", "LABEL", "INPUT", "TEXTAREA", "BUTTON"]);
const ALLOWED_ATTRS = new Set([
  "class", "id", "for", "type", "role", "maxlength", "autocomplete", "autocapitalize", "spellcheck", "novalidate", "rows",
  "aria-label", "aria-labelledby", "aria-describedby", "aria-checked", "aria-hidden", "aria-live",
]);

// Markup of many shapes. Each would set window.__xssRan if a browser ever ran it.
const PAYLOADS = [
  "<script>window.__xssRan=1</script>",
  `<img src="x" onerror="window.__xssRan=1">`,
  `<svg onload="window.__xssRan=1"></svg>`,
  `<iframe src="about:blank" onload="window.__xssRan=1"></iframe>`,
  `<a href="javascript:window.__xssRan=1">link</a>`,
  `<b onclick="window.__xssRan=1">bold</b>`,
  `"><i onmouseover="window.__xssRan=1">x</i>`,
  `'><style>body{display:none}</style>`,
  `</textarea><input autofocus onfocus="window.__xssRan=1">`,
  `</pre></code><object data="x"></object>`,
  "<base href='/'><link rel='stylesheet' href='x'><meta http-equiv='refresh' content='0'>",
  "&lt;b&gt;already encoded&lt;/b&gt;",
];

function assertNoHtmlFromInput(input: string) {
  const root = lab();
  for (const el of root.querySelectorAll("*")) {
    expect(ALLOWED_TAGS.has(el.tagName), `${input}: unexpected <${el.tagName}>`).toBe(true);
    for (const a of el.getAttributeNames()) {
      expect(ALLOWED_ATTRS.has(a), `${input}: unexpected attribute ${a} on <${el.tagName}>`).toBe(true);
      expect(a.startsWith("on"), a).toBe(false);
      expect(el.getAttribute(a)!, `${input}: attribute ${a}`).not.toContain("<");
    }
  }
  expect(document.querySelectorAll("script, img, iframe, svg, a, style, object, base, link, meta")).toHaveLength(0);
  expect((window as unknown as { __xssRan?: number }).__xssRan).toBeUndefined();
}

describe("XssLab", () => {
  it("draws the made-up app with a search, a comment box, the goals and the Fixed mode switch", () => {
    render(<XssLab />);
    expect(screen.getByRole("region", { name: t("engine.browser.label", { app: "Fernhollow Recipe Board" }) })).toBeTruthy();
    expect(searchBox().getAttribute("maxlength")).toBe("500");
    expect(commentBox().getAttribute("maxlength")).toBe("500");
    expect(screen.getByRole("switch", { name: t("engine.fixed.label") }).getAttribute("aria-checked")).toBe("false");
    expect(document.querySelectorAll(".xss-goals li")).toHaveLength(3);
    for (let i = 0; i < 3; i++) expect(goal(i).textContent).toContain(t("engine.xss.goals.todo"));
    expect(lab().textContent).toContain(t("engine.xss.intro"));
    expect(document.body.textContent).toContain(t("engine.xss.address"));
    expect(comments().textContent).toContain(t("engine.xss.comments.c1"));
    expect(popup()).toBeNull();
  });

  it("a normal search lists matching recipes and shows the page source with the input marked", async () => {
    render(<XssLab />);
    await search("lemon");
    expect(results().textContent).toContain(t("engine.xss.recipes.r1"));
    expect(results().textContent).not.toContain(t("engine.xss.recipes.r2"));
    expect(source().textContent).toContain("<p>Results for: lemon</p>");
    expect(source().querySelector("mark")!.textContent).toBe("lemon");
    expect(popup()).toBeNull();
  });

  it("reflected markup: the tag is drawn as a text badge, never as an element; goal 1 done", async () => {
    render(<XssLab />);
    await search("<b>lemon</b>");
    expect(results().querySelector("b")).toBeNull();
    expect(results().querySelectorAll(".xss-tag")).toHaveLength(2);
    expect(results().textContent).toContain(t("engine.xss.render.tag", { name: "b" }));
    expect(source().textContent).toContain("<p>Results for: <b>lemon</b></p>");
    expect(document.querySelector(".xss-explain")!.textContent).toMatch(/tag/i);
    expect(goal(0).textContent).toContain(t("engine.xss.goals.done"));
    expect(goal(1).textContent).toContain(t("engine.xss.goals.todo"));
    assertNoHtmlFromInput("<b>lemon</b>");
  });

  it("reflected script: a fake pop-up is drawn as text and can be closed with the keyboard; goal 2 done", async () => {
    render(<XssLab />);
    await search("<script>hello</script>");
    expect(popup()).not.toBeNull();
    expect(popup()!.textContent).toContain(t("engine.xss.popup.reflected"));
    expect(popup()!.textContent).toContain(t("engine.xss.popup.notice"));
    expect(goal(1).textContent).toContain(t("engine.xss.goals.done"));
    expect(document.querySelector(".flag-reveal")!.textContent).toBe("");
    const close = screen.getByRole("button", { name: t("engine.xss.popup.close") });
    close.focus();
    await userEvent.setup().keyboard("{Enter}");
    expect(popup()).toBeNull();
    assertNoHtmlFromInput("<script>hello</script>");
  });

  it("stored script: the comment is saved, the pop-up says every visitor sees it, the flag is revealed", async () => {
    render(<XssLab />);
    await post(`<i onmouseover="hello">yum</i>`);
    expect(comments().textContent).toContain(t("engine.xss.render.tag", { name: "i" }));
    expect(comments().textContent).toContain("yum");
    expect(popup()!.textContent).toContain(t("engine.xss.popup.stored"));
    expect(source().textContent).toContain(`<li><i onmouseover="hello">yum</i></li>`);
    expect(screen.getByText(XSS_FLAG)).toBeTruthy();
    expect(goal(2).textContent).toContain(t("engine.xss.goals.done"));
    // The comment stays on the board after another, plain comment.
    await post("Plain thanks");
    expect(comments().textContent).toContain("yum");
    expect(comments().textContent).toContain("Plain thanks");
    expect(popup()).toBeNull();
  });

  it("keeps at most five of the learner's comments", async () => {
    render(<XssLab />);
    for (let i = 1; i <= 7; i++) await post(`note ${i}`);
    const text = comments().textContent!;
    expect(text).not.toContain("note 1");
    expect(text).not.toContain("note 2");
    for (let i = 3; i <= 7; i++) expect(text).toContain(`note ${i}`);
  });

  it("Fixed mode shows the encoded text, draws the input as plain text and blocks every path", async () => {
    render(<XssLab />);
    await post("<b>early</b>");
    await toggleFixed();
    // Output encoding applies when the page is drawn, so the saved comment is now plain text too.
    expect(comments().querySelectorAll(".xss-tag")).toHaveLength(0);
    expect(comments().textContent).toContain("<b>early</b>");
    await search("<script>hello</script>");
    expect(source().textContent).toContain("<p>Results for: &lt;script&gt;hello&lt;/script&gt;</p>");
    expect(source().querySelector("mark")!.textContent).toBe("&lt;script&gt;hello&lt;/script&gt;");
    expect(results().textContent).toContain("<script>hello</script>");
    expect(results().querySelectorAll(".xss-tag")).toHaveLength(0);
    expect(popup()).toBeNull();
    expect(document.querySelector(".xss-explain")!.textContent).toMatch(/encod/i);
    expect(document.body.textContent).toContain(t("engine.xss.source.encoded"));
    await post(`<i onmouseover="hello">yum</i>`);
    expect(source().textContent).toContain("&lt;i onmouseover=&quot;hello&quot;&gt;yum&lt;/i&gt;");
    expect(popup()).toBeNull();
    await search("<b>x</b>");
    expect(popup()).toBeNull();
    expect(document.querySelector(".flag-reveal")!.textContent).toBe("");
    // Goal 1 was met by the comment posted before Fixed mode; nothing in Fixed mode met goals 2 or 3.
    expect(goal(0).textContent).toContain(t("engine.xss.goals.done"));
    for (let i = 1; i < 3; i++) expect(goal(i).textContent).toContain(t("engine.xss.goals.todo"));
  });

  it.each([false, true])("no learner input reaches the DOM as HTML (Fixed mode %s), in the search and the comments", async (fixed) => {
    render(<XssLab />);
    if (fixed) await toggleFixed();
    const before = document.querySelectorAll("*").length;
    for (const payload of PAYLOADS) {
      await search(payload);
      assertNoHtmlFromInput(payload);
      // The literal input is on the page as text (in the page source, and in Fixed mode in the page too).
      if (!fixed) expect(source().textContent, payload).toContain(payload);
      else expect(results().textContent, payload).toContain(payload);
      await post(payload);
      assertNoHtmlFromInput(payload);
      if (!fixed) expect(source().textContent, payload).toContain(payload);
      else expect(comments().textContent, payload).toContain(payload);
    }
    // Only the lab's own drawing grew the page (badges, comments, pop-up), and it stays bounded.
    expect(document.querySelectorAll("*").length - before).toBeLessThan(200);
  });

  it("works with the keyboard: Enter submits the search", async () => {
    const user = userEvent.setup();
    render(<XssLab />);
    searchBox().focus();
    await user.keyboard("bread{Enter}");
    expect(results().textContent).toContain(t("engine.xss.recipes.r2"));
  });

  it("closing the pop-up (button or Escape) returns focus to the field that caused it, not to the page", async () => {
    const user = userEvent.setup();
    render(<XssLab />);
    await search("<script>x</script>");
    screen.getByRole("button", { name: t("engine.xss.popup.close") }).focus();
    await user.keyboard("{Enter}");
    expect(popup()).toBeNull();
    expect(document.activeElement).toBe(searchBox());
    await post("<script>x</script>");
    screen.getByRole("button", { name: t("engine.xss.popup.close") }).focus();
    await user.keyboard("{Escape}");
    expect(popup()).toBeNull();
    expect(document.activeElement).toBe(commentBox());
  });

  it("the pop-up is marked by words and a heading, not only by colour", async () => {
    render(<XssLab />);
    await search("<script>x</script>");
    expect(popup()!.textContent).toContain(t("engine.xss.popup.heading"));
  });
});
