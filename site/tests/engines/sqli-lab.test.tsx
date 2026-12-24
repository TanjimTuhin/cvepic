// @vitest-environment jsdom
// T16: the SQL Injection lab UI. A made-up library app in a FakeBrowser; the simulated query is
// shown as text with the learner's input marked; Fixed mode shows a parameterised query.
import { cleanup, render, screen, within } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import SqliLab from "../../../engines/sqli/SqliLab";
import { SQLI_FLAG } from "../../../engines/sqli/lab-data";
import { t } from "../../src/lib/i18n";

afterEach(cleanup);

const searchBox = () => screen.getByRole("textbox", { name: t("engine.sqli.search.label") });
const userBox = () => screen.getByRole("textbox", { name: t("engine.sqli.login.username") });
const passBox = () => screen.getByRole("textbox", { name: t("engine.sqli.login.password") });
const query = () => document.querySelector(".sqli-query") as HTMLElement;
const response = () => document.querySelector(".sqli-response") as HTMLElement;
const goal = (n: number) => document.querySelectorAll(".sqli-goals li")[n] as HTMLElement;

async function search(text: string) {
  const user = userEvent.setup();
  await user.clear(searchBox());
  if (text) await user.type(searchBox(), text);
  await user.click(screen.getByRole("button", { name: t("engine.sqli.search.submit") }));
}
async function signIn(username: string, password: string) {
  const user = userEvent.setup();
  await user.clear(userBox());
  await user.clear(passBox());
  if (username) await user.type(userBox(), username);
  if (password) await user.type(passBox(), password);
  await user.click(screen.getByRole("button", { name: t("engine.sqli.login.submit") }));
}

describe("SqliLab", () => {
  it("draws the made-up app with labelled forms, the goals and the Fixed mode switch", () => {
    render(<SqliLab />);
    expect(screen.getByRole("region", { name: t("engine.browser.label", { app: "Quillmoor Library" }) })).toBeTruthy();
    expect(searchBox().getAttribute("maxlength")).toBe("500");
    expect(userBox()).toBeTruthy();
    expect(passBox()).toBeTruthy();
    expect(screen.getByRole("switch", { name: t("engine.fixed.label") }).getAttribute("aria-checked")).toBe("false");
    expect(document.querySelectorAll(".sqli-goals li")).toHaveLength(3);
    for (let i = 0; i < 3; i++) expect(goal(i).textContent).toContain(t("engine.sqli.goals.todo"));
    expect(document.body.textContent).toContain(t("engine.sqli.intro"));
  });

  it("a normal search lists the books of that shelf and shows the query with the input marked", async () => {
    render(<SqliLab />);
    await search("maps");
    expect(response().textContent).toContain(t("engine.sqli.books.b1.title"));
    expect(response().textContent).not.toContain(t("engine.sqli.books.b5.title"));
    expect(query().textContent).toContain("shelf = 'maps'");
    expect(query().querySelector("mark")!.textContent).toBe("maps");
    expect(document.body.textContent).toContain(t("engine.sqli.query.marked"));
  });

  it("a quote breaks the query: simulated error, explanation, goal 1 done", async () => {
    render(<SqliLab />);
    await search("O'Brien");
    expect(response().textContent).toContain(t("engine.sqli.result.error"));
    expect(document.querySelector(".sqli-explain")!.textContent).toMatch(/quote/i);
    expect(goal(0).textContent).toContain(t("engine.sqli.goals.done"));
    expect(goal(1).textContent).toContain(t("engine.sqli.goals.todo"));
  });

  it("an always-true search shows every row, the hidden staff book too", async () => {
    render(<SqliLab />);
    await search("' OR 'a'='a");
    expect(response().textContent).toContain(t("engine.sqli.books.b5.title"));
    expect(response().textContent).toContain(t("engine.sqli.result.hidden"));
    expect(goal(1).textContent).toContain(t("engine.sqli.goals.done"));
  });

  it("comment truncation signs in without a password and reveals the flag", async () => {
    render(<SqliLab />);
    await signIn("staff'--", "");
    expect(response().textContent).toContain(t("engine.sqli.result.signedIn"));
    expect(query().textContent).toContain("username = 'staff'--' AND password = ''");
    expect(screen.getByText(SQLI_FLAG)).toBeTruthy();
    expect(goal(2).textContent).toContain(t("engine.sqli.goals.done"));
  });

  it("a wrong sign-in fails", async () => {
    render(<SqliLab />);
    await signIn("staff", "guess");
    expect(response().textContent).toContain(t("engine.sqli.result.loginFailed"));
    expect(document.querySelector(".flag-reveal")!.textContent).toBe("");
  });

  it("Fixed mode shows a parameterised query and blocks every attack", async () => {
    const user = userEvent.setup();
    render(<SqliLab />);
    await user.click(screen.getByRole("switch", { name: t("engine.fixed.label") }));
    await search("' OR 'a'='a");
    expect(query().textContent).toContain("shelf = ?");
    expect(query().textContent).not.toContain("'' OR");
    expect(within(document.querySelector(".sqli-params") as HTMLElement).getByText("' OR 'a'='a")).toBeTruthy();
    expect(response().textContent).not.toContain(t("engine.sqli.books.b5.title"));
    expect(document.querySelector(".sqli-explain")!.textContent).toMatch(/parameterised/i);
    await search("O'Brien");
    expect(response().textContent).not.toContain(t("engine.sqli.result.error"));
    await signIn("staff'--", "");
    expect(response().textContent).toContain(t("engine.sqli.result.loginFailed"));
    await signIn("staff", "' OR '1'='1");
    expect(response().textContent).toContain(t("engine.sqli.result.loginFailed"));
    expect(document.querySelector(".flag-reveal")!.textContent).toBe("");
    for (let i = 0; i < 3; i++) expect(goal(i).textContent).toContain(t("engine.sqli.goals.todo"));
  });

  it("markup typed by the learner is shown as text, never as HTML", async () => {
    render(<SqliLab />);
    const html = `<img src=x onerror="window.__pwned=1">`;
    await search(html);
    expect(document.querySelector(".sqli-lab img")).toBeNull();
    expect(query().textContent).toContain(html);
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });

  it("works with the keyboard: Enter submits the search", async () => {
    const user = userEvent.setup();
    render(<SqliLab />);
    searchBox().focus();
    await user.keyboard("science{Enter}");
    expect(response().textContent).toContain(t("engine.sqli.books.b2.title"));
  });
});
