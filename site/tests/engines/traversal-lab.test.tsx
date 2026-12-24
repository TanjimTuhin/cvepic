// @vitest-environment jsdom
// T18: the Path Traversal lab UI. A made-up print shop's download page in a FakeBrowser, a
// simulated server log (FakeTerminal) showing the joined and resolved path, and Fixed mode with
// path normalisation and an allow-list. Every file is invented and held in memory.
import { cleanup, render, screen, within } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import TraversalLab from "../../../engines/traversal/TraversalLab";
import { ALLOW_LIST } from "../../../engines/traversal/fs";
import { TRAVERSAL_FLAG } from "../../../engines/traversal/lab-data";
import { t } from "../../src/lib/i18n";

afterEach(cleanup);

const lab = () => document.querySelector(".traversal-lab") as HTMLElement;
const fileBox = () => screen.getByRole("textbox", { name: t("engine.traversal.form.label") });
const result = () => document.querySelector(".traversal-result") as HTMLElement;
const log = () => screen.getByRole("log", { name: t("engine.traversal.log.label") });
const pathPanel = () => document.querySelector(".traversal-path") as HTMLElement;
const goal = (n: number) => document.querySelectorAll(".traversal-goals li")[n] as HTMLElement;
const flag = () => document.querySelector(".flag-reveal")!.textContent;
const explain = () => document.querySelector(".traversal-explain")?.textContent ?? "";

async function download(text: string) {
  const user = userEvent.setup();
  await user.clear(fileBox());
  if (text) {
    fileBox().focus();
    await user.paste(text);
  }
  await user.click(screen.getByRole("button", { name: t("engine.traversal.form.submit") }));
}
async function toggleFixed() {
  await userEvent.setup().click(screen.getByRole("switch", { name: t("engine.fixed.label") }));
}

describe("TraversalLab", () => {
  it("draws the made-up shop, its offered files, the goals, the server log and the Fixed mode switch", () => {
    render(<TraversalLab />);
    expect(screen.getByRole("region", { name: t("engine.browser.label", { app: "Thistledown Print Shop" }) })).toBeTruthy();
    expect(fileBox().getAttribute("maxlength")).toBe("500");
    expect(screen.getByRole("switch", { name: t("engine.fixed.label") }).getAttribute("aria-checked")).toBe("false");
    expect(document.querySelectorAll(".traversal-goals li")).toHaveLength(3);
    for (let i = 0; i < 3; i++) expect(goal(i).textContent).toContain(t("engine.traversal.goals.todo"));
    expect(lab().textContent).toContain(t("engine.traversal.intro"));
    expect(lab().textContent).toContain(t("engine.terminal.notice"));
    for (const name of ALLOW_LIST) expect(screen.getByRole("button", { name: t("engine.traversal.offered.get", { name }) })).toBeTruthy();
    expect(document.body.textContent).toContain(t("engine.traversal.address", { file: "" }));
    expect(log().textContent).toContain(t("engine.traversal.log.none"));
  });

  it("an offered file is sent; the log shows the joined and resolved path, the address shows the name", async () => {
    render(<TraversalLab />);
    await userEvent.setup().click(screen.getByRole("button", { name: t("engine.traversal.offered.get", { name: "price-list.txt" }) }));
    expect(result().textContent).toContain(t("engine.traversal.files.price"));
    expect(log().textContent).toContain(t("engine.traversal.log.joined", { path: "/thistledown/downloads/price-list.txt" }));
    expect(log().textContent).toContain(t("engine.traversal.log.resolved", { path: "/thistledown/downloads/price-list.txt" }));
    expect(document.body.textContent).toContain(t("engine.traversal.address", { file: "price-list.txt" }));
    expect(pathPanel().querySelector("mark")!.textContent).toBe("price-list.txt");
    for (let i = 0; i < 3; i++) expect(goal(i).textContent).toContain(t("engine.traversal.goals.todo"));
  });

  it("a .. step that stays inside: the resolved path is shown, goal 1 done", async () => {
    render(<TraversalLab />);
    await download("leaflets/../price-list.txt");
    expect(result().textContent).toContain(t("engine.traversal.files.price"));
    expect(pathPanel().textContent).toContain("/thistledown/downloads/leaflets/../price-list.txt");
    expect(log().textContent).toContain(t("engine.traversal.log.resolved", { path: "/thistledown/downloads/price-list.txt" }));
    expect(explain()).toMatch(/\.\./);
    expect(goal(0).textContent).toContain(t("engine.traversal.goals.done"));
    expect(goal(1).textContent).toContain(t("engine.traversal.goals.todo"));
  });

  it("climbing out: the private notes are sent and the log shows the path outside the downloads folder; goal 2 done", async () => {
    render(<TraversalLab />);
    await download("../private/staff-notes.txt");
    expect(result().textContent).toContain(t("engine.traversal.files.notes"));
    expect(log().textContent).toContain(t("engine.traversal.log.resolved", { path: "/thistledown/private/staff-notes.txt" }));
    expect(log().textContent).toContain(t("engine.traversal.log.noCheck"));
    expect(goal(1).textContent).toContain(t("engine.traversal.goals.done"));
    expect(flag()).toBe("");
  });

  it("a path to nothing on the fake disk: File not found, never anything real", async () => {
    render(<TraversalLab />);
    await download("../../../../no-such-file.txt");
    expect(result().textContent).toContain(t("engine.traversal.result.missing"));
    expect(log().textContent).toContain(t("engine.traversal.log.missing", { path: "/no-such-file.txt" }));
    await download("leaflets");
    expect(result().textContent).toContain(t("engine.traversal.result.missing"));
  });

  it("the secret recipe: the file is sent and the flag is revealed; goal 3 done", async () => {
    render(<TraversalLab />);
    await download("../vault/secret-ink-recipe.txt");
    expect(result().textContent).toContain(t("engine.traversal.files.secret"));
    expect(screen.getByText(TRAVERSAL_FLAG)).toBeTruthy();
    for (let i = 0; i < 3; i++) expect(goal(i).textContent).toContain(t("engine.traversal.goals.done"));
  });

  it("Fixed mode shows normalisation and the allow-list, and refuses every path that is not offered", async () => {
    render(<TraversalLab />);
    await toggleFixed();
    const fixedPanel = document.querySelector(".traversal-fixed") as HTMLElement;
    expect(fixedPanel.textContent).toContain(t("engine.traversal.fixed.step1"));
    for (const name of ALLOW_LIST) expect(within(fixedPanel).getByText(name)).toBeTruthy();
    for (const attack of ["missing.txt", "../private/staff-notes.txt", "leaflets/../price-list.txt", "leaflets/../../vault/./secret-ink-recipe.txt", "../vault/secret-ink-recipe.txt"]) {
      await download(attack);
      expect(result().textContent, attack).toContain(t("engine.traversal.result.refused"));
      expect(result().textContent, attack).not.toContain(t("engine.traversal.files.secret"));
      expect(result().textContent, attack).not.toContain(t("engine.traversal.files.notes"));
      expect(log().textContent).toContain(t("engine.traversal.log.listed", { answer: t("engine.traversal.log.no") }));
    }
    expect(log().textContent).toContain(t("engine.traversal.log.normalised", { path: "/thistledown/vault/secret-ink-recipe.txt" }));
    expect(log().textContent).toContain(t("engine.traversal.log.inside", { answer: t("engine.traversal.log.no") }));
    expect(log().textContent).toContain(t("engine.traversal.log.refused", { path: "/thistledown/vault/secret-ink-recipe.txt" }));
    expect(explain()).toMatch(/allow-list/i);
    expect(flag()).toBe("");
    for (let i = 0; i < 3; i++) expect(goal(i).textContent).toContain(t("engine.traversal.goals.todo"));
    // An offered file still works in the fixed app.
    await download("leaflets/spring-fair.txt");
    expect(result().textContent).toContain(t("engine.traversal.files.spring"));
    expect(log().textContent).toContain(t("engine.traversal.log.listed", { answer: t("engine.traversal.log.yes") }));
  });

  it("the learner's file name is shown only as text", async () => {
    render(<TraversalLab />);
    const before = document.querySelectorAll("*").length;
    for (const v of [`<b onclick="x">bold</b>.txt`, "<script>x</script>", "../<img src=x>"]) {
      await download(v);
      expect(lab().querySelectorAll("b, script, img, a, iframe")).toHaveLength(0);
      expect(pathPanel().textContent).toContain(v);
      for (const el of lab().querySelectorAll("*")) for (const a of el.getAttributeNames()) expect(a.startsWith("on"), a).toBe(false);
    }
    expect(document.querySelectorAll("*").length - before).toBeLessThan(200);
  });

  it("keeps the log short: only the latest lines", async () => {
    render(<TraversalLab />);
    for (let i = 0; i < 20; i++) await download(`file-${i}.txt`);
    const text = log().textContent!;
    expect(text).not.toContain("file-0.txt");
    expect(text).toContain("file-19.txt");
    expect(log().querySelectorAll("li").length).toBeLessThanOrEqual(30);
  });

  it("works with the keyboard: Enter submits the file name", async () => {
    const user = userEvent.setup();
    render(<TraversalLab />);
    fileBox().focus();
    await user.keyboard("leaflets/opening-hours.txt{Enter}");
    expect(result().textContent).toContain(t("engine.traversal.files.hours"));
  });

  it("states results in words, not only by colour", async () => {
    render(<TraversalLab />);
    await download("../vault/secret-ink-recipe.txt");
    expect(result().textContent).toContain(t("engine.traversal.result.sent"));
    await toggleFixed();
    await download("../vault/secret-ink-recipe.txt");
    expect(result().textContent).toContain(t("engine.traversal.result.refused"));
  });
});
