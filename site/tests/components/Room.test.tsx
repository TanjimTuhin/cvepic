// @vitest-environment jsdom
// T13: the Auto Room (src/components/Room.tsx) for one record.
import { cleanup, render, screen, within } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import Room from "../../src/components/Room";
import { t } from "../../src/lib/i18n";
import { sampleRecord } from "./sample";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { gunzipSync } from "node:zlib";
import type { CveRecord } from "../../src/lib/data-types";

const GOLDEN = resolve(process.cwd(), "../pipeline/tests/golden/data");
const golden = (rel: string) => JSON.parse(gunzipSync(readFileSync(join(GOLDEN, rel))).toString("utf8"));

afterEach(() => {
  cleanup();
  history.replaceState(null, "", "/");
});

const ETHICS = "For learning only. Trying this on systems you do not own or have permission to test is illegal.";
const header = () => document.querySelector(".room-header") as HTMLElement;
const panel = (id: string) => document.getElementById(`task-${id}-panel`)!;
const button = (id: string) => document.getElementById(`task-${id}-header`)!;

describe("Room header", () => {
  it("shows the ID as the only h1, the title, and the badges as text", () => {
    render(<Room record={sampleRecord()} />);
    expect(screen.getAllByRole("heading", { level: 1 }).map((h) => h.textContent)).toEqual(["CVE-2099-0001"]);
    const h = header();
    expect(h.textContent).toContain("Example <img src=x onerror=alert(1)> title");
    expect(h.querySelector("img")).toBeNull();
    expect(h.textContent).toContain(`${t("severity.CRITICAL")} 9.8`);
    expect(h.textContent).toContain(t("kev.label"));
    expect(h.textContent).toContain(t("epss.value", { percent: "97.1%" }));
    expect(h.textContent).toContain(t("room.auto"));
  });

  it("a Featured record is labelled as a Featured room", () => {
    render(<Room record={sampleRecord({ featured: true })} />);
    expect(header().textContent).toContain(t("room.featured"));
  });

  it("links to the CVE's hand-written Featured room when there is one (T22); none otherwise", () => {
    render(<Room record={sampleRecord({ featured: true })} featuredHref="/featured/cve-2099-0001/" />);
    const link = screen.getByRole("link", { name: t("room.featuredLinkText") });
    expect(link.getAttribute("href")).toBe("/featured/cve-2099-0001/");
    expect(document.body.textContent).toContain(t("room.featuredLink"));
    cleanup();
    render(<Room record={sampleRecord()} />);
    expect(screen.queryByRole("link", { name: t("room.featuredLinkText") })).toBeNull();
    cleanup();
    render(<Room record={sampleRecord()} featuredHref="javascript:alert(1)" />);
    expect(screen.queryByRole("link", { name: t("room.featuredLinkText") })).toBeNull();
  });

  it("no score shows Not scored (header and facts)", () => {
    render(<Room record={sampleRecord({ cvss: null })} />);
    expect(within(header()).getByText(t("severity.notScored"))).toBeTruthy();
    expect(within(screen.getByRole("complementary")).getByText(t("severity.notScored"))).toBeTruthy();
    expect(header().textContent).not.toContain(t("room.scoreFromAdp"));
  });

  it("an ADP score is labelled as from ADP (header and facts)", () => {
    const record = sampleRecord({ cvss: { score: 7.5, severity: "HIGH", vector: null, source: "adp" } });
    render(<Room record={record} />);
    expect(header().textContent).toContain(`${t("severity.HIGH")} 7.5`);
    expect(header().textContent).toContain(t("room.scoreFromAdp"));
    expect(screen.getByRole("complementary").textContent).toContain(t("facts.source.adp"));
  });

  it("a CNA score has no ADP label", () => {
    render(<Room record={sampleRecord()} />);
    expect(header().textContent).not.toContain(t("room.scoreFromAdp"));
  });

  it("shows the ethics notice", () => {
    render(<Room record={sampleRecord()} />);
    expect(t("room.ethics")).toBe(ETHICS);
    expect(screen.getByText(ETHICS)).toBeTruthy();
  });
});

describe("Room layout", () => {
  it("has the task list, the task panel and the facts panel", () => {
    render(<Room record={sampleRecord()} />);
    const nav = screen.getByRole("navigation", { name: t("tasks.listLabel") });
    expect(within(nav).getAllByRole("link")).toHaveLength(6);
    expect(screen.getAllByRole("button", { expanded: false }).length).toBeGreaterThan(0);
    expect(screen.getByRole("complementary", { name: t("facts.heading") })).toBeTruthy();
    const layout = document.querySelector(".room-layout")!;
    expect([...layout.children].map((c) => c.className)).toEqual(["room-tasks", "room-main", "room-facts"]);
  });

  it("headings go h1 → h2 → h3 (no skipped level)", () => {
    render(<Room record={sampleRecord()} />);
    expect(screen.getByRole("heading", { level: 2, name: t("room.tasksHeading") })).toBeTruthy();
    const levels = [...document.querySelectorAll("h1, h2, h3, h4")].map((h) => Number(h.tagName[1]));
    for (let i = 1; i < levels.length; i++) expect(levels[i] - levels[i - 1]).toBeLessThanOrEqual(1);
  });

  it("opens the summary task first; the others are closed", () => {
    render(<Room record={sampleRecord()} />);
    expect(panel("summary").hidden).toBe(false);
    for (const id of ["affected", "weakness", "lab", "defend", "references"]) expect(panel(id).hidden, id).toBe(true);
  });

  it("choosing a task in the list opens it (keyboard)", async () => {
    const user = userEvent.setup();
    render(<Room record={sampleRecord()} />);
    const link = within(screen.getByRole("navigation", { name: t("tasks.listLabel") })).getByRole("link", {
      name: new RegExp(t("room.tasks.labSimulation")),
    });
    link.focus();
    await user.keyboard("{Enter}");
    expect(panel("lab").hidden).toBe(false);
    expect(button("lab").getAttribute("aria-expanded")).toBe("true");
  });

  it("opens the task named in the URL hash", () => {
    history.replaceState(null, "", "/room/CVE-2099-0001/#task-defend");
    render(<Room record={sampleRecord()} />);
    expect(panel("defend").hidden).toBe(false);
  });

  it("the accordion headers still toggle", async () => {
    const user = userEvent.setup();
    render(<Room record={sampleRecord()} />);
    await user.click(button("summary"));
    expect(panel("summary").hidden).toBe(true);
    await user.click(button("summary"));
    expect(panel("summary").hidden).toBe(false);
  });
});

describe("Room tasks", () => {
  it("summary: the official description, as text (a <script> stays text)", () => {
    const description = 'Bad <script>alert(1)</script> and <img src=x onerror="alert(2)"> text.';
    const { container } = render(<Room record={sampleRecord({ description })} />);
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
    const body = panel("summary");
    expect(body.textContent).toContain(description);
    expect(body.textContent).toContain(t("room.summary.official"));
  });

  it("affected: lists vendor, product and versions as text", () => {
    render(<Room record={sampleRecord()} />);
    const body = panel("affected");
    expect(body.textContent).toContain("Example Corp");
    expect(body.textContent).toContain("Widget <script>");
    expect(body.textContent).toContain(t("data.vendorNotSpecified"));
    expect(body.querySelector("script")).toBeNull();
  });

  it("affected: says so when none are listed", () => {
    render(<Room record={sampleRecord({ affected: [] })} />);
    expect(panel("affected").textContent).toContain(t("facts.noAffected"));
  });

  it("weakness: names the type and links each CWE to its MITRE page", () => {
    render(<Room record={sampleRecord({ cwe: ["CWE-89", "NVD-CWE-Other"] })} />);
    const body = panel("weakness");
    expect(body.textContent).toContain(t("engines.sqli"));
    const links = [...body.querySelectorAll("a")].map((a) => a.getAttribute("href"));
    expect(links).toContain("https://cwe.mitre.org/data/definitions/89.html");
    expect(body.textContent).toContain("NVD-CWE-Other");
    expect(links.every((h) => h!.startsWith("https://cwe.mitre.org/"))).toBe(true);
    expect(body.textContent).not.toContain(t("room.weakness.inferred"));
  });

  it('weakness: engineSource "inferred" says the type was inferred from the description', () => {
    render(<Room record={sampleRecord({ cwe: [], cweSource: null, engine: "sqli", engineSource: "inferred" })} />);
    expect(panel("weakness").textContent).toContain(t("room.weakness.inferred"));
    expect(t("room.weakness.inferred")).toMatch(/inferred from the description/i);
  });

  it('weakness: engineSource "cwe-parent" says it was matched through a broader CWE', () => {
    render(<Room record={sampleRecord({ engineSource: "cwe-parent" })} />);
    expect(panel("weakness").textContent).toContain(t("room.weakness.parent"));
  });

  it("weakness: no engine and no CWE says the record names no weakness type", () => {
    render(<Room record={sampleRecord({ cwe: [], cweSource: null, engine: null, engineSource: null })} />);
    expect(panel("weakness").textContent).toContain(t("room.weakness.none"));
  });

  it("lab: a CWE-89 (sqli) room shows the SQL Injection lab in place of the placeholder", () => {
    render(<Room record={sampleRecord()} />);
    const lab = panel("lab");
    expect(within(lab).getByRole("region", { hidden: true, name: t("engine.browser.label", { app: "Quillmoor Library" }) })).toBeTruthy();
    expect(lab.textContent).not.toContain(t("room.lab.simulationSoon", { name: t("engines.sqli") }));
    expect(lab.textContent).toContain(t("room.lab.fictional"));
    expect(within(lab).getByRole("switch", { hidden: true, name: t("engine.fixed.label") })).toBeTruthy();
    // The ethics notice stays on the page with the lab.
    expect(document.querySelector(".room-ethics")!.textContent).toBe(ETHICS);
  });

  it("lab: the golden CWE-89 record (CVE-2024-6670) shows the SQL Injection lab", () => {
    const record = golden("cve/2024/13.json.gz")["CVE-2024-6670"] as CveRecord;
    expect(record.cwe).toContain("CWE-89");
    expect(record.engine).toBe("sqli");
    render(<Room record={record} />);
    expect(panel("lab").querySelector(".sqli-lab .fake-browser")).not.toBeNull();
    expect(panel("lab").textContent).toContain(t("engine.sqli.intro"));
    // The lab is about the made-up app only, never the real product of the record.
    for (const a of record.affected) if (a.product) expect(panel("lab").textContent).not.toContain(a.product);
  });

  it("lab: the golden CWE-79 record (CVE-2020-11023) shows the XSS lab", () => {
    const record = golden("cve/2020/22.json.gz")["CVE-2020-11023"] as CveRecord;
    expect(record.cwe).toContain("CWE-79");
    expect(record.engine).toBe("xss");
    render(<Room record={record} />);
    const lab = panel("lab");
    expect(within(lab).getByRole("region", { hidden: true, name: t("engine.browser.label", { app: "Fernhollow Recipe Board" }) })).toBeTruthy();
    expect(lab.querySelector(".xss-lab .fake-browser")).not.toBeNull();
    expect(lab.querySelector(".sqli-lab")).toBeNull();
    expect(lab.textContent).toContain(t("engine.xss.intro"));
    expect(lab.textContent).not.toContain(t("room.lab.simulationSoon", { name: t("engines.xss") }));
    expect(within(lab).getByRole("switch", { hidden: true, name: t("engine.fixed.label") })).toBeTruthy();
    expect(document.querySelector(".room-ethics")!.textContent).toBe(ETHICS);
    // The lab is about the made-up app only, never the real product of the record.
    for (const a of record.affected) if (a.product) expect(lab.textContent!.toLowerCase()).not.toContain(a.product.toLowerCase());
  });

  it("lab: the golden CWE-22 record (CVE-2021-41773) shows the Path Traversal lab", () => {
    const record = golden("cve/2021/83.json.gz")["CVE-2021-41773"] as CveRecord;
    expect(record.cwe).toContain("CWE-22");
    expect(record.engine).toBe("traversal");
    render(<Room record={record} />);
    const lab = panel("lab");
    expect(within(lab).getByRole("region", { hidden: true, name: t("engine.browser.label", { app: "Thistledown Print Shop" }) })).toBeTruthy();
    expect(lab.querySelector(".traversal-lab .fake-browser")).not.toBeNull();
    expect(lab.querySelector(".traversal-lab .fake-terminal")).not.toBeNull();
    expect(lab.querySelector(".sqli-lab, .xss-lab")).toBeNull();
    expect(lab.textContent).toContain(t("engine.traversal.intro"));
    expect(lab.textContent).not.toContain(t("room.lab.simulationSoon", { name: t("engines.traversal") }));
    expect(within(lab).getByRole("switch", { hidden: true, name: t("engine.fixed.label") })).toBeTruthy();
    expect(document.querySelector(".room-ethics")!.textContent).toBe(ETHICS);
    // The lab is about the made-up app only, never the real product of the record.
    for (const a of record.affected) if (a.product) expect(lab.textContent!.toLowerCase()).not.toContain(a.product.toLowerCase());
  });

  it("lab: other engines keep their placeholder until their lab exists, and no Analyst Lab", () => {
    render(<Room record={sampleRecord({ engine: "uaf", cwe: ["CWE-416"] })} />);
    expect(panel("lab").textContent).toContain(t("room.lab.simulationSoon", { name: t("engines.uaf") }));
    expect(panel("lab").querySelector(".sqli-lab, .xss-lab, .traversal-lab, .analyst-lab, input")).toBeNull();
    // T19: with no engine the lab is the Analyst Lab (site/tests/engines/analyst-lab.test.tsx).
    cleanup();
    render(<Room record={sampleRecord({ engine: null, engineSource: null })} />);
    expect(panel("lab").querySelector(".analyst-lab")).not.toBeNull();
    expect(panel("lab").textContent).not.toContain(t("room.lab.fictional"));
  });

  it("lab: an engine name that is an Object.prototype key gets the placeholder, not a lab", () => {
    render(<Room record={sampleRecord({ engine: "constructor" })} />);
    expect(panel("lab").textContent).toContain(t("room.lab.simulationSoon", { name: "constructor" }));
  });

  it("defend: points to the official fix and the MITRE CWE mitigations", () => {
    render(<Room record={sampleRecord()} />);
    const body = panel("defend");
    expect(body.textContent).toContain(t("room.defend.update"));
    expect(body.textContent).toContain(t("room.defend.cwe"));
    expect([...body.querySelectorAll("a")].map((a) => a.getAttribute("href"))).toEqual([
      "https://cwe.mitre.org/data/definitions/89.html",
    ]);
  });

  it("references: only https links; other schemes are not links", () => {
    const references = ["https://example.org/a", "http://example.org/b", "javascript:alert(1)", "https://example.org/c"];
    render(<Room record={sampleRecord({ references })} />);
    const links = [...panel("references").querySelectorAll("a")].map((a) => a.getAttribute("href"));
    expect(links).toEqual(["https://example.org/a", "https://example.org/c"]);
    for (const a of panel("references").querySelectorAll("a")) expect(a.getAttribute("rel")).toContain("noopener");
  });

  it("references: says so when there are none", () => {
    render(<Room record={sampleRecord({ references: [] })} />);
    expect(panel("references").textContent).toContain(t("facts.noReferences"));
  });
});

describe("Room without IndexedDB (T14)", () => {
  it("says progress cannot be saved, and the questions still work", async () => {
    expect(typeof indexedDB).toBe("undefined");
    const user = userEvent.setup();
    render(<Room record={sampleRecord()} />);
    expect(await screen.findByText(t("progress.unavailable"))).toBeTruthy();
    const input = await within(panel("summary")).findByRole("textbox", { name: t("questions.year.prompt") });
    await user.type(input, "2099{Enter}");
    expect(await screen.findByText(t("progress.points", { points: 10 }))).toBeTruthy();
  });
});
