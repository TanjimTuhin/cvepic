// @vitest-environment jsdom
import { cleanup, render, screen, within } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import FactsPanel from "../../src/components/FactsPanel";
import { t } from "../../src/lib/i18n";
import { sampleRecord } from "./sample";

afterEach(cleanup);

const panel = () => screen.getByRole("complementary", { name: t("facts.heading") });

describe("FactsPanel", () => {
  it("is a labelled aside with the main facts as text", () => {
    render(<FactsPanel record={sampleRecord()} />);
    const text = panel().textContent!;
    expect(text).toContain("Example Corp");
    expect(text).toContain("Widget <script>");
    expect(text).toContain("< 2.0");
    expect(text).toContain(t("data.vendorNotSpecified"));
    expect(text).toContain(t("data.productNotSpecified"));
    expect(text).toContain("CWE-89");
    expect(text).toContain("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
    expect(text).toContain(t("facts.source.cna"));
    expect(text).toContain("2099-01-02");
    expect(text).toContain("2099-02-03");
    expect(text).toContain("2099-03-01");
    expect(text).toContain("2099-03-22");
    expect(text).toContain(t("severity.CRITICAL"));
    expect(text).toContain(t("epss.value", { percent: "97.1%" }));
    expect(document.querySelector("script")).toBeNull();
  });

  it("labels an ADP score as from ADP", () => {
    render(<FactsPanel record={sampleRecord({ cvss: { score: 5, severity: "MEDIUM", vector: null, source: "adp" } })} />);
    expect(panel().textContent).toContain(t("facts.source.adp"));
    expect(panel().textContent).not.toContain(t("facts.source.cna"));
  });

  it("handles a record with no score, CWE, KEV, EPSS or references", () => {
    render(
      <FactsPanel
        record={sampleRecord({ cvss: null, cwe: [], cweSource: null, kev: null, epss: null, references: [], affected: [] })}
      />,
    );
    const text = panel().textContent!;
    expect(text).toContain(t("severity.notScored"));
    expect(text).toContain(t("facts.noCwe"));
    expect(text).toContain(t("facts.kevNo"));
    expect(text).toContain(t("epss.none"));
    expect(text).toContain(t("facts.noReferences"));
    expect(text).toContain(t("facts.noAffected"));
  });

  it("links https references only, with the URL as the link text", () => {
    render(
      <FactsPanel
        record={sampleRecord({
          references: ["https://example.org/a", "javascript:alert(1)", "http://example.org/b", "data:text/html,x"],
        })}
      />,
    );
    const links = within(panel()).getAllByRole("link");
    expect(links.map((a) => a.getAttribute("href"))).toEqual(["https://example.org/a"]);
    expect(links[0].textContent).toBe("https://example.org/a");
    expect(links[0].getAttribute("rel")).toBe("noopener noreferrer nofollow");
    expect(panel().textContent).not.toContain("javascript:");
  });

  it("shows the first items of a long list and a keyboard button to show all", async () => {
    const refs = Array.from({ length: 14 }, (_, i) => `https://example.org/r${i}`);
    const user = userEvent.setup();
    render(<FactsPanel record={sampleRecord({ references: refs })} limit={10} />);
    expect(within(panel()).getAllByRole("link")).toHaveLength(10);
    const more = screen.getByRole("button", { name: t("facts.showAll", { count: 14 }) });
    more.focus();
    await user.keyboard("{Enter}");
    expect(within(panel()).getAllByRole("link")).toHaveLength(14);
    const less = screen.getByRole("button", { name: t("facts.showLess") });
    expect(less.getAttribute("aria-expanded")).toBe("true");
    await user.keyboard(" ");
    expect(within(panel()).getAllByRole("link")).toHaveLength(10);
  });
});
