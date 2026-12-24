// @vitest-environment jsdom
import { cleanup, render } from "@testing-library/preact";
import { afterEach, describe, expect, it } from "vitest";
import EpssMeter, { formatPercent } from "../../src/components/EpssMeter";
import KevBadge from "../../src/components/KevBadge";
import RoomTypeLabel from "../../src/components/RoomTypeLabel";
import SeverityBadge from "../../src/components/SeverityBadge";
import { t } from "../../src/lib/i18n";

afterEach(cleanup);

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"] as const;

describe("SeverityBadge", () => {
  it.each(SEVERITIES)("%s shows its name as text, not only a colour", (sev) => {
    const { container } = render(<SeverityBadge severity={sev} score={7.5} />);
    const badge = container.firstElementChild!;
    expect(badge.textContent).toContain(t(`severity.${sev}`));
    expect(badge.textContent).toContain("7.5");
    expect(badge.textContent).toContain(t("severity.label"));
    expect(badge.className).toContain(`badge-sev-${sev.toLowerCase()}`);
  });

  it("shows one decimal for the score", () => {
    const { container } = render(<SeverityBadge severity="CRITICAL" score={10} />);
    expect(container.textContent).toContain(`${t("severity.CRITICAL")} 10.0`);
  });

  it("works without a score (index rows carry severity only)", () => {
    const { container } = render(<SeverityBadge severity="HIGH" />);
    expect(container.textContent).toBe(`${t("severity.label")}${t("severity.HIGH")}`);
  });

  it('shows "Not scored" when there is no severity', () => {
    const { container } = render(<SeverityBadge severity={null} score={null} />);
    expect(container.textContent).toContain(t("severity.notScored"));
    expect(container.firstElementChild!.className).toContain("badge-sev-unscored");
  });
});

describe("KevBadge", () => {
  it("shows a text label and the date it was added", () => {
    const { container } = render(<KevBadge kev={{ added: "2099-03-01", due: "2099-03-22" }} />);
    expect(container.textContent).toContain(t("kev.label"));
    expect(container.textContent).toContain(t("kev.detail", { date: "2099-03-01" }));
  });

  it("renders nothing when the CVE is not in KEV", () => {
    const { container } = render(<KevBadge kev={null} />);
    expect(container.textContent).toBe("");
  });

  it("accepts a plain flag (index rows)", () => {
    const { container } = render(<KevBadge kev={true} />);
    expect(container.textContent).toContain(t("kev.label"));
  });
});

describe("EpssMeter", () => {
  it("shows the score as text next to a labelled meter", () => {
    const { container } = render(<EpssMeter epss={{ score: 0.97123, percentile: 0.9991 }} />);
    expect(container.textContent).toContain(t("epss.value", { percent: "97.1%" }));
    const meter = container.querySelector("meter")!;
    expect(meter.getAttribute("min")).toBe("0");
    expect(meter.getAttribute("max")).toBe("1");
    expect(meter.getAttribute("value")).toBe("0.97123");
    const labelledBy = meter.getAttribute("aria-labelledby")!;
    expect(container.querySelector(`[id="${labelledBy}"]`)?.textContent).toContain("97.1%");
    expect(container.textContent).toContain(t("epss.detail", { percent: "97.1%", percentile: "99.9%" }));
  });

  it("has no style attribute (CSP has no 'unsafe-inline')", () => {
    const { container } = render(<EpssMeter epss={{ score: 0.5, percentile: 0.5 }} />);
    expect(container.querySelectorAll("[style]")).toHaveLength(0);
  });

  it("says so when there is no EPSS score", () => {
    const { container } = render(<EpssMeter epss={null} />);
    expect(container.textContent).toContain(t("epss.none"));
    expect(container.querySelector("meter")).toBeNull();
  });

  it("formats small and round values", () => {
    expect(formatPercent(1)).toBe("100%");
    expect(formatPercent(0.5)).toBe("50%");
    expect(formatPercent(0.00043)).toBe("<0.1%");
    expect(formatPercent(0)).toBe("0%");
    expect(formatPercent(0.0123)).toBe("1.2%");
  });
});

describe("RoomTypeLabel", () => {
  it("labels Featured and Auto rooms with text", () => {
    const featured = render(<RoomTypeLabel featured={true} />);
    expect(featured.container.textContent).toContain(t("room.featured"));
    cleanup();
    const auto = render(<RoomTypeLabel featured={false} />);
    expect(auto.container.textContent).toContain(t("room.auto"));
    expect(auto.container.textContent).not.toContain(t("room.featured"));
  });
});
