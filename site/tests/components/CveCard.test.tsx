// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import CveCard from "../../src/components/CveCard";
import { t } from "../../src/lib/i18n";

afterEach(cleanup);

const props = {
  id: "CVE-2099-0001",
  title: "Example <img src=x onerror=alert(1)> title",
  vendor: "Example Corp",
  severity: "HIGH" as const,
  score: 8.1,
  kev: true,
  featured: false,
  href: "/room/CVE-2099-0001/",
};

describe("CveCard", () => {
  it("links the CVE ID to its room and shows the title as text", () => {
    const { container } = render(<CveCard {...props} />);
    const link = screen.getByRole("link", { name: /CVE-2099-0001/ });
    expect(link.getAttribute("href")).toBe("/room/CVE-2099-0001/");
    expect(container.textContent).toContain(props.title);
    expect(container.querySelector("img")).toBeNull();
  });

  it("shows severity, KEV and room type as text labels", () => {
    const { container } = render(<CveCard {...props} />);
    expect(container.textContent).toContain(t("severity.HIGH"));
    expect(container.textContent).toContain("8.1");
    expect(container.textContent).toContain(t("kev.label"));
    expect(container.textContent).toContain(t("room.auto"));
    expect(container.textContent).toContain("Example Corp");
  });

  it('shows "Vendor not specified" and "Not scored" for missing data', () => {
    const { container } = render(<CveCard {...props} vendor={null} severity={null} score={null} kev={false} />);
    expect(container.textContent).toContain(t("data.vendorNotSpecified"));
    expect(container.textContent).toContain(t("severity.notScored"));
    expect(container.textContent).not.toContain(t("kev.label"));
  });

  it("uses the heading level it is given", () => {
    const { container } = render(<CveCard {...props} headingLevel={2} />);
    expect(container.querySelector("h2")?.textContent).toContain("CVE-2099-0001");
  });

  it("is an article reachable with Tab", async () => {
    const user = userEvent.setup();
    const { container } = render(<CveCard {...props} />);
    expect(container.querySelector("article")).not.toBeNull();
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole("link"));
  });
});
