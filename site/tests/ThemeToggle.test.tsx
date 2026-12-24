// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/preact";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import ThemeToggle from "../src/components/ThemeToggle";
import { THEME_KEY } from "../src/lib/theme";
import { t } from "../src/lib/i18n";

const html = () => document.documentElement;

beforeEach(() => {
  html().setAttribute("data-theme", "dark");
  localStorage.clear();
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("ThemeToggle", () => {
  it("is a toggle button with an accessible name from en.json", () => {
    render(<ThemeToggle />);
    const btn = screen.getByRole("button", { name: t("theme.toggleLabel") });
    expect(btn.getAttribute("aria-pressed")).toBe("false");
    expect(btn.getAttribute("title")).toBe(t("theme.toggleHint"));
    expect(btn.getAttribute("type")).toBe("button");
  });

  it("starts from the theme already on <html>", () => {
    html().setAttribute("data-theme", "light");
    render(<ThemeToggle />);
    expect(screen.getByRole("button").getAttribute("aria-pressed")).toBe("true");
  });

  it("switches theme on click and saves it", async () => {
    const user = userEvent.setup();
    render(<ThemeToggle />);
    const btn = screen.getByRole("button");
    await user.click(btn);
    expect(html().getAttribute("data-theme")).toBe("light");
    expect(localStorage.getItem(THEME_KEY)).toBe("light");
    expect(btn.getAttribute("aria-pressed")).toBe("true");
    await user.click(btn);
    expect(html().getAttribute("data-theme")).toBe("dark");
    expect(localStorage.getItem(THEME_KEY)).toBe("dark");
    expect(btn.getAttribute("aria-pressed")).toBe("false");
  });

  it("is reachable with Tab and works with Enter and Space", async () => {
    const user = userEvent.setup();
    render(<ThemeToggle />);
    await user.tab();
    const btn = screen.getByRole("button");
    expect(document.activeElement).toBe(btn);
    await user.keyboard("{Enter}");
    expect(html().getAttribute("data-theme")).toBe("light");
    await user.keyboard(" ");
    expect(html().getAttribute("data-theme")).toBe("dark");
  });

  it("still switches theme when storage throws", async () => {
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("blocked");
    });
    const user = userEvent.setup();
    render(<ThemeToggle />);
    await user.click(screen.getByRole("button"));
    expect(html().getAttribute("data-theme")).toBe("light");
  });
});
