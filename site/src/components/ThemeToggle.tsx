import { useEffect, useState } from "preact/hooks";
import { t } from "../lib/i18n";
import { applyTheme, currentTheme, type Theme } from "../lib/theme";

/** Toggle button: pressed = light theme. Dark is the default. */
export default function ThemeToggle() {
  const [theme, setTheme] = useState<Theme>("dark");

  useEffect(() => setTheme(currentTheme()), []);

  const toggle = () => {
    const next: Theme = currentTheme() === "light" ? "dark" : "light";
    applyTheme(next);
    setTheme(next);
  };

  return (
    <button
      type="button"
      class="theme-toggle"
      aria-pressed={theme === "light" ? "true" : "false"}
      title={t("theme.toggleHint")}
      onClick={toggle}
    >
      {/* Sun when light is on, moon when dark is on. Decorative: the name is the text below. */}
      <svg aria-hidden="true" focusable="false" width="20" height="20" viewBox="0 0 24 24" fill="currentColor">
        {theme === "light" ? (
          <circle cx="12" cy="12" r="5" />
        ) : (
          <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" />
        )}
      </svg>
      <span class="sr-only">{t("theme.toggleLabel")}</span>
    </button>
  );
}
