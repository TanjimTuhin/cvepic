import { useId } from "preact/hooks";
import { t } from "./i18n";

/** The Fixed mode switch: a button with role="switch"; its state is also said in words. */
export function FixedModeToggle({ fixed, onChange }: { fixed: boolean; onChange: (on: boolean) => void }) {
  const id = useId();
  return (
    <div class="fixed-mode">
      <button
        type="button"
        role="switch"
        class="button button-secondary fixed-mode-switch"
        aria-checked={fixed ? "true" : "false"}
        aria-labelledby={`${id}-label`}
        aria-describedby={`${id}-help`}
        onClick={() => onChange(!fixed)}
      >
        <span id={`${id}-label`}>{t("engine.fixed.label")}</span>{" "}
        <span class="fixed-mode-state" aria-hidden="true">
          {fixed ? t("engine.fixed.on") : t("engine.fixed.off")}
        </span>
      </button>
      <p id={`${id}-help`} class="fixed-mode-help">
        {t("engine.fixed.help")}
      </p>
    </div>
  );
}

/** A live region that announces the flag once the lab reveals it. Text only. */
export function FlagReveal({ flag }: { flag: string | null }) {
  return (
    <p role="status" class="flag-reveal">
      {flag && (
        <>
          <span class="flag-reveal-label">{t("engine.flag.found")}</span> <code class="flag-reveal-value">{flag}</code>
        </>
      )}
    </p>
  );
}
