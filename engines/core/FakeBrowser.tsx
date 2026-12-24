import type { ComponentChildren } from "preact";
import { t } from "./i18n";

interface Props {
  /** Name of the made-up app (from the scenario). Shown as text. */
  appName: string;
  /** Made-up address shown in the address bar, as text (never a link). */
  address: string;
  children?: ComponentChildren;
}

/**
 * A drawn browser window around a simulated app. Nothing is loaded: the engine draws the page
 * as Preact elements inside it, and every value is rendered as text.
 */
export default function FakeBrowser({ appName, address, children }: Props) {
  return (
    <section class="fake-browser" aria-label={t("engine.browser.label", { app: appName })}>
      <div class="fake-browser-bar">
        <span class="fake-browser-dots" aria-hidden="true">
          ● ● ●
        </span>
        <span class="sr-only">{t("engine.browser.address")}</span>
        <span class="fake-browser-address">{address}</span>
      </div>
      <p class="fake-browser-notice">{t("engine.browser.notice")}</p>
      <div class="fake-browser-page">{children}</div>
    </section>
  );
}
