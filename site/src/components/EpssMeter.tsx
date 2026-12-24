import { useId } from "preact/hooks";
import type { Epss } from "../lib/data-types";
import { t } from "../lib/i18n";

/** 0.97123 → "97.1%", 0.5 → "50%", tiny non-zero values → "<0.1%". */
export function formatPercent(fraction: number): string {
  const pct = fraction * 100;
  if (pct > 0 && pct < 0.1) return "<0.1%";
  return `${Number(pct.toFixed(1))}%`;
}

interface Props {
  epss: Epss | null;
}

/** EPSS score as text, with a native <meter> beside it (no inline styles needed). */
export default function EpssMeter({ epss }: Props) {
  const id = useId();
  if (!epss) return <span class="epss epss-none">{t("epss.none")}</span>;
  const percent = formatPercent(epss.score);
  const detail = t("epss.detail", { percent, percentile: formatPercent(epss.percentile) });
  return (
    <span class="epss" title={detail}>
      <span id={id}>{t("epss.value", { percent })}</span>
      <meter class="epss-meter" min={0} max={1} value={epss.score} aria-labelledby={id} />
      <span class="sr-only">{` ${detail}`}</span>
    </span>
  );
}
