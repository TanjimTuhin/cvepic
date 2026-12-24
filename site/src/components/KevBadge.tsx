import type { Kev } from "../lib/data-types";
import { t } from "../lib/i18n";

interface Props {
  /** A KEV entry (record), true/false (index rows), or null = not in KEV. */
  kev: Kev | boolean | null;
}

/** "Exploited" label for CVEs in the CISA KEV catalog. Renders nothing otherwise. */
export default function KevBadge({ kev }: Props) {
  if (!kev) return null;
  const detail = typeof kev === "object" ? t("kev.detail", { date: kev.added }) : t("kev.detailNoDate");
  return (
    <span class="badge badge-kev" title={detail}>
      {t("kev.label")}
      <span class="sr-only">{` (${detail})`}</span>
    </span>
  );
}
