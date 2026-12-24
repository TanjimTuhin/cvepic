import type { Cvss } from "../lib/data-types";
import { t } from "../lib/i18n";

export type Severity = Cvss["severity"];

interface Props {
  /** null = no CVSS score in any source: shows "Not scored". */
  severity: Severity | null;
  /** Optional: index rows carry the severity only. */
  score?: number | null;
}

/** Severity name (always as text) + score; the colour only repeats what the text says. */
export default function SeverityBadge({ severity, score }: Props) {
  const tone = severity ? severity.toLowerCase() : "unscored";
  const name = severity ? t(`severity.${severity}`) : t("severity.notScored");
  const value = severity && typeof score === "number" ? ` ${score.toFixed(1)}` : "";
  return (
    <span class={`badge badge-sev-${tone}`} data-severity={severity ?? "UNSCORED"}>
      <span class="sr-only">{t("severity.label")}</span>
      {`${name}${value}`}
    </span>
  );
}
