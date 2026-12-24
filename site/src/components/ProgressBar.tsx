import { useId } from "preact/hooks";
import { t } from "../lib/i18n";

interface Props {
  done: number;
  total: number;
  /** Accessible name; defaults to "Room progress". */
  label?: string;
}

/** Native <progress> plus the count as text ("3 of 6 tasks done"). */
export default function ProgressBar({ done, total, label }: Props) {
  const id = useId();
  const max = Math.max(0, Math.floor(total));
  const value = Math.min(max, Math.max(0, Math.floor(done)));
  return (
    <div class="progress">
      <span id={id} class="sr-only">{label ?? t("progress.label")}</span>
      <progress class="progress-bar" max={max || 1} value={value} aria-labelledby={id} />
      <span class="progress-text">{t("progress.tasks", { done: value, total: max })}</span>
    </div>
  );
}
