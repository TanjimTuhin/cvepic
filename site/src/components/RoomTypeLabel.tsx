import { t } from "../lib/i18n";

interface Props {
  featured: boolean;
}

/** "Featured room" (hand-written) or "Auto room" (built from the data). */
export default function RoomTypeLabel({ featured }: Props) {
  return (
    <span class={`badge ${featured ? "badge-featured" : "badge-auto"}`}>
      <span class="sr-only">{t("room.label")}</span>
      {featured ? t("room.featured") : t("room.auto")}
    </span>
  );
}
