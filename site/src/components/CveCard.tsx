import { vendorLabel } from "../lib/data";
import { t } from "../lib/i18n";
import KevBadge from "./KevBadge";
import RoomTypeLabel from "./RoomTypeLabel";
import SeverityBadge, { type Severity } from "./SeverityBadge";

interface Props {
  id: string;
  /** Untrusted source text: always rendered as text. */
  title: string;
  vendor: string | null;
  severity: Severity | null;
  score?: number | null;
  kev: boolean;
  featured?: boolean;
  /** Room URL; the caller builds it (with BASE_URL). */
  href: string;
  headingLevel?: 2 | 3 | 4;
}

/** One CVE in a list (Explore, Home rows). Fits an index row or a full record. */
export default function CveCard({ id, title, vendor, severity, score, kev, featured = false, href, headingLevel = 3 }: Props) {
  const Heading = `h${headingLevel}` as "h2" | "h3" | "h4";
  return (
    <article class="cve-card">
      <Heading class="cve-card-id">
        <a href={href}>{id}</a>
      </Heading>
      <p class="cve-card-title">{title}</p>
      <p class="cve-card-vendor">
        <span>{t("card.vendor")}</span> <span>{vendorLabel(vendor)}</span>
      </p>
      <div class="cve-card-badges">
        <SeverityBadge severity={severity} score={score} />
        <KevBadge kev={kev} />
        <RoomTypeLabel featured={featured} />
      </div>
    </article>
  );
}
