import type { ComponentChildren } from "preact";
import { useId, useState } from "preact/hooks";
import { productLabel, vendorLabel } from "../lib/data";
import type { CveRecord } from "../lib/data-types";
import { t } from "../lib/i18n";
import EpssMeter from "./EpssMeter";
import SeverityBadge from "./SeverityBadge";

interface Props {
  record: CveRecord;
  /** Long lists (affected, references) show this many items until "Show all". */
  limit?: number;
}

/** Only plain https:// URLs become links (the pipeline already enforces this; check again). */
export function safeHttpsUrl(url: string): string | null {
  if (!/^https:\/\//i.test(url)) return null;
  try {
    return new URL(url).protocol === "https:" ? url : null;
  } catch {
    return null;
  }
}

export function MoreList<T>({ items, limit, render }: { items: T[]; limit: number; render: (item: T) => ComponentChildren }) {
  const [all, setAll] = useState(false);
  const id = useId();
  const shown = all ? items : items.slice(0, limit);
  return (
    <>
      <ul id={id} class="facts-list">
        {shown.map((item, i) => (
          <li key={i}>{render(item)}</li>
        ))}
      </ul>
      {items.length > limit && (
        <button type="button" class="facts-more" aria-expanded={all ? "true" : "false"} aria-controls={id} onClick={() => setAll(!all)}>
          {all ? t("facts.showLess") : t("facts.showAll", { count: items.length })}
        </button>
      )}
    </>
  );
}

/** Room "Facts" side panel. Every field is untrusted source text, shown as text only. */
export default function FactsPanel({ record, limit = 10 }: Props) {
  const headingId = useId();
  const refs = record.references.map(safeHttpsUrl).filter((u): u is string => u !== null);
  const { cvss, kev } = record;
  return (
    <aside class="facts" aria-labelledby={headingId}>
      <h2 id={headingId}>{t("facts.heading")}</h2>

      <h3>{t("facts.affected")}</h3>
      {record.affected.length === 0 ? (
        <p>{t("facts.noAffected")}</p>
      ) : (
        <MoreList
          items={record.affected}
          limit={limit}
          render={(a) => (
            <>
              <span>{vendorLabel(a.vendor)}</span> · <span>{productLabel(a.product)}</span>
              <br />
              <span>{t("facts.versions")}</span> <span>{a.versions}</span>
            </>
          )}
        />
      )}

      <h3>{t("facts.cvss")}</h3>
      <p>
        <SeverityBadge severity={cvss?.severity ?? null} score={cvss?.score} />
      </p>
      {cvss && (
        <dl>
          {cvss.vector && (
            <>
              <dt>{t("facts.vector")}</dt>
              <dd>
                <code>{cvss.vector}</code>
              </dd>
            </>
          )}
          <dt>{t("facts.scoreFrom")}</dt>
          <dd>{t(`facts.source.${cvss.source}`)}</dd>
        </dl>
      )}

      <h3>{t("facts.weakness")}</h3>
      {record.cwe.length === 0 ? <p>{t("facts.noCwe")}</p> : <p>{record.cwe.join(", ")}</p>}

      <h3>{t("facts.epss")}</h3>
      <p>
        <EpssMeter epss={record.epss} />
      </p>

      <h3>{t("facts.kev")}</h3>
      <p>{kev ? t("kev.detail", { date: kev.added }) : t("facts.kevNo")}</p>

      <h3>{t("facts.timeline")}</h3>
      <dl>
        <dt>{t("facts.published")}</dt>
        <dd>
          <time dateTime={record.published}>{record.published}</time>
        </dd>
        <dt>{t("facts.updated")}</dt>
        <dd>
          <time dateTime={record.updated}>{record.updated}</time>
        </dd>
        {kev && (
          <>
            <dt>{t("facts.kevAdded")}</dt>
            <dd>
              <time dateTime={kev.added}>{kev.added}</time>
            </dd>
            <dt>{t("facts.kevDue")}</dt>
            <dd>
              <time dateTime={kev.due}>{kev.due}</time>
            </dd>
          </>
        )}
      </dl>

      <h3>{t("facts.references")}</h3>
      {refs.length === 0 ? (
        <p>{t("facts.noReferences")}</p>
      ) : (
        <MoreList
          items={refs}
          limit={limit}
          render={(url) => (
            <a href={url} rel="noopener noreferrer nofollow" class="facts-ref">
              {url}
            </a>
          )}
        />
      )}
    </aside>
  );
}
