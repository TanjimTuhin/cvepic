import type { JSX } from "preact";
import { useEffect, useState } from "preact/hooks";
import { productLabel, vendorLabel } from "../lib/data";
import type { CveRecord } from "../lib/data-types";
import { t } from "../lib/i18n";
import { cweUrl, engineName, roomTasks, taskFromHash, type RoomTaskId } from "../lib/room";
import EpssMeter from "./EpssMeter";
import FactsPanel, { MoreList, safeHttpsUrl } from "./FactsPanel";
import KevBadge from "./KevBadge";
import RoomTypeLabel from "./RoomTypeLabel";
import SeverityBadge from "./SeverityBadge";
import TaskList from "./TaskList";
import TaskPanel from "./TaskPanel";

interface Props {
  record: CveRecord;
}

const LIST_LIMIT = 10;

function CweLinks({ cwes }: { cwes: string[] }) {
  return (
    <ul class="room-list">
      {cwes.map((cwe) => {
        const url = cweUrl(cwe);
        return (
          <li key={cwe}>
            {url ? (
              <a href={url} rel="noopener noreferrer">
                {t("room.weakness.cweLink", { cwe })}
              </a>
            ) : (
              <span>{cwe}</span>
            )}
          </li>
        );
      })}
    </ul>
  );
}

function Summary({ record }: Props) {
  return (
    <>
      <p class="room-label">{t("room.summary.official")}</p>
      <blockquote class="room-description">{record.description}</blockquote>
    </>
  );
}

function Affected({ record }: Props) {
  if (record.affected.length === 0) return <p>{t("facts.noAffected")}</p>;
  return (
    <>
      <p class="room-label">{t("room.affected.intro")}</p>
      <MoreList
        items={record.affected}
        limit={LIST_LIMIT}
        render={(a) => (
          <>
            <span>{vendorLabel(a.vendor)}</span> · <span>{productLabel(a.product)}</span> ·{" "}
            <span>{t("facts.versions")}</span> <span>{a.versions}</span>
          </>
        )}
      />
    </>
  );
}

function Weakness({ record }: Props) {
  const { engine, engineSource, cwe } = record;
  return (
    <>
      {engine ? <p>{t("room.weakness.type", { name: engineName(engine) })}</p> : cwe.length === 0 && <p>{t("room.weakness.none")}</p>}
      {engine && engineSource === "inferred" && <p class="room-note">{t("room.weakness.inferred")}</p>}
      {engine && engineSource === "cwe-parent" && <p class="room-note">{t("room.weakness.parent")}</p>}
      {cwe.length > 0 && (
        <>
          <p class="room-label">{t("room.weakness.cweHeading")}</p>
          <CweLinks cwes={cwe} />
        </>
      )}
      {engine && <p>{t("room.weakness.concept")}</p>}
    </>
  );
}

function Lab({ record }: Props) {
  return (
    <div class="room-lab">
      <p>
        {record.engine
          ? t("room.lab.simulationSoon", { name: engineName(record.engine) })
          : t("room.lab.analystSoon")}
      </p>
      <p class="room-note">{t("room.lab.fictional")}</p>
    </div>
  );
}

function Defend({ record }: Props) {
  const linked = record.cwe.filter((c) => cweUrl(c) !== null);
  return (
    <>
      <p>{t("room.defend.update")}</p>
      {linked.length > 0 ? (
        <>
          <p>{t("room.defend.cwe")}</p>
          <CweLinks cwes={linked} />
        </>
      ) : (
        <p>{t("room.defend.noCwe")}</p>
      )}
    </>
  );
}

function References({ record }: Props) {
  const refs = record.references.map(safeHttpsUrl).filter((u): u is string => u !== null);
  if (refs.length === 0) return <p>{t("facts.noReferences")}</p>;
  return (
    <>
      <p class="room-label">{t("room.references.intro")}</p>
      <MoreList
        items={refs}
        limit={LIST_LIMIT}
        render={(url) => (
          <a href={url} rel="noopener noreferrer nofollow" class="facts-ref">
            {url}
          </a>
        )}
      />
    </>
  );
}

const CONTENT: Record<RoomTaskId, (p: Props) => JSX.Element> = {
  summary: Summary,
  affected: Affected,
  weakness: Weakness,
  lab: Lab,
  defend: Defend,
  references: References,
};

/**
 * An Auto Room (DESIGN §7.1 layout, §9.2 template): header with badges, the ethics notice,
 * TaskList | TaskPanel | Facts. Every record field is untrusted text and is rendered as text.
 * Task progress comes with T14; the labs with the engine tickets (a placeholder for now).
 */
export default function Room({ record }: Props) {
  const tasks = roomTasks(record);
  const [open, setOpen] = useState<string[]>(["summary"]);
  const openTask = (id: string) => setOpen((prev) => (prev.includes(id) ? prev : [...prev, id]));
  const toggle = (id: string) => setOpen((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));

  useEffect(() => {
    const fromHash = () => {
      const id = taskFromHash(location.hash);
      if (id) openTask(id);
    };
    fromHash();
    addEventListener("hashchange", fromHash);
    return () => removeEventListener("hashchange", fromHash);
  }, []);

  const { cvss } = record;
  return (
    <article class="room" aria-labelledby="room-id">
      <header class="room-header">
        <h1 id="room-id" class="room-id">
          {record.id}
        </h1>
        {record.title && <p class="room-title">{record.title}</p>}
        <p class="room-badges">
          <SeverityBadge severity={cvss?.severity ?? null} score={cvss?.score} />
          {cvss?.source === "adp" && <span class="room-score-source">{t("room.scoreFromAdp")}</span>}
          <KevBadge kev={record.kev} />
          <EpssMeter epss={record.epss} />
          <RoomTypeLabel featured={record.featured} />
        </p>
      </header>
      <p class="room-ethics">{t("room.ethics")}</p>
      <div class="room-layout">
        <div class="room-tasks">
          <TaskList tasks={tasks.map((x) => ({ ...x, status: "todo" as const }))} onSelect={openTask} />
        </div>
        <div class="room-main">
          <h2 class="sr-only">{t("room.tasksHeading")}</h2>
          <TaskPanel
            tasks={tasks.map((x) => {
              const Content = CONTENT[x.id];
              return { ...x, status: "todo" as const, content: <Content record={record} /> };
            })}
            open={open}
            onToggle={toggle}
          />
        </div>
        <div class="room-facts">
          <FactsPanel record={record} limit={LIST_LIMIT} />
        </div>
      </div>
    </article>
  );
}
