import type { ComponentChildren, ComponentType, JSX } from "preact";
import AnalystLab from "../../../engines/analyst/AnalystLab";
import { readCweCatalog } from "../../../engines/analyst/distractors";
import { ANALYST_TASKS, analystQuestions, type AnalystTaskId, type CatalogState } from "../../../engines/analyst/tasks";
import SqliLab, { type SqliLabProps } from "../../../engines/sqli/SqliLab";
import TraversalLab from "../../../engines/traversal/TraversalLab";
import XssLab from "../../../engines/xss/XssLab";
import { useEffect, useRef, useState } from "preact/hooks";
import { getCweCatalog, productLabel, vendorLabel, type DataResult } from "../lib/data";
import type { CveRecord, CweCatalog } from "../lib/data-types";
import { t } from "../lib/i18n";
import { emptyRoom, loadProgress, mergeRoom, roomPoints, today, updateRoomProgress, type RoomProgress } from "../lib/progress";
import { autoQuestions, roomDifficulty, type Question } from "../lib/questions";
import { cweUrl, engineName, roomTasks, taskFromHash, type RoomTaskId } from "../lib/room";
import EpssMeter from "./EpssMeter";
import FactsPanel, { MoreList, safeHttpsUrl } from "./FactsPanel";
import KevBadge from "./KevBadge";
import ProgressBar from "./ProgressBar";
import QuestionBox from "./QuestionBox";
import RoomTypeLabel from "./RoomTypeLabel";
import SeverityBadge from "./SeverityBadge";
import TaskList from "./TaskList";
import TaskPanel from "./TaskPanel";
import type { TaskStatus } from "./TaskStatus";

interface Props {
  record: CveRecord;
}

interface RoomProps extends Props {
  /** The page of this CVE's hand-written Featured room, when there is one (T22). */
  featuredHref?: string;
  /** Loads the MITRE CWE catalog for the Analyst Lab (tests pass their own). */
  loadCwe?: () => Promise<DataResult<CweCatalog>>;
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

/** Engines whose simulation lab is built (T16–T18). Other engines keep the placeholder. */
const LABS: Record<string, ComponentType<SqliLabProps>> = { sqli: SqliLab, xss: XssLab, traversal: TraversalLab };

interface LabProps extends Props {
  catalog: CatalogState;
  analystQuestions: (task: AnalystTaskId) => ComponentChildren;
}

/** Task 4: the engine's Simulation Lab, a placeholder for an engine not built yet, or the Analyst Lab (no engine, T19). */
function Lab({ record, catalog, analystQuestions }: LabProps) {
  const { engine } = record;
  if (!engine) {
    return (
      <div class="room-lab">
        <AnalystLab record={record} catalog={catalog} questions={analystQuestions} />
      </div>
    );
  }
  const SimLab = Object.hasOwn(LABS, engine) ? LABS[engine] : null;
  return (
    <div class="room-lab">
      {SimLab ? <SimLab /> : <p>{t("room.lab.simulationSoon", { name: engineName(engine) })}</p>}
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

const CONTENT: Record<Exclude<RoomTaskId, "lab">, (p: Props) => JSX.Element> = {
  summary: Summary,
  affected: Affected,
  weakness: Weakness,
  defend: Defend,
  references: References,
};

/**
 * Questions, saved progress and task status of one room (T14). Questions are made in the browser
 * (answers hashed there), so the static HTML holds no question data. Progress is saved in
 * IndexedDB; when that fails the room still works for this visit.
 */
/** True when the room's lab is the Analyst Lab (no engine, published record). */
const isAnalyst = (record: CveRecord) => !record.engine && record.state === "PUBLISHED";
const hasPlainCwe = (record: CveRecord) => record.cwe.some((c) => /^CWE-[1-9][0-9]{0,5}$/.test(c));

/** The CWE catalog an Analyst Lab needs (only when the record names a CWE); null when it cannot load. */
async function cweCatalogFor(record: CveRecord, loadCwe: () => Promise<DataResult<CweCatalog>>) {
  if (!isAnalyst(record) || !hasPlainCwe(record)) return null;
  const r = await loadCwe().catch(() => null);
  return r && r.ok ? readCweCatalog(r.value) : null;
}

function useRoomProgress(record: CveRecord, open: string[], loadCwe: () => Promise<DataResult<CweCatalog>>) {
  const [questions, setQuestions] = useState<Question[] | null>(null);
  const [catalog, setCatalog] = useState<CatalogState>("loading");
  const [progress, setProgress] = useState<RoomProgress>(emptyRoom);
  const [storage, setStorage] = useState(true);
  const id = record.id;

  useEffect(() => {
    let live = true;
    setQuestions(null);
    setCatalog("loading");
    setProgress(emptyRoom());
    const lab = cweCatalogFor(record, loadCwe).then(async (c) => {
      if (live) setCatalog(c);
      return isAnalyst(record) ? analystQuestions(record, c) : [];
    });
    Promise.all([autoQuestions(record), lab]).then(
      ([auto, analyst]) => live && setQuestions([...auto, ...analyst]),
      () => live && setQuestions([]),
    );
    loadProgress().then(
      (p) => live && setProgress((now) => mergeRoom(p.rooms[id] ?? emptyRoom(), now)),
      () => live && setStorage(false),
    );
    return () => {
      live = false;
    };
  }, [id]);

  /** Apply a change here and in the store (changes only add, so applying twice is harmless). */
  const change = (fn: (r: RoomProgress) => RoomProgress) => {
    setProgress(fn);
    updateRoomProgress(id, fn).catch(() => setStorage(false));
  };

  const ofTask = (task: RoomTaskId) => (questions ?? []).filter((q) => q.task === task);
  const done = (task: RoomTaskId) => {
    if (questions === null) return false;
    const qs = ofTask(task);
    return qs.length > 0 ? qs.every((q) => Object.hasOwn(progress.solved, q.id)) : progress.read.includes(task);
  };

  // A task without questions counts as done once the learner opens (reads) it.
  useEffect(() => {
    if (questions === null) return;
    const unread = (open as RoomTaskId[]).filter((task) => ofTask(task).length === 0 && !progress.read.includes(task));
    if (unread.length > 0) change((r) => ({ ...r, read: [...new Set([...r.read, ...unread])] }));
  }, [open, questions, progress.read]);

  return { questions, catalog, progress, storage, change, ofTask, done };
}

/**
 * An Auto Room (DESIGN §7.1 layout, §9.2 template): header with badges, the ethics notice,
 * TaskList | TaskPanel | Facts. Every record field is untrusted text and is rendered as text.
 * Task 4 shows the engine's simulation lab when it is built (SQL Injection, XSS, Path Traversal: T16–T18),
 * a placeholder for an engine not built yet, or the Analyst Lab when no engine is mapped (T19).
 */
export default function Room({ record, featuredHref, loadCwe = getCweCatalog }: RoomProps) {
  const tasks = roomTasks(record);
  const [open, setOpen] = useState<string[]>(["summary"]);
  const openTask = (id: string) => setOpen((prev) => (prev.includes(id) ? prev : [...prev, id]));
  const toggle = (id: string) => setOpen((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  const { questions, catalog, progress, storage, change, ofTask, done } = useRoomProgress(record, open, loadCwe);
  const difficulty = roomDifficulty();

  useEffect(() => {
    const fromHash = () => {
      const id = taskFromHash(location.hash);
      if (id) openTask(id);
    };
    fromHash();
    addEventListener("hashchange", fromHash);
    return () => removeEventListener("hashchange", fromHash);
  }, []);

  const doneCount = tasks.filter((x) => done(x.id)).length;
  const allDone = doneCount === tasks.length;
  const completing = useRef(false);
  useEffect(() => {
    if (allDone && progress.completed === null && !completing.current) {
      completing.current = true;
      change((r) => ({ ...r, completed: r.completed ?? today() }));
    }
  }, [allDone, progress.completed]);

  const status = (id: RoomTaskId): TaskStatus => (done(id) ? "done" : open.includes(id) ? "current" : "todo");

  const box = (q: Question) => (
    <QuestionBox
      key={q.id}
      question={q}
      difficulty={difficulty}
      solvedPoints={Object.hasOwn(progress.solved, q.id) ? progress.solved[q.id] : null}
      hintUsed={progress.hints.includes(q.id)}
      onHint={() => change((r) => (r.hints.includes(q.id) ? r : { ...r, hints: [...r.hints, q.id] }))}
      onSolved={(points) => change((r) => ({ ...r, solved: { ...r.solved, [q.id]: Math.max(r.solved[q.id] ?? 0, points) } }))}
    />
  );

  /** The questions of one Analyst Lab task, drawn inside that lab task. */
  const labQuestions = (task: AnalystTaskId) => {
    const qs = ofTask("lab").filter((q) => q.group === task);
    if (qs.length === 0) return null;
    return (
      <div class="questions" role="group" aria-label={t("engine.analyst.questionsLabel", { n: ANALYST_TASKS.indexOf(task) + 1 })}>
        {qs.map(box)}
      </div>
    );
  };

  const questionList = (task: RoomTaskId) => {
    const qs = ofTask(task).filter((q) => q.group === undefined);
    if (qs.length === 0) return null;
    return (
      <section class="questions" aria-label={t("questionBox.heading")}>
        <h4 class="questions-heading">{t("questionBox.heading")}</h4>
        {qs.map(box)}
      </section>
    );
  };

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
      {featuredHref !== undefined && featuredHref.startsWith("/") && !featuredHref.startsWith("//") && (
        <p class="room-featured-link">
          {t("room.featuredLink")} <a href={featuredHref}>{t("room.featuredLinkText")}</a>
        </p>
      )}
      <div class="room-layout">
        <div class="room-tasks">
          <TaskList tasks={tasks.map((x) => ({ ...x, status: status(x.id) }))} onSelect={openTask} />
          <ProgressBar done={doneCount} total={tasks.length} />
          <p class="room-points">{t("progress.points", { points: roomPoints(progress) })}</p>
          {progress.completed !== null && <p class="room-completed">{t("progress.completed")}</p>}
          {!storage && <p class="room-note">{t("progress.unavailable")}</p>}
        </div>
        <div class="room-main">
          <h2 class="sr-only">{t("room.tasksHeading")}</h2>
          <TaskPanel
            tasks={tasks.map((x) => {
              const Content = x.id === "lab" ? null : CONTENT[x.id];
              const content = Content ? (
                <Content record={record} />
              ) : (
                <Lab record={record} catalog={catalog} analystQuestions={labQuestions} />
              );
              return {
                ...x,
                status: status(x.id),
                content: (
                  <>
                    {content}
                    {questionList(x.id)}
                  </>
                ),
              };
            })}
            open={open}
            onToggle={toggle}
          />
          {questions === null && (
            <p class="sr-only" role="status">
              {t("questionBox.loading")}
            </p>
          )}
        </div>
        <div class="room-facts">
          <FactsPanel record={record} limit={LIST_LIMIT} />
        </div>
      </div>
    </article>
  );
}
