import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import type { ContentRoomData } from "../lib/content";
import { roomTypeOf } from "../lib/content-types";
import { t } from "../lib/i18n";
import { emptyRoom, loadProgress, mergeRoom, roomPoints, today, updateRoomProgress, type RoomProgress } from "../lib/progress";
import type { Question } from "../lib/questions";
import ProgressBar from "./ProgressBar";
import QuestionBox from "./QuestionBox";
import RoomText from "./RoomText";
import TaskList from "./TaskList";
import TaskPanel from "./TaskPanel";
import type { TaskStatus } from "./TaskStatus";

interface Props {
  room: ContentRoomData;
  /** Extra content drawn at the end of a task, by task ID (a Featured room's lab, T22). */
  extras?: Readonly<Record<string, ComponentChildren>>;
}

/** Saved progress of a hand-written room (T14 store, key `<folder>/<id>`); the room works without it. */
function useProgress(key: string) {
  const [progress, setProgress] = useState<RoomProgress>(emptyRoom);
  const [storage, setStorage] = useState(true);
  useEffect(() => {
    let live = true;
    setProgress(emptyRoom());
    loadProgress().then(
      (p) => live && setProgress((now) => mergeRoom(p.rooms[key] ?? emptyRoom(), now)),
      () => live && setStorage(false),
    );
    return () => {
      live = false;
    };
  }, [key]);
  /** Apply a change here and in the store (changes only add, so applying twice is harmless). */
  const change = (fn: (r: RoomProgress) => RoomProgress) => {
    setProgress(fn);
    updateRoomProgress(key, fn).catch(() => setStorage(false));
  };
  return { progress, storage, change };
}

/**
 * A hand-written room (Fundamentals T21, Featured T22 via FeaturedRoom): title, summary, the ethics notice, the introduction,
 * TaskList | TaskPanel | Sources. The room text arrives as a tree of text nodes (src/lib/markdown.ts)
 * and is rendered as elements and text only. Questions carry salt + answer hashes, never answers.
 */
export default function ContentRoom({ room, extras = {} }: Props) {
  const ids = room.tasks.map((x) => x.id);
  const [open, setOpen] = useState<string[]>(ids.slice(0, 1));
  const openTask = (id: string) => setOpen((prev) => (prev.includes(id) ? prev : [...prev, id]));
  const toggle = (id: string) => setOpen((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  const { progress, storage, change } = useProgress(room.key);

  useEffect(() => {
    const fromHash = () => {
      const id = location.hash.startsWith("#task-") ? location.hash.slice("#task-".length) : "";
      if (ids.includes(id)) openTask(id);
    };
    fromHash();
    addEventListener("hashchange", fromHash);
    return () => removeEventListener("hashchange", fromHash);
  }, [room.key]);

  const questionsOf = (id: string) => room.tasks.find((x) => x.id === id)?.questions ?? [];
  const done = (id: string) => {
    const qs = questionsOf(id);
    return qs.length > 0 ? qs.every((q) => Object.hasOwn(progress.solved, q.id)) : progress.read.includes(id);
  };

  // A task without questions counts as done once the learner opens (reads) it.
  useEffect(() => {
    const unread = open.filter((id) => questionsOf(id).length === 0 && !progress.read.includes(id));
    if (unread.length > 0) change((r) => ({ ...r, read: [...new Set([...r.read, ...unread])] }));
  }, [open, progress.read]);

  const doneCount = ids.filter(done).length;
  const allDone = doneCount === ids.length;
  const completing = useRef(false);
  useEffect(() => {
    if (allDone && progress.completed === null && !completing.current) {
      completing.current = true;
      change((r) => ({ ...r, completed: r.completed ?? today() }));
    }
  }, [allDone, progress.completed]);

  const status = (id: string): TaskStatus => (done(id) ? "done" : open.includes(id) ? "current" : "todo");

  const box = (q: Question) => (
    <QuestionBox
      key={q.id}
      question={q}
      difficulty={room.difficulty}
      solvedPoints={Object.hasOwn(progress.solved, q.id) ? progress.solved[q.id] : null}
      hintUsed={progress.hints.includes(q.id)}
      onHint={() => change((r) => (r.hints.includes(q.id) ? r : { ...r, hints: [...r.hints, q.id] }))}
      onSolved={(points) => change((r) => ({ ...r, solved: { ...r.solved, [q.id]: Math.max(r.solved[q.id] ?? 0, points) } }))}
    />
  );

  return (
    <article class="room" aria-labelledby="room-title">
      <header class="room-header">
        <h1 id="room-title" class="room-id">
          {room.title}
        </h1>
        <p class="room-title">{room.summary}</p>
        <p class="room-badges">
          <span class="badge badge-featured">
            <span class="sr-only">{t("room.label")}</span>
            {t(`content.types.${roomTypeOf(room.folder)}`)}
          </span>
          {room.featured && <span class="room-label">{t("content.featured.cve", { id: room.featured.cve })}</span>}
          <span class="room-label">{t("content.difficulty", { level: t(`content.difficulties.${room.difficulty}`) })}</span>
        </p>
      </header>
      <p class="room-ethics">{t("room.ethics")}</p>
      {room.intro.length > 0 && (
        <div class="room-intro">
          <RoomText blocks={room.intro} />
        </div>
      )}
      <div class="room-layout">
        <div class="room-tasks">
          <TaskList tasks={room.tasks.map((x) => ({ id: x.id, title: x.title, status: status(x.id) }))} onSelect={openTask} />
          <ProgressBar done={doneCount} total={ids.length} />
          <p class="room-points">{t("progress.points", { points: roomPoints(progress) })}</p>
          {progress.completed !== null && <p class="room-completed">{t("progress.completed")}</p>}
          {!storage && <p class="room-note">{t("progress.unavailable")}</p>}
        </div>
        <div class="room-main">
          <h2 class="sr-only">{t("room.tasksHeading")}</h2>
          <TaskPanel
            tasks={room.tasks.map((x) => ({
              id: x.id,
              title: x.title,
              status: status(x.id),
              content: (
                <>
                  <RoomText blocks={x.blocks} />
                  {Object.hasOwn(extras, x.id) && extras[x.id]}
                  {x.questions.length > 0 && (
                    <section class="questions" aria-label={t("questionBox.heading")}>
                      <h4 class="questions-heading">{t("questionBox.heading")}</h4>
                      {x.questions.map(box)}
                    </section>
                  )}
                </>
              ),
            }))}
            open={open}
            onToggle={toggle}
          />
        </div>
        <section class="room-facts facts" aria-labelledby="room-sources">
          <h2 id="room-sources">{t("content.sourcesHeading")}</h2>
          <p class="room-note">{t("content.sourcesIntro")}</p>
          <ul class="room-list content-sources">
            {room.sources.map((s) => (
              <li key={s.url}>
                <a href={s.url} rel="noopener noreferrer" class="facts-ref">
                  {s.title}
                </a>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </article>
  );
}
