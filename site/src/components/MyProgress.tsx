import { useEffect, useState } from "preact/hooks";
import { t } from "../lib/i18n";
import {
  MAX_IMPORT_BYTES,
  exportProgress,
  isRoomKey,
  loadProgress,
  mergeIntoStore,
  parseProgressFile,
  roomPoints,
  today,
  totalPoints,
  type Progress,
} from "../lib/progress";

interface Props {
  /** The site base path; default: Astro's BASE_URL. */
  base?: string;
  /** Titles of the hand-written rooms by progress key (`<folder>/<id>`, T21). */
  titles?: Record<string, string>;
}

const SITE_BASE: string = typeof import.meta.env.BASE_URL === "string" ? import.meta.env.BASE_URL : "/";
const ROOM_ID = /^CVE-[0-9]{4}-[0-9]{4,19}$/;

type Message = { kind: "ok"; text: string } | { kind: "error"; text: string } | null;

/**
 * The /me page (T14): completed rooms, rooms in progress, total points, Export and Import.
 * Progress lives only in this browser. An imported file is size-checked before it is read,
 * validated strictly, and merged; nothing from it is rendered as HTML.
 */
export default function MyProgress({ base = SITE_BASE, titles = {} }: Props) {
  const [progress, setProgress] = useState<Progress | null>(null);
  const [failed, setFailed] = useState(false);
  const [message, setMessage] = useState<Message>(null);
  const root = base.replace(/\/+$/, "");

  useEffect(() => {
    loadProgress().then(setProgress, () => {
      setFailed(true);
      setProgress({ rooms: {} });
    });
  }, []);

  const exportFile = () => {
    if (!progress) return;
    const day = today();
    const url = URL.createObjectURL(new Blob([exportProgress(progress, day)], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `cvepic-progress-${day}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 0);
  };

  const importFile = async (e: Event) => {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = "";
    if (!file) return;
    const error = (key: string) => setMessage({ kind: "error", text: t(`me.errors.${key}`) });
    if (file.size > MAX_IMPORT_BYTES) return error("too-large");
    let text: string;
    try {
      text = await file.text();
    } catch {
      return error("read");
    }
    const parsed = parseProgressFile(text);
    if (!parsed.ok) return error(parsed.error);
    try {
      setProgress(await mergeIntoStore(parsed.value));
      setMessage({ kind: "ok", text: t("me.imported", { count: Object.keys(parsed.value.rooms).length }) });
    } catch {
      error("save");
    }
  };

  // Every stored key is a CVE ID or a hand-written room `<folder>/<id>` (validated by the store).
  const rooms = progress ? Object.entries(progress.rooms).filter(([id]) => isRoomKey(id)) : [];
  /** A room's page and its link text: CVE rooms by ID, hand-written rooms by title (or key). */
  const href = (id: string) => (ROOM_ID.test(id) ? `${root}/room/${id}/` : `${root}/${id}/`);
  const name = (id: string) => (Object.hasOwn(titles, id) ? titles[id] : id);
  const completed = rooms
    .filter(([, r]) => r.completed !== null)
    .sort(([a, ra], [b, rb]) => (rb.completed! < ra.completed! ? -1 : rb.completed! > ra.completed! ? 1 : a < b ? -1 : 1));
  const started = rooms
    .filter(([, r]) => r.completed === null && (Object.keys(r.solved).length > 0 || r.hints.length > 0 || r.read.length > 0))
    .sort(([a], [b]) => (a < b ? -1 : 1));

  return (
    <div class="me">
      <p class="mt-4">{t("me.privacy")}</p>
      {progress === null ? (
        <p role="status" class="home-message">
          {t("me.loading")}
        </p>
      ) : (
        <>
          {failed && <p class="home-message">{t("me.unavailable")}</p>}
          <p class="me-total">{t("me.total", { points: totalPoints(progress) })}</p>
          <section class="me-section" aria-labelledby="me-completed">
            <h2 id="me-completed" class="me-heading">
              {t("me.completedHeading")}
            </h2>
            {completed.length === 0 ? (
              <p>{t("me.completedEmpty")}</p>
            ) : (
              <ul class="room-list">
                {completed.map(([id, r]) => (
                  <li key={id}>
                    <a href={href(id)}>{name(id)}</a>{" "}
                    <span class="room-note">{t("me.roomCompleted", { date: r.completed!, points: roomPoints(r) })}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section class="me-section" aria-labelledby="me-started">
            <h2 id="me-started" class="me-heading">
              {t("me.inProgressHeading")}
            </h2>
            {started.length === 0 ? (
              <p>{t("me.inProgressEmpty")}</p>
            ) : (
              <ul class="room-list">
                {started.map(([id, r]) => (
                  <li key={id}>
                    <a href={href(id)}>{name(id)}</a>{" "}
                    <span class="room-note">{t("me.roomPoints", { points: roomPoints(r) })}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </>
      )}
      <section class="me-section me-actions" aria-label={t("me.export")}>
        <p>
          <button type="button" class="button" onClick={exportFile} disabled={progress === null}>
            {t("me.export")}
          </button>
        </p>
        <p class="mt-4">
          <label for="me-import" class="me-import-label">
            {t("me.importLabel")}
          </label>
          <input id="me-import" type="file" accept="application/json,.json" onChange={importFile} />
        </p>
        <p class="room-note">{t("me.importHint")}</p>
        <p role="status" class="me-message">
          {message && <span class={message.kind === "error" ? "me-error" : "me-ok"}>{message.text}</span>}
        </p>
      </section>
    </div>
  );
}
