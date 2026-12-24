// Room helpers (T13): the Auto Room template (DESIGN §9.2), CWE links and room URLs.
import en from "../../../content/i18n/en.json";
import type { CveRecord } from "./data-types";
import { t } from "./i18n";

/** Auto Room tasks, in order (DESIGN §9.2). Section ids are `task-{id}`. */
export const ROOM_TASK_IDS = ["summary", "affected", "weakness", "lab", "defend", "references"] as const;
export type RoomTaskId = (typeof ROOM_TASK_IDS)[number];

/** The Auto Room tasks of a record: task 4 is a Simulation Lab when an engine is mapped, else an Analyst Lab. */
export function roomTasks(record: CveRecord): { id: RoomTaskId; title: string }[] {
  return ROOM_TASK_IDS.map((id) => ({
    id,
    title:
      id === "lab"
        ? t(record.engine ? "room.tasks.labSimulation" : "room.tasks.labAnalyst")
        : t(`room.tasks.${id}`),
  }));
}

/** MITRE's official definition page of a CWE ID, or null when the value is not a plain CWE ID. */
export function cweUrl(cwe: string): string | null {
  const m = /^CWE-([1-9][0-9]{0,5})$/.exec(cwe);
  return m ? `https://cwe.mitre.org/data/definitions/${m[1]}.html` : null;
}

const ENGINE_NAMES: Record<string, string> = en.engines;

/** Display name of an engine (weakness type); an unknown value is shown as it is (text). */
export function engineName(engine: string): string {
  return Object.hasOwn(ENGINE_NAMES, engine) ? t(`engines.${engine}`) : engine;
}

export type RoomPath = { kind: "room"; id: string } | { kind: "other" };

/**
 * The room ID in a URL path `{base}room/{id}/` (decoded, upper-cased; not yet validated: the data
 * client returns "not found" for a bad ID). Any other path is `other`.
 */
export function roomIdFromPath(pathname: string, base = "/"): RoomPath {
  const prefix = `${base.replace(/\/+$/, "")}/room/`;
  if (!pathname.startsWith(prefix)) return { kind: "other" };
  const m = /^([^/]+)\/?$/.exec(pathname.slice(prefix.length));
  if (!m) return { kind: "other" };
  let segment = m[1];
  try {
    segment = decodeURIComponent(segment);
  } catch {
    // Not valid percent-encoding: keep the raw text; it is not a CVE ID, so the room is "not found".
  }
  return { kind: "room", id: segment.trim().toUpperCase() };
}

/** The task named by a URL hash `#task-{id}`, or null. */
export function taskFromHash(hash: string): RoomTaskId | null {
  const id = hash.startsWith("#task-") ? hash.slice("#task-".length) : "";
  return (ROOM_TASK_IDS as readonly string[]).includes(id) ? (id as RoomTaskId) : null;
}
