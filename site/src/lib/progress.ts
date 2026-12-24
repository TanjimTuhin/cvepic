// Learner progress (T14): kept only in this browser, in IndexedDB (idb-keyval), and never sent
// anywhere. Export/import as a JSON file. Everything read back (the store or an imported file)
// is untrusted: it is validated field by field and rebuilt; anything unexpected is rejected.
import { createStore, get, set, update, type UseStore } from "idb-keyval";
import { ROOM_TASK_IDS, type RoomTaskId } from "./room";

export interface RoomProgress {
  /** Points earned per solved question ID. */
  solved: Record<string, number>;
  /** Question IDs whose hint was shown (the cost stays after a reload). */
  hints: string[];
  /** Tasks without questions that the learner opened (a hand-written room's own task IDs, T21). */
  read: (RoomTaskId | (string & {}))[];
  /** Day the room was completed (YYYY-MM-DD), or null. */
  completed: string | null;
}
export interface Progress {
  rooms: Record<string, RoomProgress>;
}

export const FILE_FORMAT = "cvepic-progress";
export const FILE_VERSION = 1;
/** Largest import file read (bytes). */
export const MAX_IMPORT_BYTES = 1_000_000;
const MAX_ROOMS = 20_000;
const MAX_QUESTIONS = 100;
const MAX_POINTS = 1000;
const KEY = "v1";

const ROOM_ID = /^CVE-[0-9]{4}-[0-9]{4,19}$/;
/** A hand-written room (T21): `<content folder>/<room id>` (room IDs as in content:check). */
export const CONTENT_ROOM_ID = /^(?:fundamentals|concepts|featured)\/[a-z0-9]+(?:-[a-z0-9]+)*$/;
const MAX_CONTENT_ROOM_ID = 80;
const CONTENT_TASK_ID = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const MAX_CONTENT_TASKS = 20;
/** A room key the store accepts: a CVE ID (Auto Room) or a hand-written room. */
export const isRoomKey = (id: string) => ROOM_ID.test(id) || (id.length <= MAX_CONTENT_ROOM_ID && CONTENT_ROOM_ID.test(id));
const QUESTION_ID = /^[a-z0-9][a-z0-9-]{0,39}$/;
const DAY = /^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$/;
/** A question ID that is also not an Object.prototype name ("constructor", "__proto__", …). */
const questionId = (v: unknown): v is string => typeof v === "string" && QUESTION_ID.test(v) && !(v in Object.prototype);

export const emptyRoom = (): RoomProgress => ({ solved: {}, hints: [], read: [], completed: null });

let store: UseStore | null = null;
const db = () => (store ??= createStore("cvepic", "progress"));

type Plain = Record<string, unknown>;
const isPlain = (v: unknown): v is Plain =>
  typeof v === "object" && v !== null && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const hasExactKeys = (v: Plain, keys: string[]) => {
  const own = Object.keys(v);
  return own.length === keys.length && keys.every((k) => Object.hasOwn(v, k));
};

/** A task ID a room may have as read: the Auto Room tasks, or (hand-written rooms) any task ID. */
function readTask(content: boolean) {
  return (r: unknown) =>
    typeof r === "string" &&
    (content ? r.length <= 60 && CONTENT_TASK_ID.test(r) && !(r in Object.prototype) : (ROOM_TASK_IDS as readonly string[]).includes(r));
}

function validRoom(v: unknown, content = false): RoomProgress | null {
  if (!isPlain(v) || !hasExactKeys(v, ["solved", "hints", "read", "completed"])) return null;
  const { solved, hints, read, completed } = v;
  if (!isPlain(solved) || !Array.isArray(hints) || !Array.isArray(read)) return null;
  const solvedEntries = Object.keys(solved).map((k) => [k, solved[k]] as const);
  if (solvedEntries.length > MAX_QUESTIONS || hints.length > MAX_QUESTIONS || read.length > (content ? MAX_CONTENT_TASKS : ROOM_TASK_IDS.length * 2)) return null;
  const outSolved: Record<string, number> = {};
  for (const [id, points] of solvedEntries) {
    if (!questionId(id) || !Number.isInteger(points) || (points as number) < 0 || (points as number) > MAX_POINTS) return null;
    outSolved[id] = points as number;
  }
  if (!hints.every(questionId)) return null;
  if (!read.every(readTask(content))) return null;
  if (completed !== null && !(typeof completed === "string" && DAY.test(completed))) return null;
  return {
    solved: outSolved,
    hints: [...new Set(hints as string[])],
    read: [...new Set(read as RoomTaskId[])],
    completed: completed as string | null,
  };
}

/** A validated fresh copy of a progress `rooms` object, or null. */
function validRooms(v: unknown): Progress | null {
  if (!isPlain(v)) return null;
  const ids = Object.keys(v);
  if (ids.length > MAX_ROOMS) return null;
  const rooms: Record<string, RoomProgress> = {};
  for (const id of ids) {
    if (!isRoomKey(id)) return null;
    const room = validRoom(v[id], !ROOM_ID.test(id));
    if (!room) return null;
    rooms[id] = room;
  }
  return { rooms };
}

function stored(v: unknown): Progress {
  return (isPlain(v) && hasExactKeys(v, ["rooms"]) && validRooms(v.rooms)) || { rooms: {} };
}

/** The stored progress (validated; a missing or corrupt value is empty). */
export async function loadProgress(): Promise<Progress> {
  return stored(await get(KEY, db()));
}

/** Change one room's progress in the store; returns the whole new progress. */
export async function updateRoomProgress(id: string, change: (room: RoomProgress) => RoomProgress): Promise<Progress> {
  let next: Progress = { rooms: {} };
  await update(
    KEY,
    (old) => {
      const p = stored(old);
      const room = isRoomKey(id) ? validRoom(change(p.rooms[id] ?? emptyRoom()), !ROOM_ID.test(id)) : null;
      next = room ? { rooms: { ...p.rooms, [id]: room } } : p;
      return next;
    },
    db(),
  );
  return next;
}

/** Both room progresses together (see mergeProgress). */
export function mergeRoom(a: RoomProgress, b: RoomProgress): RoomProgress {
  const solved: Record<string, number> = { ...a.solved };
  for (const [q, p] of Object.entries(b.solved)) solved[q] = Math.max(solved[q] ?? 0, p);
  const days = [a.completed, b.completed].filter((d): d is string => d !== null).sort();
  return {
    solved,
    hints: [...new Set([...a.hints, ...b.hints])],
    read: [...new Set([...a.read, ...b.read])],
    completed: days[0] ?? null,
  };
}

/** Both progresses together: best points per question, all hints and read tasks, earliest completion. */
export function mergeProgress(a: Progress, b: Progress): Progress {
  const rooms: Record<string, RoomProgress> = { ...a.rooms };
  for (const [id, room] of Object.entries(b.rooms)) rooms[id] = Object.hasOwn(rooms, id) ? mergeRoom(rooms[id], room) : room;
  return { rooms };
}

/**
 * Merge an imported progress into the store (nothing stored is lost). A merge that would break
 * the limits (and so be read back as empty) is refused: the store is left as it was and this throws.
 */
export async function mergeIntoStore(imported: Progress): Promise<Progress> {
  let next: Progress | null = null;
  await update(
    KEY,
    (old) => {
      const current = stored(old);
      next = validRooms(mergeProgress(current, imported).rooms);
      return next ?? current;
    },
    db(),
  );
  if (!next) throw new Error("merged progress is over the limits");
  return next;
}

/** Today as YYYY-MM-DD (local time). */
export function today(now = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
}

export const roomPoints = (room: RoomProgress) => Object.values(room.solved).reduce((s, p) => s + p, 0);
export const totalPoints = (p: Progress) => Object.values(p.rooms).reduce((s, r) => s + roomPoints(r), 0);

/** The export file text. */
export function exportProgress(p: Progress, today: string): string {
  return `${JSON.stringify({ format: FILE_FORMAT, version: FILE_VERSION, exported: today, rooms: p.rooms }, null, 2)}\n`;
}

export type ImportError = "too-large" | "not-json" | "invalid";

/** Read an export file: size-capped, strictly validated, rebuilt from known fields only. */
export function parseProgressFile(text: string): { ok: true; value: Progress } | { ok: false; error: ImportError } {
  if (text.length > MAX_IMPORT_BYTES || new TextEncoder().encode(text).length > MAX_IMPORT_BYTES) {
    return { ok: false, error: "too-large" };
  }
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return { ok: false, error: "not-json" };
  }
  if (!isPlain(data) || !hasExactKeys(data, ["format", "version", "exported", "rooms"])) return { ok: false, error: "invalid" };
  if (data.format !== FILE_FORMAT || data.version !== FILE_VERSION) return { ok: false, error: "invalid" };
  if (typeof data.exported !== "string" || !DAY.test(data.exported)) return { ok: false, error: "invalid" };
  const value = validRooms(data.rooms);
  return value ? { ok: true, value } : { ok: false, error: "invalid" };
}

/** Test helper: empty the store. */
export async function clearProgressForTests(): Promise<void> {
  await set(KEY, { rooms: {} }, db());
}
