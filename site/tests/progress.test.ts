// T14: progress in IndexedDB (src/lib/progress.ts), export and a strict, safe import.
import "fake-indexeddb/auto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  MAX_IMPORT_BYTES,
  clearProgressForTests,
  emptyRoom,
  exportProgress,
  loadProgress,
  mergeIntoStore,
  mergeProgress,
  parseProgressFile,
  totalPoints,
  updateRoomProgress,
  type Progress,
} from "../src/lib/progress";

const ID = "CVE-2099-0001";
const sample = (): Progress => ({
  rooms: {
    [ID]: { solved: { year: 10, kev: 5 }, hints: ["kev"], read: ["affected"], completed: null },
    "CVE-2021-41773": { solved: { year: 10 }, hints: [], read: [], completed: "2026-12-24" },
  },
});
const file = (rooms: unknown, extra: Record<string, unknown> = {}) =>
  JSON.stringify({ format: "cvepic-progress", version: 1, exported: "2026-12-24", rooms, ...extra });

beforeEach(async () => {
  await clearProgressForTests();
});

describe("store (IndexedDB)", () => {
  it("starts empty", async () => {
    expect(await loadProgress()).toEqual({ rooms: {} });
  });

  it("saves room progress and it survives a reload (fresh module instance)", async () => {
    await updateRoomProgress(ID, (r) => ({ ...r, solved: { ...r.solved, year: 10 } }));
    await updateRoomProgress(ID, (r) => ({ ...r, hints: [...r.hints, "kev"] }));
    vi.resetModules();
    const fresh = await import("../src/lib/progress");
    expect(await fresh.loadProgress()).toEqual({
      rooms: { [ID]: { solved: { year: 10 }, hints: ["kev"], read: [], completed: null } },
    });
  });

  it("a corrupt stored value is treated as empty, not trusted", async () => {
    const { set, createStore } = await import("idb-keyval");
    await set("v1", { rooms: { __proto__: { x: 1 }, bad: 1 } }, createStore("cvepic", "progress"));
    expect(await loadProgress()).toEqual({ rooms: {} });
  });

  it("mergeIntoStore adds imported rooms to what is stored", async () => {
    await updateRoomProgress(ID, (r) => ({ ...r, solved: { cwe: 10 } }));
    const merged = await mergeIntoStore(sample());
    expect(merged.rooms[ID].solved).toEqual({ cwe: 10, year: 10, kev: 5 });
    expect((await loadProgress()).rooms["CVE-2021-41773"].completed).toBe("2026-12-24");
  });

  it("an import whose merge would exceed the limits is refused and stored progress is kept", async () => {
    const ids = (p: string) => Array.from({ length: 100 }, (_, i) => `${p}${i}`);
    await updateRoomProgress(ID, (r) => ({ ...r, hints: ids("a") }));
    await updateRoomProgress("CVE-2021-41773", (r) => ({ ...r, solved: { year: 10 } }));
    const imported = parseProgressFile(file({ [ID]: { ...emptyRoom(), hints: ids("b") } }));
    expect(imported.ok).toBe(true);
    await expect(mergeIntoStore((imported as { value: Progress }).value)).rejects.toThrow();
    const after = await loadProgress();
    expect(after.rooms[ID].hints).toHaveLength(100);
    expect(after.rooms["CVE-2021-41773"].solved).toEqual({ year: 10 });
  });
});

describe("mergeProgress / totalPoints", () => {
  it("keeps the best points, unions hints and read tasks, earliest completion", () => {
    const a: Progress = { rooms: { [ID]: { solved: { year: 5 }, hints: ["year"], read: ["lab"], completed: "2026-12-20" } } };
    const b: Progress = { rooms: { [ID]: { solved: { year: 10, kev: 10 }, hints: [], read: ["defend"], completed: "2026-12-22" } } };
    expect(mergeProgress(a, b).rooms[ID]).toEqual({
      solved: { year: 10, kev: 10 },
      hints: ["year"],
      read: ["lab", "defend"],
      completed: "2026-12-20",
    });
    expect(totalPoints(mergeProgress(a, b))).toBe(20);
    expect(totalPoints(sample())).toBe(25);
    expect(emptyRoom()).toEqual({ solved: {}, hints: [], read: [], completed: null });
  });
});

describe("export / import", () => {
  it("exports JSON that imports back to the same progress", () => {
    const text = exportProgress(sample(), "2026-12-24");
    expect(JSON.parse(text)).toMatchObject({ format: "cvepic-progress", version: 1, exported: "2026-12-24" });
    expect(parseProgressFile(text)).toEqual({ ok: true, value: sample() });
  });

  it("an empty progress file is valid", () => {
    expect(parseProgressFile(file({}))).toEqual({ ok: true, value: { rooms: {} } });
  });

  it.each([
    ["not JSON", "{oops", "not-json"],
    ["empty", "", "not-json"],
    ["an array", "[]", "invalid"],
    ["null", "null", "invalid"],
    ["wrong format name", JSON.stringify({ format: "other", version: 1, exported: "2026-12-24", rooms: {} }), "invalid"],
    ["wrong version", JSON.stringify({ format: "cvepic-progress", version: 2, exported: "2026-12-24", rooms: {} }), "invalid"],
    ["an unknown top-level key", file({}, { extra: 1 }), "invalid"],
    ["rooms is an array", file([]), "invalid"],
    ["a room ID that is not a CVE ID", file({ "not-a-cve": { solved: {}, hints: [], read: [], completed: null } }), "invalid"],
    ["an HTML room ID", file({ "<img src=x onerror=alert(1)>": { solved: {}, hints: [], read: [], completed: null } }), "invalid"],
    ["points that are not a whole number", file({ [ID]: { solved: { year: 1.5 }, hints: [], read: [], completed: null } }), "invalid"],
    ["negative points", file({ [ID]: { solved: { year: -1 }, hints: [], read: [], completed: null } }), "invalid"],
    ["huge points", file({ [ID]: { solved: { year: 1e9 }, hints: [], read: [], completed: null } }), "invalid"],
    ["points as text", file({ [ID]: { solved: { year: "10" }, hints: [], read: [], completed: null } }), "invalid"],
    ["a bad question ID", file({ [ID]: { solved: { "Year!": 10 }, hints: [], read: [], completed: null } }), "invalid"],
    ["an unknown task", file({ [ID]: { solved: {}, hints: [], read: ["hack"], completed: null } }), "invalid"],
    ["hints not an array", file({ [ID]: { solved: {}, hints: "year", read: [], completed: null } }), "invalid"],
    ["a bad date", file({ [ID]: { solved: {}, hints: [], read: [], completed: "yesterday" } }), "invalid"],
    ["a missing room field", file({ [ID]: { solved: {}, hints: [], read: [] } }), "invalid"],
    ["an extra room field", file({ [ID]: { solved: {}, hints: [], read: [], completed: null, html: "<b>" } }), "invalid"],
    ["an unknown content folder", file({ "secret/what-is-a-cve": { solved: {}, hints: [], read: [], completed: null } }), "invalid"],
    ["a content room ID with a path", file({ "fundamentals/../x": { solved: {}, hints: [], read: [], completed: null } }), "invalid"],
    ["a content room task that is not an ID", file({ "fundamentals/what-is-a-cve": { solved: {}, hints: [], read: ["Bad Task"], completed: null } }), "invalid"],
  ])("rejects %s", (_name, text, error) => {
    expect(parseProgressFile(text)).toEqual({ ok: false, error });
  });

  it("rejects a file over the size limit before parsing it", () => {
    const big = file({}, { pad: "x".repeat(MAX_IMPORT_BYTES) });
    const parse = vi.spyOn(JSON, "parse");
    expect(parseProgressFile(big)).toEqual({ ok: false, error: "too-large" });
    expect(parse).not.toHaveBeenCalled();
    parse.mockRestore();
  });

  it("a __proto__ / constructor key cannot pollute prototypes", () => {
    const text = `{"format":"cvepic-progress","version":1,"exported":"2026-12-24","rooms":{"__proto__":{"polluted":true}}}`;
    expect(parseProgressFile(text)).toEqual({ ok: false, error: "invalid" });
    const inRoom = file({ [ID]: { solved: { constructor: 1 }, hints: [], read: [], completed: null } });
    expect(parseProgressFile(inRoom).ok).toBe(false);
    const proto = `{"format":"cvepic-progress","version":1,"exported":"2026-12-24","rooms":{"${ID}":{"solved":{"__proto__":{"x":1}},"hints":[],"read":[],"completed":null}}}`;
    expect(parseProgressFile(proto).ok).toBe(false);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(({} as Record<string, unknown>).x).toBeUndefined();
  });

  it("the parsed value is a fresh copy with only known fields", () => {
    const r = parseProgressFile(file({ [ID]: { solved: { year: 10 }, hints: ["year", "year"], read: ["lab"], completed: null } }));
    expect(r).toEqual({ ok: true, value: { rooms: { [ID]: { solved: { year: 10 }, hints: ["year"], read: ["lab"], completed: null } } } });
  });
});

describe("hand-written rooms (T21)", () => {
  const KEY = "fundamentals/what-is-a-cve";
  it("are stored under <folder>/<room id>, with their own task IDs as read tasks", async () => {
    await updateRoomProgress(KEY, (r) => ({ ...r, solved: { names: 10 }, read: ["what-it-is"] }));
    expect((await loadProgress()).rooms[KEY]).toEqual({ solved: { names: 10 }, hints: [], read: ["what-it-is"], completed: null });
  });

  it("export and import keep them", () => {
    const p: Progress = { rooms: { [KEY]: { solved: { year: 10 }, hints: [], read: ["the-record"], completed: "2026-12-24" } } };
    expect(parseProgressFile(exportProgress(p, "2026-12-24"))).toEqual({ ok: true, value: p });
  });

  it("an Auto Room still accepts only Auto Room task IDs", () => {
    expect(parseProgressFile(file({ [ID]: { solved: {}, hints: [], read: ["what-it-is"], completed: null } })).ok).toBe(false);
  });
});
