// T13: room helpers (src/lib/room.ts): Auto Room tasks, CWE links, room ID from a URL path.
import { describe, expect, it } from "vitest";
import { ROOM_TASK_IDS, cweUrl, engineName, roomIdFromPath, roomTasks, taskFromHash } from "../src/lib/room";
import { t } from "../src/lib/i18n";
import { sampleRecord } from "./components/sample";

describe("roomTasks (DESIGN §9.2 Auto Room)", () => {
  it("has the six Auto Room tasks in order", () => {
    expect(roomTasks(sampleRecord()).map((x) => x.id)).toEqual([
      "summary",
      "affected",
      "weakness",
      "lab",
      "defend",
      "references",
    ]);
    expect(ROOM_TASK_IDS).toEqual(["summary", "affected", "weakness", "lab", "defend", "references"]);
  });

  it("task 4 is a Simulation Lab when an engine is mapped, else an Analyst Lab", () => {
    expect(roomTasks(sampleRecord({ engine: "sqli" }))[3].title).toBe(t("room.tasks.labSimulation"));
    expect(roomTasks(sampleRecord({ engine: null, engineSource: null }))[3].title).toBe(t("room.tasks.labAnalyst"));
  });

  it("titles come from en.json", () => {
    const titles = roomTasks(sampleRecord()).map((x) => x.title);
    expect(titles[0]).toBe(t("room.tasks.summary"));
    expect(titles[5]).toBe(t("room.tasks.references"));
  });
});

describe("cweUrl", () => {
  it("links a CWE ID to its MITRE definition page (https)", () => {
    expect(cweUrl("CWE-89")).toBe("https://cwe.mitre.org/data/definitions/89.html");
    expect(cweUrl("CWE-1321")).toBe("https://cwe.mitre.org/data/definitions/1321.html");
  });
  it.each(["CWE-0", "CWE-089", "NVD-CWE-noinfo", "CWE-89/../x", "cwe-89", "", "CWE-1234567"])(
    "gives null for %j",
    (id) => {
      expect(cweUrl(id)).toBeNull();
    },
  );
});

describe("engineName", () => {
  it("uses the en.json name of a known engine", () => {
    expect(engineName("sqli")).toBe(t("engines.sqli"));
  });
  it("falls back to the raw value for an unknown engine (as text)", () => {
    expect(engineName("future-engine")).toBe("future-engine");
    expect(engineName("toString")).toBe("toString");
  });
});

describe("roomIdFromPath", () => {
  it("finds the ID in /room/<id>/ (any case, with or without the slash)", () => {
    expect(roomIdFromPath("/room/CVE-2021-24869/")).toEqual({ kind: "room", id: "CVE-2021-24869" });
    expect(roomIdFromPath("/room/cve-2021-24869")).toEqual({ kind: "room", id: "CVE-2021-24869" });
  });
  it("respects the site base path", () => {
    expect(roomIdFromPath("/cvepic/room/CVE-2021-24869/", "/cvepic/")).toEqual({ kind: "room", id: "CVE-2021-24869" });
    expect(roomIdFromPath("/room/CVE-2021-24869/", "/cvepic/")).toEqual({ kind: "other" });
  });
  it("decodes the segment; an undecodable segment is still a room path (shown as not found)", () => {
    expect(roomIdFromPath("/room/%43VE-2021-1234/")).toEqual({ kind: "room", id: "CVE-2021-1234" });
    expect(roomIdFromPath("/room/%E0%A4%A/")).toEqual({ kind: "room", id: "%E0%A4%A" });
  });
  it("other paths are not rooms", () => {
    for (const p of ["/", "/room/", "/room//", "/room/a/b/", "/explore/", "/rooms/CVE-2021-1234/"]) {
      expect(roomIdFromPath(p), p).toEqual({ kind: "other" });
    }
  });
});

describe("taskFromHash", () => {
  it("returns a known task id from #task-<id>", () => {
    expect(taskFromHash("#task-lab")).toBe("lab");
    expect(taskFromHash("#task-nope")).toBeNull();
    expect(taskFromHash("")).toBeNull();
    expect(taskFromHash("#lab")).toBeNull();
  });
});
