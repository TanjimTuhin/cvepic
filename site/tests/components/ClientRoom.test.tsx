// @vitest-environment jsdom
// T13: the client-rendered room (src/components/ClientRoom.tsx), used by the 404 page for any
// /room/<id>/ that was not built as static HTML. Data: the golden sample build via a fake fetch.
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { gunzipSync } from "node:zlib";
import { cleanup, render, screen, waitFor } from "@testing-library/preact";
import { afterEach, describe, expect, it } from "vitest";
import ClientRoom from "../../src/components/ClientRoom";
import { createDataClient, type FetchLike } from "../../src/lib/data";
import { t } from "../../src/lib/i18n";

afterEach(() => {
  cleanup();
  document.title = "";
});

const GOLDEN = resolve(process.cwd(), "../pipeline/tests/golden/data");
const BASE = "https://data.example.test/data/";
const golden = (rel: string) => JSON.parse(gunzipSync(readFileSync(join(GOLDEN, rel))).toString("utf8"));
const json = (value: unknown) => new Uint8Array(Buffer.from(JSON.stringify(value)));
type Override = Uint8Array | "network-error" | 500;

/** Golden files, served already decompressed (jsdom's Blob has no stream()). */
function client(overrides: Record<string, Override> = {}) {
  const fetch: FetchLike = async (url) => {
    const rel = url.slice(BASE.length);
    const o = overrides[rel];
    if (o === "network-error") throw new TypeError("Failed to fetch");
    if (typeof o === "number") return new Response("x", { status: o });
    if (o) return new Response(o as BodyInit, { status: 200 });
    const file = join(GOLDEN, rel);
    if (!url.startsWith(BASE) || rel.includes("..") || !existsSync(file)) return new Response("x", { status: 404 });
    return new Response(new Uint8Array(gunzipSync(readFileSync(file))) as BodyInit, { status: 200 });
  };
  return createDataClient({ baseUrl: BASE, fetch });
}

const h1 = () => screen.findByRole("heading", { level: 1 });

describe("ClientRoom", () => {
  it("shows a loading status, then the room of a valid ID that has no static page", async () => {
    render(<ClientRoom data={client()} pathname="/room/CVE-2021-24869/" />);
    expect(screen.getByRole("status").textContent).toBe(t("room.loading"));
    expect((await h1()).textContent).toBe("CVE-2021-24869");
    expect(document.querySelector(".room-header")).not.toBeNull();
    await waitFor(() => expect(document.title).toContain("CVE-2021-24869"));
  });

  it("accepts a lower-case ID in the path", async () => {
    render(<ClientRoom data={client()} pathname="/room/cve-2021-24869/" />);
    expect((await h1()).textContent).toBe("CVE-2021-24869");
  });

  it('engineSource "inferred" (CVE-2021-24869): says the weakness type was inferred', async () => {
    render(<ClientRoom data={client()} pathname="/room/CVE-2021-24869/" />);
    await h1();
    expect(golden("cve/2021/49.json.gz")["CVE-2021-24869"].engineSource).toBe("inferred");
    expect(document.getElementById("task-weakness-panel")!.textContent).toContain(t("room.weakness.inferred"));
  });

  it("a record with no score (CVE-2018-0845) shows Not scored", async () => {
    render(<ClientRoom data={client()} pathname="/room/CVE-2018-0845/" />);
    await h1();
    expect(document.querySelector(".room-header")!.textContent).toContain(t("severity.notScored"));
  });

  it("an invalid ID shows a not-found room (the ID as text)", async () => {
    render(<ClientRoom data={client()} pathname="/room/%3Cb%3Enot-a-cve%3C%2Fb%3E/" />);
    expect((await h1()).textContent).toBe(t("room.notFound.heading"));
    const main = document.querySelector(".room-message")!;
    expect(main.textContent).toContain("<B>NOT-A-CVE</B>");
    expect(main.querySelector("b, B")).toBeNull();
    expect(main.querySelector("a")?.getAttribute("href")).toBe("/explore/");
  });

  it("a well-formed ID with no record shows the not-found room", async () => {
    render(<ClientRoom data={client()} pathname="/room/CVE-2021-41999/" />);
    expect((await h1()).textContent).toBe(t("room.notFound.heading"));
  });

  it("a very long ID is cut in the message", async () => {
    render(<ClientRoom data={client()} pathname={`/room/${"A".repeat(500)}/`} />);
    await h1();
    expect(document.querySelector(".room-message")!.textContent!.length).toBeLessThan(400);
  });

  it("a rejected CVE (CVE-2000-1248) says it was rejected, with no tasks", async () => {
    render(<ClientRoom data={client()} pathname="/room/CVE-2000-1248/" />);
    expect((await h1()).textContent).toBe("CVE-2000-1248");
    expect(document.querySelector(".room-message")!.textContent).toContain(t("room.rejected.text"));
    expect(document.querySelector(".task-panel")).toBeNull();
  });

  it("a failed load shows a friendly message, not a blank page", async () => {
    for (const o of ["network-error", 500, json("nope")] as Override[]) {
      render(<ClientRoom data={client({ "cve/2021/49.json.gz": o })} pathname="/room/CVE-2021-24869/" />);
      expect((await h1()).textContent).toBe(t("room.error.heading"));
      expect(screen.getByText(t("room.error.text"))).toBeTruthy();
      cleanup();
    }
  });

  it("a description with <script> is shown as text", async () => {
    const shard = golden("cve/2021/49.json.gz");
    shard["CVE-2021-24869"].description = "Before <script>alert(1)</script> after";
    render(<ClientRoom data={client({ "cve/2021/49.json.gz": json(shard) })} pathname="/room/CVE-2021-24869/" />);
    await h1();
    expect(document.body.querySelector("script")).toBeNull();
    expect(document.getElementById("task-summary-panel")!.textContent).toContain("Before <script>alert(1)</script> after");
  });

  it("any other missing path shows Page not found", async () => {
    render(<ClientRoom data={client()} pathname="/no/such/page/" />);
    expect((await h1()).textContent).toBe(t("notFound.heading"));
    expect(document.querySelector(".room-message a")?.getAttribute("href")).toBe("/");
  });

  it("uses the site base path", async () => {
    render(<ClientRoom data={client()} pathname="/cvepic/room/CVE-2021-24869/" base="/cvepic/" />);
    expect((await h1()).textContent).toBe("CVE-2021-24869");
  });
});
