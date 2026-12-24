// The local static server used by Playwright and Lighthouse CI (T24).
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createStaticServer } from "../scripts/serve/server.ts";

let tmp: string;
let server: Server;
let origin: string;

beforeAll(async () => {
  tmp = mkdtempSync(join(tmpdir(), "cvepic-serve-"));
  const dist = join(tmp, "dist");
  const data = join(tmp, "data");
  mkdirSync(join(dist, "explore"), { recursive: true });
  mkdirSync(join(dist, "_astro"), { recursive: true });
  mkdirSync(join(data, "lists"), { recursive: true });
  writeFileSync(join(dist, "index.html"), "<p>home</p>");
  writeFileSync(join(dist, "404.html"), "<p>not found</p>");
  writeFileSync(join(dist, "explore", "index.html"), "<p>explore</p>");
  writeFileSync(join(dist, "_astro", "a.js"), "export {};");
  writeFileSync(join(data, "lists", "kev.json.gz"), Buffer.from([0x1f, 0x8b, 1, 2]));
  writeFileSync(join(tmp, "secret.txt"), "outside");
  server = createStaticServer({ dist, data });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise((r) => server.close(r));
  rmSync(tmp, { recursive: true, force: true });
});

const get = (path: string) => fetch(origin + path);

describe("static server", () => {
  it("serves index.html for / and for folders", async () => {
    const home = await get("/");
    expect(home.status).toBe(200);
    expect(home.headers.get("content-type")).toMatch(/^text\/html/);
    expect(await home.text()).toBe("<p>home</p>");
    expect(await (await get("/explore/")).text()).toBe("<p>explore</p>");
  });

  it("serves JS with a JS content type", async () => {
    const r = await get("/_astro/a.js");
    expect(r.status).toBe(200);
    expect(r.headers.get("content-type")).toMatch(/^text\/javascript/);
  });

  it("serves /data/ from the data folder as raw bytes", async () => {
    const r = await get("/data/lists/kev.json.gz");
    expect(r.status).toBe(200);
    expect([...new Uint8Array(await r.arrayBuffer())]).toEqual([0x1f, 0x8b, 1, 2]);
    expect(r.headers.get("content-encoding")).toBeNull();
  });

  it("answers 404 with 404.html for missing paths, like GitHub Pages", async () => {
    const r = await get("/room/CVE-2099-0001/");
    expect(r.status).toBe(404);
    expect(await r.text()).toBe("<p>not found</p>");
    expect((await get("/data/lists/none.json.gz")).status).toBe(404);
  });

  it("never serves files outside its folders", async () => {
    for (const p of ["/../secret.txt", "/%2e%2e/secret.txt", "/data/../../secret.txt", "/data/%2e%2e%2fsecret.txt", "/%00", "/index.html%00.txt",
      "/%5c..%5csecret.txt", "/data/..%5c..%5csecret.txt", "/%2fetc%2fpasswd", "//etc/passwd", `/${encodeURIComponent(join(tmp, "secret.txt"))}`,
      `/data/${encodeURIComponent(join(tmp, "secret.txt"))}`, "/C:/Windows/win.ini"]) {
      const r = await get(p);
      expect([400, 404]).toContain(r.status);
      expect(await r.text()).not.toBe("outside");
    }
  });

  it("only answers GET and HEAD", async () => {
    expect((await fetch(origin + "/", { method: "POST" })).status).toBe(405);
    expect((await fetch(origin + "/", { method: "HEAD" })).status).toBe(200);
  });
});
