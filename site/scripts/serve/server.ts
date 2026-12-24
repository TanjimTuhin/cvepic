// A tiny static file server for local checks (T24): Playwright and Lighthouse CI run against
// the built site the way GitHub Pages serves it: folders -> index.html, missing paths -> 404.html
// with status 404, and the data files at <base>data/ (here taken from a separate folder, e.g. the
// pipeline's golden sample). Raw bytes, no compression, 10-minute caching like Pages. Local use only.
import { createReadStream, statSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { extname, join, resolve, sep } from "node:path";

const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
  ".gz": "application/gzip",
  ".xml": "application/xml",
};

export interface ServerOptions {
  /** The built site (site/dist). */
  dist: string;
  /** Folder served at /data/; leave out to serve /data/ from dist like any other path. */
  data?: string;
}

/** A file under `root` for the URL path `rel` (already decoded), or null if it is not one. */
function fileUnder(root: string, rel: string): string | null {
  const base = resolve(root);
  const full = resolve(base, "." + "/" + rel);
  if (full !== base && !full.startsWith(base + sep)) return null;
  try {
    const st = statSync(full);
    if (st.isFile()) return full;
    if (st.isDirectory()) {
      const index = join(full, "index.html");
      if (statSync(index).isFile()) return index;
    }
  } catch {
    // missing
  }
  return null;
}

export function createStaticServer({ dist, data }: ServerOptions): Server {
  return createServer((req, res) => {
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, { allow: "GET, HEAD" }).end();
      return;
    }
    let path: string;
    try {
      path = decodeURIComponent(new URL(req.url ?? "/", "http://localhost").pathname);
    } catch {
      res.writeHead(400).end();
      return;
    }
    if (path.includes("\0") || path.includes("\\")) {
      res.writeHead(400).end();
      return;
    }
    const segments = path.split("/");
    const file =
      segments.includes("..")
        ? null
        : data !== undefined && path.startsWith("/data/")
          ? fileUnder(data, path.slice("/data/".length))
          : fileUnder(dist, path.slice(1));
    const status = file ? 200 : 404;
    const body = file ?? fileUnder(dist, "404.html");
    if (!body) {
      res.writeHead(404, { "content-type": TYPES[".txt"] }).end("Not found");
      return;
    }
    res.writeHead(status, {
      "content-type": TYPES[extname(body).toLowerCase()] ?? "application/octet-stream",
      "cache-control": "max-age=600", // as GitHub Pages
      "x-content-type-options": "nosniff",
    });
    if (req.method === "HEAD") {
      res.end();
      return;
    }
    createReadStream(body).pipe(res);
  });
}
