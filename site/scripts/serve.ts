// npm --prefix site run serve [-- --port 4321]   (T24)
// Serves site/dist on 127.0.0.1 with the data folder named by CVEPIC_DATA_DIR (default: the
// pipeline's golden sample) at /data/. Used by Playwright (npm run e2e) and Lighthouse CI.
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createStaticServer } from "./serve/server.ts";

const SITE = fileURLToPath(new URL("..", import.meta.url));
const args = process.argv.slice(2);
let port = 4321;
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--port" && args[i + 1] !== undefined && /^\d{1,5}$/.test(args[i + 1])) {
    port = Number(args[++i]);
  } else {
    console.error("usage: npm run serve [-- --port <port>]");
    process.exit(2);
  }
}

const dist = resolve(SITE, "dist");
const data = resolve(SITE, process.env.CVEPIC_DATA_DIR ?? "../pipeline/tests/golden/data");
for (const dir of [dist, data]) {
  if (!existsSync(dir)) {
    console.error(`serve: ${dir} does not exist (run npm run build first)`);
    process.exit(2);
  }
}

createStaticServer({ dist, data }).listen(port, "127.0.0.1", () => {
  console.log(`serving ${dist} (data: ${data}) at http://127.0.0.1:${port}/`);
});
