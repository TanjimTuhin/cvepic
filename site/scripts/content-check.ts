// npm --prefix site run content:check [-- --content <dir>]   (T20)
// Checks every hand-written room in content/ (or <dir>): frontmatter, answers, sources, links.
// No network calls. Exit 0 = all rooms OK, 1 = problems found (listed on stderr), 2 = usage error.
import { existsSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { checkContent, loadContext } from "./content/check.ts";

const REPO = fileURLToPath(new URL("../..", import.meta.url));
const USAGE = "usage: npm run content:check [-- --content <content folder>]";

const args = process.argv.slice(2);
let contentDir = resolve(REPO, "content");
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--content" && args[i + 1] !== undefined) {
    contentDir = resolve(args[++i]);
  } else {
    console.error(USAGE);
    process.exit(2);
  }
}

if (!existsSync(contentDir) || !statSync(contentDir).isDirectory()) {
  console.error(`content:check: ${contentDir} is not a folder`);
  console.error(USAGE);
  process.exit(2);
}

const result = await checkContent(loadContext(REPO, contentDir));
if (result.errors.length > 0) {
  for (const error of result.errors) console.error(error);
  const n = result.errors.length;
  console.error(`content:check: ${n} ${n === 1 ? "problem" : "problems"} in ${result.failed} of ${result.files} rooms`);
  process.exit(1);
}
console.log(`content:check: ${result.files} rooms OK`);
