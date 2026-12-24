// The made-up print shop's disk, held in memory. Every file and folder is invented; nothing here
// is, or reads, a real file. A file's text is a UI string: engine.traversal.files.<key> in en.json.

/** The top folder of the fake disk. Nothing exists outside it. */
export const ROOT = "/thistledown";
/** The folder the download page is meant to serve files from. */
export const BASE_DIR = "/thistledown/downloads";
/** The private file the lab's flag comes with. */
export const SECRET_FILE = "/thistledown/vault/secret-ink-recipe.txt";

/** Full path -> text key. The only files that exist. */
export const FAKE_FILES: Readonly<Record<string, string>> = Object.freeze({
  "/thistledown/downloads/price-list.txt": "price",
  "/thistledown/downloads/leaflets/spring-fair.txt": "spring",
  "/thistledown/downloads/leaflets/opening-hours.txt": "hours",
  "/thistledown/private/staff-notes.txt": "notes",
  [SECRET_FILE]: "secret",
});

/** The fixed app's allow-list: the exact names it offers for download (relative to BASE_DIR). */
export const ALLOW_LIST: readonly string[] = Object.freeze(["price-list.txt", "leaflets/spring-fair.txt", "leaflets/opening-hours.txt"]);

/** The text key of the file at this (normalised) path, or null when no such file exists. */
export function fakeFileKey(path: string): string | null {
  return Object.hasOwn(FAKE_FILES, path) ? FAKE_FILES[path] : null;
}
