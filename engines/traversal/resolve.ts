// How the made-up app turns a file name into a path, and how the fixed app checks it.
// Hand-written and linear (one split, one pass): no regex, so no input can make it slow.
// "/" is the only separator and nothing is decoded: the lab teaches the concept (text from the
// learner joined into a path), not tricks for any real server.
import { ALLOW_LIST, BASE_DIR } from "./fs";

/** Works out "." and ".." steps: "/a/b/../c" -> "/a/c". ".." never climbs above "/". */
export function normalisePath(path: string): string {
  const out: string[] = [];
  for (const part of path.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") out.pop();
    else out.push(part);
  }
  return `/${out.join("/")}`;
}

/** True when `path` is the folder `dir` itself or anything below it (not a folder beside it). */
export function isInside(path: string, dir: string): boolean {
  return path === dir || path.startsWith(`${dir}/`);
}

export interface Resolved {
  /** The text the vulnerable app builds: its downloads folder, "/", then the value as typed. */
  readonly joined: string;
  /** The path that text really points to, once "." and ".." steps are worked out. */
  readonly path: string;
  /** The value has a ".." step. */
  readonly usedParent: boolean;
  /** The real path is still in the downloads folder. */
  readonly insideBase: boolean;
}

/** What the vulnerable app does: join the value onto its folder and open whatever that names. */
export function resolveDownload(value: string): Resolved {
  const joined = `${BASE_DIR}/${value}`;
  const path = normalisePath(joined);
  return { joined, path, usedParent: value.split("/").includes(".."), insideBase: isInside(path, BASE_DIR) };
}

export interface FixedCheck {
  readonly path: string;
  readonly insideBase: boolean;
  /** The name asked for is exactly one of the files the app offers. */
  readonly allowed: boolean;
  /** Both checks passed, so the fixed app sends the file. */
  readonly served: boolean;
}

/** What the fixed app does: normalise, check the result is in the downloads folder, check the allow-list. */
export function fixedCheck(value: string): FixedCheck {
  const { path, insideBase } = resolveDownload(value);
  const allowed = ALLOW_LIST.includes(value);
  return { path, insideBase, allowed, served: insideBase && allowed };
}
