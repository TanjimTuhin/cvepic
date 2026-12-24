// The Path Traversal engine's named matchers (scenarios name them; they hold no regex or code).
// Each reads one value with the toy path resolver in resolve.ts.
import { createMatcherRegistry } from "../core/matchers";
import { SECRET_FILE } from "./fs";
import { resolveDownload } from "./resolve";

export const traversalMatchers = createMatcherRegistry({
  /** The value has a ".." step, which moves up one folder. */
  "dot-dot-segment": (value) => resolveDownload(value).usedParent,
  /** The path the app opens is no longer inside its downloads folder. */
  "outside-base": (value) => !resolveDownload(value).insideBase,
  /** The path the app opens is the vault's secret file. */
  "secret-file": (value) => resolveDownload(value).path === SECRET_FILE,
});
