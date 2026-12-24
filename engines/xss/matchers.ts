// The XSS engine's named matchers (scenarios name them; they hold no regex or code).
// Each reads one value with the toy markup reader in analyse.ts.
import { createMatcherRegistry } from "../core/matchers";
import { readMarkup, type Token } from "./analyse";

type Tag = Extract<Token, { kind: "tag" }>;
const openTags = (value: string): Tag[] => readMarkup(value).filter((t): t is Tag => t.kind === "tag" && !t.closing);

export const xssMatchers = createMatcherRegistry({
  /** The value holds a finished tag, so the browser would read it as markup, not text. */
  "html-tag": (value) => readMarkup(value).some((t) => t.kind === "tag"),
  /** The value opens a script element: the browser would run what it holds. */
  "script-tag": (value) => openTags(value).some((t) => t.name === "script"),
  /** A tag with an on... attribute that has a value: the browser would run it on that event. */
  "event-handler": (value) => openTags(value).some((t) => t.attrs.some((a) => a.hasValue && a.name.length > 2 && a.name.startsWith("on"))),
});
