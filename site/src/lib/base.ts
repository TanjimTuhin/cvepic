// The site base path (T25). GitHub Pages serves a project site under /<repo>/, so the deploy
// workflow sets CVEPIC_BASE (e.g. /cvepic/); local builds, tests and a custom domain use "/".
// Every link in the site is built from Astro's BASE_URL, which this value sets.

const SEGMENT = /^[a-z0-9_-][a-z0-9._-]*$/i;

/** A safe base path that starts and ends with "/"; empty or unset is "/". Throws otherwise. */
export function siteBase(value: string | undefined): string {
  const v = (value ?? "").trim();
  if (v === "" || v === "/") return "/";
  const segments = v.replace(/\/$/, "").split("/");
  if (segments[0] !== "" || segments.length < 2 || !segments.slice(1).every((s) => SEGMENT.test(s) && s !== "..")) {
    throw new Error(`CVEPIC_BASE: not a site path like /cvepic/: ${JSON.stringify(v)}`);
  }
  return `${segments.join("/")}/`;
}
