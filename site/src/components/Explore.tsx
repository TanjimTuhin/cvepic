import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  getIndex as defaultGetIndex,
  getMeta as defaultGetMeta,
  type DataResult,
  type IndexFile,
  type Meta,
} from "../lib/data";
import {
  EMPTY_STATE,
  QUERY_MAX,
  SEVERITIES,
  VENDOR_MAX,
  createSearch,
  cveIdFromQuery,
  filterRows,
  newestFirst,
  paginate,
  parseState,
  roomHref,
  toQuery,
  yearsToLoad,
  type ExploreState,
  type IndexRow,
  type SeverityFilter,
} from "../lib/explore";
import { t } from "../lib/i18n";
import CveCard from "./CveCard";

/** The part of the data client Explore needs (tests pass their own). */
export interface ExploreDataSource {
  getMeta: () => Promise<DataResult<Meta>>;
  getIndex: (year: number) => Promise<DataResult<IndexFile>>;
}

/** Go to a URL; `replace` = do not keep the current page in the history. */
export type Navigate = (url: string, replace: boolean) => void;

const defaultSource: ExploreDataSource = { getMeta: defaultGetMeta, getIndex: defaultGetIndex };
const defaultNavigate: Navigate = (url, replace) => (replace ? window.location.replace(url) : window.location.assign(url));

const base = import.meta.env.BASE_URL;
const ENGINE_RE = /^[a-z][a-z0-9-]{0,39}$/;

type Load<T> = { status: "loading" } | { status: "error" } | { status: "ok"; value: T };

/** Readable name of a simulation engine; an engine with no UI string shows its slug (as text). */
function engineLabel(slug: string): string {
  try {
    return t(`engines.${slug}`);
  } catch {
    return slug;
  }
}

function severityLabel(s: SeverityFilter): string {
  return s === "unscored" ? t("severity.notScored") : t(`severity.${s}`);
}

const clean = (s: string, max: number) => s.replace(/\s+/g, " ").trim().slice(0, max).trim();

/**
 * Explore (DESIGN §7.1, T12): search box, filters and result cards over the year index files.
 * The URL query is the state (shareable; Back/Forward restore it). A full CVE ID goes straight
 * to its room. Years load newest first; older years on request, or just the filtered year.
 * Index text (titles, vendors) is untrusted and rendered as text only.
 */
export default function Explore({ data = defaultSource, navigate = defaultNavigate }: { data?: ExploreDataSource; navigate?: Navigate }) {
  const [state, setState] = useState<ExploreState>(EMPTY_STATE);
  const [draftQ, setDraftQ] = useState("");
  const [draftVendor, setDraftVendor] = useState("");
  const [started, setStarted] = useState(false);
  const [meta, setMeta] = useState<Load<Meta>>({ status: "loading" });
  const [steps, setSteps] = useState(1);
  const [years, setYears] = useState<ReadonlyMap<number, Load<IndexRow[]>>>(new Map());
  const requested = useRef(new Set<number>());
  const heading = useRef<HTMLHeadingElement>(null);

  // Read the state from the URL on start and on Back/Forward.
  useEffect(() => {
    const fromUrl = (first: boolean) => {
      const s = parseState(window.location.search);
      const id = first ? cveIdFromQuery(s.q) : null;
      const href = id ? roomHref(id, base) : null;
      if (href) {
        navigate(href, true);
        return;
      }
      setState(s);
      setDraftQ(s.q);
      setDraftVendor(s.vendor);
      setStarted(true);
    };
    fromUrl(true);
    const onPop = () => fromUrl(false);
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []); // once on mount

  useEffect(() => {
    if (!started) return;
    let live = true;
    data.getMeta().then(
      (r) => live && setMeta(r.ok ? { status: "ok", value: r.value } : { status: "error" }),
      () => live && setMeta({ status: "error" }),
    );
    return () => {
      live = false;
    };
  }, [started]);

  const wanted = meta.status === "ok" ? yearsToLoad(Object.keys(meta.value.index), state, steps) : [];
  const allYears = meta.status === "ok" ? yearsToLoad(Object.keys(meta.value.index), EMPTY_STATE, Number.MAX_SAFE_INTEGER) : [];

  useEffect(() => {
    for (const year of wanted) {
      if (requested.current.has(year)) continue;
      requested.current.add(year);
      const done = (v: Load<IndexRow[]>) => {
        if (v.status === "error") requested.current.delete(year); // a later visit may retry
        setYears((m) => new Map(m).set(year, v));
      };
      setYears((m) => new Map(m).set(year, { status: "loading" }));
      data.getIndex(year).then(
        (r) => done(r.ok ? { status: "ok", value: r.value.rows } : { status: "error" }),
        () => done({ status: "error" }),
      );
    }
  }, [wanted.join(",")]);

  const loaded = wanted.filter((y) => years.get(y)?.status === "ok");
  const rows = useMemo(
    () => loaded.flatMap((y) => (years.get(y) as { value: IndexRow[] }).value).filter((r) => roomHref(r[0], base) !== null),
    [loaded.join(","), years],
  );
  const search = useMemo(() => (state.q ? createSearch(rows) : null), [rows, state.q !== ""]);

  const failed = meta.status === "error" || wanted.some((y) => years.get(y)?.status === "error");
  const busy = !failed && (!started || meta.status === "loading" || loaded.length < wanted.length);
  const matches = busy || failed ? [] : filterRows(search ? search(state.q) : newestFirst(rows), state);
  const page = paginate(matches, state.page);

  /** Make `next` the state, with its own history entry (Back returns to the one before). */
  function commit(next: ExploreState, focusResults = false) {
    const url = `${window.location.pathname}${toQuery(next)}`;
    if (toQuery(next) !== window.location.search) window.history.pushState(null, "", url);
    setState(next);
    setDraftQ(next.q);
    setDraftVendor(next.vendor);
    if (focusResults) heading.current?.focus();
  }

  const withFilters = (change: Partial<ExploreState>): ExploreState => ({
    ...state,
    q: clean(draftQ, QUERY_MAX),
    vendor: clean(draftVendor, VENDOR_MAX),
    ...change,
    page: change.page ?? 1,
  });

  function onSubmit(e: Event) {
    e.preventDefault();
    const id = cveIdFromQuery(draftQ);
    const href = id ? roomHref(id, base) : null;
    if (href) {
      navigate(href, false);
      return;
    }
    commit(withFilters({}));
  }

  const engines = meta.status === "ok" ? Object.keys(meta.value.engines).filter((e) => ENGINE_RE.test(e)) : [];
  if (state.engine && !engines.includes(state.engine)) engines.push(state.engine);
  engines.sort((a, b) => engineLabel(a).localeCompare(engineLabel(b), "en"));
  const yearOptions = state.year !== null && !allYears.includes(state.year) ? [state.year, ...allYears] : allYears;
  const canLoadOlder = !busy && !failed && state.year === null && wanted.length < allYears.length;

  let status = t("explore.results.loading");
  if (failed) status = t("explore.results.error");
  else if (!busy) status = t("explore.results.count", { count: matches.length });

  return (
    <>
      <form role="search" aria-label={t("explore.search.label")} action={`${base}explore/`} method="get" class="explore-form" onSubmit={onSubmit}>
        <label for="explore-q" class="home-search-label">
          {t("explore.search.label")}
        </label>
        <div class="home-search-row">
          <input
            id="explore-q"
            name="q"
            type="search"
            autocomplete="off"
            spellcheck={false}
            maxLength={QUERY_MAX}
            placeholder={t("explore.search.placeholder")}
            class="home-search-input"
            value={draftQ}
            onInput={(e) => setDraftQ(e.currentTarget.value)}
          />
          <button type="submit" class="home-search-button">
            {t("explore.search.submit")}
          </button>
        </div>

        <fieldset class="explore-filters">
          <legend>{t("explore.filters.legend")}</legend>
          <div class="explore-field">
            <label for="explore-year">{t("explore.filters.year")}</label>
            <select
              id="explore-year"
              name="year"
              value={state.year === null ? "" : String(state.year)}
              onChange={(e) => {
                const v = e.currentTarget.value;
                commit(withFilters({ year: v === "" ? null : Number(v) }));
              }}
            >
              <option value="">{t("explore.filters.any")}</option>
              {yearOptions.map((y) => (
                <option key={y} value={String(y)}>
                  {String(y)}
                </option>
              ))}
            </select>
          </div>
          <div class="explore-field">
            <label for="explore-severity">{t("explore.filters.severity")}</label>
            <select
              id="explore-severity"
              name="severity"
              value={state.severity === null ? "" : state.severity.toLowerCase()}
              onChange={(e) => {
                const v = e.currentTarget.value;
                commit(withFilters({ severity: SEVERITIES.find((s) => s.toLowerCase() === v) ?? null }));
              }}
            >
              <option value="">{t("explore.filters.any")}</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s.toLowerCase()}>
                  {severityLabel(s)}
                </option>
              ))}
            </select>
          </div>
          <div class="explore-field">
            <label for="explore-engine">{t("explore.filters.engine")}</label>
            <select
              id="explore-engine"
              name="engine"
              value={state.engine ?? ""}
              onChange={(e) => {
                const v = e.currentTarget.value;
                commit(withFilters({ engine: ENGINE_RE.test(v) ? v : null }));
              }}
            >
              <option value="">{t("explore.filters.any")}</option>
              {engines.map((e) => (
                <option key={e} value={e}>
                  {engineLabel(e)}
                </option>
              ))}
            </select>
          </div>
          <div class="explore-field">
            <label for="explore-vendor">{t("explore.filters.vendor")}</label>
            <input
              id="explore-vendor"
              name="vendor"
              type="text"
              autocomplete="off"
              spellcheck={false}
              maxLength={VENDOR_MAX}
              value={draftVendor}
              onInput={(e) => setDraftVendor(e.currentTarget.value)}
              onChange={() => commit(withFilters({}))}
            />
          </div>
          <div class="explore-check">
            <input
              id="explore-kev"
              name="kev"
              type="checkbox"
              value="1"
              checked={state.kev}
              onChange={(e) => commit(withFilters({ kev: e.currentTarget.checked }))}
            />
            <label for="explore-kev">{t("explore.filters.kev")}</label>
          </div>
          <div class="explore-check">
            <input
              id="explore-sim"
              name="sim"
              type="checkbox"
              value="1"
              checked={state.sim}
              onChange={(e) => commit(withFilters({ sim: e.currentTarget.checked }))}
            />
            <label for="explore-sim">{t("explore.filters.sim")}</label>
          </div>
          <button type="button" class="explore-button" onClick={() => commit(EMPTY_STATE)}>
            {t("explore.filters.clear")}
          </button>
        </fieldset>
      </form>

      <section aria-labelledby="explore-results" aria-busy={busy ? "true" : "false"} class="home-section">
        <h2 id="explore-results" class="home-section-heading" tabIndex={-1} ref={heading}>
          {t("explore.results.heading")}
        </h2>
        <p role="status" class="home-message">
          {status}
        </p>
        {!busy && !failed && (
          <>
            {wanted.length === 0 ? (
              <p class="home-message">{t("explore.results.noYears")}</p>
            ) : (
              <p class="explore-years">{t("explore.results.years", { years: loaded.join(", ") })}</p>
            )}
            {matches.length === 0 && wanted.length > 0 && <p class="home-message">{t("explore.results.empty")}</p>}
            {page.items.length > 0 && (
              <ul class="explore-results">
                {page.items.map(([id, title, vendor, severity, kev, engine]) => (
                  <li key={id}>
                    <CveCard id={id} title={title} vendor={vendor} severity={severity} kev={kev === 1} href={roomHref(id, base) as string} />
                    {engine !== null && <p class="explore-engine">{t("explore.results.engine", { name: engineLabel(engine) })}</p>}
                  </li>
                ))}
              </ul>
            )}
            {page.pages > 1 && (
              <nav aria-label={t("explore.pagination.label")} class="explore-pages">
                <button
                  type="button"
                  class="explore-button"
                  disabled={page.page <= 1}
                  onClick={() => commit({ ...state, page: page.page - 1 }, true)}
                >
                  {t("explore.pagination.previous")}
                </button>
                <span>{t("explore.pagination.page", { page: page.page, pages: page.pages })}</span>
                <button
                  type="button"
                  class="explore-button"
                  disabled={page.page >= page.pages}
                  onClick={() => commit({ ...state, page: page.page + 1 }, true)}
                >
                  {t("explore.pagination.next")}
                </button>
              </nav>
            )}
            {canLoadOlder && (
              <p class="home-more">
                <button type="button" class="explore-button" onClick={() => setSteps((n) => n + 1)}>
                  {t("explore.results.loadOlder")}
                </button>
              </p>
            )}
          </>
        )}
      </section>
    </>
  );
}
