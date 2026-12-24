import { useEffect, useState } from "preact/hooks";
import type { ComponentChildren } from "preact";
import {
  getList as defaultGetList,
  getMeta as defaultGetMeta,
  type DataResult,
  type FeaturedList,
  type KevList,
  type Meta,
} from "../lib/data";
import { t } from "../lib/i18n";
import CveCard from "./CveCard";
import RoomTypeLabel from "./RoomTypeLabel";

/** How many recently exploited CVEs Home shows (the full list is on Explore). */
export const KEV_ROW_SIZE = 6;

/** The part of the data client Home needs (tests pass their own). */
export interface HomeDataSource {
  getMeta: () => Promise<DataResult<Meta>>;
  getList: ((name: "kev") => Promise<DataResult<KevList>>) & ((name: "featured") => Promise<DataResult<FeaturedList>>);
}

const defaultSource: HomeDataSource = { getMeta: defaultGetMeta, getList: defaultGetList as HomeDataSource["getList"] };

type State<T> = { status: "loading" } | { status: "error" } | { status: "ok"; value: T };

/** Run a data call once; a typed error or a thrown error both end in "error". */
function useData<T>(load: () => Promise<DataResult<T>>): State<T> {
  const [state, setState] = useState<State<T>>({ status: "loading" });
  useEffect(() => {
    let live = true;
    load().then(
      (r) => live && setState(r.ok ? { status: "ok", value: r.value } : { status: "error" }),
      () => live && setState({ status: "error" }),
    );
    return () => {
      live = false;
    };
  }, []); // load once on mount
  return state;
}

const base = import.meta.env.BASE_URL;
const roomHref = (id: string) => `${base}room/${encodeURIComponent(id)}/`;
const number = new Intl.NumberFormat("en");

function Section<T>(props: {
  id: string;
  heading: string;
  state: State<T>;
  children: (value: T) => ComponentChildren;
}) {
  const { id, heading, state } = props;
  return (
    <section aria-labelledby={id} aria-busy={state.status === "loading" ? "true" : "false"} class="home-section">
      <h2 id={id} class="home-section-heading">
        {heading}
      </h2>
      {state.status === "loading" && <p class="home-message">{t("home.loading")}</p>}
      {state.status === "error" && (
        <p role="status" class="home-message">
          {t("home.error")}
        </p>
      )}
      {state.status === "ok" && props.children(state.value)}
    </section>
  );
}

/**
 * The live part of Home (DESIGN §7.1): stats from meta.json, the Featured rooms row and the
 * recently exploited row from kev.json. Each section loads on its own; empty or failed data
 * shows a friendly message. Source text (titles, vendors) is rendered as text only.
 */
export default function HomeData({
  data = defaultSource,
  featuredRooms = {},
}: {
  data?: HomeDataSource;
  /** CVE ID -> its hand-written Featured room page (built from content/featured/, T22). */
  featuredRooms?: Readonly<Record<string, string>>;
}) {
  const featuredHref = (id: string) => (Object.hasOwn(featuredRooms, id) && featuredRooms[id].startsWith("/") ? featuredRooms[id] : roomHref(id));
  const meta = useData(() => data.getMeta());
  const featured = useData(() => data.getList("featured"));
  const kev = useData(() => data.getList("kev"));

  return (
    <>
      <Section id="home-stats" heading={t("home.stats.heading")} state={meta}>
        {(m) => (
          <dl class="home-stats">
            <div class="home-stat">
              <dt>{t("home.stats.published")}</dt>
              <dd>{number.format(m.totals.published)}</dd>
            </div>
            <div class="home-stat">
              <dt>{t("home.stats.kev")}</dt>
              <dd>{number.format(m.totals.kev)}</dd>
            </div>
            <div class="home-stat">
              <dt>{t("home.stats.updated")}</dt>
              <dd>
                <time dateTime={m.updated}>{m.updated}</time>
              </dd>
            </div>
          </dl>
        )}
      </Section>

      <Section id="home-featured" heading={t("home.featured.heading")} state={featured}>
        {(list) =>
          list.cves.length === 0 ? (
            <p class="home-message">{t("home.featured.empty")}</p>
          ) : (
            <ul class="home-row">
              {list.cves.map((c) => (
                <li key={c.id}>
                  <article class="cve-card">
                    <h3 class="cve-card-id">
                      <a href={featuredHref(c.id)}>{c.id}</a>
                    </h3>
                    <p class="cve-card-title">{c.title}</p>
                    <div class="cve-card-badges">
                      <RoomTypeLabel featured />
                    </div>
                  </article>
                </li>
              ))}
            </ul>
          )
        }
      </Section>

      <Section id="home-kev" heading={t("home.kev.heading")} state={kev}>
        {(list) =>
          list.cves.length === 0 ? (
            <p class="home-message">{t("home.kev.empty")}</p>
          ) : (
            <>
              <ul class="home-row">
                {list.cves.slice(0, KEV_ROW_SIZE).map((c) => (
                  <li key={c.id}>
                    <CveCard id={c.id} title={c.title} vendor={c.vendor} severity={c.severity} kev href={roomHref(c.id)} />
                    <p class="home-kev-added">{t("home.kev.added", { date: c.added })}</p>
                  </li>
                ))}
              </ul>
              <p class="home-more">
                <a href={`${base}explore/?kev=1`}>{t("home.kev.all")}</a>
              </p>
            </>
          )
        }
      </Section>
    </>
  );
}
