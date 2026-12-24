import type { ComponentChildren } from "preact";
import { useEffect, useState } from "preact/hooks";
import { getCve as defaultGetCve, type DataResult } from "../lib/data";
import type { CveRecord } from "../lib/data-types";
import { t } from "../lib/i18n";
import { roomIdFromPath } from "../lib/room";
import Room from "./Room";

/** The part of the data client this island needs (tests pass their own). */
export interface RoomDataSource {
  getCve: (id: string) => Promise<DataResult<CveRecord>>;
}

interface Props {
  data?: RoomDataSource;
  /** The URL path to read the room ID from; default: the current location (tests pass one). */
  pathname?: string;
  /** The site base path; default: Astro's BASE_URL. */
  base?: string;
}

type State =
  | { status: "loading" }
  | { status: "other" }
  | { status: "not-found"; id: string }
  | { status: "error" }
  | { status: "rejected"; record: CveRecord }
  | { status: "ok"; record: CveRecord };

/** Longest ID text echoed back in the not-found message. */
const MAX_ID_SHOWN = 40;
const SITE_BASE: string = typeof import.meta.env.BASE_URL === "string" ? import.meta.env.BASE_URL : "/";

function Message({ heading, children }: { heading: string; children: ComponentChildren }) {
  return (
    <section class="room-message" aria-labelledby="room-message-heading">
      <h1 id="room-message-heading" class="text-3xl font-bold">
        {heading}
      </h1>
      {children}
    </section>
  );
}

/**
 * The room of any CVE that has no static page (DESIGN §7.4). The 404 page hosts it: a static host
 * (GitHub Pages) serves 404.html for every missing path, so `/room/<id>/` keeps the same URL as
 * the static rooms. Any other missing path shows "Page not found".
 */
export default function ClientRoom({ data = { getCve: defaultGetCve }, pathname, base = SITE_BASE }: Props) {
  const [state, setState] = useState<State>({ status: "loading" });

  useEffect(() => {
    let live = true;
    const path = roomIdFromPath(pathname ?? location.pathname, base);
    if (path.kind === "other") {
      setState({ status: "other" });
      return;
    }
    const id = path.id;
    data.getCve(id).then(
      (r) => {
        if (!live) return;
        if (r.ok) setState({ status: r.value.state === "PUBLISHED" ? "ok" : "rejected", record: r.value });
        else if (r.error.kind === "not-found") setState({ status: "not-found", id });
        else setState({ status: "error" });
      },
      () => live && setState({ status: "error" }),
    );
    return () => {
      live = false;
    };
  }, []); // the path does not change while the page is open

  useEffect(() => {
    const name = t("site.name");
    if (state.status === "ok" || state.status === "rejected") document.title = `${state.record.id} · ${name}`;
    else if (state.status === "not-found") document.title = `${t("room.notFound.heading")} · ${name}`;
  }, [state]);

  const explore = `${base.replace(/\/+$/, "")}/explore/`;
  switch (state.status) {
    case "loading":
      return (
        <p role="status" class="home-message">
          {t("room.loading")}
        </p>
      );
    case "other":
      return (
        <Message heading={t("notFound.heading")}>
          <p class="mt-4">{t("notFound.text")}</p>
          <p class="mt-4">
            <a href={`${base.replace(/\/+$/, "")}/`}>{t("notFound.home")}</a>
          </p>
        </Message>
      );
    case "not-found": {
      const shown = state.id.length > MAX_ID_SHOWN ? `${state.id.slice(0, MAX_ID_SHOWN)}…` : state.id;
      return (
        <Message heading={t("room.notFound.heading")}>
          <p class="mt-4">{t("room.notFound.text", { id: shown })}</p>
          <p class="mt-4">
            <a href={explore}>{t("room.notFound.explore")}</a>
          </p>
        </Message>
      );
    }
    case "error":
      return (
        <Message heading={t("room.error.heading")}>
          <p class="mt-4">{t("room.error.text")}</p>
        </Message>
      );
    case "rejected":
      return (
        <section class="room-message" aria-labelledby="room-message-heading">
          <h1 id="room-message-heading" class="text-3xl font-bold">
            {state.record.id}
          </h1>
          <p class="mt-4">{t("room.rejected.text")}</p>
          <blockquote class="room-description">{state.record.description}</blockquote>
        </section>
      );
    case "ok":
      return <Room record={state.record} />;
  }
}
