import type { ComponentType } from "preact";
import type { MatcherRegistry } from "../../../engines/core/matchers";
import { validateScenario, type Scenario } from "../../../engines/core/scenario";
import { sqliMatchers } from "../../../engines/sqli/matchers";
import SqliLab from "../../../engines/sqli/SqliLab";
import { traversalMatchers } from "../../../engines/traversal/matchers";
import TraversalLab from "../../../engines/traversal/TraversalLab";
import { xssMatchers } from "../../../engines/xss/matchers";
import XssLab from "../../../engines/xss/XssLab";
import type { ContentRoomData } from "../lib/content";
import { t } from "../lib/i18n";
import ContentRoom from "./ContentRoom";

interface Props {
  room: ContentRoomData;
}

const LABS: Readonly<Record<string, { Lab: ComponentType<{ scenario?: Scenario }>; matchers: MatcherRegistry }>> = {
  sqli: { Lab: SqliLab, matchers: sqliMatchers },
  xss: { Lab: XssLab, matchers: xssMatchers },
  traversal: { Lab: TraversalLab, matchers: traversalMatchers },
};

/**
 * A Featured room (T22, DESIGN §9.2): the hand-written room (ContentRoom) with the engine's
 * Simulation Lab in its "lab" task, running the room's tailored scenario. The scenario arrives as
 * JSON in the island's props; it is validated again here with the engine's matchers (the build
 * already refused an invalid one), so the lab only ever runs a checked, frozen copy.
 */
export default function FeaturedRoom({ room }: Props) {
  const info = room.featured;
  const entry = info && Object.hasOwn(LABS, info.engine) ? LABS[info.engine] : null;
  const checked = entry ? validateScenario(info!.scenario, entry.matchers) : null;
  const lab =
    entry && checked?.ok && checked.scenario.engine === info!.engine ? (
      <div class="featured-lab">
        <p class="room-note">{t("content.featured.labNote")}</p>
        <entry.Lab scenario={checked.scenario} />
      </div>
    ) : (
      <p class="room-note" role="status">
        {t("content.featured.labUnavailable")}
      </p>
    );
  return <ContentRoom room={room} extras={{ lab }} />;
}
