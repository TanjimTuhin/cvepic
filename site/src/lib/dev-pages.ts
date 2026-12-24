// Dev-only pages (T10): added to `astro dev` only, so `astro build` never emits them.
import type { AstroIntegration } from "astro";

export const DEV_ROUTES = [{ pattern: "/dev/components", entrypoint: "./src/dev/components.astro" }];

export function devPages(): AstroIntegration & { hooks: Required<Pick<AstroIntegration["hooks"], "astro:config:setup">> } {
  return {
    name: "cvepic-dev-pages",
    hooks: {
      "astro:config:setup": ({ command, injectRoute }) => {
        if (command !== "dev") return;
        for (const route of DEV_ROUTES) injectRoute({ ...route, prerender: true });
      },
    },
  };
}
