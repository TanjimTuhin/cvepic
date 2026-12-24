// End-to-end and accessibility checks (T24). Runs against the built site (npm run build with
// CVEPIC_DATA_DIR=../pipeline/tests/golden/data), served locally by scripts/serve.ts with the
// golden sample data at /data/. Chromium only. No request leaves localhost (see tests/e2e/fixtures.ts).
import { defineConfig, devices } from "@playwright/test";

const PORT = 4322;
// CI uses Playwright's own Chromium (npx playwright install --with-deps chromium). Locally,
// PW_CHANNEL=chrome runs the same tests in an installed Google Chrome instead.
const channel = process.env.PW_CHANNEL || undefined;

export default defineConfig({
  testDir: "tests/e2e",
  testMatch: "**/*.spec.ts",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: "list",
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    trace: "retain-on-failure",
  },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"], channel }, testIgnore: "**/mobile.spec.ts" },
    { name: "mobile", use: { ...devices["Pixel 7"], channel }, testMatch: "**/mobile.spec.ts" },
  ],
  webServer: {
    command: `node scripts/serve.ts --port ${PORT}`,
    url: `http://127.0.0.1:${PORT}/`,
    reuseExistingServer: !process.env.CI,
    timeout: 30_000,
  },
});
