import { defineConfig, devices } from "@playwright/test";

// The critical flows in a real browser, against a running installation:
//   docker compose up -d && pnpm run e2e
export default defineConfig({
  testDir: "./e2e",
  timeout: 90_000,
  expect: { timeout: 15_000 },
  // The flows share one account, and the sign-in limit counts per address.
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  reporter: process.env.CI ? [["github"], ["list"]] : "list",
  outputDir: "./e2e-results",
  use: {
    ...devices["Desktop Chrome"],
    baseURL: process.env.E2E_BASE_URL ?? "http://127.0.0.1:3000",
    locale: "pt-PT",
    screenshot: "only-on-failure",
  },
});
