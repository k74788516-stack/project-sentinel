import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  testMatch: "**/*.spec.ts",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 45_000,
  reporter: "list",
  use: {
    baseURL: "http://127.0.0.1:3099",
    headless: true,
    trace: "off",
    screenshot: "only-on-failure",
  },
  projects: [
    {
      name: "desktop",
      use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } },
    },
    {
      name: "tablet",
      use: { viewport: { width: 768, height: 1024 }, browserName: "chromium" },
    },
    {
      name: "mobile",
      use: { viewport: { width: 375, height: 812 }, browserName: "chromium" },
    },
  ],
  webServer: {
    command: "npx.cmd next start -p 3099",
    url: "http://127.0.0.1:3099/api/health",
    reuseExistingServer: false,
    timeout: 60_000,
  },
});
