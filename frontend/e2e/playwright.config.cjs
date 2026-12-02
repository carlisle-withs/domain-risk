const { defineConfig } = require("playwright/test");
const { chromium } = require("playwright");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const port = Number(process.env.E2E_PORT || 5181);

function findExecutable() {
  const candidates = [chromium.executablePath()];
  const cacheDir = path.join(os.homedir(), ".cache", "ms-playwright");
  if (fs.existsSync(cacheDir)) {
    for (const entry of fs.readdirSync(cacheDir).sort().reverse()) {
      if (!entry.startsWith("chromium-")) {
        continue;
      }
      candidates.push(path.join(cacheDir, entry, "chrome-linux64", "chrome"));
      candidates.push(path.join(cacheDir, entry, "chrome-linux", "chrome"));
    }
  }
  const executable = candidates.find((candidate) => fs.existsSync(candidate));
  if (!executable) {
    throw new Error("No Chromium executable found. Run `npx playwright install chromium`.");
  }
  return executable;
}

module.exports = defineConfig({
  testDir: __dirname,
  testMatch: /.*\.spec\.cjs/,
  timeout: 60000,
  expect: {
    timeout: 8000
  },
  workers: 1,
  reporter: [["list"]],
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    browserName: "chromium",
    headless: true,
    launchOptions: {
      executablePath: findExecutable()
    },
    viewport: { width: 1440, height: 950 },
    ignoreHTTPSErrors: true
  },
  webServer: {
    command: `npm run dev -- --host 127.0.0.1 --port ${port} --strictPort`,
    url: `http://127.0.0.1:${port}`,
    reuseExistingServer: false,
    timeout: 120000
  }
});
