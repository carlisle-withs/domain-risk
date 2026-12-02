import { createRequire } from "node:module";
import net from "node:net";
import path from "node:path";
import { spawn } from "node:child_process";

const require = createRequire(import.meta.url);

async function isPortAvailable(port) {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once("error", () => resolve(false));
    server.once("listening", () => {
      server.close(() => resolve(true));
    });
    server.listen(port, "127.0.0.1");
  });
}

async function findPort(startPort) {
  for (let port = startPort; port < startPort + 50; port += 1) {
    if (await isPortAvailable(port)) {
      return port;
    }
  }
  throw new Error(`No available E2E port found starting at ${startPort}`);
}

const packageJsonPath = require.resolve("playwright/package.json");
const playwrightDir = path.dirname(packageJsonPath);
const playwrightPackage = require(packageJsonPath);
const cliPath = path.join(playwrightDir, playwrightPackage.bin.playwright);
const args = process.argv.slice(2);
const env = { ...process.env };

if (!env.E2E_PORT && args[0] === "test") {
  env.E2E_PORT = String(await findPort(5181));
}

const child = spawn(process.execPath, [cliPath, ...args], {
  cwd: path.resolve(new URL("..", import.meta.url).pathname),
  env,
  stdio: "inherit"
});

child.on("exit", (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 1);
});
