#!/usr/bin/env node

import fs from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

function parseArgs(argv) {
  const parsed = {};
  for (let i = 0; i < argv.length; i += 1) {
    const current = argv[i];
    if (current === "--input") {
      parsed.input = argv[i + 1];
      i += 1;
      continue;
    }
    if (current === "--output") {
      parsed.output = argv[i + 1];
      i += 1;
      continue;
    }
  }
  return parsed;
}

async function run() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.input || !args.output) {
    throw new Error("missing --input or --output");
  }

  const inputPath = path.resolve(args.input);
  const outputPath = path.resolve(args.output);
  const html = await fs.readFile(inputPath, "utf-8");

  let playwright;
  try {
    playwright = await import("playwright");
  } catch (error) {
    const fallbackModuleDir = process.env.DNSRISK_REPORT_NODE_MODULES
      ? path.resolve(process.env.DNSRISK_REPORT_NODE_MODULES)
      : path.resolve(process.cwd(), "frontend", "node_modules");
    const fallbackEntry = path.join(fallbackModuleDir, "playwright", "index.mjs");
    try {
      playwright = await import(pathToFileURL(fallbackEntry).toString());
    } catch (_fallbackError) {
      throw error;
    }
  }
  const browser = await playwright.chromium.launch({
    headless: true,
    args: ["--no-sandbox", "--disable-setuid-sandbox"],
  });

  try {
    const page = await browser.newPage();
    await page.goto(pathToFileURL(inputPath).toString(), { waitUntil: "load" });
    await page.setContent(html, { waitUntil: "networkidle" });
    await page.pdf({
      path: outputPath,
      format: "A4",
      printBackground: true,
      margin: {
        top: "10mm",
        right: "8mm",
        bottom: "10mm",
        left: "8mm",
      },
    });
  } finally {
    await browser.close();
  }
}

run().catch((error) => {
  process.stderr.write(String(error && error.stack ? error.stack : error));
  process.exit(1);
});
