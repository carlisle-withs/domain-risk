import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";

const rootDir = path.resolve(new URL("..", import.meta.url).pathname);
const sourceDir = path.join(rootDir, "src");
const ignoredNames = new Set(["node_modules", "dist"]);
const checkedExtensions = new Set([".ts", ".tsx", ".vue"]);
const problems = [];

function walk(dir) {
  const entries = readdirSync(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    if (ignoredNames.has(entry.name) || entry.name.endsWith(".bak")) {
      continue;
    }
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...walk(fullPath));
      continue;
    }
    if (entry.isFile() && checkedExtensions.has(path.extname(entry.name))) {
      files.push(fullPath);
    }
  }
  return files;
}

function relative(filePath) {
  return path.relative(rootDir, filePath).replaceAll(path.sep, "/");
}

function report(filePath, line, message) {
  problems.push(`${relative(filePath)}:${line}: ${message}`);
}

function lineNumber(content, index) {
  return content.slice(0, index).split("\n").length;
}

function checkFile(filePath) {
  const content = readFileSync(filePath, "utf8");
  const checks = [
    { pattern: /\bdebugger\b/g, message: "debugger statement is not allowed" },
    { pattern: /\bconsole\.(log|debug|info|warn|error)\s*\(/g, message: "console calls are not allowed in frontend source" },
    { pattern: /\b(?:describe|it|test)\.only\s*\(/g, message: "focused tests must not be committed" }
  ];
  for (const check of checks) {
    for (const match of content.matchAll(check.pattern)) {
      report(filePath, lineNumber(content, match.index || 0), check.message);
    }
  }

  if (filePath.endsWith(".vue")) {
    const scriptCount = (content.match(/<script\b/g) || []).length;
    const templateCount = (content.match(/^<template\b/gm) || []).length;
    if (scriptCount !== 1) {
      report(filePath, 1, "Vue single-file components must contain exactly one script block");
    }
    if (templateCount !== 1) {
      report(filePath, 1, "Vue single-file components must contain exactly one template block");
    }
  }
}

function checkRouterImports() {
  const routerPath = path.join(sourceDir, "router", "index.ts");
  const routerSource = readFileSync(routerPath, "utf8");
  const importPatterns = [
    /from\s+["']([^"']+\.vue)["']/g,
    /import\(\s*["']([^"']+\.vue)["']\s*\)/g
  ];
  const seen = new Set();
  for (const pattern of importPatterns) {
    for (const match of routerSource.matchAll(pattern)) {
      const importPath = match[1];
      if (seen.has(importPath)) {
        continue;
      }
      seen.add(importPath);
      const fullPath = path.resolve(path.dirname(routerPath), importPath);
      if (!existsSync(fullPath) || !statSync(fullPath).isFile()) {
        report(routerPath, lineNumber(routerSource, match.index || 0), `route component does not exist: ${importPath}`);
      }
    }
  }

  const routePaths = Array.from(routerSource.matchAll(/path:\s*["']([^"']+)["']/g)).map((match) => match[1]);
  const duplicatePaths = routePaths.filter((routePath, index) => routePaths.indexOf(routePath) !== index);
  for (const routePath of new Set(duplicatePaths)) {
    report(routerPath, 1, `duplicate route path: ${routePath}`);
  }
}

for (const filePath of walk(sourceDir)) {
  checkFile(filePath);
}
checkRouterImports();

if (problems.length) {
  console.error(`Frontend lint failed with ${problems.length} problem(s):`);
  for (const problem of problems) {
    console.error(`- ${problem}`);
  }
  process.exit(1);
}

console.log("Frontend lint passed.");
