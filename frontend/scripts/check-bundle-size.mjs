import { readdir, stat } from "node:fs/promises";
import { join } from "node:path";

const distAssetsDir = new URL("../dist/assets/", import.meta.url);
const jsBudgetBytes = 500 * 1024;
const assetBudgetBytes = 2 * 1024 * 1024;

const entries = await readdir(distAssetsDir);
const violations = [];

for (const entry of entries) {
  const filePath = join(distAssetsDir.pathname, entry);
  const fileStat = await stat(filePath);
  if (entry.endsWith(".js") && fileStat.size > jsBudgetBytes) {
    violations.push(`${entry}: ${formatBytes(fileStat.size)} > ${formatBytes(jsBudgetBytes)} JS budget`);
  }
  if (/\.(?:png|jpe?g|webp|gif|json)$/i.test(entry) && fileStat.size > assetBudgetBytes) {
    violations.push(`${entry}: ${formatBytes(fileStat.size)} > ${formatBytes(assetBudgetBytes)} asset budget`);
  }
}

if (violations.length) {
  console.error("Bundle size budget failed:");
  for (const violation of violations) {
    console.error(`- ${violation}`);
  }
  process.exit(1);
}

console.log(`Bundle size budget passed: JS chunks <= ${formatBytes(jsBudgetBytes)}, static assets <= ${formatBytes(assetBudgetBytes)}.`);

function formatBytes(bytes) {
  return `${(bytes / 1024).toFixed(1)} KiB`;
}
