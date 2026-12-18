// Tinsel IDE scaffold smoke check (no dependencies).
// Verifies index.html exists and contains the required element ids.
// Usage: node smoke.mjs
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const htmlPath = join(here, "index.html");

let html;
try {
  html = readFileSync(htmlPath, "utf8");
} catch (err) {
  console.error(`FAIL: cannot read ${htmlPath}: ${err.message}`);
  process.exit(1);
}

const requiredIds = ["agent-sidebar", "editor", "file-tree", "statusbar"];
const missing = requiredIds.filter((id) => !html.includes(`id="${id}"`));

if (missing.length > 0) {
  console.error(`FAIL: ${htmlPath} is missing required ids: ${missing.join(", ")}`);
  process.exit(1);
}

console.log(`OK: index.html exists and contains ids ${requiredIds.join(", ")} (${html.length} bytes)`);
