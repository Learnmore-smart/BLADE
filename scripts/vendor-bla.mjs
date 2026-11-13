// Vendor bootstrap: fetch bla-agents and lay it out as vendor/bla/
// (the layout every BLADE harness probes: vendor/bla/dist/cli.js).
// `npm i --prefix vendor` alone produces vendor/node_modules/bla-agents —
// wrong shape. This installs into vendor/, then exposes the package at
// vendor/bla/ via a directory junction/symlink (or copy as last resort).
// Usage: node scripts/vendor-bla.mjs [version]   (default 3.2.4)
import { existsSync, mkdirSync, symlinkSync, cpSync } from "node:fs";
import { execFileSync } from "node:child_process";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const VENDOR = path.join(ROOT, "vendor");
const TARGET = path.join(VENDOR, "bla");
const VERSION = process.argv[2] ?? "3.2.4";

if (existsSync(path.join(TARGET, "dist", "cli.js"))) {
  console.log("vendor/bla already present — nothing to do");
  process.exit(0);
}
mkdirSync(VENDOR, { recursive: true });
execFileSync(process.platform === "win32" ? "npm.cmd" : "npm",
  ["i", "--prefix", "vendor", "--no-save", `bla-agents@${VERSION}`],
  { cwd: ROOT, stdio: "inherit" });

const pkg = path.join(VENDOR, "node_modules", "bla-agents");
if (!existsSync(path.join(pkg, "dist", "cli.js"))) {
  console.error(`install produced no ${path.relative(ROOT, pkg)}/dist/cli.js`);
  process.exit(1);
}
// expose the package at vendor/bla — junction on Windows (no admin needed),
// symlink elsewhere, copy as fallback
try {
  symlinkSync(pkg, TARGET, process.platform === "win32" ? "junction" : "dir");
} catch {
  cpSync(pkg, TARGET, { recursive: true });
}
if (!existsSync(path.join(TARGET, "dist", "cli.js"))) {
  console.error("vendor/bla link/copy failed");
  process.exit(1);
}
console.log(`vendored bla-agents@${VERSION} -> vendor/bla (${existsSync(path.join(TARGET, "dist", "cli.js")) ? "ok" : "missing"})`);
