// Hardened-corpus generator: runs the REAL vendored bla-agents `protect`
// over every artifact in test-fixtures/plain at --intensity bankrupt,
// writing test-fixtures/hardened/<file>. This is the generated-corpus
// half of the bootstrap README documents (npx bla-agents protect ...).
// Usage: node scripts/make-hardened.mjs [--clean]
import { existsSync, mkdirSync, readdirSync } from "node:fs";
import { execFileSync } from "node:child_process";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const PLAIN = path.join(ROOT, "test-fixtures", "plain");
const HARD = path.join(ROOT, "test-fixtures", "hardened");
const BLA = path.join(ROOT, "vendor", "bla", "dist", "cli.js");
const SEED = "fixture-corpus";

if (!existsSync(BLA)) {
  console.error("vendored bla-agents not found — run: npm i --prefix vendor bla-agents@3.2.4");
  process.exit(2);
}
if (!existsSync(PLAIN)) {
  console.error("test-fixtures/plain missing — run: npm run fixtures");
  process.exit(2);
}
mkdirSync(HARD, { recursive: true });

const files = readdirSync(PLAIN).filter((f) => !f.startsWith("."));
let made = 0, kept = 0, skipped = 0;
for (const f of files) {
  const input = path.join(PLAIN, f);
  const out = path.join(HARD, f);
  if (existsSync(out) && !process.argv.includes("--clean")) { kept++; continue; }
  try {
    execFileSync(process.execPath, [BLA, "protect", input, "-o", out, "--intensity", "bankrupt", "--seed", SEED], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (existsSync(out)) made++;
    else { skipped++; console.log(`  SKIP  ${f}  bla protect produced no output`); }
  } catch (e) {
    skipped++;
    const msg = ((e.stderr ?? "") + (e.stdout ?? "")).trim().split("\n")[0] ?? e.message;
    console.log(`  SKIP  ${f}  bla protect refused: ${msg.slice(0, 100)}`);
  }
}
console.log(`hardened corpus: ${made} generated, ${kept} kept, ${skipped} refused/unsupported -> ${HARD}`);
if (made + kept === 0) process.exit(1);
