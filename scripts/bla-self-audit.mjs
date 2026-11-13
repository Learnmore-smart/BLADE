// BLA self-audit gate: the strongest external evidence available — run
// `bla audit --json` (the adversary's own scorer) on hardened artifacts
// before and after BLADE cleaning. Asserts the machine-readable verdict
// flips: protectionStatus BLA_PROTECTED -> UNPROTECTED and exposureScore
// collapses (hardened <= 25, cleaned >= 60), on REAL bla-agents output.
// Self-contained: protects plain fixtures into a scratch dir, cleans them,
// audits all three states. Usage: node scripts/bla-self-audit.mjs
import { existsSync, mkdirSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const BLA = path.join(ROOT, "vendor", "bla", "dist", "cli.js");
const BLADE = path.join(ROOT, "src", "cli.mjs");
const PLAIN = path.join(ROOT, "test-fixtures", "plain");
const WORK = path.join(ROOT, "dh3", "self-audit");

// formats bla audit actually scores (probe-verified below)
const CANDIDATES = ["license-core.js", "license.py", "daemon.elf", "service.exe", "seal.wasm", "classes.dex"];

if (!existsSync(BLA) || !existsSync(PLAIN)) {
  console.log("skip: needs vendor/bla (node scripts/vendor-bla.mjs) and plain corpus (npm run fixtures)");
  process.exit(0);
}
rmSync(WORK, { recursive: true, force: true });
mkdirSync(WORK, { recursive: true });

const audit = (file) => {
  try {
    const out = execFileSync(process.execPath, [BLA, "audit", file, "--json"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    return JSON.parse(out);
  } catch { return null; }
};

let pass = 0, fail = 0, skip = 0;
const ok = (name, cond, detail = "") => {
  if (cond) { pass++; console.log(`  ok   ${name}`); }
  else { fail++; console.log(`  FAIL ${name}${detail ? " — " + detail : ""}`); }
};

for (const f of CANDIDATES) {
  const input = path.join(PLAIN, f);
  if (!existsSync(input)) { skip++; continue; }
  const hardened = path.join(WORK, f);
  const cleaned = path.join(WORK, "cleaned-" + f);

  // protect at bankrupt — the strongest available armor
  try {
    execFileSync(process.execPath, [BLA, "protect", input, "-o", hardened, "--intensity", "bankrupt", "--seed", "self-audit"], { stdio: ["ignore", "pipe", "pipe"] });
  } catch { skip++; console.log(`  skip ${f}  bla protect refused`); continue; }
  if (!existsSync(hardened)) { skip++; console.log(`  skip ${f}  no protect output`); continue; }

  // audit the hardened artifact — must score as protected
  const hAudit = audit(hardened);
  if (!hAudit || typeof hAudit.exposureScore !== "number") {
    skip++; console.log(`  skip ${f}  bla audit produced no score (format unsupported)`); continue;
  }

  // blade-clean it
  try {
    execFileSync(process.execPath, [BLADE, hardened, "-o", cleaned, "--quiet"], { stdio: ["ignore", "pipe", "pipe"] });
  } catch (e) { ok(`${f} blade exits 0`, false, `exit ${e.status}`); continue; }
  const cAudit = audit(cleaned);
  if (!cAudit || typeof cAudit.exposureScore !== "number") {
    ok(`${f} cleaned auditable`, false, "no score"); continue;
  }

  ok(`${f} hardened protected`, hAudit.protectionStatus === "BLA_PROTECTED" && hAudit.exposureScore <= 25,
     `status=${hAudit.protectionStatus} score=${hAudit.exposureScore}`);
  ok(`${f} cleaned exposed`, cAudit.protectionStatus === "UNPROTECTED" && cAudit.exposureScore >= 60,
     `status=${cAudit.protectionStatus} score=${cAudit.exposureScore}`);
  ok(`${f} exposure collapse`, cAudit.exposureScore - hAudit.exposureScore >= 40,
     `${hAudit.exposureScore} -> ${cAudit.exposureScore}`);
}

console.log(`\nbla-self-audit: ${pass} passed, ${fail} failed, ${skip} skipped`);
process.exit(fail ? 1 : 0);
