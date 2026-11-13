// API contract suite: EVERY public export, fed a null/wrong-typed first
// arg, must either (a) return gracefully, or (b) throw a deliberate
// error — typed TypeError ("expects ..."), fs error (ENOENT/EACCES), or
// a named domain error. A raw "Cannot read properties of null /
// x is not a function / not iterable" crash = contract violation.
// Usage: node scripts/test-contract.mjs
import * as API from "../src/index.mjs";

// first-arg is always null; extra args are plausible dummies so the null
// is what gets exercised, not a missing-argument fault.
const EXTRA = {
  detect: [".bin"],
  scrubSqlite: ["out.db"],
  readU32Leb: [0],
  repairCorpusDigest: [0],
  preserveApkMeta: [Buffer.alloc(8)],
  salvageZipMember: [0],
  pycSurgicalSpans: [Buffer.alloc(8), []],
  emitRuntimeCounterShield: [],
  detectEvmPad: [0],
  neutralizePyLiteralMarkers: [[/x/]],
  dehardenJs: [{ filename: "x.js" }],
};
const SKIP = new Set(); // none — every export must meet the contract

// raw-crash fingerprints — these are never acceptable
const RAW = /Cannot read properties|is not a function|is not iterable|undefined is not/;

let n = 0, bad = 0;
const rows = [];
for (const name of Object.keys(API).sort()) {
  if (SKIP.has(name)) continue;
  const fn = API[name];
  if (typeof fn !== "function") continue;
  n++;
  let outcome;
  try {
    const r = fn(null, ...(EXTRA[name] ?? []));
    outcome = "graceful";
  } catch (e) {
    const msg = e?.message ?? String(e);
    outcome = RAW.test(msg)
      ? `RAW-CRASH: ${e.constructor.name}: ${msg.slice(0, 70)}`
      : `deliberate (${e.constructor.name}: ${msg.slice(0, 55)})`;
  }
  if (/RAW-CRASH/.test(outcome)) bad++;
  rows.push(`${name.padEnd(34)} ${outcome}`);
}
for (const r of rows) console.log(r);
console.log(`\n${n - bad}/${n} exports contract-clean`);
process.exit(bad ? 1 : 0);
