#!/usr/bin/env node
// Unit checks for scrubPyc — the pyc marshal-walk + decoy-codeobject
// excision + canary trailer drop. Contract: degenerate input passes
// through; real hardened fixture drops the marshal residue trailer.
import { readFileSync } from "node:fs";
import { scrubPyc } from "../src/trailer.mjs";

let pass = 0, fail = 0;
const ok = (cond, name) => { if (cond) pass++; else { fail++; console.log("FAIL:", name); } };

const plain = readFileSync("test-fixtures/plain/app.pyc");
const hard = readFileSync("test-fixtures/hardened/app.pyc");

// --- degenerate / passthrough -----------------------------------------------
{
  const r = scrubPyc(Buffer.alloc(0));
  ok(r.buffer.length === 0 && r.report.hardened === false, "empty safe");
}
{
  const r = scrubPyc(Buffer.from("not a pyc"));
  ok(r.buffer.equals(Buffer.from("not a pyc")) && r.report.hardened === false, "garbage passthrough");
}
{
  // magic bytes but too short for a marshal stream
  const r = scrubPyc(Buffer.from([0xa7, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0]));
  ok(r.report.hardened === false, "truncated header safe");
}

// --- clean pyc: no decoys, byte-exact ----------------------------------------
{
  const r = scrubPyc(plain);
  ok(r.report.hardened === false, "clean pyc not flagged");
  ok(r.buffer.equals(plain), "clean pyc byte-exact");
}

// --- hardened pyc --------------------------------------------------------------
{
  const r = scrubPyc(hard);
  ok(r.report.hardened === true, "hardened pyc flagged");
  ok(r.buffer.length < hard.length, `shrunk ${hard.length} -> ${r.buffer.length}`);
  // cleaned marshal must still start with the pyc magic + valid flags region
  ok(r.buffer[2] === 0x0d && r.buffer[3] === 0x0a, "magic \\r\\n preserved");
  // no BLA canary/trailer bytes survive
  ok(!r.buffer.includes(Buffer.from("[BLA", "latin1")), "no BLA marker residue");
  ok(r.report.marshalTrailerDropped > 0 || r.report.weaveDecoysRemoved > 0, "removal counter nonzero");
}

// --- idempotent -----------------------------------------------------------------
{
  const once = scrubPyc(hard);
  const twice = scrubPyc(once.buffer);
  ok(twice.buffer.equals(once.buffer), "idempotent");
}

// --- mutated safety ---------------------------------------------------------------
{
  for (const cut of [16, 17, 32, hard.length >> 1, hard.length - 8]) {
    let r;
    try { r = scrubPyc(hard.subarray(0, cut)); ok(r && r.report, `truncate@${cut} safe`); }
    catch (e) { ok(false, `truncate@${cut} threw: ${e.message}`); }
  }
  // byte flips inside the marshal region
  for (const off of [16, 20, 40, 80]) {
    const x = Buffer.from(hard); x[off] ^= 0xff;
    try { const r = scrubPyc(x); ok(r && r.report, `flip@${off} safe`); }
    catch (e) { ok(false, `flip@${off} threw: ${e.message}`); }
  }
}

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
