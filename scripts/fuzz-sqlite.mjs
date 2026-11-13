#!/usr/bin/env node
// SQLite structural fuzzer — header-field/page mutations on a real db
// through the path-based scrubSqlite. Contract: never throws, returns
// {buffer, report} with format "sqlite", output file always exists.
// A fake -wal sidecar exercises the checkpoint path on a subset.
import { readFileSync, writeFileSync, existsSync, rmSync, mkdirSync } from "node:fs";
import path from "node:path";
import { scrubSqlite } from "../src/formats.mjs";

const TMP = path.resolve(import.meta.dirname, "..", "dh3", "fuzz-sqlite");
mkdirSync(TMP, { recursive: true });

let pass = 0, fail = 0;
const failures = [];
const ok = (cond, name) => { if (cond) pass++; else { fail++; if (failures.length < 25) failures.push(name); } };

let rng = 0x5a117e;
const next = () => { rng |= 0; rng = (rng + 0x6d2b79f5) | 0; let t = Math.imul(rng ^ (rng >>> 15), 1 | rng); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = (a) => a[Math.floor(next() * a.length)];
const w32 = (b, p, v) => { const c = Buffer.from(b); c.writeUInt32BE(v >>> 0, p); return c; };   // sqlite header is big-endian
const w16 = (b, p, v) => { const c = Buffer.from(b); c.writeUInt16BE(v & 0xffff, p); return c; };

const real = readFileSync("test-fixtures/adversarial/detect/real.db");
ok(real.length > 100 && real.subarray(0, 16).toString("latin1") === "SQLite format 3\0", "real.db is sqlite");
const PAGE = real.readUInt16BE(16);
ok(PAGE === 512 || PAGE === 1024 || PAGE === 2048 || PAGE === 4096 || PAGE === 8192 || PAGE === 16384 || PAGE === 32768 || PAGE === 1, `page size field ${PAGE}`);

const muts = [
  (b) => w16(b, 16, pick([1, 0, 3, 0xffff])),                                  // page size garbage
  (b) => w32(b, 28, Math.floor(next() * 0x10000)),                             // declared page count
  (b) => w32(b, 40, Math.floor(next() * 0x10000)),                             // schema cookie
  (b) => w32(b, 60, Math.floor(next() * 4)),                                   // text encoding field
  (b) => w32(b, 92, Math.floor(next() * 0x10000)),                             // version-valid-for counter
  (b) => { const c = Buffer.from(b); c[pick([18, 19])] = pick([0, 1, 2, 3, 255]); return c; }, // rw version bytes
  (b) => { const c = Buffer.from(b); const p = 100 + Math.floor(next() * Math.min(2000, c.length - 100)); for (let i = 0; i < 32; i++) c[p + i] = Math.floor(next() * 256); return c; }, // smash inside page 1
  (b) => { const c = Buffer.from(b); const pg = 1 + Math.floor(next() * Math.floor(c.length / PAGE)); const off = pg * PAGE + Math.floor(next() * PAGE); if (off < c.length) c[off] = pick([0, 2, 5, 10, 13, 255]); return c; }, // page-type byte scramble
  (b) => b.subarray(0, Math.max(100, Math.floor(next() * b.length))),          // truncate mid-page
  (b) => Buffer.concat([b, Buffer.alloc(Math.floor(next() * 4096))]),          // zero-pad tail
  (b) => Buffer.concat([b, Buffer.from("\0[BLA-NATIVE-SHIELD-V1]\0.dep-v0\0", "latin1")]), // armor trailer
  (b) => { const c = Buffer.from(b); c.write("BLA_ENCLAVE_TABLE", 500, "latin1"); return c; }, // decoy-name bytes inside a page
];

// fake WAL sidecar: 32-byte hdr + one 24+PAGE frame — lets the checkpoint
// path run against whatever the mutations produced.
const fakeWal = () => {
  const h = Buffer.alloc(32);
  h.writeUInt32BE(0x377f0682, 0); h.writeUInt32BE(3007000, 4);
  h.writeUInt32BE(PAGE === 1 ? 65536 : PAGE, 8); h.writeUInt32BE(1, 12);
  h.writeUInt32BE(1, 16); h.writeUInt32BE(0xdeadbeef, 20);
  const frame = Buffer.alloc(24 + (PAGE === 1 ? 65536 : PAGE));
  frame.writeUInt32BE(1, 0); frame.writeUInt32BE(2, 4);
  return Buffer.concat([h, frame]);
};

let round = 0;
for (let m = 0; m < muts.length; m++) {
  for (let r = 0; r < 6; r++) {
    round++;
    const inp = path.join(TMP, `m${m}-r${r}.db`);
    const out = path.join(TMP, `m${m}-r${r}.out.db`);
    writeFileSync(inp, muts[m](real));
    if (r === 0) writeFileSync(inp + "-wal", fakeWal()); else rmSync(inp + "-wal", { force: true });
    let res = null, threw = null;
    try { res = scrubSqlite(inp, out); } catch (e) { threw = e; }
    ok(threw === null, `mut${m}#${r} threw ${threw?.message?.slice(0, 70)}`);
    if (threw) continue;
    ok(res && Buffer.isBuffer(res.buffer) && res.report?.format === "sqlite", `mut${m}#${r} bad shape`);
    ok(existsSync(out), `mut${m}#${r} no output file`);
    // cleaned output must not leave a -wal sidecar behind
    ok(!existsSync(out + "-wal") || res.report?.note?.includes("passthrough"), `mut${m}#${r} leaked -wal sidecar`);
    // Windows may hold the db handle briefly — clean lazily, dh3/ is scratch
    for (const p of [inp, inp + "-wal", out, out + "-wal", out + "-shm"]) { try { rmSync(p, { force: true }); } catch {} }
  }
}
console.log(`${pass} passed, ${fail} failed (${round} mutated dbs)`);
if (failures.length) console.log("failures:\n  " + failures.join("\n  "));
process.exit(fail ? 1 : 0);
