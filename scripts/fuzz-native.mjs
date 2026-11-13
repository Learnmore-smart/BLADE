#!/usr/bin/env node
// Native-binary structural fuzzer — ELF/PE/Mach-O header+section-table
// mutations through scrubNative. Contract: never throws, returns
// {buffer, report} with format "native"; hardened-flagged outputs are
// shorter or equal in size (cut only, never grow).
import { readFileSync } from "node:fs";
import { scrubNative } from "../src/trailer.mjs";

let pass = 0, fail = 0;
const failures = [];
const ok = (cond, name) => { if (cond) pass++; else { fail++; if (failures.length < 25) failures.push(name); } };

let rng = 0x1a7717e;
const next = () => { rng |= 0; rng = (rng + 0x6d2b79f5) | 0; let t = Math.imul(rng ^ (rng >>> 15), 1 | rng); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = (a) => a[Math.floor(next() * a.length)];
const w32 = (b, p, v) => { const c = Buffer.from(b); if (p + 4 > c.length) return c; c.writeUInt32LE(v >>> 0, p); return c; };
const w16 = (b, p, v) => { const c = Buffer.from(b); if (p + 2 > c.length) return c; c.writeUInt16LE(v & 0xffff, p); return c; };

const TRAILER = Buffer.from("\0[BLA-NATIVE-SHIELD-V1]\0.dep-v0\0.attest-tee\0", "latin1");

const fixtures = ["test-fixtures/hardened/daemon.elf", "test-fixtures/hardened/service.exe", "test-fixtures/hardened/tool.macho", "test-fixtures/adversarial/detect/pe-plain.exe", "test-fixtures/adversarial/detect/fat-macho.dylib", "test-fixtures/adversarial/detect/libalpha.so"]
  .map((p) => { try { return { n: p.split("/").pop(), b: readFileSync(p) }; } catch { return null; } })
  .filter(Boolean);
ok(fixtures.length >= 4, `native fixtures found (${fixtures.length})`);

const muts = [
  (b) => { const c = Buffer.from(b); for (let i = 0; i < 8; i++) c[Math.floor(next() * Math.min(64, c.length))] = Math.floor(next() * 256); return c; }, // smash ident/header
  (b) => b.subarray(0, Math.max(16, Math.floor(next() * b.length))),         // truncate anywhere
  (b) => Buffer.concat([b, TRAILER]),                                        // armor trailer
  (b) => Buffer.concat([b, TRAILER, TRAILER]),                               // double trailer
  (b) => w16(b, pick([0x2c, 0x30, 0x3c]), Math.floor(next() * 0x10000)), // elf e_shnum/e_shstrndx-ish
  (b) => w32(b, pick([0x20, 0x28, 0x2c]), Math.floor(next() * b.length)),    // header offset fields
  (b) => { const c = Buffer.from(b); c[16] = pick([0, 1, 2, 3, 0xfe, 0xff]); c[17] = pick([0, 1, 2]); return c; }, // elf class/data
  (b) => { const c = Buffer.from(b); const off = 64 + Math.floor(next() * Math.min(4096, Math.max(1, c.length - 64))); c[off] = Math.floor(next() * 256); return c; }, // deep byte flip
  (b) => Buffer.concat([b, Buffer.alloc(Math.floor(next() * 8192))]),        // zero-pad tail
  (b) => { const c = Buffer.from(b); const p = Math.floor(next() * c.length); c.fill(0xff, p, Math.min(c.length, p + 128)); return c; }, // ff-span
  (b) => { const c = Buffer.from(b); c.write("[BLA-NATIVE-SHIELD-V1]", Math.floor(next() * Math.max(1, c.length - 22)), "latin1"); return c; }, // marker embedded mid-file
  (b) => Buffer.concat([Buffer.from("\x7fELF"), b.subarray(4)]),             // re-tag elf magic
];

for (const { n, b } of fixtures) {
  for (let m = 0; m < muts.length; m++) {
    for (let r = 0; r < 6; r++) {
      const mutated = muts[m](b);
      let out = null, threw = null;
      try { out = scrubNative(mutated); } catch (e) { threw = e; }
      ok(threw === null, `${n}: mut${m}#${r} threw ${threw?.message?.slice(0, 70)}`);
      if (threw) continue;
      ok(out && Buffer.isBuffer(out.buffer) && out.report?.format === "native", `${n}: mut${m}#${r} bad shape ${JSON.stringify(out?.report).slice(0, 60)}`);
      ok(out.buffer.length <= mutated.length, `${n}: mut${m}#${r} output grew ${mutated.length}->${out.buffer.length}`);
    }
  }
}
console.log(`${pass} passed, ${fail} failed (${fixtures.length} fixtures × ${muts.length} muts × 6)`);
if (failures.length) console.log("failures:\n  " + failures.join("\n  "));
process.exit(fail ? 1 : 0);
