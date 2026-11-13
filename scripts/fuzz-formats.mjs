#!/usr/bin/env node
// Cross-format fuzzer — shared mutation battery over every remaining
// binary/text scrubber without a dedicated fuzzer. Contract: each
// scrubber never throws, returns {buffer, report} with its own format
// tag, and output never exceeds input size + small rebuild headroom.
import { readFileSync } from "node:fs";
import { scrubDex, scrubEvm, scrubUf2, scrubPyc, scrubPtx, scrubJvm, scrubIl2cpp, scrubDotnet, scrubBeam, scrubPlistXml, scrubBplist, scrubPcap } from "../src/trailer.mjs";
import { scrubGguf, scrubSafetensors } from "../src/formats.mjs";
import { scrubPySource, scrubHtml } from "../src/trailer.mjs";

let pass = 0, fail = 0;
const failures = [];
const ok = (cond, name) => { if (cond) pass++; else { fail++; if (failures.length < 25) failures.push(name); } };

let rng = 0xf047a5;
const next = () => { rng |= 0; rng = (rng + 0x6d2b79f5) | 0; let t = Math.imul(rng ^ (rng >>> 15), 1 | rng); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = (a) => a[Math.floor(next() * a.length)];

const TRAILER = Buffer.from("\0[BLA-NATIVE-SHIELD-V1]\0.dep-v0\0", "latin1");

const muts = [
  (b) => b.subarray(0, Math.max(4, Math.floor(next() * b.length))),          // truncate
  (b) => { const c = Buffer.from(b); c[Math.floor(next() * c.length)] ^= 0xff; return c; }, // flip
  (b) => Buffer.concat([b, TRAILER]),                                        // armor trailer
  (b) => Buffer.concat([TRAILER, b]),                                        // prepended marker
  (b) => { const c = Buffer.from(b); for (let i = 0; i < 16; i++) c[Math.floor(next() * c.length)] = Math.floor(next() * 256); return c; }, // sprinkle
  (b) => { const c = Buffer.from(b); const p = Math.floor(next() * c.length); c.fill(0, p, Math.min(c.length, p + 96)); return c; }, // zero-span
  (b) => Buffer.concat([b, Buffer.alloc(Math.floor(next() * 2048))]),        // zero-pad tail
  (b) => { const c = Buffer.from(b); c.write("[BLA-", Math.floor(next() * Math.max(1, c.length - 5)), "latin1"); return c; }, // marker fragment mid-file
];

// fixture -> scrubber. Some scrubbers take text — flag those.
const TARGETS = [
  ["classes.dex", "test-fixtures/hardened/classes.dex", scrubDex, false],
  ["token.evm", "test-fixtures/hardened/token.evm", scrubEvm, false],
  ["fw.uf2", "test-fixtures/hardened/fw.uf2", scrubUf2, false],
  ["app.pyc", "test-fixtures/hardened/app.pyc", scrubPyc, false],
  ["kernel.ptx", "test-fixtures/hardened/kernel.ptx", scrubPtx, true],
  ["Main.class", "test-fixtures/hardened/Main.class", scrubJvm, false],
  ["global-metadata.dat", "test-fixtures/hardened/global-metadata.dat", scrubIl2cpp, false],
  ["Lib.dll", "test-fixtures/hardened/Lib.dll", scrubDotnet, false],
  ["core.beam", "test-fixtures/hardened/core.beam", scrubBeam, false],
  ["data.bplist", "test-fixtures/hardened/data.bplist", scrubBplist, false],
  ["Info.plist", "test-fixtures/hardened/Info.plist", scrubPlistXml, true],
  ["capture.pcap", "test-fixtures/hardened/capture.pcap", scrubPcap, false],
  ["model.gguf", "test-fixtures/hardened/model.gguf", scrubGguf, false],
  ["mlp.safetensors", "test-fixtures/hardened/mlp.safetensors", scrubSafetensors, false],
  ["license.py", "test-fixtures/hardened/license.py", scrubPySource, true],
  ["app.html", "test-fixtures/hardened/app.html", scrubHtml, true],
];

let rounds = 0;
for (const [name, path, fn, isText] of TARGETS) {
  let orig;
  try { orig = readFileSync(path); } catch { ok(false, `${name}: fixture missing (${path})`); continue; }
  if (orig.length === 0) orig = Buffer.from([0]);
  for (let m = 0; m < muts.length; m++) {
    for (let r = 0; r < 5; r++) {
      rounds++;
      const mutated = muts[m](orig);
      const arg = isText ? mutated.toString("latin1") : mutated;
      let out = null, threw = null;
      try { out = fn(arg); } catch (e) { threw = e; }
      ok(threw === null, `${name}: mut${m}#${r} threw ${threw?.message?.slice(0, 70)}`);
      if (threw) continue;
      const outBuf = Buffer.isBuffer(out?.buffer) ? out.buffer : Buffer.from(String(out?.buffer ?? ""), "latin1");
      ok(out && outBuf && out.report?.format, `${name}: mut${m}#${r} bad shape`);
      // byte-preserving formats must not silently grow; rebuilt formats
      // (plist-xml/html/py text) get 2x headroom for re-serialization
      const cap = isText ? arg.length * 2 + 4096 : mutated.length + 4096;
      ok(outBuf.length <= cap, `${name}: mut${m}#${r} output ${outBuf.length} > cap ${cap}`);
    }
  }
}
console.log(`${pass} passed, ${fail} failed (${TARGETS.length} scrubbers × ${muts.length} muts × 5 = ${rounds} calls)`);
if (failures.length) console.log("failures:\n  " + failures.join("\n  "));
process.exit(fail ? 1 : 0);
