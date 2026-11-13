#!/usr/bin/env node
// Detection-surface fuzzer — byte-level mutations of the adversarial
// corpus through detect()/inspectors. Contract: routing never throws,
// always returns a string kind; extension-spoofed inputs still route
// by content or reject cleanly.
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { detect } from "../src/detect.mjs";
import { sniffEmbeddedPayload } from "../src/js-deharden.mjs";
import { bunfsGraphEnd, looksLikeZip, jvmClassLooksValid } from "../src/trailer.mjs";
import { scoreStructuralAnomaly } from "../src/recovery/canonical.mjs";

const FIX = path.resolve(import.meta.dirname, "..", "test-fixtures", "adversarial", "detect");

let pass = 0, fail = 0;
const failures = [];
const ok = (cond, name) => { if (cond) pass++; else { fail++; if (failures.length < 25) failures.push(name); } };

let rng = 0xd37ec71f;
const next = () => { rng |= 0; rng = (rng + 0x6d2b79f5) | 0; let t = Math.imul(rng ^ (rng >>> 15), 1 | rng); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = (a) => a[Math.floor(next() * a.length)];
const KNOWN = new Set(["js", "asar", "wasm", "sqlite", "safetensors", "gguf", "native", "dex", "il2cpp", "dotnet", "evm", "ptx", "jvm", "plist", "pcap", "uf2", "beam", "pyc", "zip", "py", "html", "sourcemap", "header", "bunfs-snapshot", "sidecar-note", "bla-manifest", "bla-config", "unknown"]);

const EXTS = ["", ".js", ".bin", ".map", ".db", ".pcap", ".asar", ".wasm", ".class", ".plist", ".exe", ".dex", ".dat", ".txt", ".h", ".json", ".uf2", ".pyc", ".beam", ".evm", ".ptx", ".html", ".zip", ".gguf", ".safetensors", ".il2cpp", ".bunfs-snapshot"];
const MARKERS = [
  Buffer.from("\x00[BLA-NATIVE-SHIELD-V1]\x00.dep-v0\x00", "latin1"),
  Buffer.from("\x00BLA_JVM_SHIELD_V1", "latin1"),
  Buffer.from("PK\x03\x04", "latin1"),
  Buffer.from("\x7fELF", "latin1"),
  Buffer.from("\x00asm\x01\x00\x00\x00", "latin1"),
  Buffer.from("SQLite format 3\x00", "latin1"),
  Buffer.from("bplist00", "latin1"),
  Buffer.from("\xca\xfe\xba\xbe", "latin1"),
  Buffer.from("dex\n035\x00", "latin1"),
  Buffer.from("enclave://tee-runtime/", "utf8"),
];

const muts = [
  (b) => b.subarray(0, Math.floor(next() * b.length)),                          // truncate
  (b) => { const c = Buffer.from(b); c[Math.floor(next() * c.length)] ^= 0xff; return c; }, // flip
  (b) => Buffer.concat([b, pick(MARKERS)]),                                     // append marker
  (b) => Buffer.concat([pick(MARKERS), b]),                                     // prepend marker
  (b) => { const c = Buffer.from(b); const p = Math.floor(next() * c.length); c.fill(0, p, Math.min(c.length, p + 64)); return c; }, // zero a span
  (b) => { const c = Buffer.from(b); for (let i = 0; i < 16; i++) c[Math.floor(next() * c.length)] = Math.floor(next() * 256); return c; }, // sprinkle
];

const files = readdirSync(FIX).filter((f) => !f.startsWith("_") && !f.startsWith(".") && f !== "run.mjs" && !f.endsWith(".json") || f === "schema-trap.json" || f === "bind-scope.json" || f === "weave-plan.json" || f === "bla-harden-summary.json" || f === "defend-manifest.json" || f === "integrity-coverage.json" || f === "bla.config.json" || f === "app.bla-sidecar.v1.json");
let rounds = 0;
for (const name of files) {
  const p = path.join(FIX, name);
  let orig;
  try { orig = readFileSync(p); } catch { continue; } // dirs (dir-input) skip
  if (orig.length === 0) orig = Buffer.from([0]);
  for (let m = 0; m < muts.length; m++) {
    for (const ext of [EXTS[Math.floor(next() * EXTS.length)], ""]) {
      rounds++;
      const mutated = muts[m](orig);
      let kind = null, threw = null;
      try { kind = detect(mutated, ext); } catch (e) { threw = e; }
      ok(threw === null, `${name}: mut${m} ext="${ext}" detect threw ${threw?.message?.slice(0, 60)}`);
      ok(threw !== null || (typeof kind === "string" && KNOWN.has(kind)), `${name}: mut${m} ext="${ext}" bad kind ${kind}`);
      // companion probes on the same mutated bytes — also never-throw
      try { scoreStructuralAnomaly(mutated, kind ?? "unknown"); } catch (e) { ok(false, `${name}: mut${m} anomaly threw ${e.message.slice(0, 50)}`); }
      try { sniffEmbeddedPayload(mutated); } catch (e) { ok(false, `${name}: mut${m} sniff threw ${e.message.slice(0, 50)}`); }
      try { bunfsGraphEnd(mutated); } catch (e) { ok(false, `${name}: mut${m} bunfs threw ${e.message.slice(0, 50)}`); }
      try { looksLikeZip(mutated); } catch (e) { ok(false, `${name}: mut${m} zip threw ${e.message.slice(0, 50)}`); }
      try { jvmClassLooksValid(mutated); } catch (e) { ok(false, `${name}: mut${m} jvm threw ${e.message.slice(0, 50)}`); }
    }
  }
}
console.log(`${pass} passed, ${fail} failed (${files.length} fixtures × ${muts.length} muts × ext-variants, ${rounds} detect calls)`);
if (failures.length) console.log("failures:\n  " + failures.join("\n  "));
process.exit(fail ? 1 : 0);
