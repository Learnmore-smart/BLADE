#!/usr/bin/env node
// ZIP structural fuzzer — EOCD/central-directory/local-header mutations
// on real corpus archives. Contract: scrubZip never throws, returns
// {buffer, report} with report.format === "zip", and a declared-hardened
// output never silently loses the archive (buffer non-empty or honest
// no-EOCD/kept note).
import { readFileSync } from "node:fs";
import { scrubZip, looksLikeZip } from "../src/trailer.mjs";
import { salvageZipMember } from "../src/recovery/salvage.mjs";

let pass = 0, fail = 0;
const failures = [];
const ok = (cond, name) => { if (cond) pass++; else { fail++; if (failures.length < 25) failures.push(name); } };

let rng = 0x21f4309;
const next = () => { rng |= 0; rng = (rng + 0x6d2b79f5) | 0; let t = Math.imul(rng ^ (rng >>> 15), 1 | rng); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = (a) => a[Math.floor(next() * a.length)];
const w32 = (b, p, v) => { const c = Buffer.from(b); c.writeUInt32LE(v >>> 0, p); return c; };
const w16 = (b, p, v) => { const c = Buffer.from(b); c.writeUInt16LE(v & 0xffff, p); return c; };

const findEocd = (buf) => { for (let p = buf.length - 22; p >= Math.max(0, buf.length - 66000); p--) if (buf.readUInt32LE(p) === 0x06054b50) return p; return -1; };

const fixtures = ["lib.jar", "app.apk", "app.xapk", "polyglot-zip.js"]
  .map((n) => { try { return { n, b: readFileSync(`test-fixtures/adversarial/detect/${n}`) }; } catch { return null; } })
  .filter(Boolean);
ok(fixtures.length >= 3, `zip corpus fixtures found (${fixtures.length})`);

const FAKE_EOCD = (() => { const e = Buffer.alloc(22); e.writeUInt32LE(0x06054b50, 0); e.writeUInt16LE(1, 8); e.writeUInt16LE(1, 10); e.writeUInt32LE(46, 12); e.writeUInt32LE(0, 16); return e; })();

const muts = [
  (b, e) => w16(b, e + 10, Math.floor(next() * 0x10000)),                    // n entries: random
  (b, e) => w32(b, e + 16, Math.floor(next() * b.length)),                   // cd offset: anywhere
  (b, e) => w16(b, e + 20, Math.floor(next() * 0x10000)),                    // comment len: random
  (b, e) => w16(b, e + 10, 0xffff),                                          // zip64 sentinel, no record
  (b, e) => w32(b, e + 16, 0xffffffff),                                      // cd sentinel, no record
  (b) => b.subarray(0, Math.max(1, Math.floor(next() * b.length))),          // truncate anywhere
  (b) => Buffer.concat([b, FAKE_EOCD]),                                      // trailing fake EOCD
  (b) => { const c = Buffer.from(b); c.writeUInt32LE(0x06054b50, c.length - 22); return c; }, // empty final EOCD
  (b) => Buffer.concat([Buffer.from("PK\x05\x06" + "\0".repeat(18)), b]),    // prepended empty zip
  (b) => { const c = Buffer.from(b); for (let i = 0; i < 8; i++) c[Math.floor(next() * c.length)] = Math.floor(next() * 256); return c; }, // sprinkle
  (b, e) => { if (e < 4) return b; return w32(b, e - 4, 0x07064b50); },      // fake zip64 locator sig
  (b) => Buffer.concat([b, Buffer.from("PK\x05\x06trailing-comment")]),      // malformed trailing EOCD
];

for (const { n, b } of fixtures) {
  // polyglot-zip.js is JS with an appended zip — looksLikeZip correctly
  // rejects it (starts with source, not PK); scrubZip still finds the EOCD.
  if (!n.includes("polyglot")) ok(looksLikeZip(b), `${n} looks like zip`);
  const e = findEocd(b);
  for (let m = 0; m < muts.length; m++) {
    for (let r = 0; r < 8; r++) {
      const mutated = muts[m](b, e);
      let out = null, threw = null;
      try { out = scrubZip(mutated); } catch (err) { threw = err; }
      ok(threw === null, `${n}: mut${m}#${r} threw ${threw?.message?.slice(0, 60)}`);
      if (threw) continue;
      ok(out && Buffer.isBuffer(out.buffer) && out.report?.format === "zip", `${n}: mut${m}#${r} bad shape`);
      ok(out.buffer.length > 0 || /no EOCD|kept/.test(out.report?.note ?? ""), `${n}: mut${m}#${r} empty output without honest note`);
    }
  }
  // salvageZipMember crash-resistance on raw member bytes
  for (let r = 0; r < 12; r++) {
    const off = Math.floor(next() * Math.max(1, b.length - 64));
    const raw = b.subarray(off, off + 64);
    try { salvageZipMember(raw, pick([0, 8, 99])); } catch (err) { ok(false, `${n}: salvage threw ${err.message.slice(0, 50)}`); }
  }
}
console.log(`${pass} passed, ${fail} failed`);
if (failures.length) console.log("failures:\n  " + failures.join("\n  "));
process.exit(fail ? 1 : 0);
