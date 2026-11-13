#!/usr/bin/env node
// Unit checks for the four formats without dedicated suites:
// scrubSafetensors (meta-vocab filtering), scrubGguf (KV decoy drop),
// scrubIl2cpp (marker cut), scrubPtx (comment-trailer cut).
import { readFileSync } from "node:fs";
import { scrubSafetensors, scrubGguf } from "../src/formats.mjs";
import { scrubIl2cpp, scrubPtx } from "../src/trailer.mjs";

let pass = 0, fail = 0;
const ok = (cond, name) => { if (cond) pass++; else { fail++; console.log("FAIL:", name); } };

// --- scrubSafetensors --------------------------------------------------------
{
  const r = scrubSafetensors(Buffer.alloc(0));
  ok(r.report.note === "truncated header", "empty -> truncated note");
}
{
  const r = scrubSafetensors(Buffer.from("xx"));
  ok(r.report.note === "truncated header", "tiny -> truncated note");
}
{
  // bad declared length
  const b = Buffer.alloc(16); b.writeBigUInt64LE(999999n, 0);
  ok(scrubSafetensors(b).report.note === "bad header length", "bad len noted");
}
{
  const plain = readFileSync("test-fixtures/plain/mlp.safetensors");
  const r = scrubSafetensors(plain);
  ok(r.buffer.equals(plain), "clean safetensors byte-exact");
  ok(r.report.droppedMeta.length === 0 && r.report.suspiciousMeta.length === 0, "clean: nothing dropped/flagged");
}
{
  const hard = readFileSync("test-fixtures/hardened/mlp.safetensors");
  const r = scrubSafetensors(hard);
  ok(r.report.droppedMeta.length > 0, "hardened: decoy meta dropped");
  ok(!r.buffer.toString("latin1").includes("enclave.canary"), "no canary meta residue");
  ok(r.report.tensorsKept.includes("mlp.weight"), "real tensor kept");
}

// --- scrubGguf -----------------------------------------------------------------
{
  const r = scrubGguf(Buffer.alloc(0));
  ok(r.report.hardened === false && /bad magic/.test(r.report.note), "empty -> bad magic");
}
{
  const r = scrubGguf(Buffer.from("not a gguf file at all.........."));
  ok(/bad magic/.test(r.report.note), "garbage -> bad magic");
}
{
  const plain = readFileSync("test-fixtures/plain/model.gguf");
  const r = scrubGguf(plain);
  ok(r.buffer.equals(plain), "clean gguf byte-exact");
}
{
  const hard = readFileSync("test-fixtures/hardened/model.gguf");
  const r = scrubGguf(hard);
  ok(r.report.kvDropped.length > 0, "hardened gguf: decoy KVs dropped");
  const latin = r.buffer.toString("latin1");
  ok(!latin.includes("enclave.canary") && !latin.includes("[BLA"), "no decoy KV residue");
  ok(r.buffer.toString("ascii", 0, 4) === "GGUF", "magic preserved");
}

// --- scrubIl2cpp -----------------------------------------------------------------
{
  const r = scrubIl2cpp(Buffer.alloc(0));
  ok(r.report.hardened === false, "empty safe");
}
{
  const clean = Buffer.from("MZ fake il2cpp blob with no marker");
  const r = scrubIl2cpp(clean);
  ok(r.buffer.equals(clean) && r.report.hardened === false, "clean passthrough");
}
{
  // real trailer is NUL-terminated after the marker and carries sibling
  // trailer vocabulary — a bare marker with junk after it stays (ambiguous)
  const marked = Buffer.concat([
    Buffer.from("real il2cpp content\0"),
    Buffer.from("[BLA-IL2CPP-SHIELD]\0Enclave.Ring0.Tarpit\0enclave_canary\0"),
    Buffer.alloc(64, 0x42),
  ]);
  const r = scrubIl2cpp(marked);
  ok(r.report.hardened === true && r.report.trailerDropped > 0, "marker cut reported");
  ok(r.buffer.toString("latin1").startsWith("real il2cpp"), "head kept");
  ok(!r.buffer.includes(0x42), "trailer bytes dropped");
}
{
  // lone marker + non-vocab tail -> kept (sibling-evidence gate)
  const marked = Buffer.concat([Buffer.from("real\0"), Buffer.from("[BLA-IL2CPP-SHIELD]\0"), Buffer.alloc(64, 0x42)]);
  const r = scrubIl2cpp(marked);
  ok(r.report.hardened === false && r.buffer.equals(marked), "lone marker without siblings kept");
}
{
  const hard = readFileSync("test-fixtures/hardened/global-metadata.dat");
  const r = scrubIl2cpp(hard);
  ok(r.report.hardened === true, "real global-metadata flagged");
  ok(r.buffer.length < hard.length, "shrunk");
}

// --- scrubPtx ---------------------------------------------------------------------
{
  ok(scrubPtx("").report.hardened === false, "empty safe");
}
{
  const clean = ".version 7.0\n.target sm_70\n";
  const r = scrubPtx(clean);
  ok(r.code === clean && r.report.hardened === false, "clean ptx passthrough");
}
{
  const marked = ".version 7.0\n.entry f(){}\n// [BLA-PTX-SHIELD] decoy trailer\nmore junk\n";
  const r = scrubPtx(marked);
  ok(r.report.hardened === true && r.report.bytesDropped > 0, "ptx trailer cut");
  ok(!r.code.includes("BLA-PTX"), "marker gone");
  ok(r.code.includes(".entry"), "real ptx kept");
}
{
  const plain = readFileSync("test-fixtures/plain/kernel.ptx", "utf8");
  const hard = readFileSync("test-fixtures/hardened/kernel.ptx", "utf8");
  ok(scrubPtx(plain).code === plain, "clean kernel.ptx byte-exact");
  const r = scrubPtx(hard);
  ok(r.report.hardened === true && !r.code.includes("[BLA"), "hardened kernel.ptx cleaned");
}

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
