#!/usr/bin/env node
// API-level unit checks for dehardenJs — synthetic hardened shapes fed
// through the library directly (no CLI), asserting code+report contract.
import { readFileSync } from "node:fs";
import { dehardenJs } from "../src/js-deharden.mjs";

let pass = 0, fail = 0;
const ok = (cond, name) => { if (cond) pass++; else { fail++; console.log("FAIL:", name); } };

// --- clean passthrough -----------------------------------------------------
{
  const src = "const x = 1;\nmodule.exports = x;\n";
  const r = dehardenJs(src);
  ok(r.code === src, "clean passthrough byte-exact");
  ok(r.report.hardened === false, "clean not flagged");
  ok(/no BLA markers/.test(r.report.note), "api note populated");
  ok(r.report.bytesIn === src.length && r.report.bytesOut === src.length, "byte accounting");
}

// --- embedded payload flag ---------------------------------------------------
{
  const src = "const x=1;\nPK\x03\x04payload";
  const r = dehardenJs(src);
  ok(r.report.appendedPayload?.kind === "zip", "polyglot flagged");
  ok(/kept verbatim/.test(r.report.note), "payload note");
  ok(r.code === src, "payload bytes kept");
}

// --- unparseable passthrough ---------------------------------------------------
{
  const src = "function {{{ nonsense (\x00\x01\x02";
  const r = dehardenJs(src);
  ok(r.code === src, "unparseable passes through");
  ok(r.report.hardened === false, "unparseable not flagged hardened");
}

// --- bind-scope IIFE removal ---------------------------------------------------
{
  const src = `(function BLA_BIND_SCOPE_CHECK() {
  "use strict";
  const allowed = ["internal.corp.example"];
  const host = typeof location !== "undefined" ? location.hostname : "";
  const today = new Date().toISOString().slice(0, 10);
  if (!allowed.includes(host) || today > "2099-01-01") {
    throw new Error("BLA bind-scope: execution refused outside licensed domain");
  }
})();
const real = 42;
export default real;
`;
  const r = dehardenJs(src);
  ok(!r.code.includes("BLA_BIND_SCOPE_CHECK"), "bind-scope IIFE removed");
  ok(r.code.includes("real"), "real code kept");
  ok(r.report.bindScopeCheckRemoved >= 1, "bind-scope counter");
}

// --- real hardened fixture ---------------------------------------------------
{
  const src = readFileSync("test-fixtures/hardened/electron-bridge.js", "utf8");
  const r = dehardenJs(src, { filename: "electron-bridge.js" });
  ok(r.report.hardened === true, "real hardened flagged");
  ok(r.code.length < src.length * 0.2, `hardened ${src.length} -> ${r.code.length}`);
  ok(!r.code.includes("_interlockSafetyCorpus_"), "corpus gone");
  ok(!r.code.includes("labyrinthDispatch_"), "dispatch gone");
  ok(r.report.bytesOut === Buffer.byteLength(r.code, "utf8") || r.report.bytesOut === r.code.length, "bytesOut consistent");
}

// --- idempotent: cleaning cleaned output is a no-op ---------------------------
{
  const src = readFileSync("test-fixtures/hardened/electron-bridge.js", "utf8");
  const once = dehardenJs(src);
  const twice = dehardenJs(once.code);
  ok(twice.code === once.code, "idempotent second pass");
}

// --- counters shape ------------------------------------------------------------
{
  const r = dehardenJs("const x=1;\n");
  for (const k of ["removedOpaqueFalse", "injectedFunctionsRemoved", "decryptedStrings", "bytesIn", "bytesOut"]) {
    ok(typeof r.report[k] === "number", `report.${k} is number`);
  }
  ok(Array.isArray(r.report.mixedStatementsKept), "mixedStatementsKept array");
  ok(Array.isArray(r.report.renamedBindings), "renamedBindings array");
}

// --- bla_encrypt_strings stub recovery ----------------------------------------
// Real bla_encrypt_strings emission shape (MCP bla_encrypt_strings, seed-driven
// names): byte-table + keystream as CSV-split Number maps, single-arg decrypt
// function XORing them, _blaS/_blaT aliases, call sites replaced with F(idx).
// Names here are deliberately NOT the emitted ones — matching is structural.
{
  const ks = Array.from({ length: 64 }, (_, i) => (i * 37 + 11) & 0xff);
  const table = ["https://license.enclave.internal/v9", "tpm://attest?nonce"].map((s) =>
    Array.from(Buffer.from(s, "utf8")).map((b, i) => (b ^ ks[i % ks.length]) & 0xff));
  const src =
`var qTab_9=[${table.map((r) => `"${r.join(",")}".split(",").map(Number)`).join(",")}];
var qKs_4="${ks.join(",")}".split(",").map(Number);
function qDec_7(i){var e=qTab_9[i],k=qKs_4,o=new Uint8Array(e.length);for(var j=0;j<e.length;j++)o[j]=(e[j]^k[j%k.length])&255;return typeof Buffer!=="undefined"?Buffer.from(o).toString("utf8"):(typeof TextDecoder!=="undefined"?new TextDecoder().decode(o):String.fromCharCode.apply(null,Array.from(o)));}
var _qS=qDec_7;var _qT=qTab_9;
const URL=qDec_7(0);const NONCE=_qS(1);module.exports={URL,NONCE};
`;
  const r = dehardenJs(src);
  ok(r.report.hardened === true, "encrypt-strings stub: hardened flagged");
  ok(r.report.decryptedStrings === 2, `encrypt-strings: 2 strings recovered (got ${r.report.decryptedStrings})`);
  ok(r.code.includes('"https://license.enclave.internal/v9"'), "URL literal restored");
  ok(r.code.includes('"tpm://attest?nonce"'), "nonce literal restored");
  ok(!r.code.includes("qDec_7") && !r.code.includes("qTab_9") && !r.code.includes("qKs_4"), "stub machinery removed");
  ok(!r.code.includes("_qS") && !r.code.includes("_qT"), "aliases removed");
  const plain = dehardenJs("const a = 1;\n");
  ok(plain.report.hardened === false && plain.code === "const a = 1;\n", "plain source still passes through untouched");
}

// --- bla_encrypt_strings 3.2.6 per-entry keystream variant ------------------
// 3.2.6 deriveEntryKeystream: each table row decrypts with a salted keystream
// slice (kb=k[(j+i*31)%kl], ks=k[(i*7+(j>>2))%kl], out=e^(kb^((ks+i*73+j*19)&255))).
// The math is inlined in the stub — statically evaluable the same way.
{
  const ks = Array.from({ length: 72 }, (_, i) => (i * 53 + 7) & 0xff);
  const enc = (s, i) => Array.from(Buffer.from(s, "utf8")).map((b, j) => {
    const kb = ks[(j + i * 31) % ks.length], kx = ks[(i * 7 + (j >> 2)) % ks.length];
    return (b ^ (kb ^ ((kx + i * 73 + j * 19) & 255))) & 255;
  });
  const table = ["https://lic.internal/v10", "sk_live_derived_001"].map(enc);
  const src =
`var tabQ_2=[${table.map((r) => `"${r.join(",")}".split(",").map(Number)`).join(",")}];
var ksQ_8="${ks.join(",")}".split(",").map(Number);
function decQ_3(i){var e=tabQ_2[i],k=ksQ_8,kl=k.length,o=new Uint8Array(e.length);for(var j=0;j<e.length;j++){var kb=k[(j+i*31)%kl],kx=k[(i*7+(j>>2))%kl];o[j]=(e[j]^(kb^((kx+i*73+j*19)&255)))&255;}return typeof Buffer!=="undefined"?Buffer.from(o).toString("utf8"):(typeof TextDecoder!=="undefined"?new TextDecoder().decode(o):String.fromCharCode.apply(null,Array.from(o)));}
var _xS=decQ_3;var _xT=tabQ_2;
const A=decQ_3(0);const B=_xS(1);module.exports={A,B};
`;
  const r = dehardenJs(src);
  ok(r.report.hardened === true, "3.2.6 salted-keystream stub: hardened flagged");
  ok(r.report.decryptedStrings === 2, `3.2.6 salted: 2 strings recovered (got ${r.report.decryptedStrings})`);
  ok(r.code.includes('"https://lic.internal/v10"') && r.code.includes('"sk_live_derived_001"'), "3.2.6 salted: literals restored");
  ok(!r.code.includes("decQ_3") && !r.code.includes("tabQ_2"), "3.2.6 salted: stub machinery removed");
}

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
