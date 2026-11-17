// Focused checks for scrubNative's BLA 3.2.6 ELF64 `.enclave` mapped-segment
// reversal. Builds a minimal ET_DYN .so + the injected shape in-memory.
//   injected .enclave PT_LOAD + relocated e_phoff/e_shoff -> BYTE-EXACT restore
//   .enclave without RTTI signature                        -> kept (honest note)
//   plain .so                                              -> passthrough
// Usage: node test-fixtures/adversarial/native/check-elf-enclave.mjs
import { scrubNative } from "../../../src/trailer.mjs";

let pass = 0, fail = 0;
const ok = (name, cond, extra = "") => { cond ? pass++ : (fail++, console.log("FAIL", name, extra)); };

function mkSo() {
  const eh = Buffer.alloc(0x200);
  eh.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  eh.writeUInt16LE(3, 16); eh.writeUInt16LE(0x3e, 18); eh.writeUInt32LE(1, 20);
  eh.writeBigUInt64LE(0x1000n, 24); eh.writeBigUInt64LE(64n, 32); eh.writeBigUInt64LE(0x200n, 40);
  eh.writeUInt16LE(64, 52); eh.writeUInt16LE(56, 54); eh.writeUInt16LE(3, 56);
  eh.writeUInt16LE(64, 58); eh.writeUInt16LE(3, 60); eh.writeUInt16LE(2, 62);
  const ph = (t, off, va, fs, ms, fl, al) => { const p = Buffer.alloc(56); p.writeUInt32LE(t, 0); p.writeUInt32LE(fl, 4); p.writeBigUInt64LE(BigInt(off), 8); p.writeBigUInt64LE(BigInt(va), 16); p.writeBigUInt64LE(BigInt(va), 24); p.writeBigUInt64LE(BigInt(fs), 32); p.writeBigUInt64LE(BigInt(ms), 40); p.writeBigUInt64LE(BigInt(al), 48); return p; };
  eh.fill(ph(1, 0, 0x1000, 0x180, 0x180, 5, 0x1000), 64);
  eh.fill(ph(2, 0x180, 0x1180, 0x40, 0x40, 6, 8), 64 + 56);
  eh.fill(ph(6, 64, 0x1040, 168, 168, 4, 8), 64 + 112);
  eh.writeBigUInt64LE(4n, 0x180); eh.writeBigUInt64LE(0x1234n, 0x188);
  const names = Buffer.from("\0.dynamic\0.shstrtab\0"); names.copy(eh, 0x1c0);
  const sh = Buffer.alloc(3 * 64);
  const wr = (i, no, t, fl, off, sz) => { const b = i * 64; sh.writeUInt32LE(no, b); sh.writeUInt32LE(t, b + 4); sh.writeBigUInt64LE(BigInt(fl), b + 8); sh.writeBigUInt64LE(BigInt(off + 0x1000), b + 16); sh.writeBigUInt64LE(BigInt(off), b + 24); sh.writeBigUInt64LE(BigInt(sz), b + 32); };
  wr(1, 1, 6, 3, 0x180, 0x40); wr(2, 10, 3, 0, 0x1c0, names.length);
  return Buffer.concat([eh, sh]);
}

// Reproduce injectMappedElf64DecoySegment (BLA 3.2.6 native.js:674)
function inject326(plain, payload) {
  const segOff = 0x1000; // alignUp(704, page)
  const newPhnum = 4, newPhTableBytes = 4 * 56, enclaveRelOff = 0xe0;
  const enclaveOff = segOff + enclaveRelOff;
  const phdrs = Buffer.alloc(newPhTableBytes);
  plain.copy(phdrs, 0, 64, 64 + 3 * 56);
  phdrs.writeBigUInt64LE(BigInt(segOff), 2 * 56 + 8);   // PT_PHDR updated
  phdrs.writeBigUInt64LE(0x2000n, 2 * 56 + 16); phdrs.writeBigUInt64LE(0x2000n, 2 * 56 + 24);
  phdrs.writeBigUInt64LE(BigInt(newPhTableBytes), 2 * 56 + 32); phdrs.writeBigUInt64LE(BigInt(newPhTableBytes), 2 * 56 + 40);
  const np = Buffer.alloc(56); np.writeUInt32LE(1, 0); np.writeUInt32LE(5, 4);
  np.writeBigUInt64LE(BigInt(segOff), 8); np.writeBigUInt64LE(0x2000n, 16); np.writeBigUInt64LE(0x2000n, 24);
  np.writeBigUInt64LE(BigInt(enclaveRelOff + payload.length), 32); np.writeBigUInt64LE(BigInt(enclaveRelOff + payload.length), 40); np.writeBigUInt64LE(0x1000n, 48);
  np.copy(phdrs, 3 * 56);
  // extended shstrtab (orig + ".enclave\0") then shdr table with .enclave entry
  const names = Buffer.from("\0.dynamic\0.shstrtab\0.enclave\0");
  const shstrOff = enclaveOff + payload.length;
  const shoff = shstrOff + names.length;
  const sh = Buffer.alloc(4 * 64);
  plain.copy(sh, 0, 0x200, 0x200 + 3 * 64); // all 3 orig entries
  sh.writeBigUInt64LE(BigInt(shstrOff), 2 * 64 + 24); sh.writeBigUInt64LE(BigInt(names.length), 2 * 64 + 32); // .shstrtab relocated
  const e3 = 3 * 64; sh.writeUInt32LE(20, e3); sh.writeUInt32LE(1, e3 + 4); sh.writeBigUInt64LE(6n, e3 + 8);
  sh.writeBigUInt64LE(0x2000n + BigInt(enclaveRelOff), e3 + 16); sh.writeBigUInt64LE(BigInt(enclaveOff), e3 + 24); sh.writeBigUInt64LE(BigInt(payload.length), e3 + 32);
  const eh = Buffer.from(plain);
  eh.writeBigUInt64LE(BigInt(segOff), 32); eh.writeBigUInt64LE(BigInt(shoff), 40);
  eh.writeUInt16LE(4, 56); eh.writeUInt16LE(4, 60);
  const pad = Buffer.alloc(segOff - plain.length);
  const interPad = Buffer.alloc(enclaveRelOff - newPhTableBytes);
  return Buffer.concat([eh, pad, phdrs, interPad, payload, names, sh]);
}

const plain = mkSo();
const payload = Buffer.from("\0.enclave\0_ZTS31EnclaveRing0AttestationVerifier\0decoy x86 islands\0", "latin1");
const hardened = inject326(plain, payload);

let r = scrubNative(hardened);
ok("injected .enclave byte-exact restore", r.buffer.equals(plain), `len ${r.buffer.length}`);
ok("reports elf-enclave-segment decoy", r.report.decoys.some(d => d.kind === "elf-enclave-segment"), JSON.stringify(r.report.decoys));
ok("e_phoff restored", r.buffer.readBigUInt64LE(32) === 64n);
ok("phnum/shnum restored", r.buffer.readUInt16LE(56) === 3 && r.buffer.readUInt16LE(60) === 3);

// .enclave section present but NO RTTI signature -> keep payload, honest note
const noSig = inject326(plain, Buffer.from("\0.enclave\0legit SGX enclave code blob\0"));
r = scrubNative(noSig);
ok("unsigned .enclave retained", r.buffer.length === noSig.length, `len ${r.buffer.length}`);

// corrupt the copied phdr table -> copy invariant fails -> keep
const corrupt = Buffer.from(hardened); corrupt[0x1000] = 0x99;
r = scrubNative(corrupt);
ok("phdr-copy mismatch retained", r.buffer.length === corrupt.length && !r.report.elfEnclaveSegmentRemoved, `len ${r.buffer.length}`);

// plain passthrough
r = scrubNative(Buffer.from(plain));
ok("plain .so passthrough", r.buffer.equals(plain) && !r.report.elfEnclaveSegmentRemoved);

// trailer-only ET_DYN (dep-v0 markerless append, no mapped section)
const trailed = Buffer.concat([plain, Buffer.from("\0.dep-v0\0/rustc/0123456789abcdef0123456789abcdef01234567/library/core/src/enclave_guard.rs\0.dep-v0\0", "latin1")]);
r = scrubNative(trailed);
ok("markerless .dep-v0 trailer cut on ET_DYN", r.buffer.equals(plain), `len ${r.buffer.length}`);

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
