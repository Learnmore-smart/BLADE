// Embedded-payload sniffing — leaf module, no BLADE imports, so both
// detect.mjs (binary routing) and js-deharden.mjs (text pipeline) can use
// it without an import cycle.

/** Scan (decoded) source or raw bytes for an embedded binary payload
 *  signature — zip/elf/wasm/dex magics that survive UTF-8 decoding past
 *  offset 0. Used to flag text+binary polyglots that carry no BLA evidence,
 *  and to enrich unknown-format diagnostics.
 *  @param {string|Buffer} source @returns {{kind:string,offset:number}|null} */
export function sniffEmbeddedPayload(source) {
  // Accept Buffer too — callers from binary paths shouldn't need to
  // know the probe is string-based (latin1 preserves byte values 1:1).
  const text = typeof source === "string" ? source
    : Buffer.isBuffer(source) ? source.toString("latin1") : "";
  const sigs = [
    ["zip", "PK\x03\x04"], ["elf", "\x7fELF"], ["wasm", "\x00asm"], ["dex", "dex\n035"],
  ];
  for (const [kind, sig] of sigs) {
    const at = text.indexOf(sig);
    if (at > 0) return { kind, offset: at };
  }
  return null;
}
