# Changelog

All notable changes to BLADE are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `--sweep-siblings` — the CLI discovers BLA decoy siblings planted
  beside the input (`<input>.bunfs-snapshot`, `.bla-sidecar.v1.json`,
  `.bla-manifest.json`), always reports them in
  `report.siblingDecoys[]`, and tombstones them in place under the
  flag; `--dry-run` reports `would-tombstone`.
- `scripts/bla-self-audit.mjs` — the adversary's own scorer as a gate:
  `bla audit --json` + `bla verify --json` on protect→clean pairs must
  flip (BLA_PROTECTED→UNPROTECTED, defenseScore 92→2). 25/25 wired
  into verify-all + CI.
- `detectDetailed(buf, ext)` — structured `{kind, embedded}` variant
  of `detect()`; `sniffEmbeddedPayload` relocated to zero-import leaf
  `src/embedded.mjs` (re-exported by js-deharden for back-compat).
- `scripts/vendor-bla.mjs` — reproducible vendor bootstrap: installs
  pinned `bla-agents@3.2.4` then junctions/copies it into `vendor/bla/`
  (the layout every harness probes). `npm i --prefix vendor` alone
  produced the wrong shape.
- `scripts/make-hardened.mjs` (`npm run fixtures:harden`) — the missing
  hardened-corpus generator: sweeps real `bla protect --intensity
  bankrupt` over all `test-fixtures/plain` artifacts.
- `verify-all` generated-corpus preflight — suites reading the
  gitignored corpora skip with guidance instead of ENOENT crashes.
- CLI unknown-format rejections name embedded payloads
  (`embedded 'zip' signature @11`) via `sniffEmbeddedPayload`.

### Fixed

- `make-fixtures.mjs` no longer requires `vendor/bla/examples/` (absent
  from the npm tarball) — inlines an equivalent bridge fixture.
- `dex`/`zip` adversarial runners self-invoke `gen-fixtures.mjs` when
  the gitignored `out/` dir is missing — fresh clones no longer crash.
- Full worktree-validated bootstrap: clean clone → `npm ci` →
  `vendor-bla` → `fixtures` → `fixtures:harden` → 55/55 suites.

### Added

- `scripts/fuzz-js.mjs` — 400-round seeded AST-level mutation fuzzer for
  the JS de-hardener (statement splice/dup, vocabulary injection, fake
  bind-scope IIFEs, opaque-guard wraps, mid-token truncation). Contract:
  never throw, shaped result, output parses when input parses.
- `scripts/test-anomaly.mjs`, `test-evaluator.mjs`,
  `test-name-recovery.mjs`, `test-precision.mjs`, `test-canonical.mjs` —
  91 module-level unit checks over the scoring/repair/recovery helpers.
- `report.mixedStatementsKept` (+ `mixedStatementsKeptTruncated`) —
  conservative mixed injected+real statement keeps are now listed with
  previews (capped at 200).
- `bla-weave-plan/v1` workorder detection → bla-manifest tombstone with
  `weaveTargets`/`overallStatus`.
- Robustness crash-regression probes for the duplicate block-scoped
  declaration traverse crash (top-level/nested/destructured shapes).
- CI: 5 → 10 gated steps (detect corpus, unit suites, fuzzer, asar,
  idempotency).

### Added

- `sniffEmbeddedPayload` — marker-free `.js` files with appended
  zip/elf/wasm/dex payloads are reported as polyglots (kind + offset,
  bytes kept verbatim) instead of silently passing through.
- Content rescue sniffs in `detect()` for renamed artifacts:
  `emit-headers` decoys (`BLA_SHIELD_H` + `enclave_tarpit_`), sourcemap
  spec shape, HTML doctype/html openers, XML plist declarations.
  4 renamed corpus fixtures; corpus at 99 fixtures / 198 checks.
- `readU32Leb`/`writeU32Leb` exported — bounds-safe ULEB128 primitives
  (5-byte cap, EOF-tolerant read returning [value, endOffset]).
- `report.dryRun` — global flag on every route under `--dry-run`.
- `report.appendedPayload` on marker-free JS polyglot passthroughs.
- Unit suites: `test-manifest` (23), `test-salvage` (28),
  `test-gates` (31), `test-sidecar` (17), `test-fuses` (18),
  `test-leb` (16), `test-ev-fold` (84), `test-deharden-api` (25),
  `test-shield-matrix` (63), `test-text-scrub` (15).
- Structural fuzzers: `fuzz-asar` (255), `fuzz-plist` (239),
  `fuzz-wasm` (608). verify-all now gates **45 suites**.
- `--format` kind list printed in `--help`; `bla-config` added to
  `KNOWN_KINDS`; stdin-"unknown" error suggests `--format`.

### Fixed

- `detectEvmPad(null)` crashed on the default parameter before the
  null guard evaluated.
- `inspectBunfsSnapshot(empty)` classified as `appended-trailer`
  (`end===0===length`) — now `malformed`.
- CLI no longer overwrites specific non-hardened notes (unparseable,
  embedded payload) with the generic passthrough note.
- `dehardenJs` emits the generic passthrough note itself so library
  consumers get it, not just the CLI.
- `dehardenJs` no longer throws `TypeError: Duplicate declaration` on
  parse-tolerated conflicting block-scoped decls (pre-detected via a
  manual lexical walk; legal `var` redecls still pass through).
- Both `generate` emission sites fall back to pristine-source passthrough
  on adversarial node shapes instead of throwing.
- `recoverWasmExports(null)` no longer throws (the last exported helper
  that could crash on degenerate input).
- `index.d.mts`: six drifted declaration shapes corrected
  (`scoreSqliteObjects`, `beamLoneDecoyScore`, `neutralizePyLiteralMarkers`,
  `detectOpaqueSeedVariants`, `RuntimeCounterShield`, `makeEvaluator`,
  `inspectBlaManifest`, `DetectedKind`).

### Added

- `scripts/fuzz-detect.mjs` — detection-surface mutator: 106 corpus
  fixtures × 6 mutations × extension-variants through `detect()` +
  companion probes (`sniffEmbeddedPayload`, `bunfsGraphEnd`,
  `looksLikeZip`, `jvmClassLooksValid`, `scoreStructuralAnomaly`).
  2520 checks; routing never throws, always returns a known kind.
- `scripts/test-contract.mjs` — all 58 public exports probed with null
  first args; raw property-access crashes are permanent failures.
- `scripts/test-cli-flags.mjs` — 33 flag e2e checks (exit-2 contracts,
  conflicts, reserved device names, stdin/`-o` pairing, `--dry-run`,
  `--report -` precedence over `--quiet`, `--format` + pcapng alias).
- Detect corpus completed: every `KNOWN_KINDS` route now has fixtures —
  106 fixtures / 212 route+CLI checks (added il2cpp, pcapng, uf2,
  sidecar-note, bunfs-snapshot + real `emit-headers` artifacts).
- `robustness.mjs` widened to `inspect*`/anomaly helpers — 316 probes.
- `audit-detect.mjs` gates by default (exits 1 on crash/misroute/
  trailer-survival); `--info` for exploratory runs. Wired into
  verify-all + CI. verify-all now gates **55 suites**.
- `blaEmissionShapeHints()` exported — shared cheap prefilters for
  marker-free BLA emission shapes (encrypt-strings stub, self-seal,
  bind-scope, asar preamble); every container member gate (HTML
  scripts, ZIP/ASAR `.js` members, sourcemap companions) now accepts
  marker OR emission-shape hints.
- `scripts/fuzz-zip.mjs` (1156), `fuzz-sqlite.mjs` (290),
  `fuzz-native.mjs` (1297), `fuzz-formats.mjs` (1920) — every scrubber
  now sits under dedicated or shared mutation coverage.
- Real-emission fixtures: `src-10-bind-scope.js` (actual
  `applyBindScope` output), `case9-encrypt-strings.html` (actual
  `bla_encrypt_strings` output).

### Fixed

- `writeU32Leb` silently wrapped out-of-range input (`-1`→`0xFFFFFFFF`,
  `2**32`→`0`, `NaN`→`0`, `1.5`→`1`) — range-validated with a typed
  RangeError; `readU32Leb` rejects negative offsets.
- API input contract normalized: all public exports fail fast with a
  typed `TypeError` naming the expected input via shared
  `requireInput` guards — no more raw `Cannot read properties of null`.
- `audit-detect` `NATIVE_TRAILER` was a `|`-separated synthetic BLA
  never emits — replaced with the real `\0[BLA-NATIVE-SHIELD-V1]\0`
  + sibling-record shape; EXPECT map synced on 15 stale entries.
- Fixture-generator churn: `real.db` regenerated every audit run
  (header-counter drift → dirty tree); sqlite suite `freshDb` wiped
  committed WAL sidecars — both now preserve committed bytes.
- `report.dryRun` + "no artifact written" note land on every route.
- `idempotency` `normalize()` RangeError on short non-sqlite `.db`
  passthroughs masked as SKIP — fixed (164 idempotent, 0 unstable).
- `scrubSqlite` unguarded `VACUUM` crashed on read-only dbs (scrambled
  version bytes, permissions) — degrades to a report note.
- `dehardenJs` `finishEarly` reported `hardened:false` on files it had
  just decrypted — now flips true when machinery was removed.
- Marker-free emission shapes (encrypt-strings/bind-scope output)
  survived inside HTML `<script>`, ZIP members, ASAR entries — their
  `looksBlaHardened` gates required marker vocabulary the stub doesn't
  carry; unified via `blaEmissionShapeHints`.

### Security

- Self-hardening pass over every parser and the CLI (hostile artifacts are
  attacker-controlled input): ASAR `.unpacked` member paths sanitized in
  both directions (traversal/absolute/drive-letter rejected); ELF extended
  section numbering, PE optional-header magic, PYC `marshalSkip`/`weaveScan`
  counts all bounds-checked — malformed inputs now yield controlled reports
  instead of `RangeError` crashes; ASAR `integrity.blockSize` validated
  against runaway loops; `inputSha256` hashed on pristine bytes before any
  in-place mutation; unhardened `.js` passthrough is byte-exact (no UTF-8
  re-encode); `--report` cannot clobber input/output; extra positional
  args rejected; `-o` writes create dirs and report errors; Windows
  reserved device names rejected as output paths; plist nested-key removal
  backreference fixed (`\2`→`\1`); malformed WASM section lengths surfaced
  as notes instead of silent desync.

### Added

- CI workflow running the core verification plus the JS and BLA 3.2.4
  adversarial suites, with `bla-agents@3.2.4` vendored from npm at job time.
- `CONTRIBUTING.md` documenting the evidence-driven recovery contract.
- `src/index.mjs` library entry point — the full scrubber/recovery API is
  importable as `import { detect, scrubNative } from "blade"`.
- `src/detect.mjs` — format routing extracted from the CLI.
- `scripts/robustness.mjs` — degenerate/truncated/bit-flipped inputs through
  all 21 scrubbers; format-rejection throws are legal, anything else is a bug.
- `scripts/test-detect.mjs` — 37 synthetic-buffer routing unit tests.
- `scripts/verify-all.mjs` — consolidated suite matrix (`npm run test:all`),
  with vendor-dependent suites gated on `vendor/bla` presence.
- CLI flags: `--help`, `--version`, `--quiet`, `--verbose`, `--dry-run`
  (analyze + report without writing artifacts).
- `report.suspiciousKeys` on plist scrubbing — BLA-prefixed keys outside the
  known emission set are surfaced instead of silently kept.
- PCAP: pcapng block walk — decoy EPB/SPB/PB blocks are dropped; markers
  inside structural blocks (SHB/IDB/options) are flagged but kept.
- `report.inputSha256` + `report.inputSize` — provenance on every report.
- JSDoc across the full public API surface (all 50 exports).
- `.gitattributes` (LF for source, verbatim `-text` for `test-fixtures/`),
  `.editorconfig`, `CHANGELOG.md`.
- npm script per adversarial suite (`npm run test:<format>`).
- `scripts/live-matrix.mjs` — end-to-end harness running the real vendored
  `bla-agents@3.2.4` CLI: `protect` → BLADE clean → verify at all four
  intensities plus the opt-in decoy-flag pass, `protect` output re-protected
  (double-harden) on JS/WASM, `bla audit` exposure scoring on cleaned JS,
  and WASM compile assertions. 370/370 checks.
- Multi-layer recovery: every resolved BLA seed is bound into the evaluator
  environment and folded into opaque predicates (double/triple-harden);
  corpus discovery runs in source order so later corpora can reference
  earlier seeds; still-referenced seeds rebind as folded constants.
- BLA decoy-data removal behind the generic-suffix name gate: tagged
  `evidenceLedger_*`/`grpcServiceMirage_*`/`systemDiagnosticLog_*`/
  `canaryCredentialHoneypot_*`, `bpeSink_*` token-amplifier tables, EV-TEE
  diagnostic records, frida shadow-ring `{epoch, slots}` objects, and
  tarpit pid-seed declarations.
- v324 suite: real BLA 3.2.4 showcase fixtures extracted from
  `vendor/bla/dist/engine/benchmark.js` (dx-ball, license-validator).

### Fixed

- `scrubNative` whole-section `fill(0)` destroyed real bytes when BLA
  appended its marker after legitimate `.go.buildinfo`/`.isolate` content
  (BLA's own ELF fixture) — now zeroes only from the first marker and also
  covers BLA's planted `\xff Go buildinf:` magic prefix.
- `scrubGguf` left BLA's trailing NUL filler after stripped decoy KVs — now
  trimmed when `tensorCount=0` and decoys were dropped.
- `scrubSafetensors` re-emitted an empty `__metadata__` after dropping all
  its decoy keys — the block is omitted entirely now.
- `scrubJvm` returned after cutting the trailer without processing a
  stuffed constant pool (double-harden both appends and stuffs) — the
  trimmed buffer now feeds CP decoy-drop/neutralize; degenerate all-decoy
  classes process before the validity gate.
- `scrubDex` `ERR_OUT_OF_RANGE` on double-hardened inputs (marker searched
  in the uncut buffer but filled into the cut one).
- `scrubWasm` double-harden export floods — decoys aliasing the same
  `(kind,idx)` as real exports dedup when the module is proven hardened.

- `scrubAsar` crashed with a raw `JSON.parse` error on truncated/corrupt
  archives — now keep+flags like every other scrubber.
- `scrubWasm`/`scrubGguf` threw on bad magic — now keep+flag passthrough.
- `scrubPlistXml` required a strict `</key>\n<value>` layout — odd layouts
  (same-line, blank-line, comment-separated, `<date>`/`<array>` values,
  lone-CR line endings) left decoys behind. All covered now.
- `scrubPlistXml` missed `[]` subsets on single-quoted DOCTYPE ids.
- CLI `-o out.js in.js` misread the output path as the input.
- Importing the package executed the CLI (`main` pointed at `cli.mjs`);
  `cli.mjs` now self-gates on direct invocation.
- plist/py harnesses hardcoded machine-specific python paths — both now
  probe `BLADE_PYTHON`/`py`/`python3`/`python` and skip gracefully.
- `scrubPcap` rejected big-endian *nanosecond* pcaps (0xa1b23c4d BE) —
  they now parse and decoy packets are dropped correctly.
- `scrubSqlite` copied only the main DB file — committed-but-uncheckpointed
  rows in a `-wal` sidecar were silently lost. The WAL is now copied,
  checkpointed into the output, and journal mode restored to DELETE so the
  artifact is one self-contained file.
- `.gitattributes` initially normalized `test-fixtures/` `.py` files,
  destroying the CRLF-preservation property under test; the fixture tree is
  now stored verbatim.

### Changed

- `.gitignore` now excludes BaiduYun (and generic cloud-sync) sidecar
  artifacts.

## [1.0.0] — initial public release

### Added

- Format-detecting de-hardening CLI covering JS, ASAR, WASM, SQLite,
  safetensors, GGUF, ELF/Mach-O/PE, DEX, il2cpp, .NET, EVM, PTX, JVM class,
  plist (XML+binary), PCAP/PCAPNG, UF2, BEAM, PYC, ZIP/APK, Python source,
  HTML, sourcemaps, C/C++/Rust/Go shield headers, Bun standalone snapshots,
  and sidecar-entangle notes.
- JavaScript AST de-hardening: containment-corpus digest resolution, opaque
  seed parity (all three BLA test shapes incl. 3.2.4 `.every(...)`
  entanglement), injected-machinery removal, `encryptStrings` stub decoding
  for the ≤3.2.2 and 3.2.4 keystreams, template-literal reconstruction,
  self-seal `measureIntegrity` stripping, ASAR/plain-JS sidecar preamble
  removal.
- `src/recovery/` layer: canonical fuse/source-map restoration, runtime
  counter-shield emission (Frida/CDP/TEE), evidence-based name recovery for
  JS locals and WASM exports, Python literal+comment marker neutralization,
  guarded orphan-machinery sweep, SQLite/BEAM suspicion scoring, PCAP tail
  salvage, EVM reachable-prefix pad split, ZIP member salvage, bounded DEX
  repair, APK metadata preservation, signature-free structural-anomaly
  scoring.
- PE `.enclave` mapped-section strip with SGX guard + zero-slack cleanse
  (BLA 3.2.4), byte-exact on real fixtures.
- Python sidecar preamble splice (`__bla_hashlib` block) — byte-exact.
- Adversarial fixture corpus across 20+ formats, all generated by real
  `bla-agents` releases (3.2.2 + 3.2.4), with per-suite runners.
- Honest recovery grading in every report: exact / canonical / inferred /
  salvage / keep+flag / unrecoverable.
