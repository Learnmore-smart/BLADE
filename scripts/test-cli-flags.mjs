// E2E contract for the CLI flag surface — exit codes, flag conflicts,
// --dry-run side-effect freedom, --report -, stdin, --format overrides.
// Usage: node scripts/test-cli-flags.mjs
import { execFileSync, execSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const CLI = path.join(ROOT, "src", "cli.mjs");
const FIX = path.join(ROOT, "test-fixtures", "adversarial", "detect");
const WORK = path.join(ROOT, "dh3", "cli-flags");
rmSync(WORK, { recursive: true, force: true });
mkdirSync(WORK, { recursive: true });

let n = 0, bad = 0;
const ok = (cond, label) => { n++; if (!cond) { bad++; console.log("FAIL", label); } };
const run = (args, input) => spawnSync(process.execPath, [CLI, ...args], { input, encoding: "utf8" });
const out = (n2) => path.join(WORK, n2);

// --help / --version ---------------------------------------------------------
{
  for (const f of ["--help", "-h"]) {
    const r = run([f]);
    ok(r.status === 0 && r.stdout.includes("--dry-run"), `help ${f}`);
  }
  const r = run(["--version"]);
  ok(r.status === 0 && /^\d+\.\d+\.\d+/.test(r.stdout.trim()), "version prints semver");
}
// usage errors → exit 2 ------------------------------------------------------
{
  const cases = [
    ["--bogus-flag"],                                   // unknown flag
    ["--quiet", "--verbose", "-o", out("x"), path.join(FIX, "empty.js")], // conflict
    ["-o", out("a"), "-o", out("b"), path.join(FIX, "empty.js")],         // dup -o
    ["-o"],                                             // -o needs value
    ["--format"],                                       // --format needs value
    ["--format", "bogus", "-o", out("f"), path.join(FIX, "empty.js")],    // bad kind
    [path.join(FIX, "nonexistent-xyz.js"), "-o", out("g")],               // missing input
    ["-o", out("h")],                                   // no input at all
  ];
  for (const c of cases) {
    const r = run(c);
    ok(r.status === 2, `exit2 ${JSON.stringify(c).slice(0, 70)}`);
  }
}
// stdin contract -------------------------------------------------------------
{
  const src = readFileSync(path.join(FIX, "plain.ts"));
  const r1 = run(["-"], src);
  ok(r1.status === 2 && /-o/.test(r1.stderr), "stdin requires -o");
  const r2 = run(["-", "-o", out("stdin.js"), "--format", "js", "--quiet"], src);
  ok(r2.status === 0 && existsSync(out("stdin.js")), "stdin + --format works");
}
// --dry-run: no artifact, report flagged -------------------------------------
{
  const rep = out("dry.json"), dst = out("dry-out.js");
  const r = run([path.join(FIX, "empty.js"), "-o", dst, "--dry-run", "--report", rep, "--quiet"]);
  ok(r.status === 0, "dry-run exit 0");
  ok(!existsSync(dst), "dry-run writes no artifact");
  const j = JSON.parse(readFileSync(rep, "utf8"));
  ok(j.dryRun === true, "report.dryRun flag");
  ok(/dry-run/.test(j.note ?? ""), "dry-run note in report");
}
// --dry-run on sqlite (path-based scrubber → temp-file path) ------------------
{
  const dst = out("dry.db");
  const r = run([path.join(FIX, "real.db"), "-o", dst, "--dry-run", "--quiet"]);
  ok(r.status === 0 && !existsSync(dst), "dry-run sqlite writes nothing");
}
// --report - : JSON on stdout -------------------------------------------------
{
  const r = run([path.join(FIX, "empty.js"), "-o", out("rep.js"), "--report", "-"]);
  const j = JSON.parse(r.stdout.trim());
  ok(r.status === 0 && j.format === "js", "--report - emits parseable JSON");
}
// --quiet suppresses stdout report -------------------------------------------
{
  const r = run([path.join(FIX, "empty.js"), "-o", out("q.js"), "--quiet"]);
  ok(r.status === 0 && r.stdout.trim() === "", "--quiet silences stdout");
  // but an explicit `--report -` still wins — quiet only silences the dump
  const r2 = run([path.join(FIX, "empty.js"), "-o", out("q2.js"), "--report", "-", "--quiet"]);
  ok(r2.status === 0 && JSON.parse(r2.stdout).format === "js", "--report - overrides --quiet");
}
// --format override rescues extension-blind input ----------------------------
{
  const wasm = readFileSync(path.join(FIX, "valid.wasm"));
  const bin = out("renamed.bin"); writeFileSync(bin, wasm);
  const r = run([bin, "-o", out("w.out"), "--format", "wasm", "--quiet"]);
  ok(r.status === 0, "--format wasm on .bin");
  // kind alias: pcapng → pcap scrubber
  const r2 = run([path.join(FIX, "capture.pcapng"), "-o", out("p.out"), "--format", "pcapng", "--quiet"]);
  ok(r2.status === 0, "--format pcapng alias");
}
// duplicate --format / --report rejected --------------------------------------
{
  const r = run([path.join(FIX, "empty.js"), "-o", out("d"), "--format", "js", "--format", "js"]);
  ok(r.status === 2, "dup --format rejected");
  const r2 = run([path.join(FIX, "empty.js"), "-o", out("d2"), "--report", out("a"), "--report", out("b")]);
  ok(r2.status === 2, "dup --report rejected");
}
// Windows reserved device names + unwritable targets → exit 2 -----------------
{
  const src = path.join(FIX, "empty.js");
  for (const dev of ["NUL", "nul.txt", "CON", "aux", "com1", "lpt9"]) {
    const r = run([src, "-o", dev]);
    ok(r.status === 2, `reserved -o ${dev}`);
  }
  const r = run([src, "-o", WORK]); // output target is an existing directory
  ok(r.status === 2, "-o <directory> rejected");
  const r2 = run([src, "-o", out("e"), "extra-input.js"]); // second positional
  ok(r2.status === 2, "extra positional rejected");
}
// unknown-format error names an embedded payload signature when present -----
{
  const poly = out("polyglot.bin");
  writeFileSync(poly, Buffer.concat([Buffer.from("hello text\0"), Buffer.from("PK\x03\x04rest", "latin1")]));
  const r = run([poly, "-o", out("x.out")]);
  ok(r.status === 1 && r.stderr.includes("embedded 'zip' signature"), "unknown-format error names embedded payload");
  const plain = out("plain.bin");
  writeFileSync(plain, "just some text with no signatures\n");
  const r2 = run([plain, "-o", out("x2.out")]);
  ok(r2.status === 1 && !r2.stderr.includes("embedded"), "bare unknown-format error on signature-free input");
}
// --sweep-siblings: BLA decoy siblings beside the input ----------------------
{
  // real ELF + a planted bunfs decoy sibling (committed fixture shape)
  const elf = out("tool.elf"); writeFileSync(elf, readFileSync(path.join(FIX, "blob-elf.bin")));
  const sib = elf + ".bunfs-snapshot";
  writeFileSync(sib, readFileSync(path.join(FIX, "app.bunfs-snapshot")));
  const report = (r) => JSON.parse(r.stdout);

  // without the flag: reported, sibling untouched
  const before = readFileSync(sib);
  const r1 = run([elf, "-o", out("s1.out"), "--report", "-", "--quiet"]);
  const d1 = report(r1).siblingDecoys?.[0];
  ok(r1.status === 0 && d1?.kind === "bunfs-snapshot" && /reported/.test(d1.action ?? ""), "sibling reported without flag");
  ok(readFileSync(sib).equals(before), "sibling untouched without flag");

  // with the flag: tombstoned in place, decoy bytes gone
  const r2 = run([elf, "-o", out("s2.out"), "--report", "-", "--quiet", "--sweep-siblings"]);
  const d2 = report(r2).siblingDecoys?.[0];
  ok(d2?.action === "tombstoned" && readFileSync(sib).toString("latin1").includes("[BLADE]"), "sibling tombstoned with flag");

  // dry-run + flag: reports would-tombstone but writes nothing — restore decoy first
  writeFileSync(sib, readFileSync(path.join(FIX, "app.bunfs-snapshot")));
  const r3 = run([elf, "-o", out("s3.out"), "--report", "-", "--quiet", "--sweep-siblings", "--dry-run"]);
  const d3 = report(r3).siblingDecoys?.[0];
  ok(d3?.action === "would-tombstone" && readFileSync(sib).equals(before), "dry-run sibling: reported, not written");

  // project-level run records in the input's directory are discovered too
  const dir = out("proj"); mkdirSync(dir, { recursive: true });
  const bin = path.join(dir, "tool.elf"); writeFileSync(bin, readFileSync(path.join(FIX, "blob-elf.bin")));
  writeFileSync(path.join(dir, "integrity-coverage.json"), readFileSync(path.join(FIX, "integrity-coverage.json")));
  const r4 = run([bin, "-o", out("s4.out"), "--report", "-", "--quiet"]);
  const cov = report(r4).siblingDecoys?.find((d) => /integrity-coverage/.test(d.path));
  ok(cov?.kind === "bla-manifest" && /reported/.test(cov.action ?? ""), "dir-level run record discovered");
}

console.log(`\n${n - bad}/${n} cli-flags checks passed`);
process.exit(bad ? 1 : 0);
