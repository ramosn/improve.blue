# mldsa44-verify v2: platform backends, 32-byte messages, wall time (plan)

Decided by Ryan, 2026-12-11 (last three after the spikes):

1. Change `mldsa44-verify` **in place**. Build it on branch `mldsa44-asm`; **do not deploy** (no
   PR merge, no results reset) until Ryan says. The challenge is live with entrants (six people,
   nine landed patches by the evening of 2026-12-11), so deploying resets their records.
2. Platform-specific backends are allowed, as the C behind today's builtins already does, and the
   baseline enables them: mldsa-native v2.1.0 with its native backends.
3. Rank by wall time on one core, as a `speedup` (cb 0.6.3 cannot rank absolute µs: Preflight's
   A/A band is fixed around 1.0 and the baseline's two runs must agree on the absolute value, while
   runner CPUs differ by up to 50%). µs per verify is printed as a secondary metric. (Since the
   review the time is the CPU time of sandboxed child processes: "After the review".)
4. 32-byte messages only. Variable length is a separate challenge, later.
5. x86_64 may use AVX2 and POPCNT (mldsa-native's backend needs exactly these; no current builtin
   uses AVX, so this goes beyond precedent, knowingly), plus BMI1/BMI2/ADX as blst does. No
   AVX-512. aarch64: ARMv8.0 AdvSIMD; no SHA3-extension instructions (Valgrind 3.22 cannot run
   them, and they were slower on the arm runner).

## Spike results (2026-12-11, checked against run logs and sources)

- Valgrind on native backends (runs 48872808622, 48873413242): memcheck, the constant-time check,
  Callgrind and the stack guard work unchanged on mldsa-native's AVX2 and aarch64 backends. The
  ct check passes with the same five declassify sites as the portable baseline, all in C. Native
  UseHint is branch-free assembly (no rewrite needed). The x86 backend needs only `-mavx2` and
  uses `popcnt`. Native object: only memcpy/memset undefined, no writable data, no constructors,
  no runtime CPU detection. Stack about 29 KB. µs per verify (gcc): native 34.5 / 31.6 / 31.2 on
  Xeon 8573C / EPYC 7763 / Neoverse-N2; portable 79.8 / 82.8 / 52.9. clang is 15-28% faster than
  gcc on the native build: the scored compiler stays gcc-13. The arm runner (`ubuntu-24.04-arm`)
  has gcc-13 and clang-18; today's judge passes there. Spike code:
  `/Users/ryan/auto-research/cardano-pq-spike-native/spike/` (`entry.c`, `patch.py`, `config.h`,
  `run.sh`).
- cb 0.6.3: `direction = "minimise"` parses but Preflight fails and records mix machines. Rank
  `speedup`; bench prints `us_per_verify` too. Accept's comparison against the record is same
  machine, same job, sequential (cb builds the record's tree and scores it after the candidate);
  bench only ever sees its own workspace. `wall_speedup` is the key the PR comment prints.
- Vectors: none of the five official vectors has a 32-byte message. Wycheproof
  `testvectors_v1/mldsa_44_verify_test.json` at C2SP/wycheproof
  c0cfeee0654850a5f407628a00381e6e685227cd (sha256 f70759c9...9d0e, Apache-2.0) has 51 cases with a
  32-byte message and no context: 5 invalid (tcId 15-19, hint encodings) and 46 valid.
- Other builtins: blst uses x86_64/aarch64 assembly with runtime-detected ADX/BMI2/SHA and
  `-mno-avx`; libsodium's Ed25519 verify is portable C; libsecp256k1 0.3.2 uses plain x86_64 asm.
- Wall-time noise on the runner (40 VMs, 5 CPU models): a paired 12-block A/A comparison has an
  sd of 12-17 bips (worst 117 of 240); code placement alone moves the same code by up to 3.5%
  (portable) and 9% (AVX2) depending on CPU model, hence four layout phases; a busy SMT sibling
  slows a verify 1.6-1.9x; per case median of 10 passes then the mean over cases (a max term was
  2-3x noisier; the slowest case is 1.03-1.04x the mean). Native-path µs per verify: EPYC 9V45
  20.8, Xeon 6975P-C 23.2, EPYC 9V74 24.0, Xeon 8573C 26-32, EPYC 7763 29.2; Neoverse-N2 ~31.
  Constants in `judge/harness/src/judge.rs`; `min_improvement_bips = 100`.

## Contract (fixed; the work packages build against it)

**Header `pqverify.h`** (frozen; three byte-identical copies as today):

```c
int mldsa44_verify(const uint8_t pk[1312], const uint8_t msg[32], const uint8_t sig[2420]);
int mldsa44_verify_x86_64(const uint8_t pk[1312], const uint8_t msg[32], const uint8_t sig[2420]);
int mldsa44_verify_aarch64(const uint8_t pk[1312], const uint8_t msg[32], const uint8_t sig[2420]);
```

`mldsa44_verify` is required and portable. The other two are optional, defined only by the arch
directory of that name. All return 1 for a valid signature (FIPS 204 pure mode, empty context,
M' = 00 00 msg) and 0 otherwise. `PQV_DECLASSIFY` unchanged.

**Source tree `src/`**:
- Portable part: every file outside `src/x86_64/` and `src/aarch64/`. Today's rules unchanged.
  Units: the top-level `src/*.c`.
- `src/x86_64/` and `src/aarch64/`: units are that directory's top-level `*.c` and `*.S` files.
  They may include `immintrin.h` (x86_64) / `arm_neon.h` (aarch64) and any file of `src/` by
  relative path. `.S` is preprocessed GNU assembler (AT&T or `.intel_syntax` on x86). Inline `asm`
  stays refused in every `.c` file.
- A build for architecture A compiles the portable units with today's flags and A's directory (if
  present) with the same flags plus, on x86_64, `-mavx2 -mpopcnt -mbmi -mbmi2 -madx`; aarch64 adds
  nothing. The other architecture's directory is not compiled, only policy-scanned and
  cross-assembled.
- Every build variant (gcc, clang, asan, ct) links both parts into one object; kept globals are
  `mldsa44_verify` and, when the directory defines it, `mldsa44_verify_<A>`.

**Driver** (`judge/c/runner.c`): case encoding is `pk[1312] ‖ sig[2420] ‖ msg[32]`, 3,764 bytes a
case, no length prefix. A new first argument selects the path: `portable` or `native`. `native`
calls `mldsa44_verify_<A>` when the object defines it (weak reference) and the CPU has the ISA (the
driver checks: AVX2, POPCNT, BMI1, BMI2, ADX via cpuid + xgetbv on x86_64; nothing on aarch64);
when the object has no native entry, `native` is the portable path; when the CPU lacks the ISA it
exits with the runner's own failure code (infra). `pqv_measured` stays the measured frame.

**Verdicts**: every verify check runs on both paths (once when there is no native entry). The
scored path is `native`. Bench prints `speedup` (reference native-path time / candidate
native-path time, same run, interleaved), `us_per_verify`, `reference_us_per_verify`,
`portable_us_per_verify`, `wall_speedup` (= `speedup`), `guard`, Callgrind instructions of the
scored path, `implied_cpu_units`, `cpu_model`. `guard = "regressed"` when the candidate's portable
path is more than 8% slower than the reference's portable path.

## Work packages (files owned)

- **WP1 baseline**: `judge/vendor/trim-mldsa-native.py`, `baseline/`, `reference/`,
  `judge/c/include/pqverify.h`. Portable part adapted to the 32-byte interface; native parts
  `src/x86_64/` and `src/aarch64/` from mldsa-native's native backends (second namespace), with
  the declassify sites; passes today's source policy plus the arch-directory allowances.
- **WP2 kit and driver**: `judge/ckit/`, `judge/c/runner.c`, `judge/harness/src/bin/*`,
  `judge/harness/src/judge.rs`, `setup.sh`, `build.sh`, `verifier/run`, `bench/run`,
  `preflight/`. Arch-directory policy, per-directory flags, `.S` units, mnemonic allowlist
  (objdump), cross-assembly, path selection, both-path verify, the differential, the wall-time
  score and guard, tests and preflight patches.
- **WP3 cases and vectors**: `judge/harness/src/cases.rs`, `mldsa.rs`, `mldsa/`, `vectors/`,
  harness tests of cases. 32-byte messages only; `official` from Wycheproof; a differential set.
- **WP4 docs, config, CI, migration** (after WP1-3 integrate): the challenge's `.md` files,
  `challenge.toml`, `context.toml`, `judge/ckit/README.md`, MAINTAINING.md, the arm job, and the
  deploy steps: move `results.jsonl` and `submissions/*.patch` to a history directory cb does not
  scan, re-run Preflight, re-record the baseline, tell the entrants.

## Cases (WP3)

- All messages 32 bytes. `length` and `long` go; `salted` 32-byte only; `mutation` keeps the
  message bit flips, loses the appended byte.
- `official`: Wycheproof's 5 invalid (tcId 15-19) and 10 valid boundary cases (tcId 56-63, 79,
  80), from a trimmed, pinned copy with its sha256 in `vectors/SOURCE.md`.
- New `differential` set for verify: about 10,000 cases (valid, one-bit mutations of sig, pk and
  msg in every region, the trap and hint classes at volume) run natively on both paths of the gcc
  build; the two paths' answers must be identical and match the expectations.

## Score (WP2, parameters from the wall-time spike; superseded by "After the review")

- Workload: 512 fresh cases per run (384 valid, 128 one-bit twins), 32-byte messages.
- Per side, time per verify from repeated passes over the workload on one pinned CPU; candidate
  and reference interleaved in mirrored blocks (BCCB/CBBC) as the guard does today.
- `min_improvement_bips`, blocks, reps and `max_dispersion` from the spike.

## Deploy (only on Ryan's word)

PR from `mldsa44-asm`; CI; merge; move the v1 results and patches to history; Preflight; Accept
baseline; announce. Then the variable-length challenge.

## Integration record (WP1-3 notes, folded in by WP4)

**Baseline (WP1).** `judge/vendor/trim-mldsa-native.py <mldsa-native v2.1.0 checkout> <out>` writes
the whole `src/`; two runs are byte-identical and equal `baseline/src` (sha256 of the sorted
file list's shasums c8cddd63...6013); `reference/` is a byte copy. 81 files, 1,052,850 bytes:
portable 36 files / 493 KB, x86_64 22 / 377 KB (.S 326 KB), aarch64 23 / 182 KB. The x86 NTT and
INTT .S are 116 + 129 KB, about 80 KB of the x86 .S being trailing `# ymm...` comments, if the
tree ever needs to shrink. Design: each arch `verify.c` includes the same `mldsa_native/src/*.c`
as `pqverify.c` (so the declassify sites are the same lines), namespaced by
`mldsa_native_config.h` from `PQV_NATIVE_X86_64` / `PQV_NATIVE_AARCH64` (`pqv_mldsa_`,
`pqv_mldsa_x86_64_`, `pqv_mldsa_aarch64_`); the backend is wired in by each directory's
`backend.h` after `common.h` (upstream's computed include stays an `#error`), and `backend.h`
`#error`s unless built with the ISA (so a cross-assembly without `-mavx2` fails loudly). Each .S is
a top-level unit including `backend.h`. Shared edits that leave the portable behaviour
unchanged: `common.h` includes `pqverify.h` only when `!__ASSEMBLER__`; the native chknorm path no
longer declassifies "did the backend fall back" (it would have been a sixth ct site): a fallback
reads as out of range (fail closed); `sys.h` keeps upstream's Windows-only
`__attribute__((sysv_abi))` on the asm declarations (invisible to every Linux build; a Windows
policy run would refuse it: allow it in `src/x86_64/` if that is ever scanned). `-mbmi -mbmi2`
make the compilers emit `andn`, `rorx`, `shlx` in the native C; nothing uses ADX. Checked on
4,720 cases on both arches (gcc, clang, asan, memcheck, ct: 0 wrong, 0 path differences, 0
errors); removing any declassify site fails the ct run inside the native rej_uniform. All 11 .S
per arch cross-assemble for Linux, Darwin and Windows (COFF) targets with one global each.
Apple clang 21 builds and runs both units on an M2 (arm64 natively, x86_64 under Rosetta); on
Darwin the object also needs `___chkstk_darwin` and `_bzero`.

**Kit (WP2).** Verified on the merged tree (2026-12-11): `cargo fmt`, `clippy -D warnings`,
`cargo test --release` (ckit 40 tests); aarch64 (Docker) setup, build, verify (about 12 s: 102
cases plus 10,031 differential on both paths, stack 29,055 / 28,959 bytes) and bench (A/A
0.98-0.99, `layout_shifts` 0,16,32,48) as root and as nobody; all 6 broken patches rejected by
verify, all 10 policy patches refused at build. x86_64 under Rosetta (no ADX): build and the
5-target cross-compile pass; verify and bench exit 2 ("lacks ... ADX") without the override, and
pass with `PQV_TEST_NO_ADX=1` (bench A/A 0.995). The preflight patches are diffed against WP1's
baseline: re-diff them if `baseline/src` changes. Valgrind's synthetic CPUID (leaf 7 EBX 0x27aa)
lacks ADX, hence the driver's Valgrind exemption (a Contract finding). The asan build on x86
emits `notrack jmp` (Ubuntu's default `-fcf-protection`), hence the allowlist exception.

**Cases (WP3).** 102 verify cases (was 96: `length` 3, `long` 8 and `mutation`'s `msg_extend`
removed; `foreign` 4 -> 9 and `mutation` 36 -> 38 added; 31 valid). Differential 10,031 (1,226
valid). Generation on an M2, one core: differential 2.9-4.9 s, verify 0.3-4.5 s, workload 0.2 s.
`acvp-sigver-ml-dsa-44.json` and `cip0206-ml-dsa-44.json` left (no 32-byte message); byte-identical
copies are in `challenges/plutus-ml-dsa-44/vectors/`, for the variable-length challenge.
`cases::slope_cases` and the `slope_instr_per_byte` metric were removed. OpenSSL 3.6.3: 0
disagreements on verify and workload seeds 1-165 (101,310) and differential seeds 1-3 (30,093).
Open: Wycheproof tcId 54/55 are not traps for fixed-length squeezing (review item stays).

**Docs, config, CI (WP4).** `challenge.toml` caps raised to 2 MiB (patch and tree), seven
sandbox outputs, `[perf] blocks = 12, max_dispersion = 0.02`; targets: mldsa-native AVX2 dropped
(it is the baseline), OpenSSL dropped (its 0.56 was against portable C on an M2, and the
runner's OpenSSL 3.0 has no ML-DSA to time against the native reference), libsodium Ed25519 and
CIP-0206 kept with provisional values marked `TODO(deploy)`. CI's `arm` job runs
`scripts/ci/check-arm.sh mldsa44-verify` on `ubuntu-24.04-arm` (W4 allows that one job by name).

## After the review (2026-12-12)

A security review of the branch (fixes 1 and 2 on `mldsa44-asm`, run on GitHub's runners through
the throwaway branch `spike/asm-integration`) found that the judge as WP2 built it could be beaten
around its static checks:

- **Run time.** The tree's code shared a process with the in-process timer (`CLOCK_MONOTONIC_RAW`
  per call) and the judge's state; the inputs were writable heap buffers, the thread's stack and
  the process outlived each call, and the timed passes repeated the same 512 cases under 8 keys,
  so a verify could cache answers (`exploit-cache`, the stack cache), and nothing stopped a system
  call reached by a computed jump.
- **Static.** The machine check read unit objects only, so a `.reloc` or a jump across sections
  could land on bytes the check never saw as instructions; Valgrind's client requests let code tell
  memcheck and Callgrind what to see; writable-and-executable sections, an executable stack, IFUNC
  and constructors ran or hid code; code in `.text.hot` or aligned past 16 bytes escaped the layout
  phases; code only macOS or Windows (or only gcc) sees was not scanned; `src/aarch64/` never ran on
  the x86_64 judge.

What changed (superseded in part by "The judge as it is", below; the challenge's docs describe
the code as it is):

- **Timing**: the driver's supervisor forks a fresh child per run, which closes fds 0-2 and locks
  itself with seccomp (verify thread: `exit`, `exit_group`, `rt_sigreturn`) before the tree runs;
  the inputs are one read-only arena; a run's time is the child's `ru_utime + ru_stime` from
  `wait4`; a run's value is the minimum over K children (5 native, 3 portable) of CPU time / n;
  every timed child's answers are checked. Workload: 1,024 cases, a fresh key each, 256 one-bit
  twins at seeded shuffled positions. Portable guard on the new portable-only build
  `gcc-portable`, 8 blocks, one phase; `unstable` from the scored comparison first, `regressed`
  only when the portable comparison is stable. Bench pins to the highest allowed CPU. New bench keys
  `timer`, `children`, `portable_children`, `child_spread`, `max_wall_cpu`, `blocks_requested`,
  `portable_blocks`, `instr_cases`; Callgrind over 256 cases. `PQV_TEST_NO_ADX` is gone.
- **Static**: the linked runner's tree range is checked as linked (allowlist, branch targets,
  imports via PLT and GOT); Valgrind's preamble refused at every offset; `.reloc` refused; section,
  IFUNC, segment and link-flag checks; every executable section merged into one `.text` between
  `pqv_tree_text_begin`/`_end`, alignment at most 16, the phases checked; per-target, per-view
  (`-U__clang__`) preprocessed scans; every `.S` assembled as ELF for each target's view and
  machine-checked; cross-built ELF objects disassembled and object-checked.
- **aarch64 on x86_64**: the build links `.bin/gcc-aarch64` (static, cross gcc-13) and verify runs
  its native path under `qemu-aarch64-static` inside the launcher `judge/c/emubox.c` (seccomp
  allowlist from `strace`, listed in `judge/ckit/README.md`) on the 102 cases and 2,007
  differential cases, answers only. **Nine** build outputs.

Measurements (GitHub runners, 2026-12-12; 8 integration runs, 28 VMs, ubuntu-24.04 and
ubuntu-24.04-arm; CPU models Xeon 6975P-C, 6973P-C, Platinum 8573C, EPYC 7763, 9V45, 9V74,
Neoverse-N2, V3). On the last run every VM passed setup, cached setup, build, verify ×2, bench ×5,
verify and bench as `nobody`, `cargo test --locked --release` (90 tests) and every preflight patch.

- Times (setup after apt; x86_64 / aarch64): apt update 6-16 s / 7-13 s, base packages 12-21 s /
  13-26 s, the cross packages 4-9 s and +364 MB (`gcc-13-aarch64-linux-gnu
  libc6-dev-arm64-cross qemu-user-static`) / 5-7 s and +18 MB (`binutils-x86-64-linux-gnu`);
  setup 48-64 s / 42-69 s (cargo 11-16 s, then the reference's runners and the emulated self-test),
  cached 0-1 s; build 20-33 s / 23-26 s; verify 9-17 s / 9-12 s (15-16 s as `nobody`); bench
  14-21 s / 17-18 s; the 10,031 cases under qemu and the filter 2-3 s. A full setup with apt: 103 s
  / 82 s.
- `wait4` against the child's own `CLOCK_PROCESS_CPUTIME_ID`: +34-71 µs on a 57 ms child (6975P-C),
  +77-114 µs on a 53 ms child (N2, the tick sometimes moving ~1 ms from utime to stime; the sum
  unaffected). An empty child: 48-86 µs by `wait4` on x86_64, 94-141 µs on N2; against a child's
  22-33 ms, a constant 0.2-0.4% on both sides of a ratio.
- A/A (baseline against reference, byte-identical runners, 12 blocks, `max_dispersion` 0.02),
  recounted from the raw logs: 192 benches, 175 `pass` with sd 13 bips and worst +63 against the
  100-bip bar; 17 `unstable`, 11 of them on the two Xeon 6973P-C VMs seen (11 of 12 runs there),
  the other 6 on AMD EPYC models. `max_dispersion` caught every comparison beyond ±70 bips (worst
  −210, a 6973P-C). EPYC 9V45 / 9V74 A/A means about +14 / +26 bips (a bias the phases do not
  cancel; a quarter of the bar): more A/A on AMD would say whether to raise the bar.
- Per model, from the first count (186 benches; the per-model n and means before the recount):

  | CPU model | n (pass/unstable) | speedup − 1, bips: mean / sd / worst | cross_block median / max | child_spread median | max_wall_cpu median / max |
  |---|---|---|---|---|---|
  | Neoverse-N2 | 78 / 0 | +1 / 10 / −27 | 0.0046 / 0.010 | 0.0067 | 1.015 / 1.038 |
  | Xeon 6975P-C | 36 / 0 | +1 / 7 / +20 | 0.0033 / 0.009 | 0.0101 | 1.015 / 1.054 |
  | EPYC 7763 | 28 / 2 | −6 / 17 / −42 | 0.0095 / 0.023 | 0.0085 | 1.014 / 1.105 |
  | EPYC 9V45 | 9 / 3 | +14 / 25 / +63 | 0.0134 / 0.022 | 0.0196 | 1.028 / 1.034 |
  | Xeon 6973P-C | 1 / 11 | −9 / 71 / −210 (unstable) | 0.035 / 0.079 | 0.0169 | 1.014 / 1.027 |
  | Xeon Platinum 8573C | 6 / 0 | −1 / 8 / +16 | 0.0044 / 0.006 | 0.0077 | 1.011 / 1.015 |
  | EPYC 9V74 | 5 / 1 | +26 / 24 / +69 | 0.0104 / 0.031 | 0.0086 | 1.013 / 1.024 |
  | Neoverse-V3 | 6 / 0 | +1 / 7 / −12 | 0.0032 / 0.004 | 0.0040 | 1.012 / 1.015 |

- µs per verify, native / portable: Xeon 6975P-C 23.3 / 60, Xeon 6973P-C 22 / 57, Xeon 8573C
  32.3 / 80, EPYC 7763 29.9 / 84, EPYC 9V45 20.9 / 56, EPYC 9V74 24.9 / 74, Neoverse-N2 31.6 / 54,
  Neoverse-V3 29.4 / 40.
- Exploits: every review PoC (`exploit-awx`, `-cache`, `-hidden`, `-hot`, `-osasm`, `-reloc`,
  `-xstack`) and fix 1's hooks (`ifunc`, `init`, `preinit`) refused at build on both hosts. The
  stack cache without its Valgrind preamble builds and is rejected at verify (the paths disagree,
  natively on aarch64; a wrong answer in the emulated run on x86_64); its bench gain was +29 and
  +34 bips on N2, inside A/A noise (fresh children, nothing repeated).

Evidence per static finding (unit tests in `judge/ckit`): linked code `linked_hidden_jump_is_refused`,
`linked_relocated_word_is_checked`, `branch_targets`, `plt_and_markers`, `plt_slots_and_their_names`;
`.reloc` `reloc_is_refused_in_assembly`; Valgrind requests `valgrind_preamble_at_any_offset`;
sections `section_refusals`, `sections_are_read_and_the_baselines_pass`; segments `segments`,
`merge_script_and_link_flags`; layout `layout_shifts_must_be_the_phases` (`layout_shifts` was
`0,16,32,48` in every runner bench); cross scans `target_attributes_extend_the_list`,
`os_conditional_inline_asm_is_seen_by_that_targets_scan`; non-ELF `.S`
`non_elf_assembly_is_checked_as_elf`. On the runners GNU objdump read no Mach-O (the first run failed
on `x86_64-apple-darwin`), hence only ELF objects are disassembled and every `.S` is checked as ELF.
Beyond the review's brief: cross-built ELF objects also get the section, IFUNC and preamble checks
(what makes x86_64-only patches bite on the aarch64 judge). Small changes: `proc::Out` derives
`Debug` (for `sandbox.rs`); the tests' fake runners are written by `cp` (an ETXTBSY race seen once);
the emubox test needed `-D_GNU_SOURCE` once, not twice, and a static native test program.

Not done or not enforceable, recorded in `THREAT_MODEL.md`: computed jumps (the linear sweep);
code that tells Valgrind from hardware by behaviour (so the constant-time rule rests on review);
Mach-O and COFF objects not disassembled (an intrinsic such as `__builtin_ia32_rdtsc` in
macOS-only C would pass); gcc's macOS/Windows view is clang with `-U__clang__`; the emulated run
checks answers only; and the tree's code runs unsandboxed under Valgrind and in the `asan` build
(memcheck, ct, Callgrind before bench's timing), bounded there only by the static checks and the
job (`nobody`, no network). The integration ran the challenge's commands directly, not through
`cb score --sandbox` or cb's build sandbox: the deploy PR's CI is the first run of the new judge
through cb.

## The judge as it is (after fixes 3 to 7, 2026-12-12 and -13)

Five more rounds of review and fixes (`challenges/mldsa44-verify/FIX3-NOTES.md` to
`FIX7-NOTES.md`) changed the judge again. The challenge's docs (RULES, SCORING, SAFETY,
THREAT_MODEL, PROMPT, SUBMITTING, README, `judge/ckit/README.md`) describe it as the code does;
in short:

- **Driver (`judge/c/runner.c`)**: one case at a time. The supervisor keeps the cases in a memfd
  it never maps, runs under its own seccomp filter, and per run makes a fresh sealed memfd slot
  (six pages, each field ending at a `PROT_NONE` page) and starts the child with
  `clone(CLONE_PIDFD)` + `execveat` of the runner's own file (`pqv-child`, only fds 3-5, the one
  variable `GLIBC_TUNABLES=glibc.pthread.rseq=0`). The child maps the slot read-only, unmaps the
  vDSO and vvar, makes `rdtsc` fault (`PR_SET_TSC`) and `cpuid` where the CPU can
  (`ARCH_SET_CPUID`), allows its verify thread `read` on fd 3, `write` on fd 4 and exit, and
  writes `L`; per case a token byte and an answer byte; case i + 1 exists only after answer i.
  Failures before the first token are the runner's (exit 70, infra); after, the candidate's
  (exit 4/3), named by case. In-process modes (Valgrind, asan, `check-plain`): one case per
  page-aligned stride, the rest `PROT_NONE`/unaddressable, exits 72/73/74.
- **Timing**: CPU time from `L` (`wait4` less the child's `clock_getcpuclockid` at `L`), net of a
  per-case overhead calibrated in every comparison on the `empty` path of the reference's phase-0
  runner (before every 2nd block and after the last, 6 groups of K children per run; 42 groups
  scored, 30 portable; median of the groups' least child; `overhead_us`, `overhead_se_us`,
  `portable_overhead_us`, `overhead_groups`). Bench checks the candidate's workload answers on
  every runner it times, counts Callgrind for the reference first. The workload's 256 twins are of
  nine kinds and each fails only at the final `c̃` comparison.
- **Launcher (`judge/c/pqvbox.c`, replaces `emubox.c`)**: profiles `qemu`, `valgrind`, `asan`; no
  new privileges, fds closed, hard limits (core 0, 1,024 fds, 64 MiB files, 8 GiB AS for qemu and
  Valgrind), Landlock ABI >= 3 required (writes only Valgrind's scratch and `/dev/null`, execute
  only the profile's files), seccomp per profile; Valgrind's log on fd 1023 in Valgrind's reserve,
  `F_DUPFD` out of the reserve refused. `setup.sh` self-tests every profile.
- **Static**: x86_64 allowlist without FP arithmetic; every indirect/far branch refused (all builds
  `-fno-jump-tables`), `66`/`67` on branches, lone prefixes, segment/control/debug/test registers,
  APX, `notrack`/`bnd` refused; aarch64 `br`/`blr`/`ret xN≠30`, FP16 `fmov`, `pmull .1q` refused;
  a symbol-free decode (`objdump -D -b binary`) must agree with the listing everywhere (objects,
  linked range, cross objects incl. COFF and Mach-O); `.arch`/`.arch_extension`/`.cpu` refused;
  trigraphs refused anywhere; `..` only out of tree directories; includes checked from `cc -E`
  line markers; `-Wdate-time`; builds by relative path with `-ffile-prefix-map`; `-z relro -z now`
  and `.data.rel.ro` inside `GNU_RELRO`; macOS/Windows C must equal Linux's tokens. Every tool gets
  a fixed environment, its own process group, 4 GiB AS / 256 MiB files / 256 MiB output.
- **Cases**: verify 112 (36 valid; new classes `crafted` (a fixed 3-byte `c̃` prefix vector),
  `usehint`, `rare_key`, two more `edge`, three more `hint`, 14 mutation regions), differential
  10,096 (1,250 valid; `hint_clamp`, `usehint`, `rare_key`, `edge` boundaries), every set presented
  in seeded order; the emulated run takes every 5th differential case (2,020). Preflight: 13
  broken patches, 33 policy patches (32 at build, `aarch64-hidden-syscall` at verify).

Residual risks, recorded in THREAT_MODEL.md and RULES.md: plain loads of the process's own memory
(auxv, images, tools' memory); `cntvct_el0` readable on aarch64; `cpuid` on CPUs without CPUID
faulting (only the Xeon 6975P-C of the runner models has it); a `ret` to a computed address; state
on the stack between the cases of one child; the asan profile's loader can exec another readable
program (same filter and domain); `c̃` compares of 4-31 bytes, fixed-length squeezing and the
count-min check untrapped; the asan profile has no address-space limit; a build failure caused by
the judge's tools or limits, and a tool failure after `ready`, count against the entrant. Open from
FIX7: a fresh scratch directory per build step in `judge.rs` (build finding 8), cache-key gaps in
`setup.sh`, and `pqvbox.c`'s `WRITE_FLAGS` (with glibc's `__O_TMPFILE`, so `O_DIRECTORY`) kills a
read-only `opendir` in the qemu and asan profiles (stricter than needed, harmless today).

## Deploy runbook (not executed; only on Ryan's word)

What cb 0.6.3 does with the files (source at tag `cb-v0.6.3`, checked in scratch copies of this
branch plus main's 21 result lines and 10 patches, 2026-12-11):

- `cb pending` lists every `submissions/<id>.patch` (non-recursive) that has no decided
  `stage: promotion` line in `results.jsonl` (`pending.rs:32-85`); it never applies a patch.
- The record is the last `promoted` or `baseline` line (`pipeline.rs:788`); `record_tree` applies
  that one patch to the current `baseline/` (`pipeline.rs:406-447`). With v1 lines left in place,
  every promotion fails: the patch does not apply ("hunk at line 16 does not match the base"), or,
  moved, "the current record's patch ... is missing".
- Accept `baseline=<slug>` is refused while any `stage: baseline` line exists
  (`accept-plan.sh:44`), and `cb record --stage baseline` while any `promoted` or `baseline` line
  exists (`pipeline.rs:980`). Promotions and PR claims fail until a baseline line exists.
- The feed and pages read only `<slug>/results.jsonl` (and `submissions/<id>.patch` for diffs); a
  challenge without a `results.jsonl` gets no feed. Nothing reads any other subdirectory, and cb
  has no notion of rounds or archives. Preflight reads neither results nor submissions.
- Some v1 patches (ennyw-sse2-keccak-double-ntt, ennyw-paired-tr-radix4-ntt, schonalf-try,
  lodl-try) still apply to the v2 baseline: left in `submissions/` they would be judged as v2
  submissions. Both files must move.
- After the move v1 ids are reusable: the gate's unused-id rule reads only the live
  `results.jsonl` and `submissions/` (`patchgate.rs:86-107`). Accept that, or refuse them by hand.

Steps:

1. **Before.** No Accept, Submission or Comment run in flight; `cb pending mldsa44-verify` on
   `main` is `[]`. **Merge `main` into `mldsa44-asm` first**, so the branch has every v1 result
   line and patch (main gains landed v1 patches daily; re-run `cb pending` after the merge). Run
   `judge/crosscheck/openssl-check.sh` (OpenSSL >= 3.5) on the merged branch: its last run,
   2026-12-11, predates the 1,024-case workload and the classes added since (`crafted`,
   `usehint`, `rare_key`, `hint_clamp`, the new `edge` and `hint` kinds). Apply every
   `preflight/policy/` patch (33) by hand on both architectures (no workflow does): each must be
   refused at build, `aarch64-hidden-syscall` at verify on x86_64. Run `cb preflight` with all 13
   `preflight/broken/` patches on Linux (FIX6's six new ones were checked only through
   `tests/broken.rs` on macOS): each must be refused at verify, at the classes
   `tests/broken.rs` lists. Confirm `setup.sh` prints "the launcher's self-test passed" with a
   Landlock ABI of 3 or more on both runner images. Delete the throwaway branch `spike/asm-integration` (local and
   `origin`); `spike/native-valgrind` and `spike/walltime` are older spikes, delete them too unless
   still wanted. Close the open mldsa44-verify pull requests with the note below: a v1 pull request cut
   before the move can still pass the gate after it (a changed copy of a v1 patch that applies
   gates `ok`, builds-on included, and would be judged as v2). Optional: set `status = "draft"`
   for the move, so the gate refuses new pull requests ("challenge status is draft") until the
   baseline is recorded.
2. **The move**, in the deploy commit (keep `submissions/.gitkeep`; moving the whole directory
   takes it too):

   ```sh
   C=challenges/mldsa44-verify
   mkdir -p $C/history/v1/submissions
   git mv $C/results.jsonl $C/history/v1/results.jsonl
   git mv $C/submissions/*.patch $C/history/v1/submissions/
   : > $C/results.jsonl
   git add $C/results.jsonl
   ```

   Then refresh the `[[links]]` credit line in `context.toml` (`TODO(deploy)`) from
   `history/v1/results.jsonl`. Check in the checkout: `cb pending mldsa44-verify` prints
   `{"pending":[],"stuck":[]}`; `cb feed --base-url https://example.invalid --at <now>` exits 0
   with no new warning (verified on a scratch copy).
3. **Merge** the PR from `mldsa44-asm` (CI green, the arm job included; `--admin` by Ryan). This
   PR's CI is the first run of the new judge through cb (the challenges job's `cb preflight`, in
   cb's build sandbox with nine `outputs`): check its log for the nine outputs and for verify and
   bench passing as `nobody` before merging. CI's x86_64 legs and the arm job now install more
   packages in setup: on x86_64 `gcc-13-aarch64-linux-gnu`, `libc6-dev-arm64-cross` and
   `qemu-user-static` (+364 MB, 4-9 s) besides `valgrind` and `libsodium-dev`; on arm
   `binutils-x86-64-linux-gnu` (+18 MB). CI and
   Site run; Accept's fan-out fires on the deleted patches and finds nothing pending. The site
   shows mldsa44-verify as `pending` (or `draft`): empty board, no record, the v1 credit only as
   the link. People who have entries only here (Ennyw, lisicky at the time of writing) drop off
   the People page; it counts only live `results.jsonl` files.
4. **Preflight**: `gh workflow run preflight.yml --ref main -f slug=mldsa44-verify`. It checks the
   v2 judge, the size cap (baseline 1,055,294 bytes against 2 MiB), the broken and policy patches
   and the crosscheck; it reads no results.
5. **Baseline**: `gh workflow run accept.yml --ref main -f baseline=mldsa44-verify`. Two scored
   runs; one `stage: baseline, status: baseline` line is appended and committed by the bot, and
   Site is dispatched: the page shows `open` (unless draft), record = the baseline, 1.0. If the
   two runs disagree by more than half the bar cb writes `stage: baseline, status: infra_failed`,
   and accept-plan then refuses every retry (it checks the stage): delete that line by hand on
   `main`, then dispatch again. Expect the same line when a run fails as infrastructure, which an
   `unstable` guard is (not checked against cb's source: look at the line's `reason`). **`unstable` depends on the
   machine**: with the judge as it is, 5 of 80 A/A benches were `unstable`, 4 of them on EPYC 9V45
   VMs (earlier, on the Intel Xeon 6973P-C, 11 benches in 12; score.sh's one retry runs on the
   same VM, so it will likely fail again); the job log's `cpu_model` says which. If the baseline
   lands on one, delete the line and re-dispatch: a new job gets a new VM. Do not raise
   `max_dispersion` to get past one model. The same holds for promotions: an `unstable` Accept run
   is `infra_failed`, retried by the next drain, and left for the maintainer after three; if that
   happens on a noisy model, dispatch Accept again rather than change the judge.
6. **Targets**: from the baseline line's two runs, set `libsodium-ed25519`'s value to the mean of
   `reference_us_per_verify / ed25519_us_per_verify` and `cip-0206-time`'s to
   `reference_us_per_verify / 840`, with the CPU model and figures in each note; remove the
   `TODO(deploy)` comments. If draft, set `status = "open"` in the same commit.
7. **Announce** (below), on the tracking issue (#73) and wherever v1 was announced.

What a later variable-length sibling reuses: the whole kit (`judge/ckit/`, `judge/c/runner.c`
with a length prefix back in the case encoding, KIT_VERSION v1), the trimmed baseline with
`mld_sign_verify`'s length argument restored, the arch directories as they are (no backend
routine depends on the message length), the policy, machine check, cross-compiles, layout
phases and paired CPU time unchanged, the differential set with a message-length axis added,
`cases.rs`'s `length`/`long` classes from v1 (`git show` before 2fb0536) and the ACVP and
CIP-0206 vectors kept in `challenges/plutus-ml-dsa-44/vectors/`, `check-arm.sh`, and this
runbook. It needs its own timing spike for the per-byte cost (a total over cases of mixed
lengths is no longer one number) and its own `min_improvement_bips`.

### Note for entrants

> **mldsa44-verify has a second round.** The first round ranked portable C99 by Callgrind
> instructions on messages of any length; thank you to everyone who landed a patch, and to the
> record holders, cardanobikes, Ennyw, Schonalf and lisicky. Their results and patches are kept,
> unchanged, in `challenges/mldsa44-verify/history/v1/` and linked from the challenge page.
>
> What changed: the baseline is now mldsa-native v2.1.0 *with* its x86_64 AVX2 and aarch64
> backends; you may write assembly (`.S`) and intrinsics in `src/x86_64/` and `src/aarch64/`
> (machine code checked against an allowlist: integer code up to AVX2, BMI2 and ADX; ARMv8.0
> integer Neon; direct branches only); messages are 32 bytes (`mldsa44_verify(pk, msg[32],
> sig)`); and the score is CPU time on one core (fresh sandboxed processes that see one case at a
> time and may make no system call but the judge's own read and write, net of that protocol's
> cost), paired against the reference on the same machine, with your portable C path guarded at
> 8%. Your aarch64 code runs under an emulator on
> every submission and must answer right. The record starts again at the baseline. Rules:
> RULES.md; scoring: SCORING.md. To run the judge locally you need Linux x86_64 with AVX2, BMI2
> and ADX, and Landlock ABI 3 or later (Linux 6.2+, as on Ubuntu 24.04); `setup.sh` now also
> installs the aarch64 cross compiler and `qemu-user-static`.
>
> Porting a v1 patch: your portable changes still belong in the portable part (`src/pqverify.c`,
> `src/mldsa_native/`). Update the entry point to the fixed 32-byte message (drop `msglen`, call
> `mld_sign_verify(sig, msg, 32, ...)` as the new `pqverify.c` does), re-apply your changes
> (`git apply --3way` or by hand: the shared files moved little, but the patch's context will not
> match), and decide whether they help the native path, which is what ranks: the AVX2 Keccak and
> NTT now do the heavy work, so a faster portable Keccak mostly helps the portable guard. Then
> `cb work mldsa44-verify --force` and `cb score mldsa44-verify` as before. Open pull requests
> against round 1 were closed: please resubmit under a new id.
