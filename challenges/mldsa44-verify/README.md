# mldsa44-verify

Make the C that a future Plutus `verifyMlDsaSignature` builtin (CIP-0206)
would call faster: ML-DSA-44 verification (FIPS 204) of a 32-byte message,
in portable C with optional x86_64 and aarch64 backends in assembly or
intrinsics, accepting and rejecting exactly what FIPS 204 does. A
submission is a patch to `src/`. The judge compiles it under strict rules,
checks its machine code against an instruction allowlist, checks its
answers on both code paths in five builds, under Valgrind and, for its
aarch64 code, under an emulator, and times its native path against the
reference's on one core, as the CPU time of sandboxed processes.

**Status: open (v2).** v2 (2026-12) replaced the first round, which ranked
portable C99 by Callgrind instructions on messages of any length: the
baseline now carries mldsa-native's native backends, messages are 32
bytes, and the score is CPU time. The first round's records and patches
are kept in `history/v1/`. On the GitHub x86_64 runners the reference's
native path takes about 21 to 32 µs a verify, depending on the CPU model,
and its portable path 56 to 84 µs ([SCORING.md](SCORING.md)). Tracking
issue: Ryun1/improve.blue#73.

This README is for anyone who wants to know what is judged and how:
participants, their coding agents and reviewers. To take part, follow
[SUBMITTING.md](SUBMITTING.md); a coding agent is handed
[PROMPT.md](PROMPT.md). [RULES.md](RULES.md), [SCORING.md](SCORING.md),
[SAFETY.md](SAFETY.md) and [THREAT_MODEL.md](THREAT_MODEL.md) have the
detail.

## Why

Every verify builtin Plutus has today is C behind the FFI: Ed25519 calls
libsodium, ECDSA and Schnorr call libsecp256k1 (`cardano-crypto-class`).
A post-quantum builtin will be the same: a C function in
`cardano-crypto-class/cbits` plus a Haskell wrapper. CIP-0206 specifies the
builtin and leaves its cost model to be calibrated from native benchmarks,
with the shape of Ed25519's: a constant plus a slope in message length.
`verifyEd25519Signature`'s CPU intercept is 53,384,111 units (about 53 µs:
Plutus CPU units are picoseconds on the benchmark machine). CIP-0206's
indicative ML-DSA-44 time is about 0.84 ms. A verify twice as fast is a
builtin half the price, for every script that calls it.

The path upstream: a cardano-base pull request adding the C to
`cardano-crypto-class/cbits` with a `Cardano.Crypto.DSIGN` instance, then
the Plutus builtin, `budgeting-bench` and a fitted cost model, activated
at a hard fork. A record here is the fastest C (with its platform backends)
found for that pull request, not a cost. The C behind today's builtins
already has platform code: blst uses x86_64 and aarch64 assembly (with
ADX and BMI2 detected at run time), libsecp256k1 0.3.2 x86_64 inline
assembly; libsodium's Ed25519 verify is portable C. None uses AVX or AVX2:
allowing AVX2 here goes beyond that precedent, knowingly, and the portable
path stays guarded.

## The interface

`baseline/include/pqverify.h`, frozen:

```c
int mldsa44_verify(const uint8_t pk[1312], const uint8_t msg[32],
                   const uint8_t sig[2420]);
int mldsa44_verify_x86_64(const uint8_t pk[1312], const uint8_t msg[32],
                          const uint8_t sig[2420]);
int mldsa44_verify_aarch64(const uint8_t pk[1312], const uint8_t msg[32],
                           const uint8_t sig[2420]);
```

Pure ML-DSA-44 verify (FIPS 204 Algorithm 3, ctx = "", M′ = `0x00 ‖ 0x00 ‖
msg`). `pk` and `sig` are the raw FIPS 204 encodings; the CIP-0206 version
header is parsed in Haskell before the call, and lengths are fixed by the
interface. Each returns 1 if valid, 0 if not; never reads past the given
lengths; never fails. `mldsa44_verify` is required and portable;
the other two are optional, defined only by `src/x86_64/` and
`src/aarch64/`, and must give the same answers. The header also defines
`PQV_DECLASSIFY`, which marks the constant-time exemptions
([RULES.md](RULES.md)).

## The baseline and the reference

[pq-code-package/mldsa-native](https://github.com/pq-code-package/mldsa-native)
v2.1.0, a C90 fork of the ML-DSA reference with CBMC proofs of memory and
type safety, which liboqs ships, built for ML-DSA-44 and trimmed to the
verify path by `judge/vendor/trim-mldsa-native.py` (the script records
each edit; none changes what verify returns). 81 files, 1,052,850 bytes:

- **Portable part** (36 files): `src/pqverify.c` defines
  `mldsa44_verify` over `mld_sign_verify` as one compilation unit over
  `src/mldsa_native/` (the portable C backend; no `debug.c`, no `ct.c`;
  MSVC branches, the CET header, inline-assembly value barriers, CBMC
  pragmas and computed includes removed, so that it passes the source
  policy).
- **`src/x86_64/`** (22 files): mldsa-native's AVX2 backend. `verify.c`
  defines `mldsa44_verify_x86_64` by including the same
  `mldsa_native/src/*.c` under a second namespace, so the declassify sites
  are literally the same lines; `backend.h` wires the backend in; eleven
  `.S` units, one per AVX2 routine verify calls (NTT, inverse NTT, the
  pointwise products, `caddq`, `chknorm`, UseHint, `z` unpacking,
  rejection sampling, the 4-way Keccak), upstream's text with only the
  include changed. Built with `-mavx2 -mpopcnt -mbmi -mbmi2 -madx`; it
  needs AVX2 and POPCNT, and uses no ADX.
- **`src/aarch64/`** (23 files): the same for mldsa-native's AArch64
  backend, eleven `.S` units, ARMv8.0 AdvSIMD only (scalar and hybrid
  Keccak; the SHA3-extension Keccak is dropped).

Dropped from upstream's backends, as nothing in an ML-DSA-44 verify calls
them: the η rejection samplers and Decompose (signing and key generation),
UseHint for γ2 = (q−1)/32, `z` unpacking for γ1 = 2^19 and the l = 5 and
7 pointwise products (ML-DSA-65 and -87), AVX-512 Keccak, and the aarch64
SHA3-extension Keccak. `reference/` is a frozen
copy of `baseline/`; participants edit their copy of `baseline/src/`.
Licences: [NOTICE](NOTICE).

## How a submission is judged

`setup.sh` builds the judge (`judge/`, Rust; on x86_64 also the launcher
`judge/bin/emubox`) and the reference's runners (eight; nine on x86_64),
and on x86_64 runs the reference's aarch64 build under the launcher as a
self-test. Then, for each submission:

1. **Build** (`build.sh`, the only step that compiles submission bytes;
   sandboxed in CI). The source policy; the cross-compiles of the
   architecture directories (clang-18, objects only: x86_64 for Linux,
   macOS and Windows, aarch64 for Linux and macOS), with each target's
   preprocessed scan, every `.S` assembled as ELF from each target's view
   and machine-checked, and the Linux objects disassembled and checked;
   then four builds of `src/` with the judge's driver `judge/c/runner.c`:
   `gcc` (scored), `clang`, `asan` (ASan and UBSan), `ct` (the
   constant-time build), each compiling the portable units and the host's
   architecture directory. The `gcc`, `asan` and `ct` builds must
   preprocess `src/` to the same tokens. Every unit's object is
   disassembled and checked against the instruction allowlist and for its
   sections; the portable part must link alone; the tree is linked into
   one object whose code is one `.text`, checked for writable data,
   outside calls and code that runs before `main`, and left exporting only
   the entry symbols; every linked runner is checked again (its segments,
   and the tree's code as linked). The scored runner is linked at four
   code-layout phases, and the build checks that the tree's code moved by
   each. Then `gcc-portable` (the portable part alone, scored flags) and,
   on x86_64, `gcc-aarch64` (the aarch64 build, static). Output: nine
   files, `.bin/{gcc,clang,asan,ct,gcc-16,gcc-32,gcc-48,gcc-portable,gcc-aarch64}`
   (the last empty on an aarch64 judge), the native entry, and the list of
   `PQV_DECLASSIFY` uses.
2. **Verify** (`verifier/run`). 102 cases and 10,031 differential cases
   from the seed ([SAFETY.md](SAFETY.md)). The frozen reference must give
   every expected answer on both of its paths first (else an
   infrastructure failure). Then the candidate, in order: every build must
   agree on whether the native entry exists; `gcc-portable` on the
   portable path and `gcc` on each path; the differential on the portable
   path of `gcc-portable` and the native path of `gcc` (identical and
   right); the clang build, the ASan and UBSan build, memcheck on the gcc
   build, and the constant-time check (the `ct` build under memcheck with
   every input byte undefined), each on each path; the stack limit
   (64 KiB) on each path; on x86_64, the aarch64 native path under
   `qemu-aarch64-static` inside the launcher, on the 102 cases and every
   fifth differential case. The first failure is the verdict. Output:
   `{"ok": …, "detail": …}`.
3. **Score** (`bench/run`). 1,024 cases from the seed, each under its own
   key (768 valid, 256 one-bit twins at seeded positions); the reference
   must answer all as expected on both paths (else an infrastructure
   failure), then the candidate must. Callgrind counts the native path's
   instructions on the first 256 (reported). Then, on one pinned CPU, the
   reference and the candidate are timed in 12 mirrored blocks on the
   native path, three at each of four code-layout phases, each run the
   least CPU time per verify of five fresh sandboxed processes: `speedup`
   is the geometric mean of the blocks' time ratios. The portable path is
   timed on `gcc-portable` in 8 blocks as a guard. Output:
   `{"metrics": {…}}` ([SCORING.md](SCORING.md)).

The cases come from plutus-ml-dsa-44's generator (`judge/harness/src/mldsa.rs`
and `mldsa/fips.rs`) over RustCrypto `ml-dsa =0.1.2`, which checks every
case as it makes it. `judge/bin/cases` (built by `setup.sh`) prints a
seed's cases as JSON lines: `cases verify 7`, `cases workload 7`,
`cases differential 7`, or `--raw` for the driver's binary encoding.

### The driver

`judge/c/runner.c` reads cases from stdin (per case `pk[1312] ‖ sig[2420]
‖ msg[32]`, 3,764 bytes, no length prefix) and copies them into one
read-only area, each field 64-byte aligned with an unaddressable gap after
it. Its first argument picks the path: `portable` calls `mldsa44_verify`;
`native` calls the host's `mldsa44_verify_<arch>` (a weak reference) when
the object defines it and the CPU has its instruction set (x86_64: AVX2
with YMM state, POPCNT, BMI1, BMI2 and ADX, by `cpuid` and `xgetbv`; ADX
not required under Valgrind, whose CPUID does not advertise it; nothing on
aarch64), and the portable entry when the object has none. `run entries`
prints the native entry. `run <path> check` prints `sandbox`, then one
answer per line and `stack <bytes>`: natively the process that reads the
cases and prints never calls the tree; it forks a child that calls the
verify on each case on one thread with a painted 1 MiB stack, after
locking itself with seccomp to `exit`, `exit_group` and `rt_sigreturn`.
Under Valgrind and in the `asan` build it runs the calls in its own
process and prints `ready` instead, as `run <path> check-plain` always
does (the emulated run only). In the `gcc` builds the stack below the
64 KiB limit is a guard, and reaching it exits 3 ("stack over 65536
bytes"). `run <path> time <children> <cpu>` pins itself to `<cpu>`, forks
`<children>` such children one after another, each calling every case
once, and prints per child `run <cpu_ns> <wall_ns> <answers>`, the CPU
time from `wait4`. The driver's own failures (memory, stdin, stdout,
pinning, fork, a sandbox it cannot set up, a CPU without the native
instruction set) exit 70, an infrastructure failure; a child that fails
after the sandbox is up (a signal, SIGSYS included, a non-zero exit, a
write to the inputs, an answer unwritten) exits 4, the candidate's. Every
call goes through `pqv_measured`, the frame Callgrind measures, on both
paths. In the `ct` build it marks the inputs undefined for memcheck before
each call and the result defined after it.

`judge/c/emubox.c` is the launcher of the emulated aarch64 run: it closes
every descriptor above 2, sets a core limit of 0, installs a seccomp
allowlist and runs `qemu-aarch64-static` with an empty environment
([judge/ckit/README.md](judge/ckit/README.md) lists the allowlist).

## The kit

The generic part of the judge, the **C verify kit**, is kept apart so that
the sibling challenges (`slhdsa128s-verify`, `shrincs-verify`,
`leansphincs-verify`) reuse it: `judge/ckit/` (the source policy,
toolchain pins and flags, cross-compiles, the machine-code allowlist,
object, section, segment and linked-code checks, the emulated run, the
driver protocol, memcheck, ctgrind, Callgrind and the paired CPU-time
comparison) and `judge/c/` (the sandboxed driver, the emulator's launcher
and the interface header). It is in this repository, not in `cb`: cb 0.6.3
knows only the `rust` and `uplc` kits, so `challenge.toml` names no kit.
[judge/ckit/README.md](judge/ckit/README.md) says what a challenge
supplies; `KIT_VERSION` records the version.

## Layout

```text
challenge.toml  context.toml  NOTICE  KIT_VERSION  results.jsonl
README.md PROMPT.md RULES.md SCORING.md SAFETY.md SUBMITTING.md THREAT_MODEL.md
setup.sh        build the judge and the reference's runners
build.sh        judge/bin/cbuild: candidate/src -> .bin/, nine runners
verifier/run    judge/bin/verify
bench/run       judge/bin/bench
baseline/       include/pqverify.h (frozen), src/ (editable: portable part, x86_64/, aarch64/)
reference/      frozen copy of baseline/
vectors/        Wycheproof ML-DSA-44 verify vectors, trimmed (vectors/SOURCE.md)
preflight/broken/  broken patches cb preflight must see refused by verify
preflight/policy/  patches the build must refuse
submissions/    landed patches
history/v1/     the first round's results.jsonl and landed patches (not judged)
judge/          ckit/ (the kit), c/ (driver, launcher, header), harness/ (ML-DSA-44
                cases and the cbuild, verify, bench, cases binaries),
                crosscheck/ (OpenSSL), vendor/
```

## Requirements

The judge runs on Linux x86_64 (the `ubuntu-24.04` runner) with seccomp
and a CPU that has AVX2, POPCNT, BMI1, BMI2 and ADX: gcc-13, clang-18,
Valgrind and binutils, plus Rust through rustup for the judge, libsodium
(`libsodium-dev`) for the Ed25519 timing behind `implied_cpu_units`, and
for the aarch64 build and its emulated run `gcc-13-aarch64-linux-gnu`,
`libc6-dev-arm64-cross` and `qemu-user-static`. `setup.sh` refuses to run
elsewhere and names what is missing. On aarch64 Linux it runs, with the
aarch64 backend as the native path and `binutils-x86-64-linux-gnu` to
disassemble the x86_64 cross objects (CI's arm job checks the baseline
there, unranked); on macOS it does not run ([SUBMITTING.md](SUBMITTING.md)).

## Not measured yet

Still open: where the native path's time goes (Keccak against NTT,
arithmetic and the C glue); how much a record's margin moves across the
runners' CPU models; the timing noise under Accept's actual load, against
the A/A figures of 2026-12-12, and how often Accept lands on a machine the
guard finds too noisy; whether the AMD EPYC models' A/A bias (+14 and +26
bips) calls for a higher bar; what the constant-time rule costs an
optimised variant; `implied_cpu_units` against a local `budgeting-bench`;
how a record behaves when built with clang (15 to 28% faster than gcc on
the native build in the spike); and submissions' aarch64 code timed, or
checked under Valgrind (it is run emulated for its answers only). None of
these changes how a submission is judged.
