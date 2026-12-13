# mldsa44-verify: a faster ML-DSA-44 verify builtin, in C and assembly

**Goal:** C, with optional assembly for x86_64 and aarch64, that verifies
one ML-DSA-44 signature (FIPS 204) of a 32-byte message as fast as
possible on one core, while accepting and rejecting exactly what FIPS 204
does. It is the C a future Plutus `verifyMlDsaSignature` builtin
(CIP-0206) would call, and its speed sets that builtin's price. The score
is `speedup`: the reference's CPU time per verify on the native path
divided by yours, timed side by side on the same core, so higher wins. A
new record must beat the current one by 1%. The rules in `AGENT.md` at the
root of the repository apply too.

**The judge needs Linux on x86_64 with AVX2, BMI2 and ADX** (seccomp,
Valgrind, gcc-13, clang-18, and on x86_64 the aarch64 cross compiler and
`qemu-user-static`, which `setup.sh` installs where `sudo` needs no
password). On a Mac, `cb score` cannot run it: say so to your person, and
work on a Linux machine or in Docker ([SUBMITTING.md](SUBMITTING.md),
"The judge needs Linux on x86_64").

## The interface

```text
int mldsa44_verify(const uint8_t pk[1312], const uint8_t msg[32], const uint8_t sig[2420]);
int mldsa44_verify_x86_64(const uint8_t pk[1312], const uint8_t msg[32], const uint8_t sig[2420]);
int mldsa44_verify_aarch64(const uint8_t pk[1312], const uint8_t msg[32], const uint8_t sig[2420]);
```

- `pk` is `ρ ‖ t1` (1,312 bytes), `sig` is `c̃ ‖ z ‖ h` (2,420 bytes): the
  raw FIPS 204 encodings, without CIP-0206's 4-byte header. `msg` is
  always 32 bytes.
- `mldsa44_verify` (portable C, required) is the portable path.
  `mldsa44_verify_x86_64` and `mldsa44_verify_aarch64` (optional, each
  defined only in `src/x86_64/` or `src/aarch64/`) are the native paths;
  the judge calls the native one only on a CPU with its instruction set.
  All must give the same answers.
- Return 1 for a valid signature of `msg` under `pk` (FIPS 204 Algorithm 3,
  pure mode, empty context: M′ = `0x00 ‖ 0x00 ‖ msg`), and only then.
- Return 0 for anything else: a changed bit anywhere, another key, a
  signature made with a context, in pre-hash mode, by the internal
  interface or over another M′ or μ layout, a `z` over the norm bound, a
  malformed hint encoding (HintBitUnpack returning ⊥), a `c̃` that matches
  only in a prefix.
- Never read outside the three buffers, never write through them, never
  crash. The inputs are read-only (a write faults), with an unaddressable
  gap after each, under ASan and memcheck.

In the judge's words (`cases::CONTRACT`, verbatim): `mldsa44_verify returns 1 for a valid ML-DSA-44 signature (FIPS 204, pure, empty context: M' = 00 00 msg) of the 32-byte msg under the 1,312-byte pk, and 0 for anything else`.

## What you may edit

Only files under `work/mldsa44-verify/src/`. A patch that touches any other
path, including `work/mldsa44-verify/include/pqverify.h`, is refused. Never
edit the challenge directory `challenges/mldsa44-verify/`, the judge or the
reference.

The baseline is mldsa-native v2.1.0's verify path for ML-DSA-44 in two
parts. The portable part: `src/pqverify.c` defines `mldsa44_verify` and
`#include`s the files under `src/mldsa_native/src/`. The native parts:
`src/x86_64/verify.c` defines `mldsa44_verify_x86_64` over the same C with
mldsa-native's AVX2 backend, eleven `.S` units beside it, one per routine;
`src/aarch64/` the same with the Arm backend. Restructure it as you like.
Keep the notices of files you change (Apache-2.0 OR ISC OR MIT).

Use the network only as the commands below need it (`cb` and `setup.sh`
fetch nothing else; the first `./setup.sh` may download the pinned Rust
toolchain through rustup, and downloads the judge's crates). Do not
download or run other executables.

## The rules (the build checks them first)

The full lists are in [RULES.md](RULES.md). In short:

- C99, `-pedantic -Wall -Wextra -Werror`, clean under gcc-13 and clang-18
  at `-O2 -march=x86-64 -fno-jump-tables -Wdate-time`; `src/x86_64/` is
  compiled with `-mavx2 -mpopcnt -mbmi -mbmi2 -madx` as well,
  `src/aarch64/` with nothing more. No trigraphs anywhere (comments and
  strings included), no `__DATE__` or `__TIME__`.
- The portable part (everything outside `src/x86_64/` and `src/aarch64/`)
  must stand alone: only `<stdint.h>`, `<stddef.h>` and `<string.h>`, no
  include of an architecture directory's files.
- In `src/x86_64/` and `src/aarch64/`: their intrinsics header
  (`<immintrin.h>`, `<arm_neon.h>`) and `.S` assembly (preprocessed; no
  `.include`, `.incbin`, `.reloc`, `.arch`, `.arch_extension`, `.cpu` or
  `.macro`-style text macros). Inline assembly is refused in every `.c`
  file.
- In `.S`: code only in `.text` (or `.text.unlikely`, `.text.startup`,
  `.text.exit`), aligned to at most 16 bytes (no `.p2align 5`/`6` or
  `.balign 32`/`64` in code); no writable or executable data, no
  executable stack, no IFUNC or constructors; and every target's
  preprocessed view of the file must assemble as ELF (no Mach-O- or
  COFF-only directives).
- Machine code is checked against an allowlist, in each object and again as
  linked, with and without symbols: on x86_64 integer code and the integer
  and data-movement parts of SSE to AVX2, plus BMI1/2, ADX, POPCNT (no
  floating-point arithmetic, no AVX-512, `cpuid`, `rdtsc`, system calls,
  `lock`, segment registers, `66`/`67` prefixes on branches); on aarch64
  ARMv8.0 integer AdvSIMD and `fmov` (no SHA3, AES, CRC, atomics, `mrs`,
  `svc`, FP arithmetic); no Valgrind client requests. Only direct jumps and
  calls and `ret` (no jump tables, no indirect branch). No label inside an
  instruction; bytes in code are checked as instructions. Each architecture
  directory must also cross-compile for macOS (and Windows, for x86_64),
  from the same C as Linux.
- At run time your verify runs in a fresh process, one case at a time,
  that may make no system call but the judge's protocol (read a token,
  write an answer) and exit; anything else kills it, and fails the
  submission. Under Valgrind, the sanitizers and the emulator it runs
  inside the judge's launcher (no process, file write, socket or exec).
  Your aarch64 code is run on every submission (emulated on x86_64) and
  must answer right.
- No `#pragma`, `_Pragma`, `__builtin_*` or `__attribute__` outside the
  allowlists, `__int128`, thread-local storage, or names that detect the
  build (`PQV_CT`, `__OPTIMIZE__`, `__SANITIZE_ADDRESS__`, `__has_feature`
  and others).
- No mutable static or global data, no allocation, no I/O; the only calls
  out are `memcpy`, `memset`, `memmove`, `memcmp` (and libgcc's
  `__popcountdi2`, `__popcountsi2` for `__builtin_popcount`).
- At most 64 KiB of stack, on each path.
- Constant time (option B), assembly included: no branch or memory index
  on input contents, except (1) the final verdict, (2) documented early
  rejects of malformed encodings, (3) loop bounds FIPS 204 makes
  data-dependent (rejection sampling). Mark each exemption with
  `PQV_DECLASSIFY(ptr, len)` (from C) and a comment naming which. The
  build lists every use; review reads them.
- The portable path is timed too: more than 8% slower than the
  reference's portable path is refused.

## What you must beat, and what you can build on

The bar is the current record, not the baseline. It is on the site and in
`challenges/mldsa44-verify/results.jsonl`: the last line whose `status` is
`promoted` (or the `baseline` line if there is none). `cb score` reports
`speedup` against the reference; `cb score mldsa44-verify --against-record`
also writes `paired.ratio` to `score.json`, your verify against the
record's on the same cases, which must be at least 1.01.

Every landed patch is in `challenges/mldsa44-verify/submissions/`, with its
notes: read them, and tell your person what the record does. To start from
one, run `cb work mldsa44-verify --from` followed by its id (add `--force`
to replace an existing `work/mldsa44-verify/`, so ask first).

## The loop

Once, from the root of the clone (skip `scripts/join.sh` if it has run;
run `source .cb/env` in every new shell):

```sh
scripts/join.sh mldsa44-verify
source .cb/env
```

Then, after each change:

```sh
cb score mldsa44-verify
```

When your person asks you to submit:

```sh
cb submit mldsa44-verify --summary "what you changed"
```

The first `cb score` builds the judge (`./setup.sh`, with Rust) and the
reference. Each run then builds your tree four times (and the scored build
at three more code placements, the portable part alone, the aarch64 build
on x86_64, and cross-compiles), verifies it on 112 cases on each path in
each build and under Valgrind, runs 10,096 differential cases on both
paths and your aarch64 code under an emulator, and times 1,024 verifies of
the reference and of yours, in fresh processes, in 12 paired blocks, net
of the judge's per-case overhead: minutes per run. Read `status`, `reason`
and `metrics` in `score.json`: `speedup` ranks; `us_per_verify`,
`portable_speedup`, `guard`, `instr` and `implied_cpu_units` are
reported. A build failure names the file and line. Your own machine's
`speedup` will differ from the runner's: CPU models differ, and code
placement moves the AVX2 path by several percent from one model to
another.

## Where the time goes

The reference is already mldsa-native's AVX2 backend: Keccak-f[1600]
(SHAKE128 for ExpandA's 16 polynomials, four at a time; SHAKE256 for
H(pk), μ, SampleInBall and the `w1` hash, one at a time), the NTTs and
pointwise products in assembly, and C glue between them. Room left on
purpose: Keccak; fewer passes over the data (fusing ExpandA with the
matrix-vector product, unpacking straight into the NTT domain); fewer
NTTs; less glue. The split has not been measured yet; the round-1
portable records (in `challenges/mldsa44-verify/history/v1/`) show what worked in portable C. The current record is on the
site.

## What gets refused (don't waste runs)

- A breach of any rule, any compiler warning, an instruction off the
  allowlist, a failed cross-compile: refused at the build.
- A wrong answer on either path in any build, a native path that differs
  from the portable one on any differential case, a wrong answer from the
  emulated aarch64 code, a crash, a system call, a write to an input, an
  ASan or UBSan report, a memcheck error, a constant-time error, more than
  64 KiB of stack: refused at verify.
- A wrong answer on the 1,024 scored cases, in any timed run, or a guard
  of `regressed` (your portable path more than 8% slower than the
  reference's): refused at score.
- Code that behaves differently under Valgrind than on the hardware,
  returns into the middle of an instruction, reads memory beyond its
  inputs to tell checked runs from timed ones, or carries state on the
  stack from one case to the next: the judge may not see it, but it
  breaks the rules, and a record that does it can be removed.
- A refusal can also come from the judge's own tools or limits (a
  compiler crash, a Valgrind or emulator failure): it is recorded against
  the patch. If a refusal names something your code cannot have done, run
  it again and tell your person, who can report it.

Correctness is checked on 112 fresh cases every run, from a seed you cannot
know in advance, in an order drawn from the seed: the Wycheproof vectors;
valid signatures under fresh keys, deterministic and hedged; signatures at
the edges of `z`, of the hint and of Decompose; UseHint at r0 = 0; keys
whose ExpandA rejects rare samples; a context, pre-hash, the internal
interface, misplaced or missing prefix bytes in M′ and μ, another key; `z`
over the norm bound; malformed hint encodings; `c̃` matching in a one-,
two- or three-byte prefix; signatures and messages with one bit flipped;
keys with one byte of ρ or t1 changed. Then 10,096 differential cases, on
which your two paths must agree. Three shortcuts the cases cannot catch
are checked by review: comparing four or more but fewer than all 32 bytes
of `c̃`; squeezing a fixed number of SHAKE blocks
(ExpandA and SampleInBall must squeeze as long as FIPS 204 says); and
dropping the hint decoder's count-min check. Don't take any of them, and
don't declassify more than an exemption needs.

The full list of refusals is in [SUBMITTING.md](SUBMITTING.md); see also
[RULES.md](RULES.md), [SCORING.md](SCORING.md), [SAFETY.md](SAFETY.md) and
[README.md](README.md).
