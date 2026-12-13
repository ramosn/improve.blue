# FIX6 notes: the mldsa44-verify cases after review 4

Branch `mldsa44-asm-fix6`, from 9b1dd04. Everything below is under
`challenges/mldsa44-verify/`. Line numbers are those of this commit.
These notes cover the timed workload, the hint encodings, UseHint, the c̃
trap, rare key paths, the layout-phase runners, presentation order and
`CB_SEED`. The prose docs, `challenge.toml` and `context.toml` are not
edited. The last section lists what they now get wrong.

## 1. Timed workload: every invalid case costs a full verification

- **Before.** A twin was one bit flipped in one of 13 signature regions.
  About 2/3 of them were in hint bytes, and most of those were rejected by
  HintBitUnpack before any arithmetic.
- **Now.** `wellformed_twin` (`judge/harness/src/cases.rs:382`) draws each
  of the 256 invalid cases in one of nine kinds (`TWIN_KINDS`,
  `cases.rs:121`), so the reference outcome is the same for all of them:
  - `msg`: one message bit.
  - `rho`: one bit of ρ.
  - `t1`: one bit of t1.
  - `ctilde`: one bit of c̃.
  - `z0` to `z3`: one coefficient of z, re-encoded inside the bound.
  - `h.move`: one hint index moved to a free slot of its polynomial, with
    the order kept.
- **How each twin is checked.** The judge's FIPS 204 module classifies it
  with `fips::classify` (`judge/harness/src/mldsa/fips.rs:836`, stages
  Hint, Norm, Ctilde, Valid). The draw is repeated within the same kind,
  deterministically from the seed, until the stage is `Ctilde`: every
  decoding and range check passes and only the final c̃ comparison fails.
  A signature with no hint bits gets a `ctilde` twin instead of `h.move`.
- **Test.** `workload_twins_fail_only_at_the_ctilde_comparison`
  (`judge/harness/tests/cases.rs:300`) asserts this for every twin of seeds
  1, 2, 3 and 12345, and checks the crate's verifier agrees.
- **Timing.** Least of 7 calls per case, reference C, Apple M-series, seed
  1. The table gives the invalid mean as a share of the valid mean:

  | workload | portable | native aarch64 |
  | --- | --- | --- |
  | before | 96.1% (h0/h1 twins 86-87%) | 92.5% (h0 83%, h1 86%) |
  | now | 101.8% | 99.4% |

  Every twin kind is within noise of a valid verification, between 88% and
  131% per kind on n = 3 to 34. The highest and lowest are the small h.move
  groups.
- **Early exits left.** None the reference takes. The only remaining
  differences between a valid case and a twin are:
  - the outcome of the final 32-byte compare;
  - for `rho` and `t1` twins, a different matrix and t1. The work is the
    same.

  A verifier could stop as soon as c̃′ differs. That saves only the
  compare, a few nanoseconds.
- **Malformed encodings.** Out-of-range z, malformed hints and so on are
  covered only by verify's sets now (`hint`, `norm`, `mutation`, and the
  differential's `sig_flip` and `hint`). They are no longer timed.

## 2. Hint-encoding gaps (finding 5)

New maulings, in `judge/harness/src/mldsa.rs:205-212`:
- `TailAt`: non-zero padding at a chosen slot.
- `CountPermuted{p}`: count bytes p-1 and p swapped. The multiset of counts
  is kept, the order is not.
- `CountClamped{value}`: on a weight-ω hint, the last count is set above ω.

The new wrong decoders are modelled as `fips::HintRead::{Threshold, Clamp,
PaddingWords}` (`fips.rs:440`, decoded in `hint_unpack`, `fips.rs:462`):
- `Threshold`: slot j belongs to polynomial #{i: c_i ≤ j}, so no count order
  check.
- `Clamp`: counts are clamped to ω.
- `PaddingWords`: padding is checked only from the next 8-byte word.

Verify's `hint` class, 6 cases before and 9 now:
- `unordered_first`, `unordered_last`, `repeat`, `tail_first`, `tail_last`;
- `tail_mid`: slot drawn in [W+1, ω-2] per seed, byte drawn per seed;
- `count_permuted`: p drawn among unequal neighbours, per seed;
- `count_clamped`: on the `hint_heaviest` edge signature, value drawn per
  seed;
- `count_over_omega`: a base searched per seed, so the literal decoder's
  reading is a valid signature.

`count_backwards` is replaced by `count_permuted`. It is a real trap: the
`Threshold` decoder accepts it (`tests/cases.rs:425`, trap test, through
`hint_trap_for`). When the `count_over_omega` base has weight ω, which
depends on the seed, the `Clamp` decoder reads it back as the original
hint, so that case traps `Clamp` as well. `count_over_omega` and `count_clamped` are real traps for
the `Literal` and `Clamp` decoders respectively.

Differential:
- `hint` (1,024 cases) now draws from `DIFF_HINTS` (`cases.rs:872`):
  unordered_first, unordered_last, repeat, tail_drawn, tail_last,
  count_permuted. Over 100 of them are tail_mid-like.
- New class `hint_clamp`: 32 cases, 8 keys × heaviest hint × 4 values.

Not changed: dropping only the count-min check (c_i < c_{i-1}). As
THREAT_MODEL.md already says, this stays review-only. I found no encoding on
which that decoder alone changes an answer and that the generator can
produce.

## 3. UseHint at r0 = 0 with h = 1 (finding 6)

`Sk::search_pinned` (`fips.rs:1163`; the `Pin` enum at `fips.rs:934`) is
the judge's own signer with one change:
- At the coefficient whose w is nearest the target, it commits a chosen w1
  into c̃.
- It draws messages, on all cores and deterministically, until
  w'approx = w + c·(t0 − s2) there is exactly the target.
- It sets the hint bit, and keeps the result only if every other
  coefficient's honest hint recovers w1 and ‖z‖∞ < γ1 − β.
- It takes about 20 ms per case, so it runs per seed. There are no fixed
  vectors for this.

Cases:
- verify `usehint`, 2 cases: `r0_zero_down` and `r0_zero_committed_up`.
- differential `usehint`, 16 cases, alternating the two.

| case | FIPS module | crate | OpenSSL 3.5+ | `r0 >= 0` verifier |
| --- | --- | --- | --- | --- |
| `r0_zero_down` | valid | valid | valid | rejects |
| `r0_zero_committed_up` | invalid | invalid | invalid | accepts |

The OpenSSL column comes from the cross-check runs in section 9.
`preflight/broken/usehint-r0-ge.patch` is caught by `usehint` 2/2 in verify
and 16/16 in the differential. The patch is on the portable path only,
because the native asm has its own rounding.

Mirror-image boundaries:
- **r0 = +γ2, hinted.** Now exercised by `Pin::R0Gamma2Hinted`. It is in
  verify `edge` (`r0_gamma2_hinted`) and in 4 differential `edge` cases. It
  also occurs naturally in 3.0 of the 1,276 valid signatures per run (7 of
  8 runs).
- **r = q − γ2.** This is where Decompose wraps to r1 = 0, r0 = −γ2. Now
  exercised by `Pin::WrapStart`, in verify `edge` (`wrap_start`) and 4
  differential `edge` cases. Before, it occurred in only 0.4 of 1,276 valid
  signatures per run (3 of 8 runs).
- **UseHint's r1 wrap.** 43 → 0 occurs in 652 valid signatures per run and
  0 → 43 in 683. It was already covered.
- **The Decompose wrap with h = 1.** Occurs in 683 valid signatures per run,
  plus `decompose_wrap` edges.
- **r0 = −γ2 + 1 and the other values next to a bound.** Not searched. Valid
  signatures meet them at the usual rate.

`judge/harness/tests/cases.rs:740` (`edge_is_what_it_says`) asserts each edge
case has its property.

## 4. c̃ trap (finding 7)

- **Indistinguishable.** The `ctilde` cases are now honest-shaped: z and h
  come from a real signing candidate of the case's own message, and only c̃
  is ground (`mldsa::grind_ctilde_prefix`, `mldsa.rs:301`, through the fast
  `fips::CtPrime` at `fips.rs:753`). The same holds for the differential's
  64 cases.
- **Prefixes of 1 and 2 bytes.** Ground per seed, as before.
- **Prefix of 3 bytes.** One fixed vector, `vectors/crafted.json`,
  `crafted.ctilde_prefix3`:
  - made by `judge/harness/src/bin/craft.rs` with `craft ctilde-prefix 3 1`;
  - attempt 11,303,508, 75 s on 8 threads;
  - in verify's `crafted` class and in the differential;
  - its sha256 is pinned in `tests/vectors.rs`.
- **Prefixes of 4 to 31 bytes: disagreed, not covered.** A k-byte trap
  costs about 2^(8k) c̃′ evaluations, 13 µs each. That is 16 CPU-hours for
  k = 4 and 2^40 for k = 5.
  - A 4-byte grind (`craft ctilde-prefix 4 1 6`) was started. I stopped it
    after about 1 of its expected 16 CPU-hours, because the machine was
    shared at a load of about 130.
  - To add one, append its JSON to `vectors/crafted.json`, set
    `mldsa::CRAFTED = 2`, add the name to `CRAFTED_NAMES` and update
    `CRAFTED_SHA256` in `tests/vectors.rs`, and add a `partial-4.patch`
    with an expectation in `tests/broken.rs`.
  - A compare of 5 or more bytes cannot be trapped by any case. It stays
    review-only.
- **Catch rate per run** (coverage report, seeds 1-8):

  | compare covers | runs that catch it | wrong answers per run |
  | --- | --- | --- |
  | 1 byte | 8/8 | 86.8 |
  | 2 bytes | 8/8 | 3.0 |
  | 3 bytes | 8/8 | 2.0 (the crafted vector, in both sets) |
  | 4 bytes | 0/8 | 0 |

## 5. Rare key-dependent paths (finding 8)

Verify class `rare_key`, 2 cases per seed, and differential `rare_key`, 8
cases. Each key is found by a ξ search (`fips::search_rho`, `fips.rs:1340`,
using `rej_scan`, `fips.rs:206`) and then signs a fresh message hedged:
- `expand_a_sample_q`: ExpandA meets a 23-bit sample exactly equal to q.
  This is about 1 key in 2,000 (16 × 256 samples at 2^-23 each), and the search takes about 40 ms.
- `expand_a_reject_pair`: two or more rejections inside one group of 4
  samples, which a 4-wide SIMD sampler handles specially. The search takes
  about 3 ms.

Catch rates per run, on seeds 1-8:

| wrong verifier | runs that catch it | wrong answers per run | fixture |
| --- | --- | --- | --- |
| ExpandA accepting `<= q` | 8/8 | 5.4 | `expand-a-le-q.patch`, caught by verify `rare_key[0]` every run |

SampleInBall rejection (j > i) happens in essentially every signature, so
every valid case covers it.

Not covered:
- ExpandA needing a sixth SHAKE128 block. That needs more than 24 rejections
  among 280 samples, about 10^-40.
- SampleInBall needing a second SHAKE256 block. That needs more than 89
  rejections.
- The arithmetic's rare reductions (Montgomery or Barrett inputs at their
  extremes). There is no targeted search for these. They are met only at
  the rate the 10,096 differential cases give, and are left to review.

## 6. Layout-phase runners (finding 4)

`judge/harness/src/bin/verify.rs:234-283`: after the phase-0 checks, verify
runs on each of `.bin/gcc-16`, `gcc-32` and `gcc-48`:
- `native_entry`, which must match the `gcc` build's;
- the verify cases on every path, with stack results kept;
- the differential on the scored native path, which must agree with phase 0.

Time added: 3 × (112 × 2 + 10,096) native calls. At about 40-60 µs each on
the runners, that is about 1.5-2 s, plus process starts. Case generation
grew too, from about 4.4 s of CPU to about 10 s for the differential and
from about 1.5 s to about 2 s for verify. On a 4-core runner I estimate
verify at about +3 s wall. **Not measured on Linux.**

Suggested for `bench.rs`, not made, since it is outside my files:
- Its own phase-runner pre-check is now redundant with verify's and could
  go, or stay as a cheap guard.
- Compute `implied_cpu_units` from valid cases only, or keep all cases.
  Since twins now cost the same as valid cases, either is sound.

## 7. Presentation order

`cases::present` (`cases.rs:270`) applies a Fisher-Yates shuffle with a
generator seeded from `seed ^ ORDER_SALT ^ set salt` to each set: verify,
differential and workload. Each case keeps `class[index] (what)` as its name
(`MlDsaCase::name`). The order is no more secret than the seed. Test:
`sets_are_presented_in_an_order_drawn_from_the_seed`.

Effect on the emulated aarch64 run, which takes every fifth differential
case (`judge/ckit/src/emulate.rs`, not my file):
- The fifth is now of the presented order, so a random fifth of each class,
  not a stride through each class. The emulated run still runs all 112
  verify cases, which include every class.
- `emulate.rs`'s doc comment (about 2,000 of 10,031) and its `slices` unit
  test (10,031 → 2,007) still hold as arithmetic. Only the count in the
  comment is stale: it is now 2,020 of 10,096.

## 8. Small items

- `CB_SEED` unset: still seed 1, and stderr now says so
  (`judge/harness/src/judge.rs:67-78`, `UNSET_SEED`).
- `judge/crosscheck/openssl-verify.c:163`: `what` is now 1,024 bytes, as the
  new case descriptions are longer.
- The `openssl-check.sh` header counts are updated.
- The crate check now runs once, in parallel, per set (`check_with_crate`,
  `cases.rs:245`) instead of per case. The searched classes run on all cores
  with per-job sub-seeds, so their results do not depend on the core count.
- `cases` JSON output carries `index`.

## Case counts per class

Verify: 112 per seed, was 102.

| class | count | note |
| --- | --- | --- |
| official | 15 | |
| crafted | 1 | new |
| salted | 16 | |
| edge | 7 | was 5; adds r0_gamma2_hinted and wrap_start |
| usehint | 2 | new |
| rare_key | 2 | new |
| foreign | 9 | |
| norm | 4 | |
| hint | 9 | was 6 |
| ctilde | 2 | |
| mutation | 38 | 14 signature regions now, adding `h.pad` |
| trap | 7 | |

Differential: 10,096 per seed, was 10,031.

| class | count | note |
| --- | --- | --- |
| official | 15 | |
| crafted | 1 | |
| valid | 1,024 | each under its own key now |
| sig_flip | 5,120 | over 14 regions |
| pk_flip | 1,024 | |
| msg_flip | 1,024 | |
| hint | 1,024 | |
| hint_clamp | 32 | new |
| foreign | 288 | `wrong_key` now draws from all 8 keys |
| norm | 384 | |
| edge | 72 | was 64 |
| ctilde | 64 | |
| usehint | 16 | new |
| rare_key | 8 | new |

Workload: 1,024 per seed, unchanged: 768 valid and 256 well-formed twins.

## Wrong verifiers: catch rate per run

From the `#[ignore]` coverage report, `judge/harness/tests/coverage.rs`,
`PQV_COVERAGE_SEEDS=1-8`. Counts are over verify plus differential. The
report was taken before the 2 + 8 boundary edges were added; those edges are
valid cases and change none of these models.

| wrong verifier | runs that catch it | wrong answers per run |
| --- | --- | --- |
| hint decoded literally (no checks) | 8/8 | 1,237 |
| hint by threshold (no count order) | 8/8 | 174 |
| hint counts clamped to ω | 8/8 | 36 |
| hint padding checked from the next word | 8/8 | 150 |
| UseHint with r0 >= 0 | 8/8 | 18 |
| ExpandA accepting q | 8/8 | 5.4 |
| no norm check | 8/8 | 260 |
| c̃ compared on 1, 2 or 3 bytes | 8/8 | 87, 3, 2 |
| c̃ compared on 4 bytes | 0/8 | 0 |

## preflight/broken

New fixtures:
- `expand-a-le-q.patch`
- `usehint-r0-ge.patch`
- `partial-3.patch`
- `hint-padding-words.patch`
- `hint-clamp.patch`
- `hint-threshold.patch`

`judge/harness/tests/broken.rs`:
- builds the baseline and every fixture, portable, and native where the host
  has the architecture and the patch touches it;
- runs seed 1's presented verify and differential sets;
- asserts each fixture gives a wrong answer in its own class.

Results on macOS/aarch64, seed 1:
- **Baseline:** every answer right, portable and native.
- **expand-a-le-q:** verify rare_key 1, differential rare_key 4 and valid 1.
- **hint-clamp:** hint 1, hint_clamp 32.
- **hint-padding-words:** verify hint 2 and mutation `h.pad`, differential
  hint 56.
- **hint-threshold:** hint 1, differential hint 173.
- **lenient-hint:** hint 3 and more.
- **off-by-one:** norm.
- **partial:** ctilde and crafted.
- **partial-3:** crafted, in both sets.
- **usehint-r0-ge:** usehint 2 + 16.
- **native-differs:** native path only.
- **constant:** every class.
- **cache-in-input, stack:** runner-only, as expected. They are not checked
  here.

## OpenSSL cross-check (OpenSSL 4.1.0, macOS)

| command | cases | disagreements |
| --- | --- | --- |
| `bash judge/crosscheck/openssl-check.sh` (seeds 1-165, verify + workload) | 187,440 | 0 |
| `bash judge/crosscheck/openssl-check.sh --seeds 1-3 --kinds differential` | 30,288 | 0 |

Every new class is included: `crafted`, `usehint`, `rare_key`,
`hint_clamp`, and the new `edge` and `hint` cases.

## Test times on macOS

At a shared load of about 130 on 8 cores, `cargo test` (dev profile) took:
- `tests/cases.rs`: 1,612 s.
- `tests/broken.rs`: 201 s.

The release build is many times faster: `tests/cases.rs` took about 2
minutes earlier on a quieter machine.

## What could not be covered, and why

- c̃ compares of 4 to 31 bytes. The 4-byte grind was stopped unfinished; 5 bytes and up are infeasible (section 4).
- ExpandA's sixth block, SampleInBall's second block, and the rare
  Montgomery or Barrett extremes (section 5).
- Dropping only the hint count-min check (section 2).
- Anything about the Linux sandbox. The cross-check and `tests/broken.rs`
  ran on macOS; the runner-only fixtures and the phase-runner loop in
  verify.rs did not run.

## Doc statements now wrong

- **Case counts.** "102 cases" and "10,031 differential cases" (now 112 and
  10,096) appear in:
  - README.md:141, 152
  - SCORING.md:32
  - PROMPT.md:155-156, 195, 202
  - SAFETY.md:15, 30, 39, 42
  - RULES.md:405, 412-413 (also "every fifth = 2,007", now 2,020)
  - SUBMITTING.md:189, 275-277
  - context.toml:60, 82
- **Workload twins.** "256 one-bit twins", "13 regions" and "a random one of
  the signature's 13 regions" now mean the nine well-formed twin kinds. This
  appears in:
  - README.md:156
  - SCORING.md:17-24
  - context.toml:79, 118 (the mutation class has 14 regions)
- **SAFETY.md class table.**
  - Line 22, `edge`: 7, not 5, and it now names the r0 = γ2 and q − γ2
    boundaries.
  - Line 25, `hint`: 9, not 6. It is now the order, repeat, padding (first,
    last, middle), count order and clamped/over-ω cases.
  - Missing rows: `crafted`, `usehint`, `rare_key`.
  - Lines 30-35: the differential's composition (`hint_clamp`, `usehint`,
    `rare_key`, `crafted`, each valid signature under its own key).
- **The c̃ prefix.** "comparing three or more bytes is not trapped" is no
  longer true: three bytes are trapped by `crafted`. This appears in:
  - SAFETY.md:73
  - RULES.md:535-536
  - THREAT_MODEL.md:76, 96, 104
  - PROMPT.md:200-204
  - context.toml:16
- **THREAT_MODEL.md:78.** "The differential's backwards-count hints ...":
  the backwards counts are now `count_permuted`, which traps a threshold
  decoder.
- **Order.** Any statement that cases run in class order. The sets are now
  presented in a seeded permutation.
- **Layout phases.** Verify now runs on all four layout-phase runners.
  README.md:135-146 and RULES.md:392-405 describe verify on `.bin/gcc` only.
- **Sandbox.** `cb` behaviour with `CB_SEED` unset: stderr now says seed 1 is
  used.

## What to check on the Linux runners

1. `verifier/run` on x86_64: the new phase-runner loop works in the sandbox,
   and the verify step's wall time. Expected about 9-17 s plus about 3 s.
2. `cb preflight` with every `preflight/broken` patch. Each must be refused
   by verify, the six new ones at the classes listed above.
   `cache-in-input` and `stack` must still be refused by the runner.
3. On x86_64, the native AVX2 build: `tests/broken.rs` there builds the
   x86_64 directory for `native-differs`.
4. `judge/crosscheck/openssl-check.sh` with the default 165 seeds, if an
   OpenSSL 3.5+ is on the runner.
