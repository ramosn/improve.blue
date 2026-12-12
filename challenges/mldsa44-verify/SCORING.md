# How mldsa44-verify is scored

One number decides: how much less CPU time your verify takes than the
reference (mldsa-native v2.1.0 with its native backends) on one core of the
runner, on signatures nobody has seen before. The time is what the kernel
accounts to a sandboxed process that runs nothing but the verifies. The
native path is ranked; the portable path is guarded.

## The workload

Each scoring run draws a fresh seed and makes 1,024 cases from it, every
message 32 bytes (a transaction hash's size), every case under its own
fresh key pair:

- 768 valid signatures, each of a fresh 32-byte message, signed in hedged
  mode;
- 256 invalid twins at positions drawn from the seed (a Fisher-Yates
  shuffle): at such a position the case is a one-bit-flipped twin of that
  case's own valid signature, which is not itself in the workload. The bit
  is in a random one of the signature's 13 regions (`c̃`, each of the four
  `z` polynomials, each hint polynomial's index bytes, each of the four
  count bytes). A hint polynomial with no index bytes (no hint in it) has
  none to flip: its index region is its count byte instead, which then has
  two of the 13 regions.

No input repeats, so nothing a verify remembers from one call can answer
another, and a case's position says nothing about its answer.

The reference must answer every one of the 1,024 as expected on both of
its paths, or the run is an infrastructure failure; then your verify must
answer every one correctly on both paths, or it is not scored. Before that,
it must pass verify: the 102 cases and the 10,031 differential cases of the
same seed ([SAFETY.md](SAFETY.md)).

## The paths

- **native**: `mldsa44_verify_x86_64` when your tree defines it (and the
  CPU has AVX2, POPCNT, BMI1, BMI2 and ADX: every GitHub x86_64 runner
  does), else `mldsa44_verify`. This is the ranked path, timed on the
  scored `gcc` build and its layout phases.
- **portable**: `mldsa44_verify`, timed on `gcc-portable`: the scored
  compiler and flags on the portable part alone, with no architecture
  directory linked, so the portable path cannot reach your native code.
  This is the guarded path.

The reference has both (its native entry is mldsa-native's AVX2 backend),
so a tree without a native entry is timed portable against the
reference's AVX2: legal, and slow.

## The timing

Everything below runs with nothing else of the judge running, pinned to
one CPU: the highest-numbered in the process's `Cpus_allowed_list` (the
first is where interrupts and stray work most often land).

**One run** is one process of the judge's driver,
`run <path> time <children> <cpu>`. The driver reads the cases, makes them
read-only and pins itself to the CPU (`sched_setaffinity`). It never calls
your code itself. It forks `<children>` children one after another, each a
fresh process: K = 5 on the native path, K = 3 on the portable path. Each
child, before the first call into your code, closes its standard streams
and installs seccomp filters that let it make no system call but exit;
then it calls your verify on each of the 1,024 cases exactly once, in
order, writes the answers to a page it shares with the driver, and exits.
The driver reaps it with `wait4` and takes `ru_utime + ru_stime`: the CPU
time the kernel accounted to that child, start-up included. Every child's
answers are checked against the expected ones: a wrong answer in a timed
run is your failure (the reference's: the judge's).

```text
child time  = ru_utime + ru_stime of one child (wait4), 1,024 verifies
run value   = min over the run's K children of (child time / 1,024)       ns per verify
block k     = four runs at layout phase k mod 4, BCCB or CBBC (below),
              B the reference, C yours, the same phase on both sides
ratio(k)    = median(B's run values in block k) / median(C's run values in block k)
speedup     = geometric mean of ratio(k) over the 12 blocks                    (higher wins)
```

The order of a block alternates every block (BCCB, CBBC, ...), and the
pattern flips every four blocks as well, so each layout phase sees both
orders. Mirrored blocks put the reference and the candidate on the same
footing against slow drift (a block starts and ends with the same side).
`CB_PERF_BLOCKS` (`[perf] blocks = 12` in `challenge.toml`) sets the
number of blocks; fewer than two per phase (8) are raised to 8.

The baseline scores about 1.0 by definition (an A/A comparison).

### Why CPU time of a child, and not a timer

The first version of this judge timed each call with a clock read in the
same process as your code, over ten passes of the same cases. A security
review showed what that allows: the clock, the timings and the judge's own
state shared an address space with code the static checks can miss (a jump
into the middle of an instruction, [THREAT_MODEL.md](THREAT_MODEL.md)), and
the inputs, the thread's stack and the process outlived each call, so a
verify could answer repeated inputs from a cache. Now:

- the process that prints the times never runs your code, and the time is
  the kernel's account of the child, which nothing the child does can
  rewrite;
- the child can make no system call but exit (no thread, no process, no
  file, no clock), so it cannot hand work to anything whose time is not
  counted, and is killed (SIGSYS) if it tries;
- the inputs are read-only (a write faults), every case is called once per
  child, every child is a fresh process, and every case has its own key, so
  there is nothing to cache;
- CPU time leaves out the time a child spends preempted by another tenant
  of the same CPU, which an interval timer counts.

Measured on the runners (2026-12-12): `wait4`'s figure exceeds the child's
own `CLOCK_PROCESS_CPUTIME_ID` by 34 to 71 µs on a 57 ms child (0.06 to
0.12%, Xeon 6975P-C), and by 77 to 114 µs on a 53 ms child (Neoverse-N2,
where the tick sometimes moves about 1 ms from `ru_utime` to `ru_stime`;
the sum is unaffected). A child that verifies nothing costs 48 to 86 µs by
`wait4` on x86_64 and 94 to 141 µs on Neoverse-N2. Against a child's 1,024
verifies (22 to 33 ms) that is a constant of about 0.2 to 0.4% on both
sides of a ratio: it pulls every speedup towards 1 by that fraction, and
changes no ranking. The minimum over a run's children keeps the least
disturbed one; `child_spread` reports how far its children differed.

### Layout phases

The scored runner is linked four times (`.bin/gcc`, `gcc-16`, `gcc-32`,
`gcc-48`): the same object, after 0, 16, 32 or 48 bytes of the judge's
padding, so all of your code moves by that much against 64-byte
boundaries. The build merges every executable section of your tree into
one `.text` between two judge symbols, aligned to at most 16 bytes, and
checks that each phase moved it by exactly its offset, so no part of your
code can stay put ([RULES.md](RULES.md), "The objects"). Block k uses
phase k mod 4, three blocks each. On the runners, code placement alone
moved the same code by up to 3.5% on the portable path and 9% on the AVX2
path, by an amount that depended on the CPU model. Averaging the four
placements keeps a submission from winning or losing on where its code
happened to fall. `layout_shifts` reports how far the start of your tree's
code moved in each phase's runner (`0,16,32,48` when the link is as
intended), and `phase_speedups` the geometric mean of each phase's blocks.

### Why a ratio, and not µs

Runner CPUs differ. The baseline's time per verify on GitHub's runners
(2026-12-12), native path / portable path, in µs:

| CPU model | native | portable |
|---|---|---|
| AMD EPYC 9V45 | 20.9 | 56 |
| Intel Xeon 6973P-C | 22 | 57 |
| Intel Xeon 6975P-C | 23.3 | 60 |
| AMD EPYC 9V74 | 24.9 | 74 |
| Neoverse-V3 (arm) | 29.4 | 40 |
| AMD EPYC 7763 | 29.9 | 84 |
| Neoverse-N2 (arm) | 31.6 | 54 |
| Intel Xeon Platinum 8573C | 32.3 | 80 |

That is about 1.5x between x86_64 machines on the native path, more than
any optimisation worth a record. A ratio against the reference timed on
the same CPU in the same run does not depend on which machine a job lands
on. So `us_per_verify` is shown and never ranked.

### Noise

192 benches of the baseline against itself (byte-identical runners) on 8
CPU models, 2026-12-12: 175 ended `pass`, with a standard deviation of 13
bips (0.13%) and a worst of +63 bips. 17 ended `unstable`: 11 of them on the
two Intel Xeon 6973P-C VMs seen, where 11 of 12 benches were `unstable`
(their blocks were 2 to 8% apart), the other 6 on AMD EPYC models. The
`unstable` rule caught every comparison that strayed beyond ±70 bips; the
worst, −210 bips, was on a 6973P-C. On the AMD EPYC 9V45 and 9V74 the A/A
mean was about +14 and +26 bips with identical binaries: a bias of 0.1 to
0.3% on those models (order or placement effects the phases do not
cancel), a quarter of the bar. A busy SMT sibling (another process on the
other hyperthread of the same core) slows a verify by 1.6 to 1.9 times; the
judge cannot control the runner's other tenants, but both sides share the
same moments, and a run that sees disturbance within a phase is refused as
`unstable` (below) and run again.

## The guard

The portable path is timed the same way on `gcc-portable`, in 8 blocks at
one layout phase, K = 3 children a run: `portable_speedup` is the
reference's portable time over yours.

Its spread, `portable_cross_block`, is the largest deviation of one of its
blocks' ratios from the geometric mean of all 8. The scored comparison's,
`cross_block`, is the largest deviation of a block's ratio from the
geometric mean of its own phase's blocks: the differences between phases
are layout, not noise, and are reported (`cross_block_all`) but not counted.
A comparison is **stable** when its spread is at most `max_dispersion`
(0.02, `[perf]` in `challenge.toml`) and its speedup is a number; a phase
with fewer than two blocks has no spread and is never stable.

`guard` is, checked in this order:

- `unstable` if the scored comparison is not stable. The machine was too
  noisy to judge: an infrastructure failure, retried.
- `regressed` if the portable comparison is stable and your portable path
  is more than 8% slower than the reference's, that is `portable_speedup`
  under 1 / 1.08 (about 0.926). It rejects the submission, however fast
  its native path: the portable C is what every other platform runs, and a
  builtin's fallback cannot be traded away for one CPU.
- `unstable` if the portable comparison is not stable and
  `portable_speedup` is not clear of the bar by more than its own spread
  (at most 0.926 × (1 + `portable_cross_block`)): too noisy to say either
  way, so an infrastructure failure, never a rejection.
- `pass` otherwise.

## The bar

A new record must beat the current one by at least 1%
(`min_improvement_bips = 100`): on `main`, Accept scores your verify, then
builds the record's tree and scores it, in the same job on the same
machine with the same seed, and your speedup over the record's must be at
least 1.01, in both of its two runs. The two speedups are each against the
reference timed in their own run, so their ratio has an A/A spread of
about 18 bips (√2 × 13); 100 is more than five of those, and both runs
must clear it. On the AMD EPYC models with a bias the margin is smaller:
the worst `pass` comparison, +63 bips, was on an EPYC 9V45.

## From pull request to record

| Step | Where | What happens | Called |
|---|---|---|---|
| 1 | your pull request | The Submission workflow gates it (one patch file, editable paths, an unused id, within the limits), then builds, verifies and scores it once | a **claim** |
| 2 | your pull request | The Comment workflow posts the refusal or the score | |
| 3 | `main` | A valid claim is gated again against `main` and committed with you as its author; the pull request is closed, not merged | **landed** |
| 4 | `main` | The Accept workflow scores it twice more with fresh seeds, each time against the record on the same machine | |
| 5 | `main` | Both runs clear the bar: **promoted** | the **record** |

Every valid patch lands, whether or not it beats the record. A claim that
barely clears the bar on the pull request can miss it on `main`, because
the cases and the machine differ: aim comfortably past it. The build runs
in CI in a sandbox: no network, the home directory and the checkout
read-only, only the nine output files writable.

## Verdicts

Checked in this order:

- `infra_failed`: a run failed for infrastructure reasons (the reference
  disagreed with the cases or failed, a tool was missing, the CPU lacked
  the native instruction set, the sandbox could not be set up, the judge
  or its driver failed on its own, `CB_SEED` or a `CB_PERF_*` value was
  not a number, the guard was `unstable`), or the two runs split on the
  bar. The patch stays on `main`, Accept tries again, and after three such
  verdicts the maintainer looks.
- `rejected`: a run rejected the patch (it failed verify on a new seed,
  answered a workload case wrongly, failed in a timed child, or the guard
  said `regressed`). Its patch file is deleted from `main`, and its id
  can't be used again.
- `promoted`: both runs beat the record by at least 1%. It is the record.
- `valid_not_promoted`: valid, not past the record. It stays on `main`,
  credited.

## Shown, never ranked

- `wall_speedup`: the same number as `speedup` (the key the pull-request
  comment prints; despite its name, a ratio of CPU times).
- `timer` (`child CPU time (wait4)`), `children` (5) and
  `portable_children` (3): how a run was timed.
- `us_per_verify`, `reference_us_per_verify`: µs of CPU time per verify on
  the native path, yours and the reference's: the median of each side's
  run values over all scored blocks. `portable_us_per_verify`,
  `reference_portable_us_per_verify`: the same on the portable path.
  `portable_speedup`: the guard's ratio.
- `cross_block`, `cross_block_all`, `portable_cross_block`,
  `rel_mad_candidate`, `rel_mad_reference` (each side's run values,
  median(|x − median|) ÷ median), `child_spread` (over every run, the
  median of slowest child ÷ fastest child − 1; the larger of the two
  comparisons'), `max_wall_cpu` (the largest wall time ÷ CPU time of any
  child: near 1 when nothing preempted it; reported only),
  `phase_speedups`, `layout_shifts`, `blocks` (12), `blocks_requested`
  (what `CB_PERF_BLOCKS` asked for), `portable_blocks` (8), `cpu` (the CPU
  the runs were pinned to).
- `instr`, `reference_instr`: Callgrind's mean instructions per verify on
  the native path, at layout phase 0, over the first `instr_cases` (256)
  workload cases, yours and the reference's: what the first round of this
  challenge ranked, now only for comparison.
- `native_entry`: the native symbol your tree defines, or `null`.
- `implied_cpu_units`: Ed25519's CPU intercept, 53,384,111 units, times
  your native-path CPU time per verify (`us_per_verify`) over libsodium's
  `crypto_sign_ed25519_verify_detached` (`ed25519_us_per_verify`: the
  judge's `ed25519-time` tool, which `setup.sh` builds against libsodium,
  pinned to the same CPU in the same run; the median of 21 passes of its
  process CPU time per verify over 64 fixed signatures). Where that tool is
  missing or fails, both are `null` and `implied_cpu_units_note` says why;
  otherwise the note restates that the figure is a projection. Plutus CPU
  units are picoseconds on the Plutus benchmark machine, so this projects
  the builtin's intercept from the one verify builtin already calibrated.
  It is a projection, not a cost: the real constant comes from Plutus's
  `budgeting-bench` on that machine, with the FFI call and CIP-0206's
  header parsing included.
- `cpu_model`, `n` (1,024) and `tools`: the CPU's model name, the number
  of workload cases, and the version lines of gcc-13, clang-18 and Valgrind
  that judged the run.
- The site's reference points (`[[targets]]` in `challenge.toml`), each in
  `speedup` units: libsodium's Ed25519 verify for scale, and CIP-0206's
  indicative 0.84 ms, both from the baseline's Accept record on the runner
  (each target's note says how).
