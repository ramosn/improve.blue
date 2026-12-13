# FIX4 notes: the one-sided A/A offset, and the overhead calibration

Branch `mldsa44-asm-fix4`, on top of the FIX3 notes commit 9b1dd04. For the
maintainer and for whoever updates the prose docs. Nothing here changes
`challenge.toml` or `context.toml`.

In short:

- **The A/A offset** (one EPYC 9V45 VM, run f3e: all 7 benches +32 to +72
  bips) is **not explained**. The leading hypothesis was that each file's page-cache
  pages (physical placement) give a lasting per-file offset. It was tested
  directly on 30 VMs and gave no measurable per-file effect (section 1). A
  change that ran every timed run from a fresh private copy of the runner
  was built, measured and **taken out again**: it did not help measurably,
  and freshly written files added variance on a 9V45 (section 2). The judge
  keeps executing the build outputs in place, as before.
- **The overhead calibration** is changed. Each comparison now calibrates
  itself, with runs spread through it and a median over many groups. Within a VM,
  the overhead estimate's sd fell from about 100 ns to 35 to 45 ns (AMD,
  arm) and from 11 to 15 ns to 3 to 6 ns (Intel). The non-A/A speedup's
  within-VM sd fell from 30.4 to 24.2 bips. The target of under 5 bips at a speedup of 3 is
  met on Intel only. On AMD and arm the remaining calibration error is
  about 13 to 25 bips at a speedup of 3 (section 4).

All runs: GitHub-hosted ubuntu-24.04 / ubuntu-24.04-arm, kernel
7.0.0-1020-azure. Logs: `scratchpad/runner/g4a` ... `g4e`
(`integration-*/integration.txt`). Measurement runs used `FULL=0` and
`MEAS=1` in the throwaway `spike/integration.sh` (it skips the patch checks
and the nobody steps). g4e is the full run.

## 1. The offset: what was measured

### What the f3e log itself shows

`phase_speedups` of the 9V45 VM's benches (f3e, `integration-ubuntu-24.04-1`):
in the first six benches (the same files each time) phase 3 (`gcc-48` vs
`ref/gcc-48`) reads 1.021 to 1.029 and phases 0 to 2 about 1.000. The
whole +54 comes from one file pair. The seventh bench ran in a fresh copy
of the workspace (`sudo cp -R`, then `build.sh` as nobody, so new
files for both sides), and there phase 3 read 1.0057. So in that one log the offset belongs
to one pair of byte-identical files and changes when the files are
recreated. Within a bench, virtual layout and order are averaged (fresh
exec per run, mirrored blocks), so only something that belongs to a file
fits: its path or its page-cache pages.

### Direct test on every VM (g4a, g4b, g4c: 30 VMs)

`spike/placement.py` (throwaway branch) times copies of `judge/bin/ref/gcc`
with the runner's own `native time 5 <cpu>`. The arms are interleaved,
rotated and mirrored each round, for 30 rounds (20 in g4c). Values are net
of the `empty` calibration and normalised by each round's mean:

- 8 copies in distinct files (g4a; 4 in g4b and g4c): new inodes, new
  pages;
- 2 or 3 hard links to copy 0 (same pages; paths from 2 to about 180
  characters): path and argv length;
- the real A/A pairs (`ref/gcc`, `.bin/gcc`, `ref/gcc-48`, `.bin/gcc-48`);
- g4b and g4c: 4 copies written 4 KiB at a time, each page alternating
  with a 4 KiB write to a junk file. `spike/pfn.py` (as root,
  `/proc/self/pagemap`) confirmed the result: these copies have no two
  physically adjacent pages, while one-write copies and the build outputs
  are in 4 to 6 runs of 16 (x86) or 32 (arm) contiguous frames;
- per round, a freshly written copy (kept, deleted, memfd).

Results (bips; the SE of an arm's mean is the noise to beat):

| | g4a (8 VMs) | g4b (10 VMs) | g4c (12 VMs) |
|---|---|---|---|
| models | EPYC 7763 x4, 9V74, Xeon 6975P-C, N2 x2 | Xeon 6975P-C x5, 6973P-C, 9V74 x2, V3, N2 | 9V45 x2, 7763 x2, 9V74 x3, 6975P-C x2, 6973P-C, N2 x2 |
| one run's within-file sd | 16 to 90 | 16 to 41 | 17 to 91 (9V45 81, 91), one EPYC 7763 231 |
| between-copy F (df 7 or 3) | 0.2 to 2.5 | 0.1 to 0.9 | 0.1 to 4.2 |
| between-copy sd, noise removed | 0 to 9.7 | 0 to 3.6 | 0 to 9.8 |
| links (same inode, other path) F | 0.1 to 2.6 | 0.2 to 1.5, and one 10.3 (below) | 0.0 to 3.8 |
| scattered minus contiguous | n/a | -6.6 to +3.7 (SE 2 to 5) | -3.5 to +55 (SE 3 to 37; 9V45: +26 ± 14, -1 ± 13) |
| ref vs cand, phase 0 and phase 3 (z) | \|z\| ≤ 1.9 | \|z\| ≤ 1.5 | \|z\| ≤ 1.6 |

So a lasting per-file offset larger than about 10 to 20 bips (2 to 3 SE
of a 30-round mean) was not seen on any VM, of any model, the two 9V45s
included. Physical contiguity of a file's pages makes no measurable
difference either. The f3e offset was 250 bips on one file pair, and
nothing like it appeared among about 300 files on 30 VMs.

One path effect was seen, on one VM (g4b vm-5, Xeon 6975P-C): the same
inode run as `/tmp/pl/h` (the shortest path) read 24.6 bips under
`/tmp/pl/c/c0` (SE of the difference 6.2; F(2,87) = 10.3), and as the
180-character path 10 bips under. No other VM showed it. It cannot be the
f3e mechanism: every phase's A/A pair has the same path-length difference
(`<root>/judge/bin/ref/gcc-NN` vs `<root>/.bin/gcc-NN`), and only phase 3
was off there. Unexplained.

One more effect was seen, and it argues against fresh copies. On some VMs a file written just
before its run varies more than an old file: on a 9V45 (g4c vm-9) one
run's sd was 124 bips for a fresh one-write copy and 237 for a fresh
scattered copy, against 81 for a settled file; on an EPYC 7763 (g4a vm-5)
119 and 183 (memfd) against 90. Distinct *settled* copies did not differ.

### A/A benches (the bench's own view)

| | benches | VMs | pooled sd | sd of per-VM means | worst | unstable |
|---|---|---|---|---|---|---|
| before (f3c to f3f, g4a; judge 9b1dd04) | 143 | 27 | 17.3 | 11.7 | +72.4 (f3e 9V45) | 1 |
| g4c, judge 9b1dd04 (same VMs as the next row) | 48 | 12 | 23.0 (rms of per-VM sd) | 6.9 | -16.5 | 3 (all on one noisy 6973P-C) |
| g4d, judge 9b1dd04 | 60 | 12 | 17.7 | 5.1 | -12.4 | 2 |
| g4d, this branch (calibration change only) | 60 | 12 | 12.5 | 10.9 | -35.2 (a 9V45; the old judge read +0.6 on the same files, same VM, interleaved) | 0 |

Four more 9V45 VMs (g4c, g4d) showed no persistent offset with the old
judge (A/A means -13, -16, -12, +1). The f3e reading was not reproduced.
On the 9V45 in g4d, the new judge's -35 (sd 25 over 5 benches) against the
old judge's +0.6 on the *same files*, interleaved, shows that a per-VM mean
of that size can arise without any per-file cause. With 5 benches per VM, a
mean 3 SE out happens about once in 50 VM-arms; we saw one in 24.

### What remains untested

- The f3e VM itself. GitHub assigns VMs at random: 4 more 9V45s came up,
  and none showed it.
- A kernel-level placement effect that only appears with page-cache folios
  as the build writes them (the linker writes small pieces with seeks).
  The build outputs measured here (`.bin/gcc*`, `ref/gcc*`) had the same
  frame layout as one-write copies (5 runs of 16), so the case is covered
  for the files the judge really runs, on these VMs.
- Host-side (hypervisor) placement: guest frames say nothing about host
  frames. A host-side effect would be per-VM and per-file just the same, so
  the copies test would have caught it too, had it been present on these VMs.

## 2. The private-copy change: built, measured, removed

Commit 6db1bec added `guard::Copies`: per comparison, a judge-made 0700
directory under the temp dir; every timed run wrote a new file from bytes
read once from the build output, exec'd it, and kept it to the end;
`proc::run` retried an exec that met ETXTBSY. Checks: `vm.memfd_noexec = 0`
on every runner, and memfd exec and exec from a private `/tmp` directory
both worked as `nobody` (g4a). Production already execs from the temp dir
(the workspace is `${TMPDIR:-/tmp}/cb-score-*`).

With it (g4b, g4c: 98 A/A benches on 22 VMs), A/A sd was 11.7 (g4b) and
23.7 (g4c), with no detectable change in per-VM offsets, plus the extra
variance of fresh files above. Per the brief ("if your change does not
help, do not change the judge") it was removed in d04cbf7. The final tree
has no `Copies`, and `proc.rs` and `launcher.rs` are byte-identical to
9b1dd04.

### How it would interact with an exec'd child (for the clean-image work)

If a later change makes the timed child a fork-then-exec of the runner
(fixed argv, empty environment):

- **Which file to exec:** the supervisor's own executable, opened by the
  supervisor before anything else (a descriptor to the file it was exec'd
  from, e.g. `open("/proc/self/exe", O_RDONLY|O_CLOEXEC)` at the top of
  `main`, then `execveat(fd, "", ..., AT_EMPTY_PATH)` or `fexecve` in the
  child). Do not re-open the build output by path in the child: the child
  must run exactly the bytes the supervisor runs, and a path can be
  replaced in between.
- **Placement:** a child exec'd from the same file maps the same
  page-cache pages as the supervisor, exactly as the fork does today, so
  nothing changes for physical placement. If per-run private copies were
  ever brought back, they must be made per run by the judge and exec'd by
  the supervisor, with every child exec'ing the supervisor's own file
  through that descriptor. One copy per child would be worse: a freshly
  written file added variance (section 1).
- **Virtual layout:** each exec'd child gets its own ASLR, where today all
  K children of a run share the supervisor's. The min over K children then
  picks the luckiest of K layouts rather than the luckiest of K repeats of
  one layout. That is symmetric for both sides but shifts both sides'
  values down a little, and it changes what a layout phase averages.
- **CPU time and calibration:** `wait4`'s `ru_utime + ru_stime` of an
  exec'd child includes the exec, the dynamic loader's work and libc
  start-up: hundreds of µs per child, which divided over 1,024 cases is
  a few tenths of a µs per case. The `empty` calibration will include it
  too if its children are exec'd the same way, so the subtraction stays
  consistent. But the loader's cost differs between the reference's and
  the candidate's binaries (relocations, size), which an A/A run cannot
  show. Better: take each child's CPU time from the point it is locked
  down (when it writes `L`), for example from `/proc/<pid>/schedstat`
  read by the supervisor at `L` and again after reaping, or subtract a
  per-child figure measured at `L`.

## 3. The calibration: what was wrong

`speedup = (B − o) / (C − o)`, so an error δ in the per-case overhead o
moves the speedup by a relative `δ · (1/(C − o) − 1/(B − o)) = δ · (s − 1) / (B − o)`.
At a speedup s, that is `10 · (s − 1) / (B − o in µs)` bips per ns. With the
reference's net time B − o of 21.5 µs (EPYC 9V45), 23.2 (Xeon 6975P-C),
30.6 (EPYC 7763) and 31.4 (Neoverse-N2), it is 0.47, 0.43, 0.33 and 0.32
bips/ns at s = 2, and twice that at s = 3. It is zero in every A/A bench,
and it does not cancel between a candidate's bench and the record's
(each bench calibrates on its own).

Before (9b1dd04): one calibration per bench, `empty time 5` on
`ref/gcc`, the least child. Within-VM sd of `overhead_us` over repeated
benches (f3c to g4b, 37 VMs): Xeon 6975P-C 14 ns rms (max 24), Platinum
8573C 15, 6973P-C 8; EPYC 7763 118 ns (max 168, range up to 356); 9V74
81; 9V45 110 (g4d: 197); Neoverse-N2 94 (max 136); V3 78.

How much of that was error, as opposed to real drift that a good estimate
should follow: the non-A/A benches (below) were recomputed with each VM's
overhead held fixed (raw medians = net + o). For the old judge that lowered
the non-A/A sd from 29.2 to 23.7 bips in g4c, which puts the error part
at about 17 bips at s ≈ 2.7. In g4d the change was 36.2 to 34.8. For the
new judge the recomputation changes nothing (g4c 33.3 / 33.7; g4d 27.2 /
30.5): its error is below what 5 benches per VM can see.

## 4. The calibration: what changed

- `ckit::guard::overhead` (guard.rs:82): input is a comparison's
  calibration runs. Each run's children are taken in consecutive groups of
  a timed run's size (5 scored, 3 portable), each group's least child per
  case is taken (the same estimator a timed run uses, so there is no
  min-of-more bias), and the median of the group values is the overhead.
  It also returns a standard error (1.2533 x 1.4826 x MAD / sqrt(groups),
  reported only) and the number of groups. NaN with no groups, which `net`
  refuses (the judge's failure).
- `ckit::guard::paired` (guard.rs:266) runs the calibration itself: a
  calibration run (`runner::calibrate`, the reference's phase-0 runner of
  that comparison, `formula.children x calibration_groups` children)
  before every `CALIBRATE_EVERY` = 2nd block (guard.rs:251, 310) and after
  the last (guard.rs:331). It keeps every timed run raw and nets them all
  at the end with that comparison's overhead (guard.rs:332). An overhead
  not under a run's raw value is still Infra (`net`, guard.rs:96), and so
  is a failed calibration run (`runner::calibrate`). The candidate's
  failures and wrong answers are classified exactly as before.
- `harness::judge::CALIBRATION_GROUPS = 6` (judge.rs:49): scored
  comparison 7 runs x 30 children = 42 groups; portable comparison 5 x 18
  = 30 groups.
- `bench` (bench.rs:280-300) no longer calibrates once up front. Metrics:
  `overhead_us` is the scored comparison's; new are `overhead_se_us`,
  `portable_overhead_us` and `overhead_groups` (bench.rs:347-349).
- Tests: `the_protocols_overhead_is_taken_off_both_sides` (grouping,
  median, a far-off run, NaN), `failed_or_wrong_runs` (calibration inside
  `paired`: groups counted, overhead taken off, an overhead as large as a
  run is Infra, a failing calibration is Infra).

g4c measured an intermediate version (4 groups before *every* block, 52
groups, a run of 20 children). The final version (6 groups every second
block) has fewer runs for less bench time, at a slightly lower group
count. g4d measured the final version.

### Results (g4d: 12 VMs, 5 benches per arm, old and new judges interleaved on each VM)

Non-A/A: the reference's four scored runners replaced by its
portable-only build (a genuine, slower build of the same tree; nothing in
the harness weakened), so the speedup is about 2.5 to 2.8 on x86_64 and 1.72
on arm.

| | judge 9b1dd04 | this branch |
|---|---|---|
| overhead within-VM sd, rms (A/A arm; non-A/A arm) | 97.6; 98.9 ns | 42.9; 34.4 ns |
| per model: 9V45 / 7763 / N2 / Xeon 6975P-C | 197 / 100 / 89 / 11 ns | 87 / 54 / 22 / 4 ns |
| overhead internal SE (`overhead_se_us`), median per model | (not available) | 9V45 27, 7763 24, N2 21, Xeon 6975P-C 3.1, Platinum 3.7 ns |
| non-A/A speedup sd, rms of per-VM sd | 30.4 bips | 24.2 bips |
| A/A speedup sd, rms of per-VM sd | 17.7 bips | 12.5 bips |
| A/A per-VM means: sd / worst | 5.1 / -12.4 | 10.9 / -35.2 |
| unstable (A/A + non-A/A, 120 benches each) | 2 | 1 |
| bench wall time, A/A | 16-17 (Xeon), 23-24 (7763), 19-20 (N2) s | 17-18, 26-27, 22-23 s |

The within-VM sd of the new estimate (35 to 45 ns) is larger than its
internal SE (21 to 27 ns) on AMD and arm. The protocol's cost really
drifts between benches by tens of ns, and the new estimate follows it.
That is wanted, not error.

### Remaining calibration noise per bench (from the internal SE)

`δ ≈ overhead_se`, times the sensitivity in section 3:

| model (B − o) | SE | s = 1 | s = 2 | s = 3 |
|---|---|---|---|---|
| EPYC 9V45 (21.5 µs) | 27 ns | 0 | 12 bips | 25 bips |
| EPYC 7763 (30.6 µs) | 24 ns | 0 | 8 bips | 16 bips |
| Neoverse-N2 (31.4 µs) | 21 ns | 0 | 7 bips | 13 bips |
| Xeon 6975P-C (23.2 µs) | 3 ns | 0 | 1.3 bips | 2.7 bips |

Old judge, same models, with the within-VM sd as the bound (part of it real
drift): at s = 3, 9V45 about 180, 7763 65, N2 57, Xeon 10 bips. For
a record comparison take √2 of the new figures (two benches). The
5-bip target at s = 3 would need a 5 ns SE on AMD and arm: about 25 times
more calibration groups, which bench time does not allow. Ways that would
reach it (not done): calibrate inside the timed children (the supervisor
reading the child's `schedstat` around a few `empty` tokens before the
first case), or cut the per-case protocol cost itself. Neither was tried here.

Bench time: +1 to +3 s (17 runs of 18 to 30 empty children). The EPYC
7763's A/A bench is now 26 to 27 s, above the 15 to 24 s range in the
brief. `CALIBRATION_GROUPS` and `CALIBRATE_EVERY` trade that against the
SE (√ of the group count).

`[perf]`: no value changed. At s ≈ 3 on an AMD VM, one bench's noise is
now about √(25² + 20²) ≈ 32 bips (calibration and A/A parts), so the
difference of two benches has an sd of about 45 bips against
`min_improvement_bips = 100`. That is about 2.2 sd, which is thin for an
entrant who resubmits until a VM is lucky. Whether to raise the bar or
repeat benches is the maintainer's call. This is reasoned from the
figures above, not measured as a resubmission experiment.

## 5. The full run (g4e, commit d04cbf7, `FULL=1`)

Four VMs: EPYC 9V74, EPYC 9V45, Neoverse-N2, Neoverse-V3. Every step line,
verdict, test result and patch outcome of the log is the same as f3f's
(diffed with timings, pids and the exploit bench's speedup value masked):
setup, cached setup, build, verify (seeds 1 and 2), the three benches,
verify and bench as `nobody`, setup, build, verify and bench as `nobody` in
a copy nobody owns, the Linux tests (106 passed, 0 failed, on each VM), and
every `preflight/broken` and `preflight/policy` patch and exploit overlay.
The `cases.rs:31` panic in the log (a broken pipe from the script's
`cases | head`) is in f3f too.

Benches (A/A, 5 per VM, bips): 9V74 -24 to +14, 9V45 -28 to +39 (2 of 5
`unstable`, cross_block over 0.02, that model's usual noise), N2 -5 to
+8, V3 -7 to +10; `overhead_groups` 42 everywhere; `overhead_se_us`
0.015 to 0.020 (9V74), 0.026 to 0.036 (9V45), 0.018 to 0.025 (N2), 0.003
to 0.006 (V3). Bench wall time: 9V74 29 to 30 s on a VM that was slow
throughout (its verify took 16 to 19 s, its overhead 4.1 µs against the
model's usual 3.1), 9V45 18 to 19 s, N2 22 s, V3 16 to 17 s.

## 6. Doc statements this makes wrong

The prose docs do not yet describe the calibration (FIX3-NOTES section 6
lists what to add). This change makes FIX3-NOTES' own proposals wrong:

- FIX3-NOTES section 1, "The calibration (bench)": "`run empty time <K>
  <cpu>` ... on the reference's native runner, once per bench, K
  children, min over children of CPU time per case (`guard::overhead`,
  guard.rs:76)". Now: per comparison (scored and portable separately),
  on that comparison's reference phase-0 runner, before every second block
  and after the last, 6 groups of K children per run, the median of the
  groups' least child (guard.rs:82, 266).
- FIX3-NOTES section 6, SCORING.md formula block: "overhead from the
  `empty` path on the reference's runner, once per bench". Now: per
  comparison, spread through it, a median of groups (as above).
- FIX3-NOTES section 6, the metrics list: besides `overhead_us` (now the
  scored comparison's), there are `overhead_se_us`, `portable_overhead_us`
  and `overhead_groups`.
- FIX3-NOTES section 4's per-model overhead table is per bench with the
  old single calibration; its "run-to-run spread (sd 0.01 to 0.10 µs)" is
  now 0.003 to 0.09 µs within a VM (section 4 above).
- `judge/ckit/README.md`'s module table: `guard` gains the calibration
  inside `paired` (`overhead` takes runs and groups; `CALIBRATE_EVERY`).
- SCORING.md's statement of bench time (if any doc quotes 15 to 24 s):
  now up to 27 s on an EPYC 7763 for an A/A bench.

Nothing in RULES.md, SAFETY.md, THREAT_MODEL.md, PROMPT.md, SUBMITTING.md
or context.toml is made wrong by the final change (the private copies,
which would have touched the audit table, were removed).
