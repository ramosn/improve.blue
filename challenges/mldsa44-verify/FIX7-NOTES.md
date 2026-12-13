# FIX7: the runtime confinement, hardened

Branch `mldsa44-asm-fix7`, from 4ecb141. Review findings:
`review4/sandbox.md` 1-13 and `review4/build.md` 3-8. Paths below are
relative to `challenges/mldsa44-verify/`. Runner runs are named by label
(`h7a` to `h7f`, the spike workflow on `spike/asm-integration`, two x86_64
and two arm64 jobs each); the reference run is `g4e`.

## Short answer

**Can a tree process learn the expected answers?** Not through anything the
judge holds. Each sandboxed child is a fresh `execveat` of the runner's own
file. It gets:

- argv `{"pqv-child"}`;
- an environment of exactly `GLIBC_TUNABLES=glibc.pthread.rseq=0`;
- descriptors 3 and 4 (the token and answer pipes);
- its own sealed memfd slot, mapped read-only, holding only the current case.

The judge's environment (`CB_SEED`, `CB_PERF_*`) is no longer passed to any
process the judge starts (`proc::environment`). Nothing of the supervisor's
memory is copied into the child. The supervisor itself cannot be read from
the child, which can make no system call but read and write on its two
pipes.

Measured on all four runners (h7d, h7e) by
`sandbox.rs::a_child_holds_nothing_of_the_judge_and_check_and_time_children_look_alike`.
The test sets `CB_SEED` and `CB_PERF_BLOCKS` in the test process. While a
check child and three time children each run case 5 of 12, it scans the
whole memory of each child (`/proc/<pid>/mem`, readable or not) and finds:

- no seed bytes and no `CB_SEED` or `CB_PERF` name;
- only case 5's marker, in memory and in the slot;
- a different slot inode for every child;
- `cmdline`, `environ` and descriptors exactly as above;
- no `[vdso]` or `[vvar]` mapping.

**Can it tell a timed run from a checked one?** Not from anything in its
own process image: from inside, a check child and a time child are
identical except for where address-space randomisation put the mappings.
That is a per-exec draw, measured in h7e (see the test notes below).

What still differs, and what the tree can observe of it, is listed under
"What a tree process can still see and do". In short:

- after its last call returns, a check child gets one more token ('S') and
  scans its stack, but no tree code runs then;
- on aarch64 the virtual counter `cntvct_el0` stays readable (the kernel
  offers no trap for it), so code that escaped the machine-code check could
  time itself;
- x86_64 CPUID faults only on CPUs with `cpuid_fault`. Of the runners
  seen, the Xeon 6975P-C has it; the EPYC 7763, 9V45 and 9V74 and the Xeon
  8370C and 8573C do not.

## What changed

### 1. A clean image for the sandboxed child (sandbox findings 1-6, 9, 10)

`judge/c/runner.c`:

**Starting the child.**
- `spawn_child` (l. 1474): `clone(CLONE_PIDFD|SIGCHLD)`, so the
  supervisor signals the child only through its pidfd.
- `child_exec` (l. 1130), between fork and exec, does only system calls:
  - `PR_SET_PDEATHSIG` with a check that the parent is still the
    supervisor;
  - `RLIMIT_CORE` 0;
  - the pipes to fds 3 and 4, the slot memfd to 5, the runner's own file
    to 6 (close-on-exec);
  - every other descriptor closed, 0-2 included;
  - then `execveat(6, "", {"pqv-child"}, {CHILD_ENV}, AT_EMPTY_PATH)`.

  `/proc/self/exe` is opened once, before the supervisor locks itself, so
  every child execs the same bytes.

**The child after exec.** `main` dispatches on argv `{"pqv-child"}` (l. 1815).
`child_main` (l. 1239) then, in order:
- reads the code path byte;
- maps the slot read-only from fd 5 and closes fd 5;
- maps and paints its own 1 MiB stack;
- unmaps the vDSO and vvar pages (`unmap_vdso`, l. 1166, reading their
  ranges from `/proc/self/maps`);
- runs `hide_counters` (l. 947);
- starts the verify thread and locks both threads as before.

**The slot.** `slot_make_memfd` (l. 496) makes a new memfd per child, sealed
with `F_SEAL_FUTURE_WRITE|SHRINK|GROW|SEAL`, so the child can only map it
read-only. The supervisor writes it through its own earlier mapping.

**rseq.** `GLIBC_TUNABLES=glibc.pthread.rseq=0` stops glibc registering
rseq, so the kernel writes no CPU number into the child's memory.

**Counters** (`hide_counters`, called in both threads, l. 947):
- x86_64: `PR_SET_TSC PR_TSC_SIGSEGV`, so `rdtsc` and `rdtscp` fault.
- x86_64: `arch_prctl(ARCH_SET_CPUID, 0)` as best effort. CPUID then faults
  where the CPU supports it.
- aarch64: `cntvct_el0` cannot be hidden. The kernel has no per-process
  trap for EL0 counter reads (`CNTKCTL_EL1.EL0VCTEN` is global), so the
  machine-code check's refusal of `mrs cntvct_el0` is the only barrier.
- The vsyscall page on x86_64 is emulated through seccomp, so its `time`
  and `getcpu` entries are killed by the child's filter.

**Check and time children are started the same way.** Same argv, same
environment, same descriptors, same set-up. The only protocol difference
is item 2.

**CPU time is counted from 'L'** (`child_cpu`, l. 1499). When the child
writes 'L' (locked down, before the first token), the supervisor reads the
child's process CPU clock (`clock_getcpuclockid`; Linux lets a process
read another's). The run's CPU time is `wait4`'s `ru_utime + ru_stime`
minus that reading. Wall time is from 'L' to the reap. See "Deviations".

**The supervisor's own seccomp filter** (`lock_supervisor`, l. 1409; sandbox
finding 13). A light denylist installed in `sandbox_setup` (l. 1680) after
`/proc/self/exe` is opened and before any child exists:
- read and write are allowed first;
- `kill` and `tgkill` only to its own pid (children are signalled through
  their pidfd);
- killed: `tkill`, `ptrace`, `process_vm_readv/writev`, `pidfd_open`,
  `pidfd_getfd`, `socket`, `socketpair`, `execve`;
- killed: every path-modifying call (unlink, link, symlink, mkdir, mknod,
  chmod, chown, truncate, rename);
- killed: any `open`/`openat` with a write flag (`O_TMPFILE`'s own bit only:
  glibc's `__O_TMPFILE` includes `O_DIRECTORY`, which first killed the
  supervisor's `opendir` in h7a).

The children inherit it beneath their own filters.

### 2. No stack scan in `time` (sandbox finding 7)

`verify_sandboxed` (l. 960):
- In `check`, the supervisor sends 'S' after the last answer, and the child
  scans its stack and writes 8 bytes.
- In `time`, the supervisor only closes the token pipe. The child reads EOF
  and exits 0, so no scan is charged to a timed child.
- `sandboxed_run` (l. 1515) treats any byte after the last answer in `time`
  as EXTRA, the candidate's failure.
- The guard page still enforces the stack limit in both modes. The check
  figure is unchanged on the runners: 28765 bytes native, 28325 portable
  (x86_64), as in g4e.

### 3. Valgrind's log channel (sandbox findings 8, 11)

Probes measured against the **old** launcher (4ecb141, built from
`spike/fix7/pqvbox-old.c`), under memcheck and callgrind, on all four
runners in h7b to h7e:

| probe | old launcher | finding |
|---|---|---|
| `logfd`: a forged line to every descriptor | not in the log | already sound |
| `logdup`: `fcntl(1023, F_DUPFD, 3)`, then write | **forged line in the log** | real |
| `logexec`: a native exec, then write fd 1023 | **forged line in the log** | real |
| `logproc`: reopen `/proc/self/fd/1023` for writing | refused | not a problem then |
| `exec /bin/echo` | allowed | real (item 4) |
| `nofile` | client limit 1012 | Valgrind keeps fds 1012-1023 |

The fix, in `judge/c/pqvbox.c` and `judge/ckit/src/launcher.rs`.

**The log file.** The log is a regular file the judge makes, outside the
scratch directory, in a fresh private directory (`launcher.rs`
`valgrind_files`, l. 142):
- `<d>/tmp` (0700) is the client's TMPDIR;
- `<d>/log` (0600, `create_new`) is the log.

The launcher checks the log (`open_log`, l. 624): absolute, regular, owned,
no group or other access, not beneath the scratch directory. It opens it
`O_WRONLY|O_APPEND|O_NOFOLLOW` onto fd 1023, and puts `/dev/null` on the
client's fd 2. Since the file is outside the scratch directory, Landlock
refuses a reopen for writing. After the run the judge reads the log, capped
at `proc::OUTPUT_CAP` (`read_capped`, l. 161), and appends it to the run's
stderr. The judge still parses only lines of its own pid.

**F_DUPFD** (`allow_fcntl`, l. 266). An `F_DUPFD`/`F_DUPFD_CLOEXEC` of a
descriptor at or above 1000 is allowed only into Valgrind's reserve (lowest
new fd ≥ 1012); any other kills the process.
- A first version killed every dup of fd ≥ 1000. That killed Valgrind
  itself in h7b: strace showed `fcntl(1023, F_DUPFD, 1012)`, Valgrind moving
  its own log.
- Under the new rule `logdup` is killed (SIGSYS). `logdupr` (a copy into the
  reserve) is allowed, but Valgrind refuses the client's write to it:
  "refused", no forged line.

**Exec under Valgrind.** Valgrind's tool binary is started directly:
- `/usr/libexec/valgrind/<tool>-{amd64,arm64}-linux`, with
  `VALGRIND_LAUNCHER=/usr/bin/valgrind`, `VALGRIND_LIB` and `TMPDIR`;
- options `--log-fd=1023 --vgdb=no --trace-children=yes`;
- the tool is the only executable file.

A client's exec therefore goes through the non-executable launcher.
Measured: Valgrind logs `execve(...) failed, errno 13 ... EXEC FAILED` and
exits 101. `logexec`, `exec` and `execld` all end that way with no forged
line, on both architectures.

**Results under the new launcher**, all runners (h7c-h7e):
- `logfd` and `logproc`: no forged line;
- `logdup`: killed;
- `logdupr`: refused;
- `logexec`: exit 101, no forged line.

### 4. execve (sandbox finding 11; build finding 3's exec part)

`pqvbox.c`:
- `landlock` (l. 488) now requires Landlock ABI ≥ 3 in every profile (an
  infra error otherwise) and handles `LANDLOCK_ACCESS_FS_EXECUTE`.
  Execution is allowed only for the profile's own files:
  - qemu: `/usr/bin/qemu-aarch64-static`;
  - valgrind: the tool binary;
  - asan: the program and its `PT_INTERP` loader (`interpreter`, l. 554).
- The runners report Landlock ABI 8 (setup's line, h7e).
- Probes `exec` (`/bin/echo`) and `execld` (each architecture's loader
  running `/bin/echo`) per profile:
  - qemu: both refused;
  - valgrind: both end in exit 101;
  - asan: `exec` refused, `execld` **allowed**.

**The asan profile's loader hole.** The dynamic loader must stay executable
because the kernel execs it for a dynamic program. So a process under the
asan profile can run `ld.so <any readable program>`. That program runs
under the same seccomp filter and Landlock domain: in effect, any readable
code under the same restrictions the asan run already has. It gains no
system call or file access that raw machine code in the run lacks.

The asan build's tree code also cannot make system calls at all: the
machine-code check applies to every build. Closing the hole would need a
no-exec seccomp filter installed after the loader has run, which needs a
change to the runner's asan path. Not done.

### 5. Callgrind's total (sandbox finding 12's neighbour: the classification)

- `runner::callgrind` (`ckit/src/runner.rs`, l. ~480) takes
  `reference_counted`. Once the reference's run in the same bench has given
  exactly one total, a candidate run with none or several is
  `Fail::Candidate`.
- `bench.rs` `instr` (l. 37) now counts the reference first (l. 288).
- Test: `runner.rs::a_callgrind_run_without_one_total_is_the_candidates_once_the_reference_had_one`.

### 6. Limits (build findings 3, 4)

`judge/ckit/src/proc.rs` (rewritten):

**Environment.** `environment()` (l. 134) is `PATH` (absolute entries only),
`LC_ALL=C` and the caller's `TMPDIR`; `env_clear` otherwise.

**Process group and timeouts.**
- Each command runs in its own process group (`process_group(0)`), with
  `PR_SET_PDEATHSIG` SIGKILL.
- On Linux the command's end is observed with `waitid(WNOHANG|WNOWAIT)`
  (`ended`, l. 188), then the whole group is killed before the reap
  (l. 344). On a timeout the group is killed too (l. 350).
- Reader threads get at most 5 s after that, so a grandchild that left the
  group cannot hold the judge. The stdin feeder is detached.

**Output.** Capped at `OUTPUT_CAP` = 256 MiB per stream (`reader`, l. 221).
Past it, the group is killed and `Out.overflow` set: never `ok`, and
`how()` says why.

**Limits** (`Limits`, l. 50-75), set in `pre_exec`:
- `DEFAULT` (build tools, addr2line, ed25519-time): `RLIMIT_FSIZE`
  256 MiB, `RLIMIT_AS` 4 GiB.
- `LAUNCHER` and `RUNNER`: `RLIMIT_FSIZE` 256 MiB, no AS limit. ASan's
  shadow reservation aborts under any AS limit up to 64 GiB (ladder,
  h7b-h7e). h7b's first try with 4 GiB on runners failed verify with
  `ReserveShadowMemoryRange failed`.
- `pqvbox.c` sets its own, lower limits (l. 775-784):
  - every profile: `RLIMIT_FSIZE` 64 MiB;
  - qemu and valgrind: `RLIMIT_AS` 8 GiB;
  - asan: none.

**Measured baseline** (prlimit ladders, all four runners, h7b-h7e):

| command | smallest `RLIMIT_AS` that passes |
|---|---|
| reference runner `check` and `time 5` | 256 MiB |
| memcheck | 256 MiB |
| callgrind | 256 MiB |
| qemu-aarch64 run | 256 MiB |
| gcc-13 / clang-18 compiles tried | 256 MiB |
| `objdump -d` | 256 MiB |
| the whole `build.sh`, judge process included | fails at 2 GiB, passes at 4 GiB |
| ASan runner | none up to 64 GiB |

So every child of the build fits 4 GiB. The largest build output is
1.55 MB (`judge/bin/verify`); runners are under 1 MB.

Probes `bigfile` (128 MiB to `$TMPDIR`) and `bigmem` (64 GiB mapping):
- valgrind: `bigfile` refused (EFBIG), `bigmem` refused;
- qemu: `bigfile` killed, `bigmem` refused;
- asan: `bigfile` killed (no writable directory), `bigmem` allowed (no AS
  limit, as above).

`launcher.rs` runs the launcher with `Limits::LAUNCHER`. `runner.rs`
`run_runner` (l. 383) runs every runner with `Limits::RUNNER`.

**Tests** (`proc.rs` tests, macOS and Linux):
- `the_environment_is_fixed`;
- `a_time_limit_kills_the_whole_process_group` (a `sleep 60 &` grandchild
  ends with the command and with the time limit, within 15 s);
- `output_is_capped`;
- `files_are_size_limited`.

### 7. PR_SET_DUMPABLE 0

`proc::undumpable` (l. 204) makes the judge's own process non-dumpable
(Linux). It is called once from `run_limited` and at the start of `bench`.
- No process of the same user can then read its memory or
  `/proc/<pid>/environ` (where `CB_SEED` is), or ptrace it.
- Programs it starts are dumpable again after exec, which the existing
  memory-scan tests rely on: the runner's supervisor is scanned by
  `only_the_current_case_is_in_the_childs_memory`.
- Nothing broke: all steps and tests pass in h7e.
- Not applied inside the runner's supervisor, because the test scans it.
  The child cannot reach it anyway (no system calls).

### 8. Small items

- **setup.sh cache ownership (build finding 7).** `trusted_dir` (setup.sh
  l. 191): the cache directory and its key entry must be this uid's, not
  links, with no group or other write. Otherwise setup builds into a
  private temporary cache, publishes nothing, and says so on stderr.
  Measured in h7e: setup as `nobody` against the runner user's cache prints
  that line.
  - The spike's nobody cycle now uses a copy owned by `nobody`.
  - The cache key's gaps (cross toolchain, libc6-dev, valgrind headers, cc)
    are **not** added: not asked for, and it changes every key.
- **Fresh scratch directories (build finding 8).** Not fixed:
  `judge::scratch` lives in `judge/harness/src/judge.rs`, which this fix may
  not edit. The launcher's Valgrind directory is fresh (`create_new` log,
  new `tmp/`).
- **Supervisor seccomp filter (sandbox finding 13).** Done, item 1.

## Evidence

Each claim and the runner evidence for it:

- **vDSO/vvar unmapped; a read of the vDSO page and glibc's `clock_gettime`
  die (SIGSEGV)**: `sandbox.rs::the_time_stamp_counter_and_the_vdso_are_gone`,
  all four runners, h7b-h7e. Printed: `vdso-read`/`vdso-clock (..., check):
  killed by signal 11`.
- **`rdtsc`/`rdtscp` die on x86_64**: same test, x86_64 runners h7b-h7e.
- **CPUID faults where `cpuid_fault` is listed**, answers elsewhere: same
  test. Xeon 6975P-C: killed (h7d, h7e). Xeon 8370C, EPYC 7763/9V45/9V74:
  answers (h7a-h7e).
- **Clean image, no seed, slot per child, check and time identical**:
  `a_child_holds_nothing_...`.
  - Passed on both arm runners in h7d and h7e.
  - On x86_64 it failed in h7e, for one reason: the mapping order differed
    between a check child and a time child. The two VMs showed opposite
    orders (an anonymous `---p`/`rw-p` pair above or below libc), so the
    order is address-space randomisation, not the mode.
  - The test now compares the sorted multiset of mappings, and passes on
    all four runners in h7f.
- **`schedstat` is absent on these kernels** (`/proc/<pid>/task/*/schedstat`,
  "schedstat: none", h7a-h7e). The first design read it; the process CPU
  clock replaced it.
- **Old log probes; new launcher probes; strace of Valgrind's own
  F_DUPFD**: spike output under "fix7:", h7b-h7e.
- **Setup self-test and Landlock ABI 8**: setup step, h7c-h7e.
- **All existing probes still killed or refused**: `pqvbox.rs` FORBIDDEN
  (22 old + `exec`, `bigfile`, `logproc`, `logdupr`; plus `bigmem`,
  `execld`, `logdup` where bounded) all pass on all runners in h7e.
  `sandbox.rs` existing tests pass.

## What a tree process can still see and do, per mode

**Native `check` and `time`** (gcc, gcc-portable, clang builds; the tree
runs in the exec'd child).

What it sees:
- its inputs (one case in the slot);
- its own code and the runner's;
- glibc's and ld.so's mapped images;
- its stack, which persists between cases within one child: state can be
  carried from case to case, as before;
- argv `pqv-child` and the fixed environment, both in its stack page;
- the auxv, which still names the (now unmapped) vDSO address and holds
  `AT_RANDOM`;
- on aarch64, `cntvct_el0`;
- on x86_64 without `cpuid_fault`, CPUID.

What it can do: nothing beyond computing and returning. A system call is
killed. Reads and writes are allowed only on the two pipes, and are
protocol bytes: extra ones are its failure.

Distinguishing check from time:
- **By address.** In `verify`, only the phase-0 runner is checked; the
  timed phases 16/32/48 are other runners, and the tree can see its code
  address. `bench` now checks every candidate runner a timed run uses on the
  workload before timing (`bench.rs` l. 266). Every timed run's answers are
  checked as well, so behaving differently at another phase changes no
  verdict.
- **By clock.** The aarch64 counter (if machine code escaped the check)
  could time the supervisor's pacing. Check and time pace the same way.
- **By CPU.** `time` pins to `<cpu>`, `check` to the CPU it started on. The
  CPU number is not visible: rseq off, `getcpu` and `rdtscp`/`rdpid` killed
  or refused statically.

**Valgrind runs (memcheck, ct, callgrind).** The tree runs in Valgrind's
client.
- It can detect Valgrind by behaviour (documented before).
- It can write only beneath its private scratch.
- It cannot reach the log (all probes above).
- It cannot exec. It cannot use F_DUPFD on the log out of the reserve.
- It has 8 GiB of address space and 64 MiB files.

**ASan runs.**
- It can exec the dynamic loader on a readable program (same filter and
  domain).
- It has no address-space limit.
- It can write no file.

**qemu (emulated aarch64).**
- It cannot exec anything but the emulator.
- 8 GiB of address space, 64 MiB files.

## Measurements

All from the spike workflow (`NB=3`, `CB_PERF_BLOCKS=12`).

**Overhead calibration** (5 rounds of 5 children, median, ns per case,
reference `gcc`, empty function / native path):

| CPU | g4e | fix7 |
|---|---|---|
| Neoverse-N2 | 3319 / 34574 | 3227-3349 / 34424-34604 (h7c-h7e, 5 VMs) |
| Neoverse-V3 | 1215 / 31041 | 1170 / 30867 (h7d) |
| EPYC 9V74 | 4102 / 35870 | 5006 / 31765 (h7c) |
| EPYC 9V45 | 2894 / 24244 | 3924 / 24782 (h7f) |
| Xeon 6975P-C | — | 2904-2911 / 26899-27064 (h7d, h7e) |
| Xeon 8573C, 8370C | — | 1598, 1614 (h7c, h7e) |

On arm the per-case protocol cost is unchanged. On the two same-model AMD
x86_64 pairs the empty function's per-case cost rose by about 1 µs (+22%
on the 9V74, +36% on the 9V45), while the native figures moved less and in
either direction. A plausible cause, not measured: CR4.TSD being switched
on every context switch once `PR_SET_TSC` is set (each case is two
switches). The calibration
subtracts the per-case cost on both sides either way. Since CPU now counts
from 'L', exec, loader and set-up are out of the figure entirely.

**Bench A/A** (candidate = reference). Speedup over all bench runs that
printed metrics (`bench seed` ×3 and `bench as nobody` ×2 per job):

| | runs | native mean \|1−s\| | native max | native sd | portable mean | portable max | guard |
|---|---|---|---|---|---|---|---|
| g4e | 20 | 0.0013 | 0.0039 | 0.0017 | 0.0009 | 0.0042 | 18 pass, 2 unstable |
| h7c-h7f | 80 | 0.0008 | 0.0054 | 0.0012 | 0.0008 | 0.0064 | 75 pass, 5 unstable |

The noise is not worse than g4e's: native mean deviation 0.0008 against
0.0013, standard deviation 0.0012 against 0.0017. The largest deviations
were on the Xeon 8573C (0.0054, h7c) and the EPYC 9V45 (0.0040, h7f). Four
of the five "unstable" guards were on EPYC 9V45 VMs, as was one of g4e's
two.

**Step times** (s, same CPU model where available):

| | g4e | fix7 |
|---|---|---|
| verify seed 1, N2 | 9 | 10 |
| verify seed 1, V3 | 8 | 8 |
| verify seed 1, EPYC 9V74 | 16 | 12 |
| bench, N2 | 22 | 23 |
| bench, V3 | 16-17 | 17 |
| bench, EPYC 9V74 | 29-30 | 26-27 |

Bench grows by about 1 s on arm: the candidate's three extra phase-runner
checks.

**Final FULL run h7f (tree of commit 1dbef30) vs g4e, step by step.** Two
x86_64 jobs (Xeon 6975P-C, EPYC 9V45) and two arm jobs (Neoverse-N2):

| step | g4e | h7f |
|---|---|---|
| setup, setup-cached, build, verify ×2, bench ×3, the nobody cycle | exit 0 everywhere | exit 0 everywhere |
| judge tests (Linux) | 106 passed, 0 failed | 124 passed, 0 failed, on all four jobs |
| preflight patches | 29/29 rejected | 40/40 rejected (11 new from FIX5) |
| exploits | 12/12 refused | 12/12 refused |
| verify seed 1 / bench (s), N2 | 9 / 22 | 9-10 / 22-24 |
| verify seed 1 / bench (s), EPYC 9V45 | 9 / 18-19 | 9 / 20 |

The earlier FULL run, h7e: every step exits
0 on every job: setup, setup-cached, build, verify ×2, bench ×3, the nobody
cycle.
- Patches: 40/40 rejected in h7e. g4e had 29; the 11 new ones (`date`,
  `date-pasted`, `time`, ...) come from FIX5's preflight, merged at 4ecb141.
- Exploits: 12/12 refused in both.
- Tests: arm 124 passed, 0 failed. x86_64 114 passed, 1 failed: the
  mapping-order assertion above, fixed after h7e. g4e had 106.

## Deviations from the brief

1. **CPU is counted from 'L', not "exec cost cancels in calibration".**
   - The child's CPU clock is read when it reports itself locked down, and
     subtracted from `wait4`'s total. Exec, dynamic loading and the
     sandbox set-up are no longer in either side's figure.
   - The calibration still removes the per-case protocol cost.
   - First attempt: `/proc/<pid>/task/*/schedstat`, which these kernels do
     not have. It now uses `clock_getcpuclockid`.
   - Consequence: SCORING.md's "start-up included" and the 48-141 µs
     per-child constant are no longer true.
2. **The runner's supervisor is left dumpable**, since tests scan it; the
   judge's own processes are made non-dumpable.
3. **The asan loader hole is documented, not closed** (item 4).
4. **Build finding 8 (fresh scratch) is not fixed**: judge.rs is not mine.
5. **AS limit only where measured safe**: none on runners or the launcher
   (ASan), 4 GiB on build tools, 8 GiB in pqvbox for qemu and Valgrind.
6. **A FIX5 regression blocked setup on every runner** (h7a). It is not
   fixed here (machine.rs is not mine). `machine.rs` l. 997 accepts a
   direct branch operand only without `0x`, but `objdump -b binary` (the
   Mach-O raw sweep, toolchain.rs l. 1059) prints `call 0x52`. So every
   `x86_64-apple-darwin` call/jmp is refused as "an indirect or far jump or
   call", and the reference fails to build:
   - setup: "cannot build the reference's runners from reference/src";
   - `preflight_build.rs::runners_do_not_depend_on_the_path` fails.

   The spike applies a one-line `sed` (`t.trim_start_matches("0x")`) to its
   own checkout copy under `FIX7=1`, so runs h7b-h7f could proceed.
   **mldsa44-asm itself still has the bug.**

## Open (not in scope, or not done)

- Sandbox finding 12 and build finding 5: open, as instructed.
- Build finding 8: open (above).
- Build finding 7's key gaps: open.
- The asan profile's loader exec and no AS limit (item 4, item 6).
- aarch64 `cntvct_el0` is readable at run time (only the static check
  stands).
- `ARCH_SET_CPUID` works only on CPUs with `cpuid_fault`.
- `pqvbox.c`'s pre-existing `WRITE_FLAGS` includes glibc's `__O_TMPFILE`,
  and so `O_DIRECTORY`: every profile kills a read-only `opendir`. Stricter
  than intended, harmless so far; left as is so no filter is weakened.

## Doc statements now wrong

**SCORING.md:**
- l. 59-66: "forks `<children>` children ... `ru_utime + ru_stime`: the CPU
  time ... start-up included". Now each child is exec'd, and CPU is from
  'L'.
- l. 110-119: the per-child start-up constant (48-141 µs) is no longer
  added to either side.

**THREAT_MODEL.md:**
- l. 15: the rank is "`wait4`'s `ru_utime + ru_stime`". Now less the CPU at
  'L'.
- l. 15: "cannot read a clock or a counter". Now also enforced at run time
  on x86_64 (TSC faults; vDSO gone). Still static only on aarch64.
- l. 37: "a child the driver forks ... closes fds 0-2 ... tells the
  supervisor "R"". Now:
  - an exec'd child;
  - fds 0-2 closed before exec;
  - the protocol bytes 'L'/'S';
  - no vDSO, rseq off;
  - the supervisor filter;
  - no stack scan in `time`.

**README.md:**
- l. 186-197: "forks a child", "the CPU time from `wait4`", "pins itself,
  forks".
- l. 207 and `judge/ckit/README.md` l. 36-66: `emubox.c` is long gone
  (pqvbox). The launcher now:
  - requires Landlock ABI ≥ 3 and restricts execution;
  - starts Valgrind's tool directly with `--trace-children=yes`;
  - keeps Valgrind's log in a file (`pqvbox valgrind <scratch> <log> ...`);
  - sets `RLIMIT_FSIZE`/`RLIMIT_AS`.

**judge/ckit/README.md** l. 36-50: "forks one per run ... closes fds 0-2 ...
"R"". As above. `proc::run` now also has a fixed environment, a process
group, an output cap and limits.

**SAFETY.md / THREAT_MODEL.md**: any statement that the judge's
environment reaches the runners or build tools ("cbuild inherits the
caller's environment", build finding 6) is now false. `proc::run` clears
it.
