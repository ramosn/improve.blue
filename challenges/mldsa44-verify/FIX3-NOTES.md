# FIX3 notes: one case at a time, the judge's launcher, judge-written messages

Branch `mldsa44-asm-fix3`, on top of the docs commit 6221475. These notes
are for the maintainer and for whoever updates the prose docs (the last
section lists every doc statement this change makes wrong). Nothing here
changes `challenge.toml`: the outputs and `[perf]` values are unchanged.

## 1. One case at a time (gap 1)

What is built (`judge/c/runner.c`):

- The supervisor reads stdin with read(2) straight into an mmap'd store
  (`read_cases`, runner.c:279; `MADV_DONTFORK`, grown with `mremap`), and
  in the sandboxed modes copies it into a memfd and unmaps the buffer
  before any fork (`store_to_memfd`, runner.c:342). It never maps the memfd
  again: each case reaches the slot by `preadv` (`slot_load_fd`,
  runner.c:443), a kernel copy, so no case byte passes through the
  supervisor's memory or registers after the read.
- One shared slot per run (`slot_make`, runner.c:399): six pages, pk at the
  end of page 0, sig at the end of page 2, msg at the end of page 4, pages
  1, 3 and 5 `PROT_NONE`, so a read one byte past any field faults; for
  memcheck and ASan only the fields are addressable. The child maps the
  fields read-only before any tree code (`child`, runner.c:963).
- Two pipes per run, token (supervisor to child) and answer (child to
  supervisor). The verify thread's filter (`lock_verify_thread`,
  runner.c:762) allows `read` only when fd == the token fd, `write` only
  when fd == the answer fd (the low 32 bits of the argument, compared
  exactly), `exit`, `exit_group`, `rt_sigreturn`; the waiting main thread
  `futex`, `exit`, `exit_group`, `rt_sigreturn`, `restart_syscall`. Every
  other descriptor is closed before the lock (`close_all_but`).
- The protocol (`verify_sandboxed` runner.c:795, `sandboxed_run`
  runner.c:1068): the child writes `L` once locked; per case i the
  supervisor loads case i into the slot, writes token `i & 7`, and reads
  one answer byte `(i & 7) << 4 | code` (code 0, 1, 2 = other); it writes
  case i + 1 only after that byte is checked. After the last case it closes
  the token pipe; the child writes its 8-byte stack figure and exits; the
  supervisor requires end of file after it. A byte out of order or out of
  range, more bytes than the protocol's, a missing stack figure, death, a
  non-zero exit or a hang (the judge's time limit) is the candidate's
  failure, named by case index ("runner: case <i>: <what>", which the judge
  turns into `case <i> (<name>)`). No `L` before the first token: the
  judge's failure (the sandbox could not be set up).
- Supervisor and child are pinned to one CPU (`pin`, runner.c:1211): `time`
  to `<cpu>`, `check` to the CPU the supervisor starts on, so they
  alternate strictly.
- Run time is still the child's `ru_utime + ru_stime` from `wait4`.
- The in-process modes (Valgrind, the sanitizer build, `check-plain`):
  the store keeps one case per page-aligned stride, `PROT_NONE` and
  unaddressable for memcheck (client requests) and ASan (poisoning) except
  while the judge copies case i into the slot (`store_lock` runner.c:376,
  `slot_load_mem` runner.c:456). A touch of another case's stride faults:
  `OTHER_CASE` (exit 74), past a field `PAST_END` (73), a write to the slot
  `INPUT_WRITE` (72) (`on_segv`, runner.c:635). Answers are written with
  write(2) one line per call (`verify_in_process`, runner.c:851), so the
  number of answer lines names the case that was running.
- Stack leftovers: the thread's stack below the call keeps whatever the
  tree's code left there between calls, in every mode. It is not scrubbed.
  With no other case in reach and the next case loaded only after the
  answer is final, what is left there can only be the tree's own state
  from earlier cases of the same child (which the policy's ban on writable
  data already makes the only state the tree has); a cache across calls is
  useless because every case has its own key and no input repeats.

The calibration (bench): `run empty time <K> <cpu>` (`pqv_empty`,
runner.c:546, a judge-owned function returning 0 at once through the same
call and protocol) on the reference's native runner, once per bench, K
children, min over children of CPU time per case (`guard::overhead`,
guard.rs:76). Every run value of both sides is `raw - overhead`
(`guard::net`, guard.rs:83), so ratios and µs figures are net. An overhead
that is not finite, negative, or not below a run's raw value is the
judge's failure (infra, message names the calibration). Metrics: `timer`
says "net of the protocol's per-case overhead"; `overhead_us` is new.
Unit tests: `the_protocols_overhead_is_taken_off_both_sides`,
`failed_or_wrong_runs` (guard.rs).

Tests (`judge/harness/tests/sandbox.rs`, Linux): honest tree in every mode
and the empty path; a system call kills (getpid, a thread, `read(0)`,
`write(2)`: both outside the protocol's descriptors); protocol abuse (a
forged answer byte on every descriptor, reading the token pipe) is the
candidate's; a write to an input faults; reading one byte past each field
faults, sandboxed and in one process; exit 70 is never the judge's; **only
the current case is in memory**: a tree that spins on case 5 is caught, and
`/proc/<pid>/mem` of every mapping of the child (readable or not) holds the
marker of case 5 and no other, and the supervisor's memory holds none, in
`check` and in `time`; a hung child dies with its supervisor.

## 2. The launcher (gap 2)

`judge/c/pqvbox.c` replaces `emubox.c`: one judge-owned launcher with
three profiles, built by setup.sh on both architectures into
`judge/bin/pqvbox`; `ckit::launcher` (launcher.rs) runs it. Every run of
tree code not inside the runner's own sandboxed child goes through it:

| run | profile | where |
|---|---|---|
| the ASan + UBSan build's check | `asan` | `runner::check_asan`, runner.rs:372 |
| memcheck, the constant-time check | `valgrind` | `runner::memcheck`, runner.rs:435 |
| Callgrind | `valgrind` | `runner::callgrind`, runner.rs:477 |
| the emulated aarch64 run | `qemu` (x86_64) | `emulate::check` |

Not through it: the runner's sandboxed `check` and `time` (their own
filter, above), `run entries` (no tree code is called; constructors are
refused by the object check), and `check_plain_bare` (tests only).

Each profile, in order (`main`, pqvbox.c:529): `PR_SET_NO_NEW_PRIVS`;
descriptors 0-2 kept, every other closed (valgrind: the judge's stderr
moved to fd 1023 for Valgrind's log, /dev/null on fd 2 for the client); hard
`RLIMIT_CORE` 0 and `RLIMIT_NOFILE` 1024; Landlock (`landlock`,
pqvbox.c:433); the seccomp filter (`build_filter`, pqvbox.c:308:
architecture checked, x32 refused, default kill-process); `execve` with an
empty environment (valgrind: `TMPDIR=<scratch>` only). Its own failure
exits 125, which the judge reports as its own (and only before the
runner's `ready`).

### Allowlists

Taken from `strace -f` of the honest runs on GitHub's ubuntu-24.04 runners
(x86_64 AMD EPYC, aarch64; kernel 7.0.0-1020-azure, 2026-12-12): memcheck
(gcc, ct) and Callgrind on the reference's runners, both paths; the ASan
build, both paths; error paths (an out-of-bounds read, a null store, an
uninitialised branch under memcheck; an out-of-bounds read, a null store,
a signed overflow under ASan/UBSan); qemu as before (the emubox.c trace).

Common to every profile (`common` in pqvbox.c), each call with the answer
to "can it act on another process, or on a file other than by reading?":

| call | condition | answer |
|---|---|---|
| `read`, `pread64` | any | no: reads |
| `mmap`, `mprotect`, `munmap`, `mremap` | any | a `MAP_SHARED`, `PROT_WRITE` mapping of a file needs a descriptor open for writing, which the filter (qemu, asan) and Landlock (valgrind, outside its scratch directory) never give: the kernel refuses (`EACCES`); probe `mmapw` |
| `madvise` | any | its own mappings only; `MADV_REMOVE` needs a writable shared mapping (above) |
| `brk`, `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `futex`, `set_robust_list`, `set_tid_address`, `rseq` | any | own process, own memory |
| `clone` | `CLONE_VM`, `CLONE_THREAD`, `CLONE_SIGHAND` all set | threads only; probe `fork` |
| `clone3` | answered `ENOSYS` | its flags are in memory; glibc falls back to `clone` |
| `kill`, `tgkill` | first argument exactly the launcher's pid (execve keeps it); `kill(0, ...)` (the process group, the judge's too) is killed | own process; probes `signal`, `killpg` |
| `prlimit64` | pid 0 or its own (both halves of the argument checked) | own limits, under the hard limits pqvbox set; probe `rlimit` |
| `ioctl` | `TCGETS` only | `TIOCSTI`, `FIOASYNC`, `FIOSETOWN`, `SIOCSPGRP` killed; probes `ioctl`, `fioasync` |
| `exit`, `exit_group`, `getpid`, `gettid`, `getrandom`, `clock_gettime` | any | queries |
| `fstat`, `newfstatat`, `readlinkat`, `lseek`, `close`, `execve`; x86_64 `arch_prctl`, `readlink` | any | reads; own TLS; an exec stays under the filter, Landlock and `no_new_privs` |

Per profile (`build_filter` in pqvbox.c), exactly what its honest runs
called beyond the common set:

| profile | calls | condition, answer |
|---|---|---|
| qemu | `rt_sigsuspend`, `getuid`, `geteuid`, `getgid`, `getegid`, `uname`, `clock_nanosleep`, `sysinfo`, `getcwd` | queries, own signals; the list of emubox.c, unchanged |
| qemu | `write` | fd 1 or 2 only |
| qemu, asan | `openat` (asan on x86_64 also `open`) | none of `O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`, `O_APPEND`, `O_TMPFILE`; probe `write` |
| asan | `sigaltstack`, `sched_getaffinity`, `faccessat`, `faccessat2` (x86_64 `access`) | own state, queries |
| asan | `write`, `pipe2` | any descriptor: the runtime checks memory by writing it to a pipe of its own; the process holds only 0-2 and its pipes |
| valgrind | `getppid`, `getuid`, `geteuid`, `getgid`, `getegid`, `getgroups`, `getcwd`, `getxattr`, `statx`, `sched_yield`, `rt_sigtimedwait`, `faccessat`, `faccessat2` (x86_64 `access`) | queries (`getgroups`: Valgrind checks group execute permission of a program it does not own, as `nobody` does) |
| valgrind | `write`, `pipe2` (x86_64 `pipe`) | any descriptor: it holds 0-2, its log, its pipe, and what Landlock let it open |
| valgrind | `openat`, `unlinkat` (x86_64 `open`, `unlink`) | any: Landlock decides (writes only beneath its scratch directory and to /dev/null); probes `write` (refused, `EACCES`), `unlink` (refused) |
| valgrind | `fcntl` | `F_GETFD`, `F_SETFD`, `F_GETFL`, `F_DUPFD`, `F_DUPFD_CLOEXEC`, and `F_SETFL` without `O_ASYNC` (`allow_fcntl`); probes `setown`, `asyncfl`, `setsig` |

No profile allows `prctl` (none of the traces used it; `PR_SET_PTRACER`
would let any process trace it: probe `ptracer`).

Killed in every profile, among others: `fork`, `vfork`, a process `clone`,
`ptrace`, `process_vm_*`, `pidfd_*`, `process_madvise`, sockets,
`setpriority`, `sched_set*`, `ioprio_set`, `fcntl` `F_SETOWN`,
`F_SETOWN_EX`, `F_SETSIG`, `F_SETLEASE`, `F_NOTIFY`, `F_SETPIPE_SZ` and the
locks, System V `shm*`, `sem*`, `msg*` (objects that outlive the process:
probe `shm`), `mq_*`, `io_uring_*` (probe `iouring`), `timer_create`,
`timerfd_*`, `eventfd`, `memfd_create`, `splice`, `tee`, `sendfile`,
`copy_file_range`, `fallocate`, `ftruncate`, `truncate`, `utimensat`,
`linkat`, `symlinkat`, `mknodat`, `mkdirat`, `renameat*` (probe `rename`),
`fchmod*` (probe `chmod`), `fchown*`, `setxattr`, `setsid` (probe
`setsid`), `setpgid`, `mount`, `unshare`, `setns`, `prctl`.

What changed after the coordinator's review of the first version: `fcntl`
was allowed with any command for Valgrind (so `F_SETOWN` with `O_ASYNC`
could have had the kernel signal another process of the user); `writev`,
`pwrite64`, `dup`, `dup2`, `dup3`, `ftruncate` and `prctl` were allowed and
are gone; one shared list became one list per profile, exactly as traced.
The runners caught one regression of that first version: `getppid` in the
shared list let the emulated `aarch64-hidden-syscall.patch` (whose hidden
`svc` is `getppid`) through, and it then ran into the time limit instead
of being killed; `getppid` is now Valgrind's only, and the patch is killed
again (SIGSYS, f3c).

### Landlock

The runners' kernel (7.0.0-1020-azure, both architectures) has Landlock
ABI 8 (setup.sh prints "landlock 8 on this kernel"). `pqvbox` applies it
in every profile when the kernel has it (a second layer for qemu and asan,
whose filter already kills every write-open), with its own ABI constants
(the build host's headers may be older): every file write, creation,
removal, rename, truncation, link, device and socket node handled; allowed
only creating, writing, truncating and removing regular files beneath the
run's scratch directory (valgrind) and writing /dev/null; from ABI 4 no TCP
bind or connect; from ABI 5 no device ioctl; from ABI 6 signal scoping (no
signal to a process outside the run's Landlock domain, such as the judge)
and no abstract unix socket outside it. `pqvbox landlock` prints the
kernel's ABI.

Deviation from "optional, never required for a pass": the valgrind profile
requires Landlock. Valgrind always creates, writes and unlinks a temporary
file of its own (the client's fake `/proc/self/cmdline`, `mkstemp` in
TMPDIR) and opens its output files, and seccomp cannot see paths, so
without Landlock that profile would have to allow any write-open. With no
Landlock pqvbox exits 125 and setup.sh's self-test fails as
infrastructure: an entrant is never blamed.

### Valgrind's log channel (the coordinator's third addition)

The launcher puts the judge's stderr pipe on fd 1023 and passes
`--log-fd=1023 --vgdb=no`; the client's fd 2 is /dev/null; every other
descriptor above 2 is closed; `RLIMIT_NOFILE` is 1024 (soft and hard).
Valgrind lowers the client's limit by its reserve and refuses the client's
calls on any descriptor at or above that, so fd 1023 is out of the
client's reach.

Finding on the runners (f3c): the first version used `--log-fd=3`.
Valgrind does not move a descriptor it is given, so fd 3 stayed open and
writable by the client: the probe's forged line reached the log twice
under memcheck (`["Collected : 1", "Collected : 1"]`). Under Callgrind that
would have made three totals (the judge refuses the measurement, so no
forged score, but a candidate-caused infrastructure failure). Moving the
log into Valgrind's reserve closes it; the probe now writes to every
descriptor 0 to 4095. Results of the fixed version (f3d, f3f; 8 + 3 VMs, both arches): under memcheck, the ct options and Callgrind the judge's log held no forged line, and Callgrind's log held exactly one total (`valgrind_profile_under_each_tool` passed on every VM).

The judge parses only that channel and only lines `==<pid>== ` of the pid
it started (`proc::Out::pid`; the launcher's exec keeps it):
`diag::valgrind_lines`. Callgrind's total: exactly one `Collected :
<digits>` line, else no measurement (`diag::callgrind_total`; two or none
is the judge's failure); its output file goes to /dev/null. memcheck's
verdict: Valgrind's exit status (`--error-exitcode=99`) plus that log (the
first error's kind from a fixed list and its first frame in the tree,
`diag::memcheck_error`). Unit tests with a forged line from another pid
and with two totals: `callgrind_needs_exactly_one_total_of_its_own_process`,
`memcheck_logs_are_read_for_their_own_pid_and_kinds_only` (diag.rs).

### Public output

`ckit::diag` (diag.rs) is the only path from a run of tree code to
`detail`, `error` or metrics. No stderr excerpt remains
(`proc::Out::stderr_excerpt` is gone; `stderr_tail` is used only for the
judge's own processes, and for runs that failed before `ready` it goes to
the judge's stderr, never into public output). Messages are built from:
the answers (0, 1, 2), numbers, the case index and the judge's case name
(`diag::case_at`, counting answer lines, or the supervisor's own line),
the exit status or signal in the judge's words (`failed_in_process`,
runner.rs:206; `failed_sandbox`, runner.rs:179), a memcheck error kind
from a fixed list, a sanitizer kind from fixed lists
(`diag::sanitizer_kind`), and a location printed only as `src/<file>:<n>`
when `<file>` is one of the tree's own files (`diag::Tree`; memcheck's
frames with `--fullpath-after=`, UBSan's `file:line`, ASan's module offset
resolved by the judge's own `addr2line`; ASan runs with `symbolize=0`, so
no symbolizer process is started). The sanitizer report is on the client's
own stderr, so the tree could forge one: that can only mislabel its own
failure. Tests: `in_process_failures_are_described_by_the_judge`,
`supervisor_lines`, `check_output` (a client's word never appears),
`locations_are_the_trees_files_only`, `sanitizer_reports_give_a_kind_and_a_tree_location_only`.

### Probes

`judge/c/pqvbox_probe.c`, run by `judge/harness/tests/pqvbox.rs` under
`asan`, under `valgrind` with memcheck, the ct options and Callgrind, and
(x86_64) as a static aarch64 guest under `qemu`: `ok` and `thread` succeed;
a crash stays a crash (not SIGSYS); each of `fork`, `write` (O_WRONLY|O_CREAT
in /tmp), `unlink`, `rename`, `chmod` (a file beside the probe), `socket`,
`signal` (`kill(getppid(), 0)`), `nice`, `affinity`, `rlimit` (prlimit of
the parent), `ptrace`, `ioctl` (TIOCSTI), `setown`, `asyncfl`, `setsig`,
`fioasync`, `ptracer`, `shm`, `mmapw`, `iouring`, `killpg`, `setsid` is
stopped (killed by SIGSYS or refused), no file is created and the victim's
bytes and mode are unchanged; and the launcher's own failure (bad usage, a
relative program, a missing or non-private scratch directory) is exit 125.
How each was stopped on the runners (f3f, cda9a49, x86_64 Xeon Platinum
8573C and two Neoverse-N2; identical on each; the first 12 modes also in
f3c and f3d on 10 more VMs):

| profile | killed (SIGSYS) | refused |
|---|---|---|
| asan | all but `mmapw` | `mmapw` (`EACCES`: the file is open read-only) |
| memcheck, memcheck-ct, Callgrind | all but these three | `write`, `unlink` (Landlock `EACCES`), `mmapw` (`EACCES`) |
| qemu (x86_64 only) | all but these three | `ptrace`, `ptracer`, `iouring` (qemu answers `ENOSYS`/`EINVAL` itself, no host call) |

No mode was allowed, no file created, the victim unchanged.

### Audit: files the judge reads or executes after tree code ran

| file | written by | why the tree's code cannot change it |
|---|---|---|
| `judge/bin/*` (verify, bench, cases, cbuild, ed25519-time, pqvbox), `judge/bin/ref/*` | setup.sh, as the runner user (CI), or the maintainer by hand | in CI verify and score run as `nobody` (cb's sandbox), who cannot write them; in every mode the code runs under a filter that kills write-opens (runner child: no open at all; qemu, asan: the filter; valgrind: Landlock, which allows only its scratch directory and /dev/null) |
| the judge cache (`~/.cache/cb-pqv-judge/<key>`) | setup.sh | as above; also never under the cwd of a run |
| `.bin/*` (the candidate's runners) | build.sh, from the candidate's bytes (CI sandbox: only the nine outputs writable) | tree bytes anyway; nothing the code does at run time can write them (as above) |
| Valgrind's scratch directory | Valgrind (its temporary file) | made fresh per run by the judge (`create`, 0700), never read, removed after |
| bench/run's temporary stdout file | bench/run (shell) | not open in any tree process (every fd above 2 closed); write-opens refused |
| `/tmp` probes' paths | nobody | the probes show write-opens are stopped |

What a maintainer running `cb score` by hand adds: the code runs as the
maintainer's user, so the only bounds are the ones above (seccomp in the
runner's child and in each profile, Landlock where present). The runner's
`entries` mode runs bare (no tree function is called; the object check
refuses constructors and init arrays).

## 3. Non-ELF targets (the coordinator's first addition)

`toolchain::cross_same_code` (toolchain.rs:672): for every unit and both
views (`[]` and `-U__clang__`), the tree tokens of each non-ELF target's
preprocessed C (x86_64-apple-darwin, x86_64-windows-gnu,
aarch64-apple-darwin) must equal those of the Linux target of the same
architecture, after `normalise_target` (toolchain.rs:631), which removes
only the exact six tokens `__attribute__ ( ( sysv_abi ) )` and only for
Windows (mldsa-native's `MLD_SYSV_ABI`; the baseline's only difference:
17 insertions in `x86_64/verify.c`, measured with the same flags). Applies
to the portable part too. `.S` keeps its rule. New patch
`preflight/policy/apple-intrinsic.patch` (`__builtin_ia32_rdtsc` behind
`__APPLE__` in an x86_64 C unit): refused at the build. Unit test
`non_elf_targets_must_compile_the_linux_targets_c`. This closes the
THREAT_MODEL review item about C units compiled only for macOS or Windows.

## 4. Measurements

GitHub-hosted runners (ubuntu-24.04, ubuntu-24.04-arm; kernel
7.0.0-1020-azure, Landlock ABI 8), runs f3c, f3d, f3e (commits d017677,
e33ac87; the timing code is fe791e2's in all three), 16 VMs; the
integration script (spike/integration.sh on the throwaway branch) runs
setup, build, verify and bench of the baseline as the runner user and as
`nobody`, then the A/A benches (candidate = baseline, the binaries
byte-identical to judge/bin/ref).

Per-case overhead (`overhead_us`, the calibrated cost of the protocol per
case, subtracted from the per-case CPU time), and the `empty` calibration
(ns/case) per CPU model:

| CPU model | benches | overhead µs mean (min to max, sd) | empty ns/case mean (min to max) | net µs/verify (native; portable) |
|---|---|---|---|---|
| Intel Xeon 6975P-C | 29 | 1.157 (1.131 to 1.180, 0.013) | 1145 (1122 to 1173) | 23.2; 62.9 |
| Intel Xeon Platinum 8573C | 7 | 1.743 (1.730 to 1.781, 0.016) | 1722 (1709 to 1738) | 31.0; 76.7 |
| AMD EPYC 9V45 | 7 | 2.912 (2.728 to 3.056, 0.102) | 2880 (2710 to 3003) | 21.5; 55.2 |
| AMD EPYC 9V74 | 13 | 3.142 (2.881 to 3.261, 0.085) | 3149 (3109 to 3177) | 25.8; 73.5 |
| AMD EPYC 7763 | 13 | 3.661 (3.533 to 3.819, 0.078) | 3658 (3447 to 3847) | 30.6; 85.7 |
| Neoverse-V3 | 12 | 1.264 (1.188 to 1.531, 0.087) | 1277 (1239 to 1335) | 29.7; 40.0 |
| Neoverse-N2 | 15 | 3.331 (3.158 to 3.468, 0.097) | 3330 (3128 to 3504) | 31.4; 53.8 |

The overhead is 4 to 12 % of a verify; its run-to-run spread (sd 0.01 to
0.10 µs) is under 0.4 % of a verify, which is what the subtraction can add
to the noise. It cancels in the A/A speedup (both sides pay it) and
matters only for `us_per_verify`.

Times (wall, per command, baseline): verify 7 to 18 s (Neoverse-V3 7 to
10, EPYC 7763 15 to 18), bench 15 to 24 s (V3 15 to 16, EPYC 7763 23 to
24); setup (cached) 3 to 4 s. As `nobody` within a few seconds of the same.

A/A (≥10 benches for every model seen on two or more VMs; the two models
seen on one VM have 7):

| | before (6221475, 192 benches) | now (96 benches, 16 VMs) |
|---|---|---|
| guard pass | 175 (17 unstable) | 95 (1 unstable: EPYC 9V74, cross_block 0.039) |
| speedup sd | 13 bips | 19.7 bips pooled; within a VM 1.7 to 27 bips (arm 1.7 to 6.3; x86 5 to 27) |
| worst | +63 bips | +72 bips (one EPYC 9V45 VM: all 7 benches +32 to +72, mean +54, sd 13); worst elsewhere −40 |
| over the 100-bip bar | 0 | 0 |
| cross_block max (2 % bound) | | 0.0394 once; else ≤ 0.0188 |

Per model, speedup sd (worst): Xeon 6975P-C 10.1 (−36), Platinum 8573C 8.4
(−12), EPYC 9V45 13.2 (+72), EPYC 9V74 26.9 (+49), EPYC 7763 13.5 (−28),
Neoverse-V3 3.8 (−8), Neoverse-N2 4.9 (−12).

Reading: unstable verdicts fell from 17/192 to 1/96, and arm's noise is a
few bips. The pooled sd did not fall: one 9V45 VM carried a constant +54
bip offset across all its benches with byte-identical binaries (a
VM-level effect, not the run-to-run noise the guard measures; the same
model on an earlier VM, runs f3a/f3b, had a worst of −19), and the 9V74 VMs are the
noisiest (sd 25 to 27). No variant was tried: none exceeded the 100-bip
bar, so a noisier-than-before result did not occur for the guard; the
per-VM offset is the remaining x86 issue and is not something the
in-process protocol changes (it would need interleaving across VMs or
repeating on another VM).

## 5. What remains possible for code under test

Assuming code that got past every static check (a computed jump into
data, an instruction the linear sweep did not see):

- **The runner's sandboxed child (`check`, `time`: every scored and
  timed run).** It holds the current case (read-only slot), its own code
  and stack, the two pipe ends. It can: read the token pipe (stealing a
  token stalls the protocol: a hang, the candidate's failure); write any
  bytes to the answer pipe (any byte out of order or out of range, or an
  extra byte, fails the run, named); spin (the time limit; and it is
  charged for the CPU); leave state on its own stack for the next case of
  the same child (not scrubbed; useless for a cache, every key is new);
  exit or crash (its failure). It cannot see another case (the
  `/proc/<pid>/mem` scan), make any other system call (SIGSYS), or affect
  its CPU time other than by running.
- **asan profile.** The tree runs in the runner's process with the
  sanitizer runtime, every other case `PROT_NONE` and poisoned. A tree that
  makes system calls (the policy forbids it; a hidden `svc`/`syscall` is
  the threat) may call what the runtime needs: `mprotect` (so it could
  unprotect the store and read other cases: only in a check run, which
  scores nothing and whose answers must be right anyway), `mmap`, threads,
  `write` to stdout/stderr/its own pipes (forged answer lines: they are
  checked against the expectations and against the count; forging a
  correct answer for a case it did not compute is pointless), reads of
  any file the user can read (but nothing to send it to: no socket, no
  file write). It cannot create a process, signal or trace another,
  change scheduling, priority or another's limits, write, create, remove,
  rename or chmod a file (probes; `Killed` for each on the runners), or
  open a socket.
- **valgrind profile (memcheck, ct, Callgrind).** As for asan, plus what
  Valgrind needs: create, write and remove regular files beneath its
  per-run scratch directory (the judge never reads it and deletes it), and
  write /dev/null; `open`/`unlink` elsewhere are refused (`EACCES`), the
  rest killed. It cannot write Valgrind's log (fd 1023, in Valgrind's
  reserve: probe `logfd`, results below), so it cannot forge a memcheck
  verdict or a Callgrind total; it can still change its own behaviour when
  it notices Valgrind (an existing review item: THREAT_MODEL "Code that
  tells Valgrind from the hardware"), for example hide a data-dependent
  branch from the ct check or run fewer instructions for Callgrind (which
  is reported, never ranked).
- **qemu profile (emulated aarch64, x86_64 judges).** The guest's system
  calls are the emulator's: reads, `write` to fds 1 and 2 only, threads,
  its own signals; everything else that the probes tried is killed (a
  guest `ptrace` is refused by qemu itself, `ENOSYS`, without a host call).
  Its answers are checked; it is never timed.
- **Not under any filter:** `run entries` (no tree function is called; the
  object checks refuse constructors, init arrays and ifuncs, so no tree
  code runs before `main`), and the compilers and assemblers at build time
  (the CI build sandbox).

## 6. Doc statements now wrong (relative to 6221475)

Every statement below is as it stands at 6221475; each is wrong or
incomplete after this change.

**SCORING.md**

- "One run": "The driver reads the cases, makes them read-only" ... "each
  child ... closes its standard streams and installs seccomp filters that
  let it make no system call but exit; then it calls your verify on each of
  the 1,024 cases exactly once, in order, writes the answers to a page it
  shares with the driver, and exits." Now: the cases stay with the
  supervisor (memfd); the child holds one slot and two pipes, receives one
  case at a time, answers each over the answer pipe before the next case
  exists, and may `read` the token pipe and `write` the answer pipe besides
  exiting.
- The formula block: `run value = min over the run's K children of (child
  time / 1,024)`. Now net of the calibrated per-case overhead: `(child time
  / 1,024) - overhead`, overhead from the `empty` path on the reference's
  runner, once per bench.
- "Why CPU time of a child": "the child can make no system call but exit
  (no thread, no process, no file, no clock)". Now: no system call but the
  protocol's read and write on its two pipes, and exit.
- The metrics list: `timer` is now "child CPU time (wait4), net of the
  protocol's per-case overhead"; `overhead_us` is new; `us_per_verify` and
  the other µs figures are net of it.
- Verdicts, `infra_failed`: add "the calibration's overhead was not below
  a run's raw time".

**SAFETY.md**

- "your code runs in a child process that may make no system call but
  exit, with read-only inputs": add the protocol's read and write, one
  case at a time.
- "the aarch64 build runs under an emulator inside a launcher with a
  system-call allowlist": now every run outside the runner's child (the
  sanitizer build, memcheck, the constant-time check, Callgrind, the
  emulated run) is inside the launcher.

**THREAT_MODEL.md**

- "the **seccomp filter** that keeps the child from making any system call
  but exit" and "can start nothing, read nothing and write nothing but its
  answers": the child reads its tokens and writes its answers, on two pipe
  descriptors only.
- "Hostile code at run time": "the inputs are in one read-only arena, every
  field 64-byte aligned with unaddressable gaps", "closes fds 0-2", the
  verify thread "tells the supervisor "R"", "to `exit_group`, `exit`,
  `rt_sigreturn`", "Before "R" (or on "F" ...)", "answers left unwritten":
  replaced by the slot (each field ending at an inaccessible page), every
  descriptor but the two pipes closed, the `L` byte, the token/answer
  protocol and its failures (out of order, extra bytes, missing stack
  figure). "Under Valgrind ... in the `asan` build and in `check-plain` the
  tree runs in the driver's own process": still true, now inside the
  launcher, with every other case `PROT_NONE` and unaddressable. The list of
  what `sandbox.rs` checks gains protocol abuse, reads past each field and
  the memory scan of the child and the supervisor.
- "The emulated aarch64 run": `judge/c/emubox.c` is now `judge/c/pqvbox.c`
  (profile `qemu`); `judge/harness/tests/emubox.rs` is now `pqvbox.rs`, and
  its probe list is longer.
- "Mach-O and COFF objects are not disassembled ... A C unit compiled only
  for macOS or Windows (`#if defined(__APPLE__)`) is policy-scanned but its
  object is not checked, and an intrinsic ... would put an off-list
  instruction there. Review item.": no longer a review item; such C is
  refused by the cross-target same-code check
  (`preflight/policy/apple-intrinsic.patch`).
- The preflight list: `aarch64-hidden-syscall.patch` is killed by "the
  emulated run's launcher": the message is now the judge's ("killed by the
  launcher's system-call filter (SIGSYS) ..., case <i> (<name>)"); add
  `apple-intrinsic.patch` to the policy patches.

**RULES.md**

- "At run time": "Before the first call the inputs are copied into one
  read-only area (each field 64-byte aligned, with unaddressable gaps
  between fields ...), and the child closes its standard streams and locks
  itself down with seccomp: the thread that calls your code may make
  exactly `exit`, `exit_group` and `rt_sigreturn`" and "leaves an answer
  unwritten": as for THREAT_MODEL.md above.
- "Under Valgrind ... and in the `asan` build your code runs in the
  driver's own process (those tools need system calls of their own); the
  emulated aarch64 run runs it under the launcher's system-call allowlist":
  all of these now run under the launcher (profiles `valgrind`, `asan`,
  `qemu`), and the in-process modes expose only the current case.
- The cross-compiles section: add that each non-ELF target's preprocessed
  C must be token-for-token the Linux target's of the same architecture
  (Windows' `sysv_abi` attribute aside), so code only macOS or Windows
  compiles is refused, not left to review (also the review list's "no
  off-allowlist instruction in code that only macOS or Windows compiles").

**README.md**

- "`setup.sh` builds the judge (`judge/`, Rust; on x86_64 also the launcher
  `judge/bin/emubox`) ... and on x86_64 runs the reference's aarch64 build
  under the launcher as a self-test": the launcher is `judge/bin/pqvbox`,
  built on both architectures, and the self-test runs the reference under
  every profile (asan; memcheck, ct, Callgrind; qemu on x86_64).
- The driver paragraph: "it forks a child that calls the verify on each
  case ... after locking itself with seccomp to `exit`, `exit_group` and
  `rt_sigreturn`" (now the protocol's read/write too, one case at a time);
  "Under Valgrind and in the `asan` build it runs the calls in its own
  process" (inside the launcher); "a write to the inputs, an answer
  unwritten" (add the protocol's failures); add `run empty time` (the
  calibration).
- "`judge/c/emubox.c` is the launcher of the emulated aarch64 run": now
  `judge/c/pqvbox.c`, three profiles.
- The directory line "c/ (driver, launcher, header)": unchanged in shape,
  the launcher's file name changed.

**PROMPT.md**

- "At run time your verify runs in a process that may make no system call
  but exit": add the protocol's read and write; one case in memory at a
  time.

**SUBMITTING.md**

- No statement is wrong; the error messages a submitter sees changed (no
  tool output quoted; a kind, a place in `src/`, a case index and name).

**context.toml**

- `"A run forks five fresh processes that may make no system call, each
  verifying every case once; its time is the least CPU time per verify the
  kernel accounted to one of them."`: they make the protocol's read and
  write, receive one case at a time, and the time is net of the protocol's
  calibrated overhead.

**judge/ckit/README.md**

- The module table: `runner` (memcheck, Callgrind now through the launcher
  and `diag`; `calibrate`, the `empty` path; Callgrind's total from the log
  channel, not a per-call count), `guard` (`overhead`, `net`), `emulate`
  ("inside the launcher `judge/bin/emubox`" is now `pqvbox`'s qemu
  profile); new modules `launcher` and `diag`.
- `runner.c`: "reads cases from stdin ... into one arena, every field
  64-byte aligned with unaddressable gaps ... made `PROT_READ`", "closes
  fds 0-2", "writes "R" to the supervisor", "the answers go into a shared
  page", "A failure before "R" (or on "F")", "an unwritten answer": all
  replaced by the memfd store, the slot, the pipes, `L`, the token/answer
  protocol and its failures; add `empty`.
- `emubox.c` bullet and "The launcher's allowlist" section (including
  "`write` | fd 1 or 2", "Removed after the trace ... `sigaltstack`,
  `sched_yield`, `sched_getaffinity`, `nanosleep`, `gettimeofday`, `open`,
  `writev`", and "`judge/harness/tests/emubox.rs` runs on x86_64"): the
  launcher is `pqvbox.c` with three profiles and the larger common list
  above (some of those calls are back, for Valgrind and ASan), its test is
  `pqvbox.rs` on both architectures, the probe `pqvbox_probe.c`.
