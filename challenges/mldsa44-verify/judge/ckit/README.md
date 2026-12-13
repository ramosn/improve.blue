# The C verify kit (v1)

The generic part of a judge for a **C verify function with optional
platform backends**: a perf challenge ranked by paired CPU time on one
core (the kernel's account of sandboxed child processes), where a
submission is C (and, in two architecture directories,
intrinsics and `.S` assembly) under `src/`. Made for `mldsa44-verify` and
meant to be copied by its siblings: a variable-length ML-DSA-44 challenge,
`slhdsa128s-verify`, `shrincs-verify` and `leansphincs-verify`. It lives in
this repository, not in `cb`: cb 0.6.3 refuses any `kit` but `rust` and
`uplc`, so a challenge built on it names no kit in `challenge.toml` and
records the kit in `KIT_VERSION`. A later cb release can embed it as
`kits/c`.

## What is generic

`judge/ckit/` (a Rust library crate, no ML-DSA in it):

| Module | What it does |
|---|---|
| `policy` | The source policy, before anything compiles. The two parts of the tree (`ARCH_DIRS`: `src/x86_64/`, `src/aarch64/`; everything else portable) and their units (top-level `.c` of `src/`; top-level `.c` and `.S` of each architecture directory). The source pass (files, at most `MAX_FILES` (512), `.S` only in the architecture directories, no file named like the interface header, directives, includes with the per-part rules and intrinsics headers, every `..` stepping out of a tree directory (`resolve`), trigraphs anywhere in the raw text and the `%:` digraph outside comments and literals, build-detection names, `__has_include`; in `.S`, no `.include`/`.incbin`, assembler text macros, `.reloc` or ISA selection (`ASM_REFUSED`)) and the preprocessed pass on `cc -E` output (refused tokens, the `__builtin_*` and `__attribute__` allowlists, the intrinsics' expansions in architecture units only; `foreign_includes`: every file a file of `src/` enters, from the line markers, is of `src/`, the interface header or the closure of its part's allowed headers); the tree's tokens for the same-code check (with `PQV_DECLASSIFY`'s two expansions made one), with the list of `PQV_DECLASSIFY` uses. Unit-tested. |
| `machine` | The machine-code check, twice. Per object (`check_disassembly`): `objdump -d -z`, each instruction against the architecture's allowlist (x86_64 general purpose, the integer and data-movement parts of SSE to SSE4.2, AVX and AVX2, POPCNT, BMI1, BMI2, ADX, LZCNT, MOVBE, no FP arithmetic; aarch64 base A64, `fmov` and ARMv8.0 integer AdvSIMD), refusals by name, operand and encoding (system calls, `cpuid`, timers, EVEX, segment, control, debug and test registers, APX, CET/MPX prefixes, atomics, SHA3, `pmull .1q`, FP16 `fmov`, ...), control flow (every indirect or far jump or call refused, `ret` only through `x30` on aarch64, a `66`/`67` prefix on any branch refused, a prefix on its own refused), undecodable bytes and data, x86_64 direct branches into an instruction. `check_decode`: the same bytes swept without symbols (`objdump -D -b binary`) must give the same instructions, every symbol at an instruction start, aarch64 code word-aligned. Per linked runner (`check_linked`): the tree's code range as linked, no gaps, every instruction on the allowlist, the symbol-free sweep agreeing, every direct branch onto an instruction start in the range or onto an allowed import (`branch_target`, `hex_target`). Valgrind's client-request preamble at every byte offset (`VALGRIND_PREAMBLES`, `valgrind_preambles`). A linear sweep: a `ret` to a computed address is review's. Unit-tested on real objdump output. |
| `toolchain` | The pins (gcc-13, clang-18, binutils, and Ubuntu's cross toolchains: `Tools::cross`), the frozen flags (stack-clash protection pinned; `HERMETIC_FLAGS`, `-fno-jump-tables -Wdate-time`, in every build) and the per-directory ISA flags (`ISA_X86_64`); every unit compiled from `src/` by its relative path with `path_flags` (`-ffile-prefix-map` to `/pqv/src`, `/pqv/include`; the driver to `/pqv/c`), a path with `=` refused; the four builds (`gcc`, `clang`, `asan`, `ct`) plus `gcc-portable` (`PORTABLE_RUNNER`: the scored flags on the portable units alone) and, on an x86_64 judge, `gcc-aarch64` (`EMULATED_RUNNER`: static, the `gcc` flags, cross-built); the cross-compiles (`CROSS_TARGETS`, five, clang-18, freestanding, objects only: per target and view the preprocessed pass, `-U__clang__` where no gcc of the judge builds the target, `target_attributes`, `cross_same_code`: macOS and Windows C token for token the Linux target's; every `.S` assembled as ELF from each view, `assembled_as_elf`; every object's code checked, `object_problems`: ELF and COFF by listing and symbol-free sweep, Mach-O by the symbol-free sweep of the code sections its section table names, the preamble everywhere); the same-code check (the `gcc`, `asan` and `ct` builds preprocess every host unit to the same tokens); `header_closure` and `foreign_includes` per build and target; the object checks (`section_problems`: no writable data but `.data.rel.ro`, TLS, W+X, executable-stack note, init/fini arrays or code; code only in `CODE_SECTIONS`, aligned at most `MAX_CODE_ALIGN`; `check_object`: no call outside `memcpy` `memset` `memmove` `memcmp` and libgcc's popcount helpers, no common, IFUNC or unique symbols, one merged `.text`; the portable part linked alone, entry symbols only from their own part, only they exported); the merge (`MERGE_SCRIPT`, `ld -r -T`: every executable section into one `.text` between `pqv_tree_text_begin` and `pqv_tree_text_end`); the link with the driver (`LINK_FLAGS`, `-z relro -z now` included; the `gcc` driver with `-DPQV_STACK_LIMIT`, its `pqv_measured` checked unrenamed) and the linked runner's checks (`check_runner`: `segment_problems`, `.data.rel.ro` inside `GNU_RELRO`, the tree range's size, the PLT and GOT names of the allowed imports, `machine::check_linked`); the scored runner once per layout phase (`Kit::layout_phases`, a judge-owned padding object before the tree; `tree_code_start` and `layout_problem` hold each phase to its shift). Every step runs with `proc::Limits::DEFAULT`. Writes each runner by copying over its output file, as cb's build sandbox requires (`outputs`: nine). |
| `runner` | The driver protocol: case encoding, the code path (`CodePath::Portable`, `Native`; `EMPTY`, the calibration's), `entries`, `check` and `check-plain` runs, memcheck, the constant-time run, Callgrind per-call counts over `pqv_measured` (a candidate's run without exactly one total, once the reference's gave one, is the candidate's failure), pinned `time` runs (`Timed`: per child its CPU time from `L` (`wait4` less the child's CPU clock at `L`), its wall time from `L` to its reaping, and its answers); failures split into the candidate's and the infrastructure's by the run's first line (`Header`: `sandbox`, the supervisor prints, and a failure from the first token on (`CHILD_FAILED`, `STACK_OVER`, a time-out) is the candidate's, the runner's own exit 70 before it the judge's; `ready`, the tree shares the process and every failure after it, exit 70 included, is the candidate's; neither, the driver's own failure). Runs in one process go through `launcher`. |
| `guard` | Paired CPU time: mirrored BCCB/CBBC blocks of fresh runs, block k at layout phase k mod phases on both sides (the order flipped every `phases` blocks too, so each phase sees both), a run's value the minimum over its `Formula::children` of child CPU time per case (`run_value`) less the comparison's per-case overhead (`net`; an overhead not finite, negative or not under the raw value is the judge's failure), the overhead calibrated on the reference's phase-0 runner's `empty` path before every `CALIBRATE_EVERY`-th block and after the last, in `CALIBRATION_GROUPS` groups of children per run (`overhead`: the median of the groups' least child, and its standard error), every child's answers checked (`first_wrong`; a wrong reference is infrastructure), the speedup the geometric mean of the block ratios, `cross_block` within a phase (NaN, never stable, for a phase with fewer than two blocks; layout is reported, not noise), rel-MAD, `child_spread`, `max_wall_cpu`; the verdict `unstable` (the scored comparison unstable) / `regressed` (the portable comparison stable and more than 8% slower, `MAX_SLOWDOWN`) / `unstable` (the portable comparison unstable and not clear of the bar by its spread) / `pass`. |
| `emulate` | The other architecture's native path, run for its answers: on an x86_64 judge, `gcc-aarch64` with `check-plain` under `qemu-aarch64-static`, through `launcher` (profile `qemu`), on the verify cases and every `DIFFERENTIAL_STRIDE`-th (5th) differential case of the presented order; verdicts by the runner's `ready` line, SIGSYS named as the launcher's filter, the launcher's own exit 125 infrastructure. |
| `launcher` | The judge's launcher `judge/bin/pqvbox` (`Profile::Qemu`, `Valgrind`, `Asan`): its command line, a fresh private scratch directory and a log file beside it for each Valgrind run (the log read after the run, capped, and appended to the run's stderr), the launcher's own failure (`LAUNCHER_FAILED`, 125) told apart from the tool's. |
| `diag` | What public output may say about a run of tree code: answers and numbers, a case index named from the judge's own list, from Valgrind's log only lines tagged with the tool's own pid and in them only a memcheck kind from a fixed list, a location in the tree and Callgrind's one total; a sanitizer's kind and location. |
| `proc` | Running a tool with stdin, a time limit and captured output: a fixed environment (`PATH`, `LC_ALL=C`, `TMPDIR`), its own process group (killed at the end or on a time-out), the parent-death signal, hard limits (`Limits::DEFAULT`, 4 GiB of address space and 256 MiB files, for build tools; `Limits::LAUNCHER` and `Limits::RUNNER`, 256 MiB files, no address-space limit), at most `OUTPUT_CAP` (256 MiB) of each stream (more is killed, never `ok`); the judge itself made non-dumpable. |

`judge/c/` (frozen C):

- `runner.c`, the driver: reads cases from stdin (fixed-size records)
  into a store and calls the entry with one case at a time in a read-only
  slot, each field ending where a `PROT_NONE` page begins; picks the path
  (`portable`; `native`: the host's `<symbol>_<arch>` by weak reference
  when the object defines it and the CPU has its ISA, checked by `cpuid`
  and `xgetbv` on x86_64, ADX not required under Valgrind; `empty`: a
  judge-owned function returning 0, for bench's calibration); `run
  entries`. Natively, `run <path> check` and `run <path> time <children>
  <cpu>` print `sandbox` and run the tree only in children: the supervisor
  keeps the cases in a memfd it never maps, runs under a seccomp filter of
  its own, and for each run makes a fresh sealed memfd slot and starts a
  child (`clone(CLONE_PIDFD)`, then `execveat` of the runner's own file,
  argument `pqv-child`, environment `GLIBC_TUNABLES=glibc.pthread.rseq=0`,
  fds 3 (token pipe), 4 (answer pipe) and 5 (slot) only). The child sets
  `PR_SET_PDEATHSIG` and a core limit of 0, maps the slot read-only, paints
  its 1 MiB thread stack and arms the guard, unmaps the vDSO and vvar,
  makes `rdtsc` fault (`PR_SET_TSC`) and `cpuid` where it can
  (`ARCH_SET_CPUID`), locks each thread with seccomp (the waiting main
  thread to `futex`, `exit_group`, `exit`, `rt_sigreturn`,
  `restart_syscall`; the verify thread to `read` on fd 3, `write` on fd 4,
  `exit_group`, `exit`, `rt_sigreturn`) and writes `L`. Per case the
  supervisor fills the slot by `preadv` from the store, writes a token
  (`i mod 8`), and reads one answer byte (`(i mod 8) << 4 | answer`); after
  the last, a `check` child is sent `S` and writes its stack figure, a
  `time` child's pipe is closed. Supervisor and children are pinned to one
  CPU. `time` prints per child `run <cpu_ns> <wall_ns> <answers>`: CPU from
  `wait4` less the child's CPU clock at `L`, wall from `L` to the reaping.
  A failure before the first token exits 70 (the driver's:
  infrastructure); from it on, a signal, a non-zero exit, a write to the
  inputs, an access past one, a malformed, out-of-order or extra byte, or
  an unwritten answer exits 4 (`CHILD_FAILED`; 3, `STACK_OVER`, over the
  stack limit), naming the case. Under Valgrind, in the sanitizer build and
  in `check-plain` (the emulated run) the calls run in the driver's own
  process after it prints `ready`, the store's other cases inaccessible
  (exits 72 for a write to the inputs, 73 past a field's end, 74 another
  case). Built with `-DPQV_STACK_LIMIT=<bytes>`, the stack below the limit
  is an inaccessible guard. Every call goes through `pqv_measured`, the
  frame Callgrind measures; in the `ct` build it marks the inputs undefined
  before each call and the result defined after, and defines
  `pqv_declassify`. The stack below the verify's frame is not scrubbed
  between cases.
- `pqvbox.c`, the launcher of every run of tree code outside that sandbox
  (never linked with a tree; built by `setup.sh` with gcc-13): `pqvbox
  qemu <guest> [args]` (x86_64 hosts), `pqvbox valgrind <scratch> <log>
  [options] <program> [args]`, `pqvbox asan <program> [args]`, `pqvbox
  landlock` (prints the Landlock ABI). Per profile: `PR_SET_NO_NEW_PRIVS`;
  fds 0-2 kept, every other closed (Valgrind: the log, a file the judge
  made outside `<scratch>`, opened `O_APPEND` on fd 1023, inside
  Valgrind's reserve, and `/dev/null` on the client's fd 2); hard limits
  (core 0, `RLIMIT_NOFILE` 1024, `RLIMIT_FSIZE` 64 MiB, `RLIMIT_AS` 8 GiB
  for qemu and Valgrind); Landlock, ABI 3 or later required (no file
  written, made, removed, renamed or truncated, except Valgrind's regular
  files beneath `<scratch>` and `/dev/null`; no file executed but the
  profile's own: qemu, Valgrind's tool binary, or the asan program and its
  `PT_INTERP` loader; ABI 4 no TCP; ABI 6 signal and abstract-socket
  scoping); the profile's seccomp filter (below); `execve` of the tool with
  a fixed environment (empty; Valgrind: `TMPDIR=<scratch>`,
  `VALGRIND_LAUNCHER`, `VALGRIND_LIB`). Its own failure exits 125.
  `setup.sh` runs the reference under every profile (the first 8 verify
  cases; Valgrind under memcheck, the constant-time check and Callgrind)
  and compares the answers with the native ones, so a filter too tight
  for the host fails setup, never an entrant. `pqvbox_probe.c` is the
  probe of `judge/harness/tests/pqvbox.rs`.
- `ed25519_time.c`, bench's Ed25519 timer against libsodium (behind
  `implied_cpu_units`).
- `include/pqverify.h`, the interface header: the portable function, the
  optional native entries, and `PQV_DECLASSIFY`.

The rules these enforce are written out for participants in the
challenge's `RULES.md`; copy it with the kit.

### The launcher's allowlists

Taken with `strace -f` of the honest runs on GitHub's ubuntu-24.04 x86_64
and aarch64 runners (the reference under each profile, and for qemu
`qemu-aarch64-static` 8.2 on the baseline's static aarch64 runner over the
verify cases and the differential set, to a pipe and to `/dev/null`, and a
crashing guest). Every filter checks the architecture, refuses x32, and
kills the process on anything not listed.

Every profile:

| Call | Condition | Why |
|---|---|---|
| `read`, `pread64`, `mmap`, `mprotect`, `munmap`, `mremap`, `madvise`, `brk` | any | input, the program's files, memory |
| `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn` | any | signal handling (qemu's emulation, Valgrind's, the sanitizer's) |
| `futex`, `set_robust_list`, `set_tid_address`, `rseq` | any | threads |
| `exit`, `exit_group`, `getpid`, `gettid`, `getrandom`, `clock_gettime` | any | |
| `fstat`, `newfstatat`, `readlinkat`, `lseek`, `close`; `readlink`, `arch_prctl` (x86_64) | any | path and `/proc/self/exe` lookups; TLS |
| `execve` | any | the launcher's own exec; Landlock lets nothing else be executed |
| `clone` | `CLONE_VM`, `CLONE_THREAD` and `CLONE_SIGHAND` all set | threads only; no new process |
| `clone3` | answered `ENOSYS` | its flags are in memory, which seccomp cannot read; glibc falls back to `clone` |
| `prlimit64` | pid 0 or the launcher's own | reading limits; qemu zeroes the core limit before re-raising a crash |
| `kill`, `tgkill` | first argument the launcher's own pid (kept across the exec) | a tool re-raising a fatal signal on itself |
| `ioctl` | `TCGETS` only | glibc's `isatty` |

Per profile:

| Profile | Also allowed |
|---|---|
| `qemu` | `rt_sigsuspend`, `getuid`, `geteuid`, `getgid`, `getegid`, `uname`, `clock_nanosleep`, `sysinfo`, `getcwd`; `write` on fds 1 and 2 only; `openat` without a write, create, truncate, append or tmpfile flag |
| `asan` | `sigaltstack`, `sched_getaffinity`, `pipe2`, `write` (any descriptor it holds: 0-2 and its own pipes), `faccessat`, `faccessat2`, `access`; `openat` and `open` without a write flag |
| `valgrind` | `getppid`, `getuid`, `geteuid`, `getgid`, `getgroups`, `getegid`, `getcwd`, `getxattr`, `sched_yield`, `rt_sigtimedwait`, `write`, `openat`, `unlinkat`, `pipe2`, `faccessat`, `faccessat2`, `statx`, and on x86_64 `open`, `unlink`, `pipe`, `access` (Landlock decides what may be opened for writing or removed: regular files beneath the scratch directory and `/dev/null`); `fcntl` with `F_GETFD`, `F_SETFD`, `F_GETFL`, `F_SETFL` without `O_ASYNC`, and `F_DUPFD`/`F_DUPFD_CLOEXEC`, of a descriptor at or above 1000 only into Valgrind's reserve (1012 and up) |

Everything else kills the process: `fork`, `vfork`, a process `clone`,
signals to other pids, `ptrace`, `process_vm_*`, `pidfd_*`, sockets,
`setpriority`, `sched_set*`, `prctl`, other `ioctl`s and `fcntl`s, System V
IPC, message queues, `io_uring`, timers, `eventfd`, `memfd_create`,
`splice`, `tee`, `sendfile`, `copy_file_range`, `fallocate`, `setsid`,
`setpgid`, `mount`, namespaces, and in the qemu and asan profiles every call
that creates or changes a file. `judge/harness/tests/pqvbox.rs` runs the
probe under each profile: reading stdin, writing stdout and a thread work;
a process, a file write, a socket, a signal to the parent or to pid 1,
`nice`, `ptrace`, `ioctl(TIOCSTI)`, an exec, a file over 64 MiB and (qemu,
Valgrind) a mapping over 8 GiB are stopped (SIGSYS, Landlock's `EACCES`,
or qemu's own `ENOSYS`); and under each Valgrind tool, a forged
`Collected` line written to every descriptor, to a copy of the log's
descriptor, to the log reopened through `/proc`, or by an exec'd program
never reaches the log. If a new qemu or Valgrind needs a call that is not
here, `setup.sh`'s self-test fails (infrastructure): take a new trace and
extend the lists in `pqvbox.c` and here.

## What a challenge supplies

1. **The symbol and its header.** Replace the prototypes in
   `judge/c/include/pqverify.h` (and the copies in `baseline/include/` and
   `reference/include/`), keep the native entries' `<symbol>_<arch>`
   naming and the `PQV_DECLASSIFY` block, and set `SYMBOL` in the
   harness's `judge.rs`, which goes into `toolchain::Kit`.
2. **The driver's sizes and call.** In `runner.c`: `PK_LEN`, `SIG_LEN`,
   `MSG_LEN` (`CASE_LEN`) and the order of fields in a case, and the calls in
   `pqv_measured`. A variable-length sibling puts a length back into the
   case encoding (v0's `u32 msglen` prefix) and changes `runner::encode`
   to match. `STACK_SIZE` if the scheme needs another limit.
3. **The cases.** A harness crate (here `judge/harness/`) that makes the
   verify cases, the differential set and the scored workload from
   `CB_SEED`, each with its expected answer, from a generator you trust;
   the reference must agree with every expectation at run time, on both
   paths.
4. **The binaries.** `cbuild` (the policy and `build_runners`), `verify`
   (the reference first, then the native-entry agreement, each build on
   each path, the differential across paths, memcheck, the constant-time
   check, the stack limit and, on x86_64, the emulated run, each set in a
   seeded order) and `bench` (the reference's answers, then the
   candidate's on every runner a timed run uses, Callgrind on both sides
   (the reference first),
   the paired CPU time on the native path and the portable guard on
   `gcc-portable`, the reported metrics). Each
   installs a panic hook first (`judge::on_panic`: a panic prints the
   infra object and exits 2). This challenge's are in
   `judge/harness/src/bin/`; most of each is generic.
5. **The challenge's files.** `baseline/` and `reference/`, `setup.sh`
   (builds the judge and the reference's runners), `build.sh`,
   `verifier/run`, `bench/run`, and in `challenge.toml` a `[build_sandbox]`
   with the nine runners as `outputs` (`toolchain::outputs`) and `[perf]`
   with the scored blocks and `max_dispersion` (passed as
   `CB_PERF_BLOCKS`, `CB_PERF_MAX_DISPERSION`).
6. **Its limits and timing.** The stack limit (`STACK_LIMIT`, 64 KiB here,
   `Kit::stack_limit`), the time limits per runner invocation
   (`NATIVE_LIMIT`, `VALGRIND_LIMIT`), and the timing parameters in
   `judge.rs` (`LAYOUT_PHASES`, `SCORED` and `PORTABLE` (children per run),
   `SCORED_BLOCKS`, `PORTABLE_BLOCKS`, `MAX_DISPERSION`,
   `CALIBRATE_EVERY`, `CALIBRATION_GROUPS`, `CALLGRIND_CASES`), measured
   for the scheme on the runners. The workload
   should not repeat an input (a key per case here), so that nothing a
   verify remembers can answer another call.

Scheme-specific decisions stay with the challenge: which data-dependent
loop bounds are exemption (3) under the constant-time rule (WOTS+ chain
lengths in SLH-DSA and SHRINCS, rejection sampling in ML-DSA), whether the
workload needs ground worst-case inputs (SLH-DSA does: its verify cost
depends on the signature by design), and whether the total over cases is
the right run value (it is for ML-DSA-44, whose slowest case is 1.03-1.04
times the mean).

## How to copy it

1. Copy `judge/ckit/` and `judge/c/` unchanged, and the workspace's
   `Cargo.toml` and `rust-toolchain.toml`.
2. Make your harness crate (from `judge/harness/`, replacing `mldsa.rs`,
   `mldsa/` and `cases.rs`) and adapt the header and `runner.c` as above.
3. Run the kit's unit tests (`cargo test -p ckit`) and keep them green.
4. Record in `KIT_VERSION` the kit version and every change you made to
   `ckit/` or `c/` beyond the points above, so the kits can be merged back.
5. Add the challenge to CI's arm job if it has an `src/aarch64/` backend
   (`scripts/ci/check-arm.sh <slug>`). There `setup.sh` installs
   `binutils-x86-64-linux-gnu` to disassemble the x86_64 cross objects; on
   x86_64 it installs `gcc-13-aarch64-linux-gnu`, `libc6-dev-arm64-cross`
   and `qemu-user-static` for the emulated run.
