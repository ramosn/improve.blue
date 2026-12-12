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
| `policy` | The source policy, before anything compiles. The two parts of the tree (`ARCH_DIRS`: `src/x86_64/`, `src/aarch64/`; everything else portable) and their units (top-level `.c` of `src/`; top-level `.c` and `.S` of each architecture directory). The source pass (files, `.S` only in the architecture directories, no file named like the interface header, directives, includes with the per-part rules and intrinsics headers, trigraphs and the `%:` digraph, build-detection names, `__has_include`; in `.S`, no `.include`/`.incbin` or assembler text macros) and the preprocessed pass on `cc -E` output (refused tokens, the `__builtin_*` and `__attribute__` allowlists, the intrinsics' expansions in architecture units only); the tree's tokens for the same-code check (with `PQV_DECLASSIFY`'s two expansions made one), with the list of `PQV_DECLASSIFY` uses. Unit-tested. |
| `machine` | The machine-code check, twice. Per unit object (`check_disassembly`): `objdump -d -z`, each instruction against the architecture's allowlist (x86_64 up to AVX2, BMI1/2, ADX, POPCNT; aarch64 ARMv8.0 AdvSIMD), refusals by name, operand and encoding (system calls, `cpuid`, timers, EVEX, atomics, SHA3, ...), undecodable bytes, x86_64 direct branches into an instruction. Per linked runner (`check_linked`): the tree's code range as linked, no gaps, every instruction on the allowlist, every direct branch onto an instruction start in the range or onto an allowed import (`branch_target`). Valgrind's client-request preamble at every byte offset (`VALGRIND_PREAMBLES`, `valgrind_preambles`). A linear sweep: indirect jumps into an instruction are review's. Unit-tested on real objdump output. |
| `toolchain` | The pins (gcc-13, clang-18, binutils, and Ubuntu's cross toolchains: `Tools::cross`), the frozen flags (stack-clash protection pinned) and the per-directory ISA flags (`ISA_X86_64`), the four builds (`gcc`, `clang`, `asan`, `ct`) plus `gcc-portable` (`PORTABLE_RUNNER`: the scored flags on the portable units alone) and, on an x86_64 judge, `gcc-aarch64` (`EMULATED_RUNNER`: static, the `gcc` flags, cross-built); the cross-compiles (`CROSS_TARGETS`, clang-18, freestanding, objects only: per target and view the preprocessed pass, `-U__clang__` where no gcc of the judge builds the target, `target_attributes`; every `.S` assembled as ELF from each view, `assembled_as_elf`; the C units' ELF objects disassembled, `elf_object_problems`); the same-code check (the `gcc`, `asan` and `ct` builds preprocess every host unit to the same tokens); the object checks (`section_problems`: no writable data, TLS, W+X, executable-stack note, init/fini arrays or code; code only in `CODE_SECTIONS`, aligned at most `MAX_CODE_ALIGN`; `check_object`: no call outside `memcpy` `memset` `memmove` `memcmp` and libgcc's popcount helpers, no common, IFUNC or unique symbols, one merged `.text`; the portable part linked alone, entry symbols only from their own part, only they exported); the merge (`MERGE_SCRIPT`, `ld -r -T`: every executable section into one `.text` between `pqv_tree_text_begin` and `pqv_tree_text_end`); the link with the driver (`LINK_FLAGS`; the `gcc` driver with `-DPQV_STACK_LIMIT`, its `pqv_measured` checked unrenamed) and the linked runner's checks (`check_runner`: `segment_problems`, the tree range's size, the PLT and GOT names of the allowed imports, `machine::check_linked`); the scored runner once per layout phase (`Kit::layout_phases`, a judge-owned padding object before the tree; `tree_code_start` and `layout_problem` hold each phase to its shift). Writes each runner by copying over its output file, as cb's build sandbox requires (`outputs`: nine). |
| `runner` | The driver protocol: case encoding, the code path (`CodePath::Portable`, `Native`), `entries`, `check` and `check-plain` runs, memcheck, the constant-time run, Callgrind per-call counts over `pqv_measured`, pinned `time` runs (`Timed`: per child its `wait4` CPU time, its wall time and its answers); failures split into the candidate's and the infrastructure's by the run's first line (`Header`: `sandbox`, the supervisor prints and only `STACK_OVER` or `CHILD_FAILED` or a time-out is the candidate's; `ready`, the tree shares the process and every failure after it, exit 70 included, is the candidate's; neither, the driver's own failure). |
| `guard` | Paired CPU time: mirrored BCCB/CBBC blocks of fresh runs, block k at layout phase k mod phases on both sides (the order flipped every `phases` blocks too, so each phase sees both), a run's value the minimum over its `Formula::children` of child CPU time per case (`run_value`), every child's answers checked (`first_wrong`; a wrong reference is infrastructure), the speedup the geometric mean of the block ratios, `cross_block` within a phase (NaN, never stable, for a phase with fewer than two blocks; layout is reported, not noise), rel-MAD, `child_spread`, `max_wall_cpu`; the verdict `unstable` (the scored comparison unstable) / `regressed` (the portable comparison stable and more than 8% slower, `MAX_SLOWDOWN`) / `unstable` (the portable comparison unstable and not clear of the bar by its spread) / `pass`. |
| `emulate` | The other architecture's native path, run for its answers: on an x86_64 judge, `gcc-aarch64` with `check-plain` under `qemu-aarch64-static`, inside the launcher `judge/bin/emubox`, on the verify cases and every `DIFFERENTIAL_STRIDE`-th (5th) differential case; verdicts by the runner's `ready` line, SIGSYS named as the launcher's filter, the launcher's own exit 125 infrastructure. |
| `proc` | Running a tool with stdin, a time limit and captured output. |

`judge/c/` (frozen C):

- `runner.c`, the driver: reads cases from stdin (fixed-size records)
  into one arena, every field 64-byte aligned with unaddressable gaps
  (memcheck and ASan poison), made `PROT_READ` before any tree code; picks
  the path (`portable`, or `native`: the host's `<symbol>_<arch>` by weak
  reference when the object defines it and the CPU has its ISA, checked by
  `cpuid` and `xgetbv` on x86_64, ADX not required under Valgrind); `run
  entries`. Natively, `run <path> check` and `run <path> time <children>
  <cpu>` print `sandbox` and run the tree only in children: the supervisor
  forks one per run (`time`: `<children>` one after another, pinned), each
  sets `PR_SET_PDEATHSIG`, a core limit of 0, closes fds 0-2, runs the
  verify thread on the judge's painted 1 MiB stack, and locks each thread
  with seccomp (the waiting main thread to `futex`, `exit_group`, `exit`,
  `rt_sigreturn`, `restart_syscall`; the verify thread, after it arms the
  stack guard and writes "R" to the supervisor, to `exit_group`, `exit`,
  `rt_sigreturn`); the answers go into a shared page; the supervisor reaps
  with `wait4`, takes `ru_utime + ru_stime`, and prints `check`'s answers
  and `stack <bytes>`, or per child `run <cpu_ns> <wall_ns> <answers>`. A
  failure before "R" (or on "F") exits 70 (the driver's: infrastructure);
  after it, a signal, a non-zero exit, a write to the inputs or an
  unwritten answer exits 4 (`CHILD_FAILED`). Under Valgrind, in the
  sanitizer build and in `check-plain` (the emulated run) the calls run in
  the driver's own process after it prints `ready`. Built with
  `-DPQV_STACK_LIMIT=<bytes>`, the stack below the limit is an inaccessible
  guard and reaching it exits 3. Every call goes through `pqv_measured`,
  the frame Callgrind measures; in the `ct` build it marks the inputs
  undefined before each call and the result defined after, and defines
  `pqv_declassify`.
- `emubox.c`, the launcher of the emulated run (x86_64 judges, never
  linked with a tree): `PR_SET_NO_NEW_PRIVS`, every fd above 2 closed, a
  hard core limit of 0, the seccomp allowlist below (architecture checked,
  x32 refused, default kill-process), then `execve` of the emulator with
  an empty environment; its own failure exits 125. `setup.sh` builds it
  and runs the reference's emulated runner under it, comparing the answers
  with the host's, so a filter too tight for the host fails setup, never
  an entrant. `emubox_test.c` is the guest of
  `judge/harness/tests/emubox.rs`.
- `include/pqverify.h`, the interface header: the portable function, the
  optional native entries, and `PQV_DECLASSIFY`.

The rules these enforce are written out for participants in the
challenge's `RULES.md`; copy it with the kit.

### The launcher's allowlist

Taken with `strace -f` on GitHub's ubuntu-24.04 x86_64 runners
(2026-12-12), from honest runs of `qemu-aarch64-static` 8.2 on the
baseline's static aarch64 runner (the verify cases and the whole
10,031-case differential, three times each to a pipe and to `/dev/null`)
and from a crashing guest:

| Call | Condition | Why |
|---|---|---|
| `read`, `pread64` | any | stdin (cases), the guest ELF, `/proc/self` |
| `write` | fd 1 or 2 | answers, qemu's messages |
| `mmap`, `mprotect`, `munmap`, `mremap`, `madvise`, `brk` | any | guest memory, the translation cache |
| `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn` | any | qemu's signal emulation |
| `rt_sigsuspend` | any | qemu waits there for the fatal signal it re-raises on itself |
| `futex`, `set_robust_list`, `set_tid_address`, `rseq` | any | qemu's RCU thread and the runner's threads |
| `clone` | `CLONE_VM`, `CLONE_THREAD` and `CLONE_SIGHAND` all set | threads only; no new process |
| `clone3` | answered `ENOSYS` | its flags are in memory, which seccomp cannot read; glibc falls back to `clone` |
| `kill`, `tgkill` | first argument the launcher's own pid (fixed before the exec, which keeps it) | qemu's `kill(getpid(), SIGSEGV)` when a guest crashes |
| `prlimit64` | pid 0; reading any limit, setting only `RLIMIT_CORE` | qemu reads `RLIMIT_STACK`, and zeroes the core limit before re-raising (the hard limit is already 0) |
| `exit`, `exit_group`, `arch_prctl` | any | exit; the static emulator's TLS |
| `getpid`, `gettid`, `getuid`, `geteuid`, `getgid`, `getegid`, `uname`, `getrandom`, `clock_gettime`, `clock_nanosleep`, `sysinfo` | any | start-up queries; the RCU thread's sleep |
| `openat` | none of `O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`, `O_APPEND`, `O_TMPFILE` | the guest, `/proc/sys/vm/mmap_min_addr` |
| `fstat`, `newfstatat`, `readlink`, `readlinkat`, `lseek`, `close`, `getcwd` | any | qemu's path and `/proc/self/exe` lookups |
| `ioctl` | `TCGETS` only | glibc's `isatty` on a character-device stdout (a run to `/dev/null` was killed without it) |
| `execve` | any | the launcher's own exec. Seccomp cannot read the path; a later exec stays under the same filter and `no_new_privs`, and can create or write nothing |

Everything else kills the process: `fork`, `vfork`, a process `clone`,
signals to other pids, `ptrace`, sockets, `setpriority`, `sched_set*`,
`prctl`, other `ioctl`s, file creation, `unlink`, `rename`, `chmod`,
`mount`, and the rest. Removed after the trace, because qemu did not use
them: `sigaltstack`, `membarrier`, `sched_yield`, `sched_getaffinity`,
`nanosleep`, `gettimeofday`, `open`, `writev`. Bugs the runners found and
that are fixed: `ioctl(TCGETS)` was needed for `/dev/null`; the core-limit
`prlimit64` and `rt_sigsuspend` for a crashing guest.
`judge/harness/tests/emubox.rs` runs on x86_64, natively (static) and as a
static aarch64 guest: `ok` and `thread` succeed; `fork`, `write` (to a
file), `socket`, `signal` (to the parent and to pid 1), `nice`, `ptrace`
and `ioctl(TIOCSTI)` die of SIGSYS (under qemu, `ptrace` is answered
`ENOSYS` by qemu itself, without a host call); `crash` dies of SIGSEGV, not
SIGSYS. If a new qemu needs a call that is not here, `setup.sh`'s
self-test fails (infrastructure): take a new trace and extend the list in
`emubox.c` and here.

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
   check, the stack limit and, on x86_64, the emulated run) and `bench`
   (the reference's answers, then the candidate's, Callgrind on both sides,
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
   `CALLGRIND_CASES`), measured for the scheme on the runners. The workload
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
