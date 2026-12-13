# FIX5 notes: review4 build and static findings

Branch `mldsa44-asm-fix5` (from 9b1dd04). Review reports: review4
`static.md` and `build.md`. Paths below are under
`challenges/mldsa44-verify/judge/` unless they start with `preflight/`.
Line numbers are as of this commit.

Toolchain evidence comes from two standalone probes on GitHub's
ubuntu-24.04 runners, x86_64 (Intel Xeon 6975P-C) and arm: gcc 13.3.0,
clang 18.1.3, binutils 2.42. p5a covered the toolchain facts; p5b built a
shell replica of the fixed build. Neither used this branch's judge code. The
listings and `-E` outputs p5b shipped were then put through this branch's
Rust checks on macOS (a scratch crate that depends on `ckit`). The full
judge has **not** been run on Linux here. See "What to check on the runners".

## Summary

| Item | Status |
|---|---|
| build F1: path/clock dependence | fixed |
| build F2: `resolve()` through a directory outside the tree | fixed (two layers) |
| static F1: a symbol inside an instruction | fixed |
| static F2: 66/67 on branches | fixed |
| static F3: indirect branches | fixed; no indirect form needed by the baseline |
| static F4: plain loads | not fixed here (docs + runtime), per the brief; overclaims listed below |
| static F5: FP estimates and FP arithmetic | fixed (trimmed to what the baseline uses) |
| static F6: Mach-O and COFF not disassembled | fixed (judge reads the section tables) |
| static F7: `.data.rel.ro` and RELRO | fixed (pinned, then checked) |
| static F8: `.arch`, `.arch_extension`, `.cpu` | fixed (directives refused, plus FP16 by operand) |
| static F9: segment, control and debug registers, APX | fixed |
| static F10: trigraphs in comments | fixed |

## Changes

### build F1: no path or clock dependence

- `ckit/src/toolchain.rs:299` `HERMETIC_FLAGS` = `-fno-jump-tables -Wdate-time`.
  It goes into the common flags (`:291`), so every gcc and clang build gets
  it, the emulated aarch64 build and every cross target included. The
  `asan` flags list it at `:358`. `-Werror` is already in every build, so
  `__DATE__`, `__TIME__` and `__TIMESTAMP__` are errors.
- `toolchain.rs:304-319` `path_flags`: `-ffile-prefix-map=<src>=/pqv/src`
  and `<include>=/pqv/include` on every compile and `-E` (host builds,
  `scan_build_with` `:636`, `cross_check` `:834`). The driver is compiled
  in its own directory by its file name, with `<dir>=/pqv/c`
  (`build_variant`, around `:2185-2205`). The layout padding is compiled by
  relative name in the scratch directory.
- Every unit is now compiled **and** preprocessed by its path relative to
  `src/` (cwd `src/`). That was needed because gcc-13's ASan global
  descriptors carry the unit's path as given on the command line, and
  `-ffile-prefix-map` does not remap them. In p5a the `asan` runners of
  two directories differed; with relative paths in p5b they are the same
  bytes. A consequence: the tree's files are now the *relative* names in
  line markers, so `tree_file` (`:326`) replaces the old
  `starts_with("<abs>/src/")` test everywhere (scan, declassify sites,
  same-code tokens, cross tokens). `relative_tokens` lost its prefix
  argument.
- `build_runners` (`:2286-2296`) refuses a `src`, include or driver path
  that contains `=` (`-ffile-prefix-map` splits at the first `=`).
- Tests: `toolchain::tests::hermetic_flags_everywhere`. On Linux only,
  `harness/tests/preflight_build.rs::runners_do_not_depend_on_the_path`
  builds the baseline (`build_runners`, the judge's own `judge/c` copied
  too) in `/tmp/pqv-pf-path-*/a` and in
  `/tmp/pqv-pf-path-*/a-much-longer-directory/with/more/levels`, and asserts
  every output file is byte-identical. On Linux,
  `build_fixtures_are_refused_for_their_reason` checks `date`, `time` and
  `date-pasted`.
- Fixtures: `preflight/policy/date.patch` (`__DATE__` in C),
  `time.patch` (`__TIME__` in an x86_64 `.S`),
  `date-pasted.patch` (`PQV_PF_PASTE(__DA, TE__)`).
- Evidence. p5a: the flags are accepted by gcc-13, clang-18 (all 5 cross
  triples) and aarch64-linux-gnu-gcc-13. The prefix map remaps
  `__FILE__`, `__BASE_FILE__`, `__builtin_FILE` and `.S`, but not `-E`
  line markers. `-Wdate-time -Werror` refuses `__DATE__`, `__TIME__`,
  `__TIMESTAMP__` and pasted `__DA##TE__` in `-E` and `-c`, gcc and clang,
  C and `.S`. p5b: gcc `macro "__DATE__" might prevent reproducible
  builds [-Werror=date-time]`; clang `expansion of date or time macro is
  not reproducible [-Werror,-Wdate-time]`. With the fixed replica, every
  variant was byte-identical across the two directories on both runners
  (gcc, clang, asan, ct, portable, and emulated aarch64 on x86_64). `strings`
  found the source directory 0 times in every runner.
- A note, not a problem: with `-g` (the `ct` and `asan` builds), gcc's `-E`
  prints a working-directory marker `# 1 "/tmp/.../src//"`. It is absolute,
  so it is not a tree file, and the checks ignore it.
- Cost to honest entrants: none for the baseline. A tree that used
  `__DATE__`/`__TIME__` is refused. `-fno-jump-tables` turns a dense
  `switch` into compares and branches. The baseline is not slowed (see F3),
  but an entry that leans on big switches could be.

### build F2: includes through a directory the tree does not have

- `ckit/src/policy.rs:389` `resolve(dir, rel, dirs)`: a `..` is accepted
  only after a component that is a directory of the tree (`tree_dirs`,
  `:416`: the ancestors of every file, root included). That matches what
  the compiler does: it opens `dir/a/../b.h` through the filesystem, and if
  `src/a/` does not exist it falls through to the system directories. Where
  a component is a file (`c.h/../y.h`), the include is refused too.
- Second layer, from the compiler's own record:
  `policy::foreign_includes` (`policy.rs:831`) and `entered_files`
  (`:816`). These read the `-E` line markers. Every file entered (flag 1)
  *from a tree file* must be a tree file, or one of the files the
  includer's part may reach: the closure of `<stdint.h> <stddef.h>
  <string.h>` (+ `<immintrin.h>`/`<arm_neon.h>` for an architecture part)
  + `<pqverify.h>`. The closure is produced by the same compiler with the
  same flags (`toolchain::header_closure` `:561`, cached per compiler,
  flags and part; the input is fed on stdin as `-x c -`). It runs for every
  unit of every host build (`scan_build_with`) and every cross target
  (`cross_check`). Nested includes inside system headers are not checked
  (only edges whose includer is a tree file).
- Tests: `policy::tests::resolve_stays_inside`, `decoy_header_is_refused`
  (the reviewer's decoy), `foreign_includes_from_the_markers`;
  `harness/tests/preflight_build.rs::source_fixtures_are_refused_for_their_reason`
  (runs on macOS too).
- Fixture: `preflight/policy/decoy-include.patch` (empty `src/emmintrin.h`,
  `#include "sanitizer/../emmintrin.h"` and SSE2 intrinsics in a portable
  `.c`).
- Evidence. p5a: gcc-13 and clang-18 compile the decoy with the real
  intrinsics. p5b, x86_64: gcc-13's marker is the canonical
  `/usr/lib/gcc/x86_64-linux-gnu/13/include/emmintrin.h`, and
  `foreign_includes` against the gcc portable closure (22 files) refuses
  it. On arm, gcc-13 cannot find the path (`No such file or directory`). On
  both runners, the baseline's units in every host variant (13 units; 1 in
  portable) and every cross target (6 triples) gave 0 include problems.
  Closure sizes: x86_64 gcc 22/121, clang 27/128, msvc target 9/27; arm
  gcc 22/25. Every closure preprocessed with exit 0, including
  `x86_64-pc-windows-msvc` and the apple targets with `-nostdlibinc`.
- Cost: none, unless a tree includes through a directory it does not have.

### static F1: a symbol inside an instruction

- `ckit/src/machine.rs`, `x86_problem` (around `:960-970`): a line that is
  only prefixes (`rex.W`, `data16`, a lone `66`/`f2`/`f3`/`2e`... byte) is
  refused as "a prefix on its own". A `.byte` line was already refused as
  undecodable.
- `machine.rs:1349` `raw_objdump_args` and `:1379` `check_decode`: the same
  bytes are disassembled without symbols (`objdump -D -b binary -m
  i386:x86-64|aarch64`, at the right VMA). The raw sweep must cover the
  range exactly and agree instruction for instruction (address and bytes)
  with the symbol-aware listing. Every symbol strictly inside the range
  must start a raw instruction. On aarch64 the range must be word-aligned.
  Used in:
  - `toolchain::check_runner` (`:1960-1990`): the linked tree range,
    sliced from `.text` by its file offset (`tree_bytes`, `:1994`), with
    every defined symbol from `nm`;
  - `toolchain::elf_object_problems` (`:1206`): every executable section of
    every cross-built ELF object;
  - COFF objects (below).
- Raw `check_disassembly` of the raw listing is also run on Mach-O.
- Tests: `machine::tests::decode_must_not_depend_on_symbols` (the probe's
  listing of the reviewer's cut: refused both by the lone `rex.W` and by
  the disagreement; also a symbol off a boundary, a short raw listing, and
  aarch64 misalignment); new rows in
  `x86_refusals_name_the_instruction_and_symbol`.
- Fixture: `preflight/policy/prefix-split.patch` (a `.byte 0x48` before a
  label, then `mov eax`, `mov ecx, 0x0f000000`, `.byte 0xa2, 0x90 x 8`: the
  CPU runs `movabs rax` then `cpuid`).
- Evidence. p5a: binutils 2.42 prints the `48` before a symbol as `rex.W`
  alone, and the raw listing shows `movabs`/`syscall`. p5b: the fixture
  listing is `rex.W` / `mov` / `mov` / `movabs ds:...,al`, refused "a
  prefix on its own". The baseline's linked runners, every variant on both
  runners, give 0 `check_linked` problems and 0 `check_decode` problems
  (every tree symbol is at an instruction start).
- Cost: none for compiler output. Hand assembly that puts data or labels
  inside instructions is refused.

### static F2: 66 and 67 on branches

- `machine.rs` `x86_prefix_bytes` (`:868`), `x86_branch_kind` (`:887`);
  `x86_problem` refuses a 66 or 67 prefix on any jump, call, return or
  jcxz/loop (`:990`), whatever objdump prints. The check reads the bytes,
  not the text, because 2.42 prints `66 0f 85` as a plain `jne`.
- Tests: rows for `66 0f 85` (printed `jne`), `callw`, `jmpw`, `retw`,
  `addr32 call`, `data16 jmp`, `data16 rex.W call`, `67 e3`.
- Fixture: `preflight/policy/branch-data16.patch`.
- Evidence. p5a: `66 0f 85` prints `jne` with 5 bytes (and as
  `data16 jne` with 7 under `-M intel64`); `66 e8` prints `callw`, `67 e8`
  prints `addr32 call`. p5b: the fixture listing `66 0f 85 00 00  jne` is
  refused. No such prefix appears in any baseline listing.
- Cost: none (compilers do not emit these).

### static F3: indirect branches

- `-fno-jump-tables` (above) removes the only indirect branches the
  compilers put in the baseline.
- x86_64 (`x86_problem`, `:1001`): refused are every `ff /2..ff /5`
  (register, memory, far), `ea`, `9a`, `ca`/`cb`/`cf` (far returns,
  `iret`), and any `jmp`/`call` whose operand is not a fixed target. The
  `notrack` allowance is gone: `notrack` and `bnd` are always refused.
  Allowed: direct `jmp`/`jcc`/`call`/`jrcxz`/`loop*` and near `ret`/`ret
  imm16`.
- aarch64 (`a64_problem`, `:1077`): `br`, `blr` and `ret xN` with N ≠ 30
  are refused (`blr x30` too). Plain `ret` stays.
- Not changed: the judge's own code (driver, C library, PLT) is outside the
  tree range, as before.
- **Is any indirect form still needed?** Only `ret` (through the return
  address, x30 on aarch64). It cannot be removed, and a tree can still
  compute an address, store it as the return address and `ret` to it.
  `preflight/policy/aarch64-hidden-syscall.patch` now does exactly that
  (`mov x30, x9; ret` replaces `blr x9`). It remains a verify-time
  rejection by the emulated run's system-call filter. If the filter failed,
  the run would loop and time out.
- Tests: rows in both refusal tests; `X86_OK` no longer contains
  `notrack jmp rax`.
- Fixture: `preflight/policy/indirect-call.patch` (`call rax`, `blr x9`).
- Evidence. p5a, old flags: gcc emitted `jmp rax` and clang `jmp r8` in
  the x86 baseline; asan emitted two `notrack jmp rax`; aarch64 had none.
  With the new flags, p5a and p5b: 0 indirect branches in every variant
  and every cross object, and 0 problems from the new rules. Speed was not
  measured. A switch that was a table is now a compare tree, in non-hot
  code of the baseline. The bench should be rerun to confirm the reference
  score has not moved.

### static F5: estimates and FP arithmetic

- `machine.rs:88` `X86_SSE`: the floating-point part is now data movement,
  shuffles, logic, `movmskps/pd` and the like. Removed: FP arithmetic,
  compares (the `CMP_PREDICATES` expansion is gone), conversions, rounding,
  `sqrt`, `rcp*`, `rsqrt*`, `min/max`, `dp*`, `hadd/hsub/addsub`, in
  legacy and VEX forms. The integer SSE2-4.2/AVX2 sets are unchanged.
- `machine.rs:413` `A64_SIMD`: of the FP instructions only `fmov` remains.
  `urecpe` and `ursqrte` (the integer estimates) are also gone. `fmov` with
  an `hN` register or a `.4h`/`.8h` arrangement is refused as FEAT_FP16
  (`:1099`).
- Tests: `allowlist_sizes` (thresholds now > 500 / > 250, plus the removed
  names listed as absent); refusal rows for `rcpps`, `rcpss`, `rsqrtps`,
  `vrcpps`, `addps`, `vcmpltps`, `frecpe`, `frsqrte`, `urecpe`, `fadd`.
- Fixture: `preflight/policy/rcpps.patch`.
- Evidence. Baseline mnemonics over all variants (p5a): x86 FP-domain only
  `movaps movups shufps movmskps xorps andps vbroadcastss vmovshdup
  vmovsldup vmovhpd vmovaps vmovups vxorps`; aarch64 FP only `fmov`. p5a:
  `rcpps` on the Intel runner gave `3f2aa000 3e124000 ...`. AMD was not
  sampled, so the vendor difference is from the documentation, not
  measured.
- Cost: an entry may no longer use floating-point arithmetic of any kind.
  Nothing in ML-DSA verify needs it.

### static F6: Mach-O and COFF

- `toolchain.rs:978` `object_problems`: one entry for a cross-built object
  of any format.
  - ELF: the listing check plus `elf_object_problems` (now also the raw
    agreement).
  - COFF: GNU objdump reads `pe-x86-64` (p5a), so it gets the listing
    check. Each code section's raw bytes are also swept and must agree with
    the listing.
  - Mach-O: GNU objdump cannot read it (p5a: "file format not recognized"
    on both runners), so each code section's raw bytes are swept with
    `check_disassembly`.
  - Valgrind preambles are searched in every code section of every format.
- `toolchain.rs:1076` `foreign_code_sections` reads the Mach-O 64
  (`LC_SEGMENT_64`, sections with `S_ATTR_PURE_INSTRUCTIONS |
  S_ATTR_SOME_INSTRUCTIONS`) and COFF (`IMAGE_SCN_CNT_CODE |
  IMAGE_SCN_MEM_EXECUTE`, long names through the string table) section
  tables in Rust. Anything else, or a truncated table, is an error (a
  refusal).
- llvm-objdump-18 is present on both runners (p5a) but is not used: one
  disassembler (GNU's) keeps one syntax for the allowlist.
- Tests: `toolchain::tests::foreign_objects_code_sections` (hand-made
  Mach-O and COFF), and `foreign_objects_from_the_compiler` (macOS only:
  Apple clang's own `arm64-apple-macos11` and `x86_64-pc-windows-msvc`
  objects).
- Item 7's question: `build_variant` calls `check_runner` for every linked
  executable of every variant (`gcc`, every layout phase, `clang`, `asan`,
  `ct`, `gcc-portable`, the emulated aarch64), so each runner is checked as
  built. The `asan` runner (-O1) is its own code and is checked on its own
  bytes. The p5b checker confirmed 0 problems for the asan listings on both
  runners.
- Cost: none for the baseline. The raw sweep of a Mach-O section treats
  data in code as code: a constant pool in `__text` would be refused.
  Compilers do not emit one with `-fno-jump-tables`. This is reasoned; the
  Mach-O path has not run on Linux here.

### static F7: `.data.rel.ro` and RELRO

- `toolchain.rs:137` `LINK_FLAGS` add `-Wl,-z,relro` and `-Wl,-z,now`.
- `toolchain.rs:1718` `relro_ranges` / `:1736` `relro_problems`: in
  `check_runner`, every non-empty allocated `.data.rel.ro` or
  `.data.rel.ro.*` section must lie inside a `GNU_RELRO` segment.
  `Section` now carries `addr` and `offset`.
- `section_problems` (`:1558`): the exception is now exactly
  `.data.rel.ro` and `.data.rel.ro.*`, no longer any name with that prefix
  (`.data.rel.rox` is refused).
- Tests: `toolchain::tests::relro_must_cover_data_rel_ro`.
- Evidence. p5a: on Ubuntu, dynamic and static x86_64 and static aarch64
  under qemu all map `.data.rel.ro` `r--p` at run time, with or without the
  flags. p5b: `GNU_RELRO` is present in every runner. The baseline tree has
  no `.data.rel.ro`.
- Cost: none.

### static F8: `.arch`, `.arch_extension`, `.cpu`

- `policy.rs:171` `ASM_REFUSED` adds `arch`, `arch_extension`, `cpu`. The
  message says "no ISA selection".
- The FP16 operand check is in `a64_problem` (above). Any FP16
  arithmetic is refused anyway, because FP arithmetic is no longer
  allowed.
- Tests: `policy::tests::isa_selection_is_refused_in_assembly`.
- Fixture: `preflight/policy/arch-directive.patch` (`.arch_extension fp16`
  + `fadd v0.8h`).
- Evidence. p5a: the default `-march` refuses `fadd v0.8h` in both clang
  and gas. `.arch_extension fp16`, `.arch armv8.2-a+fp16` and `.cpu
  cortex-a76` all enable it, which confirms the finding. p5b: the fixture
  assembles and its listing is refused (`fadd`). The policy refuses it
  before that.
- Cost: none for the baseline (no such directives).

### static F9: segment, control and debug registers, APX

- `machine.rs:902` `x86_odd_register`: a bare `cs/ds/es/ss/fs/gs` operand
  (not followed by `:`, so `ds:0x10` and string `es:[rdi]` still pass);
  `cr0-15`, `dr0-15`, `tr0-7`; `r16-r31` (and their d/w/b forms). Opcode
  `d5` (REX2) and `62` (EVEX, as before) are refused by byte.
- Tests: refusal rows (`mov eax,fs`, `mov ss,eax`, `mov [rax],es`,
  `push fs`, `pop gs`, `cr0`, `cr8`, `dr7`, `mov r16,rax`,
  `{rex2 0x0} nop`); `X86_OK` now has `ds:0x10`, `movs es:[rdi],ds:[rsi]`,
  `cs je`, `rex.B ret`.
- Fixture: `preflight/policy/segment-register.patch`.
- Evidence. p5a printed exactly these spellings for these encodings, and
  p5b's fixture is refused. No baseline listing has them.

### static F10: trigraphs anywhere

- `policy.rs:149` `TRIGRAPHS` and the scan at `:450`, on the raw text with
  comments and literals included (the old check ran after comments were
  removed).
- Tests: `policy::tests::trigraphs_anywhere`.
- Fixture: `preflight/policy/trigraph-comment.patch`.
- Evidence. p5b: gcc-13 with `-Wall -Werror` already refuses the
  reviewer's comment trick at compile time (`trigraph ??/ converted to \
  [-Werror=trigraphs]`), because a `??/` that splices a line is warned even
  in a comment. So the hole was narrower than reported. The source pass
  still did not see it, and clang's warnings were not probed. Now the
  source pass refuses it first.
- Cost: a `??x` sequence in a comment or string is refused (e.g. `"what??!"`).

## Fixtures

New in `preflight/policy/`: `date`, `time`, `date-pasted`,
`decoy-include`, `prefix-split`, `branch-data16`, `indirect-call`,
`arch-directive`, `segment-register`, `rcpps`, `trigraph-comment`. Changed:
`aarch64-hidden-syscall` (`mov x30, x9; ret` instead of `blr x9`, so the
build does not refuse it and it stays a verify-time test of the filter).

Existing fixtures, reasoned rather than run through the judge:
`hidden-jump` is still refused by the linked check (the branch lands
mid-instruction); `rdtsc`, `syscall`, `avx512`, `valgrind-request`,
`reloc`, `p2align`, `awx`, `exec-stack`, `ifunc`, `text-hot`, `os-asm`,
`asm*`, `apple-*`, `immintrin-portable`, `has-include`, `stringify` and
`shadow-header` are refused before or independently of the new rules.
`stringify` and `shadow-header` are "broken" fixtures that rely on runtime
or same-code checks; the same-code tokens are now taken from relative
names, and `policy::tests` and `toolchain::tests` cover that path. The
ignored-by-default route (applying every fixture through the judge) was
not added. `harness/tests/preflight_build.rs` covers the new ones.

## What each change costs honest entrants

- No `__DATE__`/`__TIME__`, no jump tables, no indirect branches, no FP
  arithmetic, no `.arch`/`.cpu`, no trigraphs anywhere: none of these is
  needed for ML-DSA-44 verify, and the baseline uses none of them.
- Build time grows a little: one raw objdump per runner and per cross
  object, plus one closure `-E` per (compiler, flags, part).

## Doc statements now wrong (not edited: prose docs are out of scope)

- RULES.md:118-119: trigraphs refused "outside comments and string or
  character literals". Now refused anywhere.
- RULES.md:165-172 (assembly directive list) and SUBMITTING.md:144: add
  `.arch`, `.arch_extension`, `.cpu`.
- RULES.md:105-107: "resolved from the including file's directory" should
  add that every directory a `..` steps out of must exist in `src/`, and
  that the compiler's record of opened files is checked against the
  allowed headers.
- RULES.md:244-252 (x86_64 allowlist): "SSE to SSE4.2, AVX, AVX2" now
  means their integer and data-movement parts only. "except `notrack` on a
  `jmp` or `call` ..." is wrong: `notrack` is refused, and so are every
  indirect or far jump or call, 66/67 on any branch, a prefix on its own,
  segment, control and debug registers, and APX (REX2, r16-r31).
- RULES.md:251-252 (aarch64): "scalar floating point" is wrong. Only
  `fmov` (not FP16) remains, and `br`, `blr`, `ret xN` (N ≠ 30) are
  refused.
- RULES.md:262-275: the linked check also sweeps the bytes without symbols
  and requires agreement and symbol-at-instruction-start.
- RULES.md:283-289 and THREAT_MODEL.md:53: "An indirect jump or call
  (`jmp *%rax`, `br x9`, ...)" is now refused at build. Only a `ret` to a
  computed address remains (the aarch64 fixture's form).
- RULES.md:302-303: the `.data.rel.ro` exception is now exact, and the
  runner is linked with `-z relro -z now` and checked to cover it.
- RULES.md:353-356 and THREAT_MODEL.md:57: "Mach-O and COFF objects are
  compiled, not disassembled" is now wrong.
- RULES.md:371-379 (flag table): every build adds `-fno-jump-tables
  -Wdate-time` and `-ffile-prefix-map`; units are compiled by relative
  path; the link adds `-z relro -z now`.
- THREAT_MODEL.md:36 and `judge/ckit/README.md:22`: the allowlist summary
  (FP, indirect branches, raw decode).
- Finding 4 (plain loads; not fixed here). These overclaim:
  RULES.md:277-279 ("So the tree cannot detect the CPU, read a clock or a
  counter, call the system ..."; plain loads from memory the process maps,
  e.g. the vDSO or auxv, are not machine-checkable),
  THREAT_MODEL.md:14, and the module doc in `ckit/src/machine.rs:54-61`.

## What to check on the runners

1. `cargo test` in `judge/` on Linux: watch
   `harness/tests/preflight_build.rs`.
   - `runners_do_not_depend_on_the_path` must pass. On failure it lists
     the output files that differ.
   - `build_fixtures_are_refused_for_their_reason` must pass. On failure it
     names the fixture and prints the build's messages.
   - `source_fixtures_are_refused_for_their_reason`.
2. The baseline judge run (CI, x86_64 and arm): the build must succeed.
   - Look for no `linked:` messages ("decodes differently", "symbols
     inside an instruction", "raw disassembly ends at").
   - No "the headers its part may include" messages.
   - No "is not inside a GNU_RELRO segment".
   - No "judge: preprocessing the allowed headers".
   - No "an object the judge cannot read" from the cross check.
3. The bench should show the reference score unchanged within noise
   (`-fno-jump-tables`).
4. `aarch64-hidden-syscall.patch` on an x86_64 judge: still rejected at
   verify by the emulated run's filter, not at build.
