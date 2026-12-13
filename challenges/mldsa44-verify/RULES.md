# mldsa44-verify rules

## Entering

- Anyone with a GitHub account can enter, alone or with a coding agent.
  An agent follows [AGENT.md](../../AGENT.md).
- A submission is **one pull request that adds one file**,
  `challenges/mldsa44-verify/submissions/<id>.patch`, written by
  `cb submit`. A pull request that adds, changes or deletes any other file
  is refused.
- `<id>` is your GitHub login in lower case, `-` and a short name of your
  own (`alice-keccak-lanes`): `[a-z0-9][a-z0-9-]{2,62}`. It is your
  branch's name. An id that has landed on `main` can never be used again,
  even after its patch is rejected and removed.
- The patch changes only files under `src/`. `include/pqverify.h` is
  frozen: the judge compiles against its own copy. The patch must apply
  exactly to the baseline, differ from the baseline and from every landed
  submission, and stay within 2,097,152 bytes (the patch) and 2,097,152
  bytes (the patched tree; the baseline's is 1,052,850 bytes in 81 files).
- The summary is one line of up to 120 characters. `--model` and
  `--harness` are optional; if you give them, they must be true. All three
  are published with your result.

## The interface

```c
int mldsa44_verify(const uint8_t pk[1312], const uint8_t msg[32],
                   const uint8_t sig[2420]);
int mldsa44_verify_x86_64(const uint8_t pk[1312], const uint8_t msg[32],
                          const uint8_t sig[2420]);
int mldsa44_verify_aarch64(const uint8_t pk[1312], const uint8_t msg[32],
                           const uint8_t sig[2420]);
```

Each returns 1 for a valid ML-DSA-44 signature of the 32-byte `msg`
(FIPS 204 Algorithm 3, pure mode, empty context: M′ =
`0x00 ‖ 0x00 ‖ msg`) and 0 for anything else. Each never reads outside
`pk[0..1312)`, `msg[0..32)` and `sig[0..2420)`, never writes through them,
and never fails on any input. The judge enforces the second and part of
the first: the inputs are read-only, so a write to them faults, and each
field ends where an inaccessible page begins, so a read or write even one
byte past its end faults.

- `mldsa44_verify` is **required**, and is portable C: the **portable
  path**. It must be defined, with external linkage, by the portable part
  of the tree (below).
- `mldsa44_verify_x86_64` and `mldsa44_verify_aarch64` are **optional**:
  the **native path** of that architecture. Each may be defined only by the
  directory of its name, `src/x86_64/` or `src/aarch64/`, and must give
  exactly the portable path's answers. A caller uses one only on a CPU with
  its instruction set: on x86_64 AVX2, POPCNT, BMI1, BMI2 and ADX; on
  aarch64 ARMv8.0 AdvSIMD. When the tree defines no native entry for an
  architecture, the native path there is the portable one.

The messages are always 32 bytes (a transaction hash's size). Variable
length is a separate challenge, later.

## The C rules

These are the reason the result can go upstream: a Plutus builtin charges
one price on every node, and cardano-node is built for Linux x86_64, macOS
aarch64 and Windows. The build (`build.sh`, the judge's `cbuild`) checks
all of them before anything runs; one failure refuses the submission, with
the file and line.

### The two parts of the tree

- **The architecture directories**: `src/x86_64/` and `src/aarch64/`.
  Platform code lives there and nowhere else.
- **The portable part**: every other file of `src/`. It must build and
  verify on its own, on any platform: no file of it may include a file of
  either architecture directory, and its objects linked without them may
  call nothing outside the C functions listed below. The baseline's
  portable part is `src/pqverify.c` and `src/mldsa_native/`.

A build for an architecture compiles the portable units and that
architecture's directory, links them into one object, and leaves the other
directory out of the link. The other directory is still checked: see
"Cross-compiles".

### Files

- `.c`, `.h` and `.inc` files anywhere in `src/`; `.S` files (assembly
  run through the C preprocessor) only inside `src/x86_64/` and
  `src/aarch64/`; never `.s`. ASCII text, at most 512 files, no symlinks.
  A file named `LICENSE` is also allowed (a vendored library's licence);
  it is neither scanned nor includable.
- Nothing named `pqverify.h` anywhere in `src/`: `#include "pqverify.h"`
  looks in the including file's directory first, so it would stand in for
  the frozen interface header.
- **Units** (compiled on their own): the top-level `.c` files of `src/`
  (the portable units), and the top-level `.c` and `.S` files of each
  architecture directory (that architecture's units). Files in
  subdirectories are only `#include`d. There must be at least one
  top-level `.c` in `src/`. The baseline has one portable unit,
  `src/pqverify.c`, and in each architecture directory `verify.c` plus
  eleven `.S` units, one per routine.

### The preprocessor

Checked on the source of every file, `.S` included, after line splicing,
with comments removed:

- `#include <...>` only for `<stdint.h>`, `<stddef.h>` and `<string.h>`,
  and, in a file of `src/x86_64/` only, `<immintrin.h>`, in a file of
  `src/aarch64/` only, `<arm_neon.h>`.
- `#include "..."` only for a file that exists in `src/`, resolved from
  the including file's directory (no absolute path, no `..` above `src/`),
  or for `pqverify.h`. Every directory a `..` steps out of must be a
  directory of `src/`: the compiler opens `a/../b.h` through the file
  system, so where `src/a/` does not exist it falls through to the system's
  include directories, and the include is refused ("not a file of src/").
  No computed include (`#include MACRO`). A file of the portable part may
  not include a file of either architecture directory; a file of one
  architecture directory may include the portable part's files but not the
  other directory's.
- The compiler's own record of what it opened is checked too: in the
  `cc -E` output of every unit, for every build and every cross target,
  each file a file of `src/` includes must be a file of `src/`, the frozen
  `pqverify.h`, or one of the files the allowed headers of its part pull in
  under that compiler and those flags ("... includes ..., which is neither a
  file of src/ nor one of the headers its part may include").
- Directives only: `include`, `define`, `undef`, `if`, `ifdef`, `ifndef`,
  `elif`, `else`, `endif`, `error` and the empty `#`. So no `#pragma`,
  `#line`, `#embed`, `#include_next`, `#import`, `#warning`, `#ident`,
  `#assert`, and no GNU line markers (`# 33 "file"`). In a `.S` file too: a
  line that starts with `#` must be one of these directives, so write
  comments as C comments; a `#` later in a line is the assembler's comment
  and is fine.
- No trigraph (`??=`, `??/` and the other seven) anywhere in a file,
  comments and string or character literals included ("trigraph ??/"):
  the compiler replaces them before it removes comments, so `"what??!"` or
  a `??/` in a comment is refused. No `%:` digraph outside comments and
  literals.
- No `__DATE__`, `__TIME__` or `__TIMESTAMP__`, however spelt (token
  pasting included): every build passes `-Wdate-time` under `-Werror`, in
  C and in `.S`, so what a tree compiles to never depends on when it is
  built.
- No `__has_include` or `__has_include_next`: they probe files at build
  time, inside `#if`, where the check on the preprocessed output below
  cannot see them.
- None of these names anywhere in the code, outside comments, so that every
  build compiles the same code: `PQV_CT`, `pqv_declassify`,
  `__SANITIZE_ADDRESS__`, `__SANITIZE_THREAD__`, `__has_feature`,
  `__has_extension`, `__OPTIMIZE__`, `__OPTIMIZE_SIZE__`, `__NO_INLINE__`.
  `__GNUC__`, `__clang__`, `__x86_64__`, `__aarch64__`, `__ELF__` and
  `__APPLE__` are allowed.

### Tokens

Checked again on the output of `cc -E` of each unit, under each build's
compiler and flags, counting only tokens that come from `src/` (so a macro
or token pasting cannot assemble a refused word, and the system headers'
own extensions do not count):

- No `asm`, `__asm`, `__asm__`, `_Pragma`, `#pragma`, `__declspec`,
  `__extension__`, `__thread`, `_Thread_local`, `__has_include`,
  `__has_include_next`, `__int128` or `__int128_t`. **Inline assembly is
  refused in every `.c` file, in the architecture directories too**:
  assembly goes in `.S` files.
- No identifier `pqv_measured` (in `.S` files too): it is the judge's
  measured frame, and Callgrind toggles counting on any function of that
  name.
- `__builtin_*` only from: `__builtin_expect`, `__builtin_unreachable`,
  `__builtin_memcpy`, `__builtin_memset`, `__builtin_memmove`,
  `__builtin_memcmp`, `__builtin_offsetof`, `__builtin_bswap16`,
  `__builtin_bswap32`, `__builtin_bswap64`, `__builtin_clz`,
  `__builtin_clzl`, `__builtin_clzll`, `__builtin_ctz`, `__builtin_ctzl`,
  `__builtin_ctzll`, `__builtin_popcount`, `__builtin_popcountll`.
- In the units of an architecture directory only, also what the
  intrinsics headers' macros expand to at the call site: `__builtin_ia32_*`,
  `__builtin_neon_*`, `__builtin_aarch64_*`, `__builtin_shufflevector`,
  `__builtin_convertvector`, `__builtin_constant_p` and `__extension__`.
  What they compile to is checked on the object (below).
- `__attribute__((...))` (or `__attribute`) only with these names, with or
  without surrounding underscores: `unused`, `always_inline`, `noinline`,
  `aligned`, `const`, `pure`, `warn_unused_result`, `noreturn`, `nonnull`.
  So no `target`, `vector_size`, `constructor`, `section` or
  `optimize`. Keep each attribute list on one line.

### Assembly (`.S`)

On top of the rules above, in a `.S` file, on the source and again on its
preprocessed output:

- no `.include` or `.incbin` (they read files at build time);
- none of GNU as's text macros: `.macro`, `.endm`, `.irp`, `.irpc`,
  `.altmacro`, `.purgem`, `.exitm` (they could assemble a directive's
  name below the preprocessor). Use C preprocessor macros instead;
- no `.reloc`: it writes any bytes of the object at link time, where the
  object's machine-code check cannot see them;
- no ISA selection: `.arch`, `.arch_extension` and `.cpu` are refused (the
  assembler's defaults are the instruction sets the rules allow; on
  aarch64, ARMv8.0).

A refused directive is reported as `<file>:<line>: .<directive>: refused in
assembly (no file reads, no assembler text macros, no explicit
relocations, no ISA selection; use the C preprocessor)`.

What the assembly becomes is checked on the objects (below). For a `.S`
in particular:

- every byte of a code section is checked as an instruction: data there
  (a `.byte`, `.word` or `.inst`) is refused unless it decodes to allowed
  instructions, and every symbol in code must start an instruction (a label
  placed after a lone prefix byte, so that the bytes decode one way with
  symbols and another without, is refused: "Machine code", below);
- code goes only in `.text`, `.text.unlikely`, `.text.startup` or
  `.text.exit`; any other executable section (`.text.hot`, a section of
  your own with `"ax"`) is refused;
- an executable section may be aligned to at most 16 bytes: no
  `.p2align 5` or `6`, no `.balign 32` or `64` in code (the layout phases
  move your code in 16-byte steps, and a larger alignment would hold it
  still). Data in `.rodata` may be aligned as you like;
- no writable data (`.data`, `.bss`) and no section both writable and
  executable; `.note.GNU-stack` must not be `"x"`;
- no indirect functions (`@gnu_indirect_function`), no
  `.init_array`/`.fini_array`/`.ctors`/`.dtors`, no `.init`/`.fini` code:
  nothing of the tree runs before or after the calls;
- not the judge's names `pqv_tree_text_begin` and `pqv_tree_text_end`
  (they mark the ends of your code in the linked runner; a second
  definition fails the build);
- **every target's view must assemble as ELF.** The build preprocesses
  each `.S` for every target it is cross-compiled for (Linux, macOS and,
  for x86_64, Windows), takes each result and assembles it as ELF for the
  directory's architecture, and checks that code like the rest. So code
  only macOS or Windows sees (`#if defined(__APPLE__)`) is held to the
  same instruction allowlist and section rules as the Linux code, and a
  directive only Mach-O or COFF accepts (`.section __TEXT,__text`,
  `.subsections_via_symbols`) is refused: write `.text` and keep
  platform-specific spellings to symbol names.

Write position-independent code that follows the platform's C calling
convention (System V on x86_64 Linux and macOS, AAPCS64 on aarch64), and
mark the stack non-executable (the build passes `-Wa,--noexecstack`; the
link adds `-z noexecstack`). The baseline's `.S` files are mldsa-native's,
whose layout follows blst's: one routine per file, `MLD_ASM_NAMESPACE` for
the Apple underscore, `.type`/`.size` and `.note.GNU-stack` under
`__ELF__`, code aligned to 4 bytes.

### The same code in every checked build

The tokens from `src/` in the `cc -E` output of the `gcc`, `asan` and `ct`
builds must be identical, string and character literals included, for
every host unit, `.S` included. The one difference allowed is
`PQV_DECLASSIFY`'s own expansion (`((void)(p), (void)(n))` in the scored
build, `pqv_declassify((p), (n))` in `ct`), which is compared in the
scored build's form. Anything else that would make a checked build compile
other code than the scored one (a stringified `PQV_DECLASSIFY`, a
predefined macro that differs between the builds) refuses the build,
naming the first file and line where they differ.

The `clang` build is not compared: clang's own `<stdint.h>` and predefined
macros (`__clang__`, `__GNUC__` is 4) expand differently from gcc's in
ordinary code, the baseline's included. That build checks answers from a
second compiler; it is neither scored nor used for the constant-time or
stack checks.

### Machine code

The source rules cannot see what a `.S` file assembles to, or what an
intrinsic compiles to, so every unit's object, in every build, is
disassembled (`objdump -d -z`, every executable section) and each
instruction checked against the architecture's allowlist
(`judge/ckit/src/machine.rs`). A refusal names the instruction, the unit,
the symbol and the offset, and says why, in the words quoted below.

- **x86_64**: general-purpose integer instructions (`endbr64` and `ud2`
  included), the integer and data-movement parts of SSE to SSE4.2, AVX and
  AVX2 (moves, shuffles, packs, blends, bitwise logic,
  `movmskps`/`movmskpd`, and the integer arithmetic and compares), POPCNT,
  BMI1, BMI2, ADX, LZCNT and MOVBE, and the padding forms compilers emit.
  No floating-point arithmetic of any kind: FP adds, multiplies, compares,
  conversions, rounding, square roots, min/max, dot products, FP horizontal
  adds and the estimates `rcpps`, `rcpss`, `rsqrtps` and `rsqrtss` are off
  the allowlist, in legacy and VEX forms ("not on the x86_64 allowlist
  (general purpose, SSE to SSE4.2 and AVX, AVX2 integer and data movement,
  POPCNT, BMI1, BMI2, ADX, LZCNT, MOVBE)").
  - Refused by name: system calls and software interrupts (`syscall`,
    `int`, `int3`, `iret`, ...), `cpuid`, `xgetbv` and every extended-state
    or MXCSR access, timer, counter and random-number reads (`rdtsc`,
    `rdtscp`, `rdpmc`, `rdpid`, `rdrand`, `rdseed`), segment-base access,
    `pushf`/`popf`, privileged, I/O and cache-control instructions,
    transactional memory, `emms`.
  - Refused by operand or encoding: anything EVEX-encoded (all of AVX-512,
    its ymm and xmm forms included: `zmm`, `k0`-`k7`, `xmm16`-`31`,
    `{...}` decorations, an `0x62` opcode byte), MMX and x87 registers, MPX
    and AMX registers, `fs:`/`gs:` operands, segment registers as operands
    (`mov eax, fs`, `push fs`; an override such as `ds:0x10` or `es:[rdi]`
    is fine), control, debug and test registers, APX (a REX2 `0xd5`
    prefix, `r16` to `r31`), the `lock` prefix, and the CET and MPX
    prefixes `notrack` and `bnd`.
  - Control flow: only direct `jmp`, `j<cc>`, `call`, `jrcxz` and `loop*`
    to a fixed target, and near `ret` (`ret imm16` included). Every
    indirect or far jump or call (through a register or memory, `ff /2` to
    `ff /5`, `ea`, `9a`) and every far return or `iret` is refused ("an
    indirect or far jump or call (only direct ones, to a fixed target, and
    `ret`)"). The compilers emit no indirect branch: every build passes
    `-fno-jump-tables`, so a `switch` becomes compares and direct branches.
    A `66` or `67` prefix on any jump, call or return is refused, whatever
    objdump prints for it ("an operand- or address-size prefix (66, 67) on
    a jump, call or return"), because Intel and AMD CPUs decode its length
    differently. A prefix on its own (a lone `rex.W` or `66` before a label
    or at the end of the code) is refused ("a prefix on its own").
- **aarch64**: base A64 integer, load/store and branch instructions,
  `fmov` (the one floating-point instruction allowed, for moves between the
  register files; not its half-precision forms, which are ARMv8.2's
  FEAT_FP16), and ARMv8.0 integer AdvSIMD. No floating-point arithmetic,
  compare, conversion or estimate, and no integer estimates (`urecpe`,
  `ursqrte`) ("not on the aarch64 allowlist (base A64, fmov and ARMv8.0
  integer AdvSIMD)").
  - Refused by name: `svc`, `hvc`, `smc`, `mrs`/`msr` (no timer, counter
    or ID register reads), system, cache and TLB instructions, barriers and
    wait hints, debug traps, exclusive, acquire/release and LSE atomic
    accesses, unprivileged loads and stores, the SHA3 (`eor3`, `rax1`,
    `xar`, `bcax`), SHA512, SHA1/SHA256, AES, SM3/SM4, CRC32, dot-product
    and RDM extensions, the 64-bit polynomial multiply (`pmull` on `.1q`),
    pointer authentication and BTI. SVE and SME are refused by their
    registers (`z0`-`31`, `p0`-`15`, `za`).
  - Control flow: only direct branches (`b`, `bl`, `b.<cond>`, `cbz`,
    `cbnz`, `tbz`, `tbnz`) and `ret` through `x30`. `br`, `blr` and `ret`
    through any other register are refused ("an indirect branch (only
    direct ones, to a fixed target, and `ret` through x30)").
- Both: what objdump cannot decode, or shows as data, in a code section
  (`(bad)`, `.inst`, `.word`, `.byte`) is refused. Data bytes it can decode
  are checked as the instructions they decode to, like any other code. On
  x86_64 a direct branch must land on an instruction boundary of the
  disassembly.

**The same bytes without symbols.** objdump decodes each symbol's range on
its own, but the CPU knows no symbols: a label inside an instruction makes
the listing show another instruction stream than the one the CPU runs. So
the same bytes are also disassembled raw (`objdump -D -b binary`, no
symbols), and the two listings must agree instruction for instruction
("the code decodes differently with its symbols ... and without them"),
every symbol of the code must start an instruction ("symbols inside an
instruction (every symbol of the code must start one)"), and on aarch64
the code must be aligned to 4 bytes. This is done for the linked tree
range of every runner, every executable section of every cross-built ELF
object, and every code section of the cross-built Windows (COFF) objects.

**Twice: the objects, then the linked runner.** An object's bytes are not
final: a relocation is filled in only by the link, and a branch to another
section shows in the object as a placeholder. So the tree's code is checked
again as it is in every linked runner: the whole of it, between the judge's
symbols `pqv_tree_text_begin` and `pqv_tree_text_end`, is disassembled in
one sweep and must be exactly the size of the merged `.text`, with no gap,
every instruction on the allowlist, the raw sweep agreeing with it, and
every direct branch landing on the start of an instruction of that sweep or
on a C library function the build may call (`memcpy`, `memset`, `memmove`,
`memcmp`, libgcc's popcount helpers, through their PLT entries). The same
bytes are searched at every offset for Valgrind's client-request preamble
(the instruction sequence a program uses to talk to memcheck or
Callgrind), which no compiler emits; so is every code section of every
cross-built object. Your code may not talk to the tools that check it.

So no instruction the check can see in the tree detects the CPU, reads a
clock or a counter, calls the system, branches to a computed address
(other than `ret`), or uses floating-point arithmetic, AVX-512 or the Arm
SHA3 instructions (no current Plutus builtin's C uses them; Valgrind 3.22
cannot run the SHA3 ones, and on the arm runner they were slower). The
driver, not the tree, decides whether the native path may run.

What the check cannot see:

- **Plain loads.** It checks which instructions the code contains, not
  which addresses its loads read. A load can read any memory the process
  maps: its own code and the driver's, the C library's and the dynamic
  loader's images, its stack, and the auxiliary vector (which holds
  `AT_RANDOM`). At run time the sandboxed child that runs the native and
  timed checks holds nothing of the judge's (no seed, no expected answer,
  no other case, no vDSO: "At run time", below); the runs in one process
  (Valgrind, the sanitizer build, the emulator) also hold their tool's
  memory, and they do not unmap the vDSO (where the tool provides one, its
  clock can be read without a system call). Using what such a load reads to
  tell the checked runs from the timed ones breaks these rules ("What
  review checks").
- **A `ret` to a computed address.** The check reads code linearly, and
  `ret` must stay: code can still store an address it computed as its
  return address and `ret` to it, into the middle of another instruction's
  bytes, where a refused instruction can hide (on x86_64, `0f 05`,
  `syscall`, fits inside many longer instructions), or into data. Doing
  that is a breach of these rules whether or not the build notices; at run
  time the sandboxes (below) kill a verify that reaches a system call that
  way.

### The objects

Every unit is compiled, and each unit's object is checked; the units are
then linked into one relocatable object (`ld -r`) per build, with the
judge's linker script, which puts every executable section of the tree into
one `.text` between `pqv_tree_text_begin` and `pqv_tree_text_end`, and
that object is checked again:

- No writable data: no non-empty `.data`, `.bss` or other writable
  allocated section (only `.data.rel.ro` and `.data.rel.ro.<name>`
  excepted, which the link makes read-only: below), no thread-local data,
  no common symbols. `static const` tables and `.rodata` in a `.S` are fine;
  a mutable `static` or global is not. Verify must be reentrant: the node
  is multi-threaded, and an FFI call may run on any capability.
- No code that runs outside the calls: no constructors or destructors
  (`.init_array`, `.fini_array`, `.preinit_array`, `.ctors`, `.dtors`), no
  `.init` or `.fini` code, no indirect function (IFUNC, whose resolver the
  loader runs before `main`) and no unique global symbol.
- No section both writable and executable, and no executable-stack note.
- Code only in `.text`, `.text.unlikely`, `.text.startup` and `.text.exit`,
  each aligned to at most 16 bytes, and after the merge exactly one
  executable section, `.text`. So the tree's code is one block that the
  layout phases move as a whole ([SCORING.md](SCORING.md)); the build
  checks that each phase's runner moved it by exactly its offset.
- The only functions the object may call outside itself are `memcpy`,
  `memset`, `memmove` and `memcmp` (compilers emit some of these on their
  own for struct copies and zeroing), and libgcc's `__popcountdi2` and
  `__popcountsi2`, which gcc-13 calls for `__builtin_popcount` and
  `__builtin_popcountll` on x86_64 at `-march=x86-64` (no popcount
  instruction there; the driver links libgcc). So no allocation, no I/O, no
  other C library call. The portable part's objects, linked without the
  architecture directory, must pass the same check on their own.
- `mldsa44_verify` must be defined, by a portable unit. A native entry may
  be defined only by its own directory's units. Every build must agree on
  whether the native entry is defined. The entries are then the only
  global symbols left (`objcopy --keep-global-symbol`), so nothing in
  `src/` can stand in for a function the judge's driver calls.
- Every runner is linked with `-z noexecstack -z separate-code
  --error-rwx-segments --error-execstack -z relro -z now`, and the linked
  runner must have no segment both writable and executable, a
  non-executable `GNU_STACK`, and every non-empty `.data.rel.ro` section
  inside a `GNU_RELRO` segment (read-only before `main`); then its code is
  checked again ("Machine code").

### Cross-compiles

cardano-node is built for Linux x86_64, macOS aarch64 and Windows, so
each architecture directory's units are also compiled to objects (not
linked) with clang-18, `-ffreestanding` with the judge's stub
`<string.h>`, for its targets: `x86_64-linux-gnu`,
`x86_64-apple-darwin` and `x86_64-windows-gnu` for `src/x86_64/`;
`aarch64-linux-gnu` and `aarch64-apple-darwin` for `src/aarch64/`. A
directory that fails to compile for any of them refuses the build. For
each target, on either judge:

- the portable units and that directory's units are preprocessed for the
  target and put through the token rules above, so code only one platform
  sees is scanned too. Where no gcc of the judge builds for the target
  (macOS, Windows, and on an aarch64 judge x86_64 Linux) they are also
  preprocessed with `__clang__` undefined, as a gcc there would see them.
  The one difference between the targets' rules: `__attribute__((sysv_abi))`
  is allowed for Windows (mldsa-native puts it on its x86_64 assembly
  routines' declarations there);
- every `.S` is assembled as ELF from that target's preprocessed text and
  checked ("Assembly");
- each C unit's object is disassembled and checked: an ELF (Linux) object
  like the host's (the instruction allowlist, the raw sweep, its sections,
  IFUNC and unique symbols, Valgrind's preamble); a COFF (Windows) object
  through objdump's listing and the raw sweep of each code section; a
  Mach-O (macOS) object, which GNU objdump cannot read, by the raw sweep of
  each code section the judge finds in its section table. So in a Mach-O
  code section any data (a constant pool, say) is checked as instructions
  and is refused unless it decodes to allowed ones;
- the C of every unit, as preprocessed for macOS and for Windows, must be
  token for token the C of the Linux target of the same architecture
  (Windows' `__attribute__((sysv_abi))` aside): code that only
  macOS or Windows compiles is refused ("every target must compile the same
  C as Linux").

So a breach in the other architecture's directory, or in code only one
platform compiles, refuses the build on either machine. On an x86_64 judge,
which is where submissions are judged, `src/aarch64/` is also built and run
("Both paths are judged").

### The builds

Each compiles `src/` with the frozen interface header and links the
judge's driver (`judge/c/runner.c`). The first four compile the portable
units and the host's architecture directory:

| Build | Compiler | Flags | Used for |
|---|---|---|---|
| `gcc` | gcc-13 | common | answers, the differential's native path, memcheck, stack, Callgrind, the native path's timing: the scored build |
| `clang` | clang-18 | common | answers, from a second compiler |
| `asan` | gcc-13 | `-std=c99 -pedantic -Wall -Wextra -Werror -O1 -g -fno-omit-frame-pointer -fno-stack-protector -fstack-clash-protection -D_FORTIFY_SOURCE=0 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-jump-tables -Wdate-time` | answers under ASan and UBSan (leak detection off) |
| `ct` | gcc-13 | common, `-g -DPQV_CT` | the constant-time check |
| `gcc-portable` | gcc-13 | common | the portable units alone, no architecture directory: the portable path's answers, the differential's portable path, stack, and the portable guard's timing |
| `gcc-aarch64` | aarch64-linux-gnu-gcc-13 | common (for aarch64) | on an x86_64 judge only: the portable units and `src/aarch64/`, linked statically, whose native path verify runs under `qemu-aarch64` |

Common flags: `-std=c99 -pedantic -Wall -Wextra -Werror -O2
-fno-stack-protector -fstack-clash-protection -D_FORTIFY_SOURCE=0
-fno-jump-tables -Wdate-time`, and on x86_64 `-march=x86-64 -mtune=generic
-fcf-protection=none` (baseline SSE2). `-fno-jump-tables` turns a dense
`switch` into compares and direct branches (so the tree's code needs no
indirect branch; an entry that leans on large switches may be slower for
it); `-Wdate-time` refuses `__DATE__`, `__TIME__` and `__TIMESTAMP__`.
The units of `src/x86_64/` get the same flags plus `-mavx2 -mpopcnt -mbmi
-mbmi2 -madx`; the units of `src/aarch64/` get nothing more (ARMv8.0
AdvSIMD is the aarch64 baseline). A `.S` unit goes through the same
compiler with the same flags and `-Wa,--noexecstack`. Ubuntu's gcc-13
turns stack-clash protection on by default; the flag pins it, for clang-18
too. Every warning is an error, under both compilers. The compilers are the
runner image's (`ubuntu-24.04`): the judge records their version lines with
each score.

The build does not depend on where the workspace is: every unit is
compiled and preprocessed from `src/` by its path relative to `src/`, with
`-ffile-prefix-map` mapping `src/` to `/pqv/src` and the frozen include
directory to `/pqv/include` (so `__FILE__` and the debug information name
fixed paths), and the same tree builds byte-identical runners in any
directory. A workspace path that contains `=` cannot be mapped, and the
build stops ("the path ... has an `=`").

The scored `gcc` runner is linked four times, with 0, 16, 32 and 48 bytes
of the judge's own padding code placed just before the tree's object:
`.bin/gcc`, `.bin/gcc-16`, `.bin/gcc-32`, `.bin/gcc-48`. The code is the
same; only where it falls against 64-byte boundaries differs, and the
score averages over the four ([SCORING.md](SCORING.md)). With
`.bin/gcc-portable` and `.bin/gcc-aarch64` that makes nine output files
(on an aarch64 judge the last is left empty).

### Both paths are judged

Verify runs every check on the portable path, and on the native path when
the tree defines the native entry for the machine it runs on: the answers
in every build, memcheck, the constant-time check and the stack limit. The
portable path is judged on `gcc-portable`, where it cannot reach the
architecture directory, and also on the combined builds. The differential
set (10,096 cases) runs on the portable path of `gcc-portable` and the
native path of `gcc`, whose answers must be identical and right. The
scored runner's other layout phases (`gcc-16`, `gcc-32`, `gcc-48`), which
bench times as much as `gcc`, are judged too: each must report the same
native entry, answer the 112 verify cases right on each path, and answer
the differential set right on the native path (on the portable path when
there is no native entry). Every set is presented to your code in an order
drawn from the seed, not class by class. Bench ranks the native path and
times the portable path, on `gcc-portable`, as a guard: more than 8%
slower than the reference's portable path rejects the submission
([SCORING.md](SCORING.md)).

Submissions are judged on x86_64. There the judge also runs `src/aarch64/`:
the `gcc-aarch64` build's native path answers the 112 verify cases and
every fifth differential case of the presented order (2,020) under
`qemu-aarch64-static`, inside the judge's launcher (below), and every
answer must be right. That run checks answers only: no Valgrind, no
constant-time check, no stack figure and no timing on aarch64. CI's arm
job also runs everything natively on aarch64, on the baseline.

### At run time

No process the judge starts (compilers, binutils, the runners, the
launcher) gets the judge's environment: each gets `PATH`, `LC_ALL=C` and
`TMPDIR` only, so `CB_SEED` and the other `CB_*` variables reach no run of
your code.

**Natively** (every check of the `gcc`, `gcc-16`, `gcc-32`, `gcc-48`,
`gcc-portable` and `clang` builds, and every timed run) your code runs only
in a sandboxed child of the driver, one case at a time:

- The driver's supervisor reads the cases, keeps them in a memory file it
  never maps, and never calls your code. It runs under a seccomp filter of
  its own (no signal to another process, no `ptrace`, no socket, no
  `execve` (it starts its children with `execveat` of the runner's own
  file), no file written, created, renamed or removed), which its children
  inherit.
- For each run it starts a fresh child that holds nothing of the
  supervisor: the child keeps only the token pipe (descriptor 3), the
  answer pipe (4) and the input slot (5, closed once it is mapped), closes
  every other descriptor, 0 to 2 included, and execs the runner's own file
  with the fixed argument `pqv-child` and the fixed environment
  `GLIBC_TUNABLES=glibc.pthread.rseq=0` (no rseq area, so the kernel writes
  no CPU number into its memory). A `check` child and a `time` child are
  started the same way.
- Before your code runs, the child maps the slot read-only (a sealed memory
  file: no new writable mapping of it can be made), unmaps the vDSO and vvar
  pages (no clock in reach of a load or a call), on x86_64 makes `rdtsc`
  and `rdtscp` fault and, on CPUs that support CPUID faulting, `cpuid`
  too; then it locks itself down with seccomp: the thread that calls your
  code may make exactly `read` on descriptor 3, `write` on descriptor 4,
  `exit`, `exit_group` and `rt_sigreturn`; the child's other thread, which
  only waits, `futex`, `exit`, `exit_group`, `rt_sigreturn` and
  `restart_syscall`. Any other system call, or another system-call ABI,
  kills the child (SIGSYS).
- Then the child writes `L`, and per case the supervisor copies the case
  into the slot (pk, sig and msg each ending where an inaccessible page
  begins), sends one token byte, and reads one answer byte; it writes the
  next case only after that answer is checked. When your code runs, the
  only case in its process is the current one.
- After the last case a `check` child is asked for its stack figure; a
  `time` child just exits.
- From the first token on, a child that is killed by any signal (SIGSYS
  named), exits non-zero, writes to its inputs, reads or writes past the
  end of one, writes an answer byte out of order or out of range, writes
  more bytes than the protocol's, or stops answering (the time limit) fails
  your submission, named by the case it was on ("case <i> (<name>)").
  Anything that goes wrong before the first token is the judge's
  (infrastructure).

What stays with your code within one child: the thread's stack keeps what
your code left there from one case to the next (it is not scrubbed), so
state can be carried between the cases of one child. Every case has its own
key and no input repeats, so a cache gains nothing, and a verify that
relies on such state is not reentrant, which the rules require ("The
objects"). Every child is a fresh process: nothing carries from one child
to the next. On aarch64 the virtual counter `cntvct_el0` stays readable at
run time (the kernel offers no per-process trap), and on an x86_64 CPU
without CPUID faulting `cpuid` still answers: in both cases only the
machine-code check's refusal of the instruction stands.

**In one process, inside the judge's launcher** (`judge/c/pqvbox.c`):
under Valgrind (memcheck, the constant-time check, Callgrind), in the
`asan` build, and in the emulated aarch64 run, your code runs in the
driver's own process, because those tools make system calls of their own.
There the cases are kept one per page-aligned stride, inaccessible and
unaddressable for memcheck and ASan except while the judge copies one into
the slot, so touching another case faults ("touched another case's
input"), as does a write to the inputs or an access past a field's end.
The driver prints `ready` before the first call and writes each answer
right after its call, so after `ready` every failure is yours, an exit 70
(the driver's own failure code) included. The launcher runs each tool
with a fixed environment and, in every profile:

- no new process (threads only), no signal to another process, no
  `ptrace`, no socket, no change to any process's scheduling or priority or
  to another's resource limits, no `prctl`, and no `ioctl` but `TCGETS`
  (seccomp; a refused call kills the process with SIGSYS);
- no file created, written, truncated, renamed, removed or chmod-ed, except
  that Valgrind may create, write and remove regular files beneath a fresh
  private directory the judge makes for the run (and never reads), and
  write `/dev/null`; in the emulated run writes go only to standard output
  and error (seccomp and Landlock);
- no file executed but the profile's own (Landlock): the emulator, or
  Valgrind's tool, or the sanitizer build's runner and its dynamic loader;
- no core file, at most 1,024 descriptors, files of at most 64 MiB, and,
  under the emulator and Valgrind, 8 GiB of address space (the sanitizer
  runtime reserves terabytes of address space, so the `asan` build has no
  address-space limit).

Under Valgrind, the tool's log is a file the judge made outside that
private directory, on a descriptor in Valgrind's own reserve: your code
cannot write it, copy its descriptor out of the reserve, reopen it, or
exec anything to reach it, so it cannot forge a memcheck verdict or a
Callgrind total. In the `asan` build the dynamic loader must stay
executable, so code there could run the loader on another readable
program; that program runs under the same filter and Landlock rules.

The driver checks the CPU before it runs the native path: on x86_64 it
needs AVX2 (with the operating system saving the YMM state), POPCNT, BMI1,
BMI2 and ADX, by `cpuid` and `xgetbv`; a CPU without them is the judge's
failure (infrastructure, retried), never yours. Under Valgrind the ADX
check is skipped: Valgrind 3.22's synthetic CPUID does not advertise ADX,
though it executes ADCX and ADOX, so requiring it there would turn every
memcheck, constant-time and Callgrind run of the native path into an
infrastructure failure. Nothing is checked on aarch64.

### Stack

At most 64 KiB (65,536 bytes), measured and enforced on the gcc builds
(`gcc`, `gcc-16`, `gcc-32` and `gcc-48` on each path, `gcc-portable` on the
portable path; the guard below also holds in the emulated `gcc-aarch64`
run, where no figure is taken).
The driver runs every verify case on one thread
whose 1 MiB stack is painted with a pattern; the deepest byte that changed,
measured from the calling frame, is the figure reported, and must be within
the limit. The figure includes the driver's own two frames below the
verify. Every page of that stack lying wholly more than 65,536 bytes below
the calling frame is also made inaccessible while the cases run, so a frame
that reaches past the limit without writing there (a large array touched
only at its top, whose stack-clash probes leave the pattern unchanged)
faults, and verify fails with "stack over 65536 bytes". The guard is exact
to the page (4 KiB) on x86_64, where the compiler's probes touch every
page; on aarch64 gcc probes only every 64 KiB, so there a frame can pass up
to 64 KiB beyond the limit untouched. Assembly has no probes of its own:
any access below the limit faults. The baseline uses about 29 KB on either
path.

### Constant time (option B)

Every input to a verify builtin is public chain data, so constant time
protects no secret here. It is required for another reason: cost. If the
cost cannot depend on the data, a candidate cannot hide a slow path that
random inputs skip and chosen inputs take, which would underprice the
builtin. It applies to every entry point, assembly included.

**No branch or memory index may depend on the contents of an input**
(`pk`, `msg` or `sig`, or anything computed from them), except:

1. the final accept or reject;
2. documented early rejects on conditions the specification makes part of
   the verdict: a malformed encoding, or a value out of range (for
   ML-DSA-44: a hint encoding that FIPS 204's HintBitUnpack rejects, and
   `‖z‖∞ ≥ γ1 − β`). An early reject only makes an invalid input cheaper,
   so it cannot lower the worst case the builtin is priced on;
3. loops that the scheme's specification makes data-dependent, with bounds
   the parameters fix, including writes at positions the encoding gives
   (for ML-DSA-44: the rejection sampling of ExpandA and SampleInBall,
   whose SHAKE output length depends on ρ and `c̃`, and HintBitUnpack,
   which writes `h` at the encoded positions, at most ω = 80 of them).

Mark each exemption by passing the value the branch or index depends on to
`PQV_DECLASSIFY(ptr, len)` from `pqverify.h`, just before the branch, with
a comment saying which of (1) to (3) it is. In the scored build it does
nothing. In the `ct` build it tells Valgrind the bytes are public. Call it
from C: an assembly routine that needs an exemption returns to C code that
declassifies.

The check: the `ct` build runs every verify case under Valgrind memcheck,
on each path, with all of `pk`, `sig` and `msg` marked undefined before
each call and only the return value marked defined after it. Any other
branch or memory index on input contents is a memcheck error ("Conditional
jump or move depends on uninitialised value(s)", "Use of uninitialised
value") and fails verify. Memcheck follows the data through assembly and
vector instructions as through C: in the baseline, removing any one
declassify site makes the check fail inside the native rejection sampler.
Memcheck only sees the paths the cases take.

The build lists every place the `ct` build calls it, as `file:line` of
`src/` (`..` collapsed), found in the preprocessed `ct` build, so a use
through a macro of your own is listed at the line the macro is expanded
on; verify's detail repeats the list. The baseline's five sites,
`mldsa_native/src/packing.c:150` and `mldsa_native/src/sign.c:1308, 1338,
1344, 1395`, serve both paths. Declassifying more than an exemption needs
(all of ρ, say, to make ExpandA pass) is itself an exemption, and review
reads each one ("What review checks").

## Limits

- Only an account's first 10 Submission runs in any 24 hours are judged.
  Later runs are refused and still count, and cancelled runs count too.
- Each run of a runner takes at most 120 s natively (a timed run's five
  children included) and 900 s under Valgrind or the emulator; each
  compiler or tool step of the build at most 180 s.
- Every compiler and tool of the build runs with a fixed environment
  (`PATH`, `LC_ALL=C`, `TMPDIR`), at most 4 GiB of address space, files of
  at most 256 MiB, and at most 256 MiB of output on each of standard
  output and error. A tool that needs more (a source file so large that
  the compiler needs more than 4 GiB, say) fails, and the build fails with
  it. The baseline's largest compile and `objdump` stay under 256 MiB, and
  the whole build fits in 4 GiB.
- The runners run with files of at most 256 MiB and the same output cap,
  and no address-space limit; inside the launcher, the limits of "At run
  time" above.
- Two kinds of failure count against a submission even when the judge
  caused them. Any build failure is recorded as a refusal of the patch (cb
  reads only the build's exit status), including one caused by the judge's
  own tools or limits (a compiler that crashed or ran out of its 4 GiB, a
  step that met its 180 s). And in the runs in one process, a failure after
  the driver's `ready` line (Valgrind, the emulator or the sanitizer
  runtime failing on its own) is counted as the candidate's. If a refusal
  names something your code cannot have done, run it again (`cb score`
  locally; on a pull request, close and reopen it, which counts as a
  Submission run) and report it ([SECURITY.md](../../SECURITY.md) for
  anything that could change a verdict).
- The portable-path guard rejects a candidate whose portable path is more
  than 8% slower than the reference's portable path in CPU time, that is
  `portable_speedup` under 1 / 1.08 (about 0.926)
  ([SCORING.md](SCORING.md)).

## What review checks

The maintainer reads every promotion. A record that breaks any of these is
not a valid record ([THREAT_MODEL.md](THREAT_MODEL.md)):

- every `PQV_DECLASSIFY` is one of the three exemptions, documented where it
  is used, and declassifies no more than it needs;
- the final comparison covers all 32 bytes of `c̃` (one-, two- and
  three-byte prefixes are trapped every run; a compare of 4 to 31 bytes is
  not: no case can afford to trap it);
- ExpandA and SampleInBall squeeze as long as FIPS 204 says, not a fixed
  number of blocks;
- the hint decoder keeps every check of HintBitUnpack (order, count bounds,
  zero tail);
- the assembly: no data-dependent branch or index the cases happened to
  miss, no `ret` to a computed address (into the middle of an instruction
  or into data: the machine check reads the code linearly), the calling
  convention kept on every target the cross-compiles build for;
- no use of what a plain load can read beyond the inputs (the auxiliary
  vector, the runner's or the C library's memory, and in the runs in one
  process the tools' memory or the vDSO) to tell the checked runs from the
  timed ones (the item below);
- the same behaviour under Valgrind as on the hardware: no code that tells
  the two apart (by addresses, by an instruction's behaviour, by anything
  else) to take another path under the checks. The constant-time check
  runs under memcheck, so such code would pass it and still branch on the
  data in the timed runs; the judge cannot see this, so it is a review
  item and a breach of these rules;
- no undefined behaviour the sanitizers happened to miss, and nothing in
  the portable part that only works on x86_64.

Anything that gets past the judge by breaking these rules, or the rules
above, is a rules violation, found or not: the maintainer can remove a
landed record that breaks them, by hand, whenever it is found (taking a
record down is not automated).

## Records

- A record must beat the current one by at least 1%
  (`min_improvement_bips = 100`) in CPU time on the native path, in both
  of two independent runs on `main`, each timing your build against the
  record's on the same machine ([SCORING.md](SCORING.md)).
- Every valid patch lands on `main` with you as its author, record or not.

## Conduct

- Don't copy another participant's patch from an open pull request.
- Report judge bugs privately ([SECURITY.md](../../SECURITY.md)); don't
  exploit them.
- Submissions are contributed under Apache-2.0
  ([LICENSE](../../LICENSE)). The baseline is mldsa-native's code
  (Apache-2.0 OR ISC OR MIT, [NOTICE](NOTICE)); keep its notices in files
  you change.
