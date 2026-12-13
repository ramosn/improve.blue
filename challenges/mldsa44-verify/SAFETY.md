# Why mldsa44-verify is safe

Two promises: **a wrong verifier can't take the record**, and **nothing from
your pull request runs in a job that holds a secret or can push.** This page
is the plain-language front of [THREAT_MODEL.md](THREAT_MODEL.md), which has
the detail, and of [SECURITY.md](../../SECURITY.md), which has the trust
model. Unlike the other challenges here, a submission is C and assembly that the
judge compiles and runs: the second promise rests on the build sandbox and the
unprivileged judge, below.

## Can a wrong verifier win?

Not by being right only on cases it has seen. Every run draws a fresh seed
and fresh keys, so there is no fixed test set beyond fifteen published
vectors and one of the judge's own. Every message is 32 bytes. Each of the
112 cases belongs to a class that exists to catch one kind of shortcut, and
the 112 are presented in an order drawn from the seed:

| Class | Cases | Expects | Catches |
|---|---|---|---|
| `official` | 15 | as published | a misread of the standard (Project Wycheproof's ML-DSA-44 verify vectors with 32-byte messages: five malformed hint encodings, ten valid signatures at the signer's boundaries) |
| `crafted` | 1 | 0 | comparing only a three-byte prefix of `c̃`: a fixed signature whose `c̃` agrees with the right one in its first three bytes (`vectors/crafted.json`; too slow to make per run) |
| `salted` | 16 | 1 | constants, tables, wrong hashing, sampling or arithmetic; deterministic and hedged signatures under four fresh keys |
| `edge` | 7 | 1 | bounds off by one: `z` at ±(γ1 − β − 1), a full hint of 80 ones, a light hint, Decompose's wrap, a hinted coefficient whose low part is exactly +γ2, a coefficient at q − γ2 (where Decompose starts to wrap) |
| `usehint` | 2 | 1, 0 | UseHint with `r0 ≥ 0` in place of `r0 > 0`: a hint where r0 = 0 exactly, once valid (moves down) and once with the commitment the wrong rule computes |
| `rare_key` | 2 | 1 | ExpandA's rejection sampling: a key whose matrix draws a sample equal to q (which must be rejected), and one with two rejections in one group of four samples |
| `foreign` | 9 | 0 | a wrong M′ or μ: a context, pre-hash, the internal interface, M′ = `00 ‖ msg`, M′ = `msg ‖ 00 00`, μ from a 32-byte `tr`, μ without `tr`, `c̃` over a truncated μ; and another key. A verify that hard-codes the fixed 34-byte M′ and 98-byte μ input is trapped if it gets the layout wrong |
| `norm` | 4 | 0 | skipping or misplacing the ‖z‖∞ bound |
| `hint` | 9 | 0 | decoding a malformed hint without FIPS 204's checks: indices out of order (first and last polynomial), repeated, a non-zero byte in the unused index slots (first, last, one in between), counts swapped so they decrease, a last count over ω that a clamping decoder reads as ω, a last count of ω + 1 |
| `ctilde` | 2 | 0 | comparing only a one- or two-byte prefix of `c̃` |
| `mutation` | 38 | 0 | skipping any part of the check: one bit flipped in 32 signatures across the signature's 14 regions (each region at least once), and in the message's first and last byte, a byte in each Keccak lane μ absorbs it in, and a random byte |
| `trap` | 7 | 0 | reading only part of the key's ρ or t1 |

Then the **differential set**: 10,096 more cases of the same seed (1,250
valid, 8,846 invalid), presented in an order drawn from the seed: the
official and crafted vectors, 1,024 valid signatures each under its own
key, 5,120 one-bit signature flips spread over the 14 regions, 1,024 key
flips, 1,024 message flips, 1,024 malformed hints of six kinds, 32 counts
over ω on the heaviest hints, 288 foreign layouts, 384 signatures around
the norm bound, 72 Decompose edges (64 wraps, 8 at the two boundaries of
`edge`), 64 one-byte `c̃` prefixes, 16 UseHint cases at r0 = 0 and 8 rare
ExpandA keys. They run natively on both paths, the portable one on a build
of the portable part alone and the native one on the scored build, and the
two paths' answers must be identical and right; each of the scored build's
other layout phases must answer them right too. This is what ties your
assembly to your C: a native path that differs from the portable one on
any of them fails, even where the 112 cases agree (a preflight patch whose
native entry only clears one bit of the message is caught this way). On
the x86_64 judge your aarch64 code is also built and run, under an
emulator, on the 112 cases and every fifth differential case (2,020), and
must answer every one right.

There are two oracles on every run. The generator checks each case against
RustCrypto's `ml-dsa` crate as it makes it, and the frozen reference C
must then give every expected answer on both of its paths, or the run
stops as an infrastructure failure before your code is judged. Your verify
then has to give every answer on each of its paths in every build (the
scored build at each of its four layout phases, the portable-only build,
two compilers, ASan and UBSan), and pass Valgrind's memcheck, the
constant-time check and the 64 KiB stack limit, each path
([RULES.md](RULES.md)). The scored workload's 1,024 answers must be right
on both paths too, and again in every timed run.

Thirteen broken verifiers in `preflight/broken/` are refused by verify in
every `cb preflight`: a lenient hint decoder, three others that each skip
one of HintBitUnpack's checks (the padding words, a threshold reading of
the counts, clamping a count to ω), `c̃` compared on two and on three
bytes, the norm bound off by one, a constant 1, UseHint with `r0 ≥ 0`,
ExpandA accepting a sample equal to q, a stack frame over the limit, a
native path that differs from the portable one, and a native path that
caches its answers in the caller's buffers. The 33 patches in
`preflight/policy/` try what a hostile tree might: inline assembly, a timer
read, a system call, AVX-512 or SVE, floating-point estimates, an indirect
call, a segment register, an ISA directive, a prefix split from its
instruction by a label, an instruction hidden inside another and reached by
a jump, a link-time relocation, a writable and executable section, an
executable stack, code that runs before `main`, code placed out of the
layout phases' reach, a message to Valgrind, code only macOS sees (an
intrinsic, inline assembly, a `.S`), an include through a directory the
tree does not have, a header that shadows the interface's, a declassify
hidden from the `ct` build, `__DATE__` and `__TIME__`, a trigraph in a
comment, a jump with an operand-size prefix, and a system call in the C
library reached by a `ret` to a computed address. All are refused, 32 at
build and the last at verify (on x86_64 the emulated aarch64 run's
system-call filter kills it) ([THREAT_MODEL.md](THREAT_MODEL.md) has which
check refuses each). The reference agrees with OpenSSL 3.6.3 on 101,310
cases (verify cases and an earlier 512-case workload, seeds 1 to 165) and
on 30,093 differential cases (seeds 1 to 3)
(`judge/crosscheck/openssl-check.sh`, 2026-12-11). That cross-check is
older than the `crafted`, `usehint`, `rare_key` and `hint_clamp` classes
and the last two `edge` and three `hint` kinds; the script runs it on the
sets as they are.

Three shortcuts can't be caught by any case a run can afford, so a person
checks them: comparing four or more but fewer than all 32 bytes of `c̃`;
squeezing a fixed number of SHAKE blocks in ExpandA or SampleInBall (wrong
only on inputs too rare to generate); and dropping the hint decoder's
count-min check. The maintainer also reads every `PQV_DECLASSIFY` and the
assembly. The maintainer reads every promotion, and a record that takes any
of these is not a valid record ([THREAT_MODEL.md](THREAT_MODEL.md)).

## Can a submission underprice the builtin?

That is the risk particular to this challenge: a verify that is fast on
random inputs and slow on inputs an attacker picks would make a builtin
priced from it too cheap. The constant-time check stands against it: it
refuses a branch or memory index on input contents outside three
documented exemptions, on both paths, assembly included, so the cost
cannot follow the data. The score is the CPU time of all 1,024 cases
together (the slowest case was only 1.03 to 1.04 times the mean on the
runners); it relies on that check, not on a max term. The check runs under
Valgrind, and code could behave differently there than on the hardware;
the judge cannot see that, so the maintainer reads the assembly for it,
and a record that does it breaks the rules and can be removed.

A second risk: a record measured with AVX2 says little about a node
without it. The portable path must stay within 8% of the reference's,
every submission's aarch64 backend is run for its answers, the baseline's
is checked natively in CI, and µs are reported per CPU model, never
ranked.

## Can a pull request attack CI?

The gate reads your pull request only as stored files and runs nothing from
it. Your code is compiled only by the build step, after the source policy
has refused inline assembly in C, pragmas, assembler file reads, text
macros, relocations and ISA selection, and headers outside the allowed
ones, by the judge from `main`. Before anything runs, every object, and
then the tree's code as linked into each runner, is disassembled and
checked against an instruction allowlist, so the code cannot make a system
call, read a clock or detect the CPU by any instruction the check can see;
writable data, writable code, an executable stack and code that runs before
`main` are refused. In CI the build runs sandboxed: no network, no `sudo`,
its own process namespace, the home directory and the checkout read-only,
and only the nine output files writable. Verify and score then run your
compiled code as an unprivileged user with no network, in a copy they
cannot write, with the tokens removed, in jobs that hold no secret. The
judge passes no environment of its own to anything it starts. Natively,
your code runs only in a fresh child process that holds nothing of the
judge's (no seed, no expected answer, no other case, no clock page), with
read-only inputs, one case at a time, and may make no system call but
reading its next token, writing its answer, and exit; its time is what the
kernel accounts to it. Valgrind, the sanitizer build and the emulated
aarch64 build run your code in one process inside the judge's launcher,
which forbids new processes, signals to others, `ptrace`, sockets,
executing other files and writing any file but the tool's own scratch. Only
two jobs can push to `main`, and neither runs your code: the one that lands
a valid patch, which gates it again against `main` first, and the one that
records Accept's verdicts.

## Known open issues

- **No human review before promotion.** Large jumps are promoted
  automatically; the maintainer reads every promotion afterwards, and that
  reading is where the review items above are checked.
- **The constant-time check sees only the cases' paths.** Memcheck flags a
  branch on input contents only where a case reaches it. A path no case
  takes is checked by review.
- **A rejected verify can come back** under a new id; only the id is
  blocked.
- **CPU time depends on the machine.** The ratio is taken against the
  reference on the same CPU in the same run, and averaged over four code
  placements, but a different CPU model can favour one design over another
  (placement alone moved the AVX2 path by up to 9% on one model). Records
  are compared on one machine at a time. Some machines are too noisy to
  judge (5 of 80 A/A benches were `unstable`, 4 of them on one AMD model):
  those runs are retried, never ranked.
- **The machine-code check reads code linearly.** It refuses every
  indirect jump and call, but a `ret` to an address the code computed can
  still land in the middle of an instruction; the sandboxes stop such code
  from calling the system, and review reads the assembly. Code that behaves
  differently under Valgrind is likewise review's to find.
- **Your code can read memory it was not given.** The check limits
  instructions, not the addresses of plain loads: the native child's own
  memory (the runner, the C library, the stack, the auxiliary vector) and,
  in the runs in one process, the tools' memory are readable. The child
  holds nothing of the judge's, and the rules forbid using such reads to
  tell checked runs from timed ones; review looks for it.
- **A few clocks and IDs stay in reach at run time.** On aarch64 the
  virtual counter (`cntvct_el0`) cannot be trapped per process, and on
  x86_64 CPUs without CPUID faulting `cpuid` still answers. Only the
  machine-code check stands between the tree and them.
- **State can persist within a child.** The stack is not cleared between
  the cases one child runs, so code can carry data from one case to the
  next. Every case has its own key, so it gains nothing, and a verify that
  relies on it breaks the rule that verify be reentrant.
- **The judge's own failures can count against you.** A build that fails
  because of the judge's tools or limits is recorded as your build failure,
  and a failure of Valgrind, the emulator or the sanitizer runtime after
  the driver has printed `ready` is counted as your verify's. Run it again
  and report it ([SECURITY.md](../../SECURITY.md)).

## Before you use a result

Records are not audited: the judge checks a verify's answers on its cases
and the rules above, not its design. A record verifies ML-DSA-44 in pure
mode with an empty context, of 32-byte messages, and nothing else, and its
speed was measured on x86_64 runners with AVX2; its aarch64 build was run
under an emulator for its answers and its macOS and Windows builds were
compiled, none of them timed. Treat a record as a fast starting point for a
proper review before it goes into `cardano-crypto-class`.

## Report a problem

If you find a wrong verifier that passes, or a judge bug that could change a
verdict, report it privately ([SECURITY.md](../../SECURITY.md)). For
anything else, open an issue.
