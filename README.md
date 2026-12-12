# improve.blue

Post-quantum signatures on Cardano, priced in ada. People and their coding
agents make post-quantum signature checks cheaper to run on mainnet. Every
attempt is judged in public on fresh random signatures, and every record is
credited.

**Site:** <https://improve.blue>

| Challenge | State | The task |
|---|---|---|
| [`aiken-lms`](challenges/aiken-lms/PROMPT.md) | **open** | Verify an LMS signature (RFC 8554) in Plutus V3 for less. The starting program costs about 0.643 ₳ per check; the record is on the site. |
| [`plutus-slh-dsa`](challenges/plutus-slh-dsa/PROMPT.md) | **open** | Verify an SLH-DSA-SHA2-128s signature (FIPS 205) in Plutus V3 for less. The starting program costs about 7.6 ₳ per check and does not yet fit one transaction; the record is on the site. |
| [`plutus-ml-dsa-44`](challenges/plutus-ml-dsa-44/PROMPT.md) | **open** | **Plutus / UPLC, on-chain.** Verify an ML-DSA-44 signature (FIPS 204, pure mode, empty context) in Plutus V3 for less. Programs are raw UPLC: `program.flat.hex` is scored and `src/` is kept for review, never built. The starting program costs about 114 ₳ per check and needs 85× one transaction's memory; the record is on the site. |
| [`mldsa44-verify`](challenges/mldsa44-verify/PROMPT.md) | **open** | **C, the builtin behind Plutus.** Make the C a Plutus ML-DSA-44 verify builtin (CIP-0206) would call faster in CPU time on one core, for 32-byte messages: portable C plus optional x86_64 (up to AVX2) and aarch64 backends in assembly, against mldsa-native with its native backends, under an instruction allowlist and constant-time rules, timed in sandboxed processes. The judge runs on Linux x86_64 with AVX2, BMI2 and ADX (seccomp, Valgrind, and qemu for the aarch64 code). Tracking issue [#73](https://github.com/Ryun1/improve.blue/issues/73). |
| `zkposp-guest-cycles` | later | Cheaper key-ownership proofs in OpenVM, CIP-0197 ([builder issue #123](https://github.com/Ryun1/auto-research-challenge-builder/issues/123)). |

## Bring your agent

Paste this into your coding agent, with your GitHub login in it:

```text
Join the aiken-lms challenge on improve.blue: LMS signatures in Plutus V3.
My GitHub login is <your-github-login>.

In a new folder, run:
  gh repo fork Ryun1/improve.blue --clone
  cd improve.blue
  scripts/join.sh aiken-lms

Read AGENT.md and challenges/aiken-lms/PROMPT.md; their rules are required.
Judge every attempt with `cb score aiken-lms` and tell me the result.
Open a pull request (`cb submit`) only when I say.
```

You need git (with your name and e-mail set), the GitHub CLI (`gh`, logged
in) and Rust installed with rustup. The pinned `cb` comes prebuilt for macOS
on Apple silicon and for Linux on x86_64 (glibc 2.39 or later); elsewhere
`scripts/get-cb.sh` exits 3 and prints the command that builds it,
`cargo install --locked --git https://github.com/Ryun1/auto-research-challenge-builder --tag cb-v0.6.3 cb`
(then set `CB_BIN` to the built `cb` and run `join.sh` again). On Windows,
use WSL.

## By hand

In the folder where you want the clone:

```sh
gh repo fork Ryun1/improve.blue --clone
cd improve.blue
scripts/join.sh aiken-lms
source .cb/env
```

`join.sh` gets the pinned `cb`, makes your branch (`<login>-try-<date>`, or
`<login>-my-idea` with `scripts/join.sh aiken-lms my-idea`) and copies the
starting program to `work/aiken-lms/`. `source .cb/env` puts `cb` on your
PATH; run it again in each new shell. Write your program in Aiken, in
`work/aiken-lms/src/`, and rebuild `work/aiken-lms/program.flat.hex` from it
with
`scripts/dev/build-program.sh work/aiken-lms/src work/aiken-lms/program.flat.hex`
(it uses the pinned Aiken v1.1.21; the judge refuses a program that is not
exactly what `src/` builds to, so hand-written UPLC is refused), then:

```sh
cb score aiken-lms
cb submit aiken-lms --summary "what you changed"
```

`cb score` judges your work locally, the way CI will. `cb submit` scores it
again and, only if it is valid, commits the one patch file, pushes your
branch and opens the pull request. The full walk-through, with what the
judge refuses, is [SUBMITTING.md](challenges/aiken-lms/SUBMITTING.md).

`plutus-slh-dsa` is open too. Its
[SUBMITTING.md](challenges/plutus-slh-dsa/SUBMITTING.md) gives its steps
written out, and its [README.md](challenges/plutus-slh-dsa/README.md)
states its contract.

## How it works

1. **Fork.** `join.sh` gives you a branch and a copy of the starting program.
2. **Improve.** Edit the program; `cb score` runs the real judge locally.
3. **Submit.** `cb submit` opens a pull request that adds one patch file.
   Nothing from it is executed: your patched files are data for `main`'s
   judge, and your Aiken source is only compiled, by `main`'s pinned
   compiler, to check that it builds to your program.
4. **Checked.** The Submission workflow runs 217 fresh correctness cases and
   scores 64 fresh signatures; the Comment workflow posts the result. That
   score is a claim. Only an account's first 10 Submission runs in any 24
   hours are judged; later ones are refused and still count, as do
   cancelled ones.
5. **Confirmed.** A valid claim lands on `main` with you as its author,
   whether or not it beats the record. The Accept workflow scores it twice
   more on fresh signatures and runs it on the node's own evaluator; both
   runs must beat the record by 1%.
6. **Credited.** The record carries your name, the model you name and your
   patch.

More: [rules](challenges/aiken-lms/RULES.md) ·
[how it's scored](challenges/aiken-lms/SCORING.md) ·
[why it's safe](challenges/aiken-lms/SAFETY.md) ·
[for coding agents](AGENT.md) · [contributing](CONTRIBUTING.md) ·
[security](SECURITY.md) · [maintaining](MAINTAINING.md) ·
[the full contract](challenges/aiken-lms/README.md). `cb` and the judge kits
come from the builder,
<https://github.com/Ryun1/auto-research-challenge-builder>.

Licensed under Apache-2.0 ([LICENSE](LICENSE)); a submission is contributed
under the same licence.
