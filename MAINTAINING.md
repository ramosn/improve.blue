# Maintaining the challenges

The maintainer's runbook. Every change below goes through a pull request
into `main`, like any other maintainer change (`CONTRIBUTING.md`); the
commands use the GitHub CLI (`gh`) from a full clone of this repository.
How the workflows fit together is in the README ("How judging works") and
in the builder's
[pipeline documentation](https://github.com/Ryun1/auto-research-challenge-builder/blob/cb-v0.6.3/docs/pipeline.md).

## Launching a challenge

A new challenge is merged with `status = "draft"` in its `challenge.toml`.
The gate refuses every submission to a challenge that is not open.

1. Dispatch Preflight with the slug: `gh workflow run preflight.yml -f slug=aiken-lms`.
   It runs `cb preflight`, builds the judge, fetches Haskell `uplc` and runs
   the differential on the baseline (seed 1 and a fresh seed), and checks
   the cost model against Koios, every step whatever happened to the ones
   before. Read its summary and its `preflight` artifact; every step
   must pass.
2. Record the baseline: dispatch Accept with the slug as its `baseline`
   input, `gh workflow run accept.yml -f baseline=aiken-lms`. Accept scores
   the baseline twice and records a `baseline` line in
   `challenges/<slug>/results.jsonl` (it refuses if one is there already).
   Check that the line is on `main` before going on.
3. Open it: a pull request that sets `status = "open"` and, if `site.toml`
   lists the slug under `[[upcoming]]`, removes that entry (otherwise the
   site lists it once and warns on every build).

The baseline comes first because every attempt is recorded against the
record. Without a `baseline` line, `cb record` refuses the attempt ("no
baseline in results.jsonl"), so on an open challenge every Submission run
would end with a Comment job that records and lands nothing, and those
runs still count toward the participant's daily limit.

## A stuck patch

Accept decides one landed patch per run, oldest first. A patch whose
promotion entries in `results.jsonl` include three `infra_failed` and no
`promoted`, `valid_not_promoted` or `rejected` is stuck: Accept skips it
and goes on with the others. To see it:

- the plan job of every Accept run warns
  "three infra_failed promotion runs; left for the maintainer", with the
  slug and id;
- `cb pending aiken-lms` (full history needed) prints the ids still to
  decide under `pending` and the stuck ones under `stuck`.

Read the three entries' `reason` and the Accept runs' logs first: a
differential that ran and disagreed with the judge is a finding about the
judge or the program, not a flaky runner, and needs fixing before anything
is retried.

Nothing in the workflows clears a stuck id: whether an id is stuck is
computed from `results.jsonl` alone, by counting its `infra_failed`
promotion lines. To retry it, open a pull request that deletes that id's
`"stage":"promotion"` lines whose `"status"` is `"infra_failed"` from
`challenges/<slug>/results.jsonl`, each a whole line, and nothing else.
With fewer than three left the id is pending again (check with
`cb pending aiken-lms` on the branch). Merge it while no Accept run is in
progress (Accept and Comment push to the same file), then dispatch Accept
with the slug, `gh workflow run accept.yml -f slug=<slug>`: a change to `results.jsonl`
alone does not start it (Accept starts on a landing, on its daily
schedule at 05:23 UTC, or by dispatch). The deleted lines stay in the
history.

To decide a stuck patch by hand instead, delete its patch file from
`challenges/<slug>/submissions/` in a pull request: it is then no longer
landed, and its id stays blocked by its promotion entries.

## Re-running a failed Accept or Comment

**Accept.** A score or differential job that fails makes the record job
log `infra_failed` (one strike). A differential that could not run at all
(the Haskell executable could not be fetched) logs nothing: the record job
fails, Accept does not dispatch the next run, and the patch stays pending.
The same goes for a record job that fails to push. In every case the next
Accept run, on the daily schedule, at the next landing, or dispatched with
`gh workflow run accept.yml -f slug=<slug>`, plans from `main` as it is then and
picks that challenge's oldest pending patch again. Prefer that to re-running jobs of the failed
run, whose plan was made on an older `main`.

**Comment.** A Comment run that failed before landing (an API error, or
`main` kept moving while it tried to push) leaves the pull request open.
Re-run it with `gh run rerun` and the run's id: it reads the same
Submission run's artifacts, and does nothing if the pull request has been
closed or pushed to since that run. If the patch did land (it is in
`challenges/<slug>/submissions/` on `main`) but the pull request is still
open, close it by hand: a re-run would be refused by the landing gate,
since the id has landed. The participant can also close and reopen the
pull request, which starts a new Submission run and counts toward their
daily limit.

## Changing a judge file after results exist

Everything under `challenges/<slug>/judge/` (and the verifier, bench and
reference it runs) decides scores. A change:

- changes the judge's cache key (a hash of the judge's files), so every
  runner and every participant rebuilds the judge once;
- applies from the next run on: every Submission and Accept run uses
  `main`'s judge, including runs for pull requests opened before;
- leaves the values already in `results.jsonl` as they were measured. A
  promotion is decided on candidate/record, with the record's tree scored
  again by the current judge on the same samples, so the bar stays
  consistent, but values logged before and after the change are not
  comparable;
- re-judges nothing already decided. If the change makes verify stricter
  and the record (or another landed patch) would now fail, that is a wrong
  record: in the same pull request, delete its `promoted` line from
  `results.jsonl`. The record falls back to the previous `promoted` line,
  or the `baseline` line, and the id is pending again, so the next Accept
  run (dispatch it) judges it with the new judge.

Run `scripts/ci/check-challenges.sh` before the pull request (CI's
challenges job runs it in four legs, `--shard 1/4` to `--shard 4/4`, each
with `--skip-preflight aiken-lms --skip-preflight
plutus-ml-dsa-44`: the rehearsal's R01 runs aiken-lms's `cb preflight` in
the same CI run, and plutus-ml-dsa-44's runs only in the Preflight
workflow), and dispatch Preflight after the merge. For plutus-ml-dsa-44,
dispatch Preflight (`gh workflow run preflight.yml -f slug=plutus-ml-dsa-44`) after any
change to its judge, before relying on it: no pull request runs its
`cb preflight`.

Never change `challenges/<slug>/baseline/`: every landed patch applies to
it, and `cb work --from`, `cb score --against-record` and the landing gate
rebuild trees from it.

## Bumping cb

`scripts/dev/bump-cb.sh 0.3.0` (with the new version) checks the release
read-only through `gh api` (each pinned asset's digest against the
release's `SHA256SUMS`, the uploader, that the release is immutable) and
only then rewrites `cb.pin`; review the printed commit and dates and the
diff. In the same pull request, update the `cargo install` line in the README:
`scripts/test/docs.test.sh` fails unless it names `cb.pin`'s version, and
checks every `cb` command in the docs against the pinned `cb`'s `--help`.
Read the release's changes for anything that moves a gate rule, the
`score.json` format or the record logic.

Submission, Comment, Accept and Site run `main`'s copy of `cb.pin`, so
from the merge on every run uses the new `cb`, including new runs for
pull requests opened before; an open pull request is judged by the new
gate when it is next pushed to or reopened, and a Comment run in progress
uses the `cb` it fetched. Participants with the old binary must fetch the
new one (`CONTRIBUTING.md`: use the pinned `cb`). Dispatch Preflight for
each open challenge after the merge.

## The site

The pages of improve.blue are built by `web/`, not by cb. `scripts/ci/site.sh`
runs `cb feed` for the feeds and the data, then `node web/build.ts`, which
writes the pages over them. A change to a page is a pull request here: edit
`web/`, run `node --test "web/test/*.test.*"`, and open it.

`scripts/test/web-parity.sh` checks that `web/` writes the same bytes as the
pinned cb. It must stay green until the retirement of that check. When you
bump cb, run `scripts/test/web-parity.sh --all` and the shape check after
`scripts/dev/bump-cb.sh` prints its reminder, and fix `web/` for whatever
cb changed.

## More than one challenge

The repository has four open challenges: aiken-lms, plutus-ml-dsa-44,
plutus-slh-dsa and mldsa44-verify (C with x86_64 and aarch64 backends,
judged with the C verify kit in its `judge/ckit/`, not a cb kit; its judge
needs Linux x86_64 with seccomp, Valgrind and a CPU with AVX2, POPCNT,
BMI1, BMI2 and ADX, which every GitHub x86_64 runner has, and fails as
infrastructure without them; its build writes nine outputs, the four
runners, the scored runner at three more layout phases (`.bin/gcc-16`,
`-32`, `-48`), the portable-only `.bin/gcc-portable` and the static aarch64
`.bin/gcc-aarch64` (empty on an aarch64 judge), all listed in
`[build_sandbox]`; its setup.sh installs Valgrind, libsodium and, on
x86_64, `gcc-13-aarch64-linux-gnu`, `libc6-dev-arm64-cross` and
`qemu-user-static` (about 360 MB, 4 to 9 s), on aarch64
`binutils-x86-64-linux-gnu`, with `sudo apt-get` on a runner; its bench
ends `unstable`, an infrastructure failure, on some CPU models more than
others: 11 benches in 12 on the Intel Xeon 6973P-C, 2026-12-12). Every
workflow takes the slug from the pull request or the dispatch. What is
shared, or still written for one challenge:

- Accept runs one drain per challenge, side by side: `accept.yml -f
  slug=<slug>`, in concurrency group `accept-<slug>`, so one run at a time
  within a challenge and each run deciding that challenge's oldest pending
  patch. A landing, the daily run and a dispatch with no input are the
  fan-out: they start the drain of every challenge with a pending patch.
  Two challenges' verdicts can reach `main` at the same moment; each
  touches only its own `results.jsonl` and is rebuilt on the `main` it
  fetched, so neither is lost. A baseline record (`-f baseline=<slug>`)
  shares that challenge's group.
- CI's challenges job checks every challenge's judge in four legs side by
  side (`scripts/ci/check-challenges.sh --shard I/4 --skip-preflight
  aiken-lms --skip-preflight plutus-ml-dsa-44`, I = 1 to 4). Leg I takes
  the challenges at positions I-1, I+3, ... of `challenges/*/`, so a new
  challenge always lands in some leg; with four challenges each leg has
  one, and the job takes as long as the slowest judge (about 17 minutes on
  2026-12-11), not all of them in a row. With three legs, mldsa44-verify's
  arrival put aiken-lms and plutus-slh-dsa in one leg (21 minutes): add a
  leg to the matrix whenever a new challenge would make a leg check two
  slow judges. The docs test runs in a job of its own. CI's `arm` job
  (`ubuntu-24.04-arm`, the one job on another image: workflows.test.sh's
  W4 allows it by name) runs `scripts/ci/check-arm.sh mldsa44-verify`:
  setup, build, verify and bench of the baseline on aarch64, without cb
  (the pinned cb has no aarch64 Linux build). It ranks nothing; it fails
  when the aarch64 backend or the judge stops building or verifying there,
  never on bench's `guard` (a bench that ends `unstable` passes). Its
  setup installs `binutils-x86-64-linux-gnu` (about 18 MB) to disassemble
  the x86_64 cross objects. Submissions are never run natively on aarch64:
  their aarch64 native path runs under qemu at verify on x86_64, for its
  answers. The challenges job skips aiken-lms's `cb preflight`, which the
  rehearsal's R01 runs in the same CI run, and plutus-ml-dsa-44's,
  which takes about 37 minutes on a laptop: it runs only in the Preflight
  workflow, so dispatch Preflight for plutus-ml-dsa-44 after any change to
  its judge (a pull request that changes it passes CI without one).
  plutus-slh-dsa's preflight runs in the job. Run the script before any
  pull request that touches a judge.
- Job timeouts are sized for plutus-ml-dsa-44, the slowest judge, from
  runs on an idle Apple M2 laptop (2026-12-09), taking a runner as twice
  as slow plus the cold build, with each estimate at most 0.6 of its
  limit. CI's challenges job: the script with CI's flags took 29.2 min
  (judges warm-built; a cold build adds about a minute per judge), so
  about 68 min on a runner: 120 minutes, kept for each leg. `cb preflight
  plutus-ml-dsa-44` took 37.0 min (verify 5.4 min, scoring 5.1 min, seven broken patches,
  determinism, hostable). Preflight adds the Haskell differential
  (`run-ci.sh` and two `differential.sh` runs), which cannot run on a
  laptop: estimated as the judge's own time on those cases, doubled for
  Haskell, then doubled for the runner (about 10 min for `run-ci.sh`, 28
  per differential), plus a 30-minute allowance: about 175 min, so 300
  minutes. Submission's score job: `cb score` is verify plus bench, 10.4
  min, about 24 on a runner: 45 minutes, unchanged. Accept's score job
  (a promotion also scores the record, so up to twice that): about 45 on
  a runner: 75 minutes. Accept's differential: one differential, 28, plus
  the 30-minute allowance: 105 minutes. After the first Preflight run of
  plutus-ml-dsa-44 on a runner, replace the estimates with its step times.
  `cb score` prints nothing until it is done, so `scripts/ci/score.sh`
  logs a phase timeline on stderr: `score.sh: +<secs>s <processes>` each
  time the set of judge processes running changes (sampled every 5 s), and
  `+<secs>s done`. Read a Submission or Accept score job's log for where its
  minutes go (the judge's build, verify, bench, the record's bench).
- `scripts/dev/rehearse.sh` rehearses aiken-lms only (its slug is fixed in
  the script). `scripts/test/docs.test.sh` checks every challenge's
  `SUBMITTING.md` and `PROMPT.md`, and `RULES.md`, `SCORING.md` and
  `SAFETY.md` where a challenge has them (aiken-lms must). The README's
  entry lines (`scripts/join.sh`, `cb score`, `cb submit`) are compared
  with aiken-lms's only. plutus-slh-dsa's docs still give the older
  paste-an-id blocks (`cb work`, `cb patch`), which the test checks
  instead of the `join.sh` lines; aiken-lms's agent-first docs
  (`join.sh`, `cb submit`, `RULES.md`, `SCORING.md`, `SAFETY.md`, the
  site's display fields in `context.toml`) have no plutus-slh-dsa
  counterpart yet; plutus-ml-dsa-44 now has `RULES.md`, `SCORING.md` and
  `SAFETY.md` in that style.
- The Haskell differential exists only for UPLC challenges (those with a
  `judge/differential/`). For any other challenge, Accept's differential
  job writes `not_applicable` and the record job accepts that only when the
  challenge has no `judge/differential/` on `main`; Preflight lists the
  `fetch-uplc`, `run-ci`, `diff-*` and `koios` steps as skipped. Such a
  challenge's verify runs its own reference and oracle on every case.
- The daily limit counts an account's Submission runs across all
  challenges.
