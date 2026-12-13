#!/bin/bash
# Spike only: the mldsa44-verify v2 judge through cb itself (the pinned cb), as the deploy
# runbook's checkout would be: v1's results and patches moved aside, an empty results.jsonl.
set -u
C=challenges/mldsa44-verify
O=$PWD/cb-out; mkdir -p "$O"
step() { local n=$1; shift; local t0=$SECONDS; "$@"; local st=$?; echo "## $n: exit $st, $((SECONDS-t0))s"; return $st; }
echo "## host"; uname -m; uname -r; lscpu | grep -E 'Model name|^CPU\(s\)' | cut -c1-120
cb --version
mkdir -p $C/history/v1/submissions
mv $C/results.jsonl $C/history/v1/results.jsonl
mv $C/submissions/*.patch $C/history/v1/submissions/ 2>/dev/null
: > $C/results.jsonl
step "cb pending" cb pending mldsa44-verify
step "cb preflight" cb preflight mldsa44-verify --out "$O/preflight" > "$O/preflight.log" 2>&1
tail -60 "$O/preflight.log" | cut -c1-400
[ -f "$O/preflight/mldsa44-verify.json" ] && jq -r '"blocked: \(.blocked)", (.checks[] | "\(.status)\t\(.name)\t\(.detail[0:260])")' "$O/preflight/mldsa44-verify.json"
step "score baseline" scripts/ci/score.sh baseline mldsa44-verify 2> "$O/score-baseline.err"
tail -15 "$O/score-baseline.err" | cut -c1-300
[ -f score.json ] && { cp score.json "$O/score-baseline.json"; jq -c '{status, value, reason, metrics}' score.json | cut -c1-1500; }
# The rehearsal of a round: a recorded baseline, then one comment-only patch through the gate,
# a PR score, cb pending and a paired promotion score. Local commits only (nothing is pushed).
git config user.name spike; git config user.email spike@example.invalid
git add -A $C; git commit -q -m "spike: the runbook's move"
cp score.json "$O/b1.json"
step "score baseline 2" scripts/ci/score.sh baseline mldsa44-verify 2> /dev/null; cp score.json "$O/b2.json"
step "record baseline" cb record mldsa44-verify --stage baseline --run "$O/b1.json" --run "$O/b2.json" --commit "$(git rev-parse HEAD)" --by baseline --at "$(date -u +%FT%TZ)" > "$O/record-baseline.json"
jq -c '{remove, entry: (.entry | {stage, status, value, reason})}' "$O/record-baseline.json" | cut -c1-400
git add -A $C; git commit -q -m "spike: baseline recorded"; BASE=$(git rev-parse HEAD)
cp spike/cb/spiketest-noop.patch $C/submissions/spiketest-noop.patch
git add -A $C; git commit -q -m "spike: a submission"; HEAD_=$(git rev-parse HEAD)
git checkout -q "$BASE"
step "cb gate" cb gate --base "$BASE" --head "$HEAD_" --actor spiketest --out submission --json gate.json
jq -c '{ok, slug, submission, errors}' gate.json | cut -c1-600; cp gate.json "$O/gate.json"
step "score pr" scripts/ci/score.sh pr mldsa44-verify submission 2> "$O/score-pr.err"; tail -3 "$O/score-pr.err" | cut -c1-300
[ -f score.json ] && { cp score.json "$O/score-pr.json"; jq -c '{status, value, reason, speedup: .metrics.speedup, guard: .metrics.guard}' score.json | cut -c1-800; }
git checkout -q "$HEAD_"
step "cb pending (one landed patch)" cb pending mldsa44-verify
step "score promotion" scripts/ci/score.sh promotion mldsa44-verify spiketest-noop 2> "$O/score-promotion.err"; tail -3 "$O/score-promotion.err" | cut -c1-300
[ -f score.json ] && { cp score.json "$O/score-promotion.json"; jq -c '{status, value, reason, speedup: .metrics.speedup, guard: .metrics.guard}' score.json | cut -c1-800; }
step "score promotion 2" scripts/ci/score.sh promotion mldsa44-verify spiketest-noop 2> /dev/null; cp score.json "$O/score-promotion-2.json"
step "record promotion" cb record mldsa44-verify --stage promotion --id spiketest-noop --run "$O/score-promotion.json" --run "$O/score-promotion-2.json" --commit "$HEAD_" --by spiketest --by-id 1 --pr 1 --at "$(date -u +%FT%TZ)" > "$O/record-promotion.json"
jq -c '{remove, entry: (.entry | {stage, status, value, reason})}' "$O/record-promotion.json" | cut -c1-600
exit 0
