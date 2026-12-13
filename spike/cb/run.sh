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
exit 0
