#!/usr/bin/env bash
# Preflight cross-check: OpenSSL >= 3.5's ML-DSA-44 (pure, empty context) must
# agree with every case's `expect`, over many seeds.
#
#   judge/crosscheck/openssl-check.sh [--seeds A-B]
#                                     [--kinds verify,workload,differential]
#                                     [--jobs N] [--openssl PREFIX]
#
# Defaults: seeds 1-165, kinds verify and workload (1,136 cases a seed: 112
# verify + 1,024 workload, so 187,440 cases; the verify kind includes the
# fixed vectors of vectors/official.json and vectors/crafted.json, the same
# in every seed), jobs = CPU count. The kind `differential` adds verify's
# differential set, 10,096 cases a seed (about 10 s of CPU a seed
# to generate): ask for it with a shorter seed range, e.g.
# `--seeds 1-3 --kinds differential`. All messages are 32 bytes. The cases
# come from `judge/bin/cases` (or judge/target/release/cases, built with
# `cargo build --release -p harness --bin cases` if neither exists); the
# verdicts from openssl-verify.c, built here against PREFIX (default: the
# first of $OPENSSL_PREFIX, Homebrew's openssl@4 / openssl@3.5 / openssl@3,
# pkg-config's libcrypto, /usr). Refuses OpenSSL older than 3.5.
#
# Prints the OpenSSL version, every disagreement (seed, kind, index, class,
# case, expect, OpenSSL's verdict), per-class counts and the totals. Exit 0
# if OpenSSL agrees on every case, 1 on a disagreement, 2 on an error.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
judge=$(cd "$here/.." && pwd)
seeds=1-165
kinds=verify,workload
jobs=$( (getconf _NPROCESSORS_ONLN || nproc || echo 4) 2>/dev/null | head -1)
prefix=${OPENSSL_PREFIX:-}

die() { echo "openssl-check: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case $1 in
    --seeds) seeds=$2; shift 2 ;;
    --kinds) kinds=$2; shift 2 ;;
    --jobs) jobs=$2; shift 2 ;;
    --openssl) prefix=$2; shift 2 ;;
    -h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument $1 (see --help)" ;;
  esac
done
case $seeds in
  *-*) lo=${seeds%-*}; hi=${seeds#*-} ;;
  *) lo=$seeds; hi=$seeds ;;
esac
[[ $lo =~ ^[0-9]+$ && $hi =~ ^[0-9]+$ && $lo -le $hi ]] || die "--seeds wants A-B or A, got $seeds"
for k in ${kinds//,/ }; do
  case $k in
    verify|workload|differential) ;;
    *) die "--kinds: any of verify, workload, differential, got $k" ;;
  esac
done

# OpenSSL: headers and libcrypto of one installation.
if [ -z "$prefix" ]; then
  for p in /opt/homebrew/opt/openssl@4 /opt/homebrew/opt/openssl@3.5 /opt/homebrew/opt/openssl@3 \
           /usr/local/opt/openssl@4 /usr/local/opt/openssl@3.5 /usr/local/opt/openssl@3; do
    if [ -f "$p/include/openssl/opensslv.h" ]; then prefix=$p; break; fi
  done
fi
if [ -z "$prefix" ] && pkg-config --exists libcrypto 2>/dev/null; then
  cflags=$(pkg-config --cflags libcrypto); libs=$(pkg-config --libs-only-L libcrypto)
  libdir=$(pkg-config --variable=libdir libcrypto)
else
  prefix=${prefix:-/usr}
  [ -f "$prefix/include/openssl/opensslv.h" ] || die "no OpenSSL headers under $prefix (use --openssl PREFIX)"
  libdir=$prefix/lib
  cflags="-I$prefix/include"; libs="-L$libdir"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/openssl-check.XXXXXX")
trap 'rm -rf "$work"' EXIT
cc=${CC:-cc}
# shellcheck disable=SC2086
"$cc" -std=c99 -O2 -Wall -Wextra $cflags "$here/openssl-verify.c" -o "$work/openssl-verify" \
  $libs -Wl,-rpath,"$libdir" -lcrypto 2> "$work/cc.log" \
  || { cat "$work/cc.log" >&2; die "could not build openssl-verify.c against $prefix$libdir (needs OpenSSL >= 3.5 headers)"; }
ver=$("$work/openssl-verify" --version) || die "OpenSSL older than 3.5 (no ML-DSA): $ver"
echo "OpenSSL: $ver (libcrypto from $libdir)"

# The judge's case generator.
cases=
for c in "$judge/bin/cases" "$judge/target/release/cases"; do
  if [ -x "$c" ]; then cases=$c; break; fi
done
if [ -z "$cases" ]; then
  (cd "$judge" && cargo build --release --locked -p harness --bin cases >&2) || die "could not build the cases binary"
  cases=$judge/target/release/cases
fi
echo "cases: $cases; seeds $lo-$hi; kinds $kinds; $jobs jobs"

# One job per (kind, seed): the cases piped straight into OpenSSL.
start=$(date +%s)
for k in ${kinds//,/ }; do
  for ((s = lo; s <= hi; s++)); do echo "$k $s"; done
done | xargs -P "$jobs" -n 2 bash -c '
  set -o pipefail
  "$0" "$3" "$4" | "$1" "$3:$4" > "$2/$3-$4.out"
  [ $? -le 1 ] || exit 255
' "$cases" "$work/openssl-verify" "$work" || die "a job failed (see above)"
secs=$(( $(date +%s) - start ))

cat "$work"/*.out | grep '^DISAGREE' || true
echo "per class (cases, disagreements):"
awk '$1 == "CLASS" {n[$3] += $4; d[$3] += $5}
  END {for (c in n) printf "  %-10s %7d %d\n", c, n[c], d[c]}' "$work"/*.out | sort
awk '$1 == "TOTAL" {
  split($4, v, "="); split($5, i, "="); split($6, d, "=")
  n += $3; va += v[2]; iv += i[2]; di += d[2]; runs++
} END {
  printf "total: %d cases in %d runs (%d valid, %d invalid); disagreements: %d\n", n, runs, va, iv, di
  exit di > 0
}' "$work"/*.out && st=0 || st=1
echo "time: ${secs}s"
exit $st
