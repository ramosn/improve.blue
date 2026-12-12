#!/usr/bin/env bash
# The unranked aarch64 check (CI's arm job, on ubuntu-24.04-arm): one challenge's own commands
# on its unchanged baseline, without cb (the pinned cb has no aarch64 Linux build).
#
#   scripts/ci/check-arm.sh SLUG
#
# Copies challenges/SLUG/ (without judge/target/) into a scratch workspace and makes
# candidate/ a copy of baseline/, which is what cb's patch mode makes of an empty patch. Then,
# from the workspace, as cb runs them: ./setup.sh, ./build.sh, ./verifier/run and ./bench/run,
# the last two with CB_SEED=1. Prints each command's JSON. Fails if any exits non-zero, or if
# verify's object does not say "ok": true.
#
# Nothing here ranks: bench's metrics are printed for the log and compared with nothing. Its
# `guard` may say `unstable` on a shared arm runner; only a failed bench (exit 1 or 2) fails the
# job, so a reference that disagrees with the cases or a judge that cannot run on aarch64 is
# caught. The challenge must be patch mode with a baseline/ (the only kind with platform code).
# The challenge's setup.sh installs what it needs on aarch64 (for mldsa44-verify: valgrind,
# libsodium-dev and binutils-x86-64-linux-gnu, through passwordless sudo, which GitHub's arm runner
# has). Its build writes eight of its nine outputs there (.bin/gcc-aarch64, the emulated build, is
# x86_64 only); nothing here creates the output files beforehand, which only cb's build sandbox
# needs.
set -euo pipefail
here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=scripts/ci/lib.sh
. "$here/lib.sh"
[ "$#" -eq 1 ] || {
  echo "usage: scripts/ci/check-arm.sh SLUG" >&2
  exit 2
}
slug=$1
valid "$slug" "$RE_SLUG" || die "check-arm.sh: not a slug"
runner_hygiene

root=$(CDPATH='' cd -- "$here/../.." && pwd)
src=$root/challenges/$slug
[ -f "$src/challenge.toml" ] || die "check-arm.sh: no challenges/$slug/challenge.toml"
is_patch_mode "$src/challenge.toml" || die "check-arm.sh: $slug is not a patch-mode challenge"
[ -d "$src/baseline" ] || die "check-arm.sh: $slug has no baseline/"

tmp=${RUNNER_TEMP:-${TMPDIR:-/tmp}}
work=$(mktemp -d "${tmp%/}/check-arm.XXXXXX")
# The judge cache with the workspace: on a runner nothing later trusts $RUNNER_TEMP.
export CB_PQV_CACHE=$work/judge-cache
ws=$work/ws
mkdir -p "$ws"
(cd "$src" && tar --exclude=./judge/target -cf - .) | (cd "$ws" && tar -xf -)
cp -R "$ws/baseline" "$ws/candidate"
cd "$ws"
echo "=== $slug on $(uname -m): workspace $ws"

# step <name> <command...>: runs it, prints its stdout, dies on a non-zero exit. Its stdout is
# left in $work/<name>.json.
step() {
  local name=$1 rc=0
  shift
  echo "=== $slug: $name"
  "$@" >"$work/$name.json" || rc=$?
  cat "$work/$name.json"
  [ "$rc" -eq 0 ] || die "$slug: $name exited $rc"
}
step setup ./setup.sh
step build ./build.sh
CB_SEED=1 step verify ./verifier/run
grep -q '"ok": true' "$work/verify.json" || die "$slug: verify did not say ok"
CB_SEED=1 step bench ./bench/run
echo "check-arm.sh: $slug passed setup, build and verify on $(uname -m); bench ran (unranked)"
