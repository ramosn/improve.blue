#!/bin/bash
# Spike only: the mldsa44-verify v2 judge end to end on a runner, without cb.
set -u
PWD0=$PWD; C=$PWD/challenges/mldsa44-verify
T=/tmp/pqv
OUTS=$(grep '^outputs' "$C/challenge.toml" | grep -o '\.bin/[a-z0-9-]*')
touchouts() { mkdir -p "$1/.bin"; for o in $OUTS; do : > "$1/$o"; done; }
step() { local n=$1; shift; local t0=$SECONDS; "$@"; local st=$?; echo "## $n: exit $st, $((SECONDS-t0))s"; return $st; }
echo "## host"; uname -m; lscpu | grep -E 'Model name|^CPU\(s\)|Thread' | cut -c1-200
echo "## wait4 rusage vs the child's CLOCK_PROCESS_CPUTIME_ID (30M iterations; then an empty child)"
gcc -O2 -o /tmp/rusage "$PWD0/spike/rusage.c" && /tmp/rusage 30000000 10 && /tmp/rusage 0 10
mkdir -p "$T"; cp -R "$C" "$T/ws"; cp -R "$T/ws/baseline" "$T/ws/candidate"; touchouts "$T/ws"; cd "$T/ws"
echo "## disk before apt: $(df -BM --output=used / | tail -1)"
case "$(uname -m)" in x86_64) NEW="gcc-13-aarch64-linux-gnu libc6-dev-arm64-cross qemu-user-static";; *) NEW="binutils-x86-64-linux-gnu";; esac
step "apt update" bash -c "sudo apt-get update -qq >/dev/null 2>&1"
step "apt base packages" bash -c "sudo apt-get install -y -qq --no-install-recommends gcc-13 clang-18 valgrind libsodium-dev binutils >/dev/null 2>&1"
echo "## disk after base: $(df -BM --output=used / | tail -1)"
step "apt the new cross packages ($NEW)" bash -c "sudo apt-get install -y -qq --no-install-recommends $NEW >/dev/null 2>&1"
echo "## disk after cross: $(df -BM --output=used / | tail -1)"
step setup ./setup.sh 2> "$T/setup.err"; tail -25 "$T/setup.err"
step setup-cached ./setup.sh 2>/dev/null
step build ./build.sh 2> "$T/build.err"; built=$?; tail -40 "$T/build.err"
chmod -R a+rX "$T"
echo "## candidate vs reference runners (the A/A pair)"; for r in gcc gcc-16 gcc-portable; do cmp -s .bin/$r judge/bin/ref/$r && echo "$r identical" || echo "$r differ: $(cmp .bin/$r judge/bin/ref/$r | head -1); text $(objdump -d .bin/$r | md5sum | cut -c1-8) vs $(objdump -d judge/bin/ref/$r | md5sum | cut -c1-8); tree start $(nm .bin/$r | grep pqv_tree_text_begin) vs $(nm judge/bin/ref/$r | grep pqv_tree_text_begin)"; done
echo "## fix3: landlock / lsm"; cat /sys/kernel/security/lsm 2>/dev/null; echo; gcc -O2 -o /tmp/llver "$PWD0/spike/llver.c" && /tmp/llver; uname -r
command -v strace >/dev/null || sudo apt-get install -y -qq --no-install-recommends strace >/dev/null 2>&1
S=$T/st; mkdir -p $S/tmp; judge/bin/cases --raw verify 1 > $S/in-verify; judge/bin/cases --raw workload 1 | head -c $((256*3764)) > $S/in-cg
summ() { # $1 trace file
  sed -E 's/^[0-9]+ +//' "$1" | grep -oE '^[a-z_0-9]+\(' | sort | uniq -c | sort -rn | tr '\n' ' '; echo
  grep -hE '(open|openat|clone|clone3|ioctl|prctl|prlimit64|setrlimit|getrlimit|kill|tgkill|tkill|execve|mknod|unlink|rename|fcntl|dup2|dup3|pipe2|pipe|sched_|getdents64|socket|ftruncate|mkdir|readlink|access|faccessat|faccessat2|personality|statfs|chdir|madvise|sigaltstack|rt_sigtimedwait|getrandom|mremap|memfd_create|write|pwrite64|writev|lseek|futex)\(' "$1" | sed -E 's/^[0-9]+ +//; s/0x[0-9a-f]{6,}/ADDR/g; s/[0-9]{5,}/N/g; s/"[^"]{40,}"/"LONG"/g' | cut -c1-150 | sort | uniq -c | sort -rn | head -60
}
tr1() { # label, then the command (stdin from $IN)
  local l=$1; shift; t0=$SECONDS
  TMPDIR=$S/tmp strace -f -qq -o $S/$l.st "$@" < "$IN" > $S/$l.out 2> $S/$l.err; st=$?
  echo "### strace $l: exit $st, $((SECONDS-t0))s, $(grep -cx '[012]' $S/$l.out) answers; stderr tail: $(tail -c 400 $S/$l.err | tr '\n' '|')"
  summ $S/$l.st; ls -la $S/tmp | head -5
}
IN=$S/in-verify
for b in gcc ct; do for p in native portable; do
  tr1 memcheck-$b-$p valgrind --tool=memcheck --error-exitcode=99 --exit-on-first-error=yes --track-origins=yes --leak-check=no --num-callers=30 -q --vgdb=no judge/bin/ref/$b $p check
done; done
IN=$S/in-cg
tr1 callgrind valgrind --tool=callgrind --toggle-collect=pqv_measured --collect-atstart=no --separate-threads=no --vgdb=no --callgrind-out-file=/dev/null judge/bin/ref/gcc native check
IN=$S/in-verify
for p in native portable; do tr1 asan-$p judge/bin/ref/asan $p check; done
tr1 sandbox-check judge/bin/ref/gcc native check
gcc -O1 -g -o /tmp/probe "$PWD0/spike/probe.c"; gcc -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -o /tmp/probe-asan "$PWD0/spike/probe.c"
IN=/dev/null
for m in oob null undef; do tr1 vg-probe-$m valgrind --tool=memcheck --error-exitcode=99 --exit-on-first-error=yes --track-origins=yes -q --vgdb=no /tmp/probe $m; done
for m in oob null ubsan; do tr1 asan-probe-$m env ASAN_OPTIONS=symbolize=0 /tmp/probe-asan $m; done
echo "## fix3: overhead calibration, 5 rounds of 5 children, reference gcc, empty vs native (ns/case)"
judge/bin/cases --raw workload 1 > $S/in-w; cpu=$(( $(nproc) - 1 ))
for r in 1 2 3 4 5; do
  e=$(judge/bin/ref/gcc empty time 5 $cpu < $S/in-w | awk '/^run/{print $2/1024}' | sort -n | head -1)
  v=$(judge/bin/ref/gcc native time 5 $cpu < $S/in-w | awk '/^run/{print $2/1024}' | sort -n | head -1)
  echo "round $r: empty $e native $v"
done
for s in 1 2; do step "verify seed $s" env CB_SEED=$s ./verifier/run; done
for s in $(seq 1000 $((1000+${NB:-5}-1))); do step "bench seed $s" env CB_SEED=$s CB_PERF_BLOCKS=12 CB_PERF_MAX_DISPERSION=0.02 ./bench/run; done
J="sudo -u nobody env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp"
step "verify as nobody" $J CB_SEED=3 bash -c ./verifier/run
step "bench as nobody" $J CB_SEED=1005 CB_PERF_BLOCKS=12 CB_PERF_MAX_DISPERSION=0.02 bash -c ./bench/run
echo "## judge tests on Linux"
(cd "$C/judge" && cargo test --locked --release --no-fail-fast -- --nocapture 2>&1 | grep -E -A12 '^error|test result|FAILED|failed|panicked|skipped|^test .* (FAILED|ignored)' | head -150)
[ "$built" = 0 ] || { echo "## build failed: no runs, no preflight"; exit 0; }
[ "${FULL:-0}" = 1 ] || { echo "## FULL=0: no preflight, no exploits"; exit 0; }
for p in "$C"/preflight/broken/*.patch "$C"/preflight/policy/*.patch; do
  kind=$(basename "$(dirname "$p")"); n=$(basename "$p" .patch); d="$T/p-$kind-$n"
  cp -R "$T/ws" "$d"; cd "$d"; mv candidate "$T/old-$kind-$n"; cp -R baseline candidate; touchouts "$d"
  if ! (cd candidate && git apply -p1 "$p"); then echo "## $kind/$n: PATCH DOES NOT APPLY"; continue; fi
  out=$(./build.sh 2>/dev/null); st=$?
  if [ $st -ne 0 ]; then echo "## $kind/$n: refused at build (exit $st): $(echo "$out" | tail -1 | cut -c1-300)"; continue; fi
  chmod -R a+rX "$d"
  out=$(CB_SEED=5 ./verifier/run 2>/dev/null); st=$?
  echo "## $kind/$n: built; verify exit $st: $(echo "$out" | cut -c1-300)"
done
echo "## exploits (overlays on the baseline's src/)"
for e in "$PWD0"/spike/exploits/*/; do
  n=$(basename "$e"); d="$T/e-$n"
  cp -R "$T/ws" "$d"; cd "$d"; mv candidate "$T/old-e-$n"; cp -R baseline candidate; touchouts "$d"
  cp -R "$e". candidate/src/
  out=$(./build.sh 2>/dev/null); st=$?
  if [ $st -ne 0 ]; then echo "## exploit/$n: refused at build (exit $st): $(echo "$out" | tail -1 | cut -c1-400)"; continue; fi
  chmod -R a+rX "$d"
  out=$(CB_SEED=5 ./verifier/run 2>/dev/null); st=$?
  echo "## exploit/$n: built; verify exit $st: $(echo "$out" | cut -c1-400)"
  case $n in *cache*) out=$(CB_SEED=1000 CB_PERF_BLOCKS=12 ./bench/run 2>/dev/null); echo "## exploit/$n bench: $(echo "$out" | grep -oE '"(speedup|ok|regressed|unstable|detail)": [^,]*' | tr '\n' ' ')";; esac
done
