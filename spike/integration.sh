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
echo "## setup self-test stderr tail"; tail -5 "$T/setup.err"
chmod -R a+rX "$T"
echo "## candidate vs reference runners (the A/A pair)"; for r in gcc gcc-16 gcc-portable; do cmp -s .bin/$r judge/bin/ref/$r && echo "$r identical" || echo "$r differ: $(cmp .bin/$r judge/bin/ref/$r | head -1); text $(objdump -d .bin/$r | md5sum | cut -c1-8) vs $(objdump -d judge/bin/ref/$r | md5sum | cut -c1-8); tree start $(nm .bin/$r | grep pqv_tree_text_begin) vs $(nm judge/bin/ref/$r | grep pqv_tree_text_begin)"; done
if [ "${FIX7:-0}" = 1 ]; then
  echo "## fix7: host facts"; uname -r; valgrind --version; ls /usr/libexec/valgrind | grep -E 'linux$' | tr '\n' ' '; echo
  echo "cpuid_fault: $(grep -o -w cpuid_fault /proc/cpuinfo | head -1)"; grep -m1 -o -w -E 'constant_tsc|nonstop_tsc' /proc/cpuinfo | tr '\n' ' '; echo
  ls /proc/self/task/*/schedstat >/dev/null 2>&1 && echo "schedstat: $(cat /proc/self/schedstat)" || echo "schedstat: none"
  cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null | sed 's/^/ptrace_scope /'
  cgo() { [ "$1" = callgrind ] && echo --callgrind-out-file=/dev/null; }
  F=/tmp/f7; mkdir -p $F; gcc-13 -std=c99 -O2 "$C/judge/c/pqvbox_probe.c" -o $F/probe -lpthread
  gcc-13 -std=c99 -O2 "$PWD0/spike/fix7/pqvbox-old.c" -o $F/pqvbox-old
  judge/bin/cases --raw verify 1 | head -c $((3764*8)) > $F/c8
  echo "## fix7: the log probes under the OLD launcher (4ecb141): a forged line in the log the judge read?"
  for tool in memcheck callgrind; do for m in nofile logfd logdup logdupr logproc logexec exec; do
    d=$(mktemp -d); $F/pqvbox-old valgrind "$d" --tool=$tool -q $(cgo $tool) $F/probe $m > $F/o 2> $F/e; st=$?
    echo "old $tool $m: exit $st out=$(tr '\n' ' ' < $F/o) forged=$(grep -c '== Collected : 1$' $F/e)"; rm -rf "$d"
  done; done
  $F/pqvbox-old asan $F/probe exec > $F/o 2>&1; echo "old asan exec: exit $? $(tr '\n' ' ' < $F/o | cut -c1-200)"
  echo "## fix7: the same under the NEW launcher"
  echo "## fix7: strace of the new launcher (memcheck ok) and of a sandboxed check"
  d=$(mktemp -d); mkdir -m 700 $d/tmp; : > $d/log; chmod 600 $d/log
  strace -f -o $F/st judge/bin/pqvbox valgrind "$d/tmp" "$d/log" --tool=memcheck -q $F/probe ok < /dev/null > /dev/null 2>&1; echo "exit $?"
  grep -n -B3 "SIGSYS\|killed by" $F/st | tail -12 | cut -c1-220; tail -5 $d/log
  strace -f -o $F/st2 judge/bin/ref/gcc native check < $F/c8 > $F/o2 2>&1; echo "runner check exit $?: $(head -c 120 $F/o2 | tr '\n' ' ')"
  grep -n -B3 "SIGSYS\|killed by" $F/st2 | tail -12 | cut -c1-220
  grep -c execveat $F/st2; grep -m3 "clock_gettime\|munmap" $F/st2 | cut -c1-160
  for tool in memcheck callgrind; do for m in ok nofile logfd logdup logdupr logproc logexec exec execld bigfile bigmem; do
    d=$(mktemp -d); mkdir -m 700 $d/tmp; : > $d/log; chmod 600 $d/log
    judge/bin/pqvbox valgrind "$d/tmp" "$d/log" --tool=$tool -q $(cgo $tool) $F/probe $m > $F/o 2> $F/e; st=$?
    echo "new $tool $m: exit $st out=$(tr '\n' ' ' < $F/o) forged=$(grep -c '== Collected : 1$' $d/log) log: $(grep -v '^==[0-9]*== *$' $d/log | tail -3 | tr '\n' '|' | cut -c1-300) err: $(tail -c 200 $F/e | tr '\n' '|')"; rm -rf "$d"
  done; done
  for m in ok exec execld bigfile bigmem; do judge/bin/pqvbox asan $F/probe $m > $F/o 2>&1; echo "new asan $m: exit $? $(tr '\n' ' ' < $F/o | cut -c1-200)"; done
  echo "## fix7: RLIMIT_AS ladders (smallest limit that passes)"
  ladder() { # $1 name; rest: command (stdin from $F/c8)
    local n=$1; shift; local ok=""
    for a in 256 512 1024 2048 4096 8192 16384 32768 65536; do
      if prlimit --as=$((a*1024*1024)) -- "$@" < $F/c8 > /dev/null 2>&1; then ok=$a; break; fi
    done; echo "ladder $n: ${ok:-none} MiB"
  }
  ladder "ref gcc native check" judge/bin/ref/gcc native check
  ladder "ref gcc native time 5" judge/bin/ref/gcc native time 5 0
  ladder "valgrind memcheck (whole valgrind)" valgrind --tool=memcheck -q --error-exitcode=99 judge/bin/ref/gcc native check
  ladder "valgrind callgrind" valgrind --tool=callgrind --callgrind-out-file=/dev/null judge/bin/ref/gcc native check
  ladder "asan runner" judge/bin/ref/asan native check
  [ -x judge/bin/ref/gcc-aarch64 ] && ladder "qemu aarch64" /usr/bin/qemu-aarch64-static judge/bin/ref/gcc-aarch64 native check-plain
  for f in $(find candidate/src -name '*.c' | head -40); do ladder "gcc-13 -O2 -c $f" gcc-13 -std=c99 -O2 -Icandidate/src -Icandidate/src/mldsa_native -I"$C/judge/c/include" -c "$f" -o /tmp/f7/x.o; done 2>/dev/null | sort -k2 | tail -4
  for f in $(find candidate/src -name '*.c' | head -40); do ladder "clang-18 -O2 -c $f" clang-18 -std=c99 -O2 -Icandidate/src -Icandidate/src/mldsa_native -I"$C/judge/c/include" -c "$f" -o /tmp/f7/x.o; done 2>/dev/null | sort -k2 | tail -2
  ladder "gcc-13 -fsanitize=address -c runner.c" gcc-13 -std=c99 -O1 -fsanitize=address -I"$C/judge/c/include" -c "$C/judge/c/runner.c" -o /tmp/f7/r.o
  ladder "objdump -d ref/gcc" objdump -d judge/bin/ref/gcc
  ladder "ld (gcc-13 link of ref objects)" gcc-13 -o /tmp/f7/a.out /tmp/f7/r.o -fsanitize=address
  for a in 2048 4096 8192; do
    if prlimit --as=$((a*1024*1024)) -- ./build.sh > /dev/null 2>&1; then echo "ladder whole build.sh (judge included): $a MiB"; break; fi
    echo "ladder whole build.sh: fails at $a MiB"
  done
  echo "## fix7: largest build outputs (bytes)"; ls -lS .bin judge/bin/ref judge/bin 2>/dev/null | sort -k5 -n -r | head -5 | awk '{print $5, $9}'
fi
if [ "${PLACE:-0}" = 1 ]; then
  echo "## fix4: memfd exec"; sysctl vm.memfd_noexec 2>&1; gcc -O2 -o /tmp/memexec "$PWD0/spike/memexec.c" && chmod 755 /tmp/memexec
  /tmp/memexec /bin/true; echo "memexec as runner user: exit $?"
  sudo -u nobody /tmp/memexec /bin/true; echo "memexec as nobody: exit $?"
  sudo -u nobody bash -c 'd=$(mktemp -d); cp /bin/true $d/t; $d/t; echo "exec from a private dir in /tmp as nobody: exit $?"'
  findmnt -no FSTYPE,OPTIONS -T /tmp
  echo "## fix4: placement experiment"; judge/bin/cases --raw workload 1 > /tmp/in-w; cpu=$(( $(nproc) - 1 ))
  python3 -I "$PWD0/spike/placement.py" "$T/ws" "${PR:-30}" $cpu /tmp/in-w /tmp/memexec 2>&1
  sudo python3 -I "$PWD0/spike/pfn.py" /tmp/pl/c/c0 /tmp/pl/c/c1 /tmp/pl/c/g0 /tmp/pl/c/g1 /tmp/pl/f/k0 /tmp/pl/f/g0 judge/bin/ref/gcc .bin/gcc judge/bin/ref/gcc-48 .bin/gcc-48 2>&1
fi
if [ "${MEAS:-0}" = 1 ]; then
  # Before/after on this VM: judge/bin/bench-old is the judge at 9b1dd04 (fix4.patch reversed, built in a
  # copy of the whole challenge directory).
  mkdir -p /tmp/oldc; cp -R "$C/." /tmp/oldc/; (cd /tmp/oldc && patch -s -R -p3 < "$PWD0/spike/fix4.patch") && \
    (cd /tmp/oldc/judge && cargo build -q --locked --release --bin bench --target-dir /tmp/oldtarget 2>&1 | grep -E "^error" -A12 | head -40) ; cp /tmp/oldtarget/release/bench judge/bin/bench-old
  grep -c "Copies\|CALIBRATION_GROUPS" /tmp/oldc/judge/ckit/src/guard.rs /tmp/oldc/judge/harness/src/judge.rs "$C/judge/ckit/src/guard.rs" "$C/judge/harness/src/judge.rs"
  # Non-A/A: the reference's scored runners replaced by its portable-only build (the reference becomes the
  # slower side; the candidate's native path is unchanged): speedup about 2.5 on x86_64, 1.3 on arm.
  cp -R "$T/ws" "$T/wsx"; for r in gcc gcc-16 gcc-32 gcc-48; do cp "$T/wsx/judge/bin/ref/gcc-portable" "$T/wsx/judge/bin/ref/$r"; done
  for s in $(seq 1000 $((1000+${NB:-5}-1))); do
    cd "$T/ws"
    step "bench-old aa seed $s" env CB_SEED=$s CB_PERF_BLOCKS=12 CB_PERF_MAX_DISPERSION=0.02 ./judge/bin/bench-old
    step "bench aa seed $s" env CB_SEED=$s CB_PERF_BLOCKS=12 CB_PERF_MAX_DISPERSION=0.02 ./bench/run
    cd "$T/wsx"
    step "bench-old x seed $s" env CB_SEED=$s CB_PERF_BLOCKS=12 CB_PERF_MAX_DISPERSION=0.02 "$T/ws/judge/bin/bench-old"
    step "bench x seed $s" env CB_SEED=$s CB_PERF_BLOCKS=12 CB_PERF_MAX_DISPERSION=0.02 ./bench/run
  done
  echo "## MEAS=1: measurements only"; exit 0
fi
echo "## fix3: landlock / lsm"; cat /sys/kernel/security/lsm 2>/dev/null; echo; gcc -O2 -o /tmp/llver "$PWD0/spike/llver.c" && /tmp/llver; uname -r
S=$T/st; mkdir -p $S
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
echo "## diag: memcheck as nobody in the shared ws, under strace"
judge/bin/cases --raw verify 1 | head -c $((3764*8)) > /tmp/c8; chmod 644 /tmp/c8
sudo -u nobody env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp bash -c 'd=$(mktemp -d); mkdir -m 700 $d/tmp; : > $d/log; chmod 600 $d/log; strace -f -o /tmp/nb.st judge/bin/pqvbox valgrind "$d/tmp" "$d/log" --tool=memcheck --error-exitcode=99 -q judge/bin/ref/gcc portable check < /tmp/c8 > /tmp/nb.out 2> /tmp/nb.err; echo "exit $?"; ls -la "$d" "$d/tmp"; tail -c 600 /tmp/nb.err; tail -c 600 $d/log'
grep -E "SIGSYS|killed|\+\+\+" /tmp/nb.st | head; tail -25 /tmp/nb.st | cut -c1-200
id nobody; ls -la /tmp | head -20
echo "## the whole cycle as nobody, in a copy nobody owns (cache: the runner user's, read-only)"
sudo chmod o+rx "$HOME" "$HOME/.cargo" "$HOME/.rustup" 2>/dev/null; sudo chmod -R o+rX "$HOME/.cache/cb-pqv-judge" 2>/dev/null
# fix7: setup.sh trusts only a cache of its own user's: a copy of the runner user's, owned by nobody.
sudo cp -R "$HOME/.cache/cb-pqv-judge" /tmp/nbcache; sudo chown -R nobody /tmp/nbcache; sudo chmod -R go-w /tmp/nbcache
sudo cp -R "$T/ws" "$T/wsn"; sudo chown -R nobody "$T/wsn"; cd "$T/wsn"
JN="sudo -u nobody env -i PATH=$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin HOME=/tmp/nobodyhome RUSTUP_HOME=$HOME/.rustup CARGO_HOME=$HOME/.cargo CB_PQV_CACHE=/tmp/nbcache"
echo "## fix7: setup as nobody with the runner user's cache (expect: building privately)"
sudo -u nobody env -i PATH=$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin HOME=/tmp/nobodyhome CB_PQV_CACHE=$HOME/.cache/cb-pqv-judge bash -c "timeout 15 ./setup.sh 2>&1 >/dev/null | grep -m1 'not this user'"
step "setup (cached) as nobody" $JN bash -c "./setup.sh 2>/tmp/nobody-setup.err"; tail -5 /tmp/nobody-setup.err 2>/dev/null
step "build as nobody" $JN bash -c "./build.sh 2>/dev/null | tail -c 300"
step "verify as nobody (own copy)" $JN CB_SEED=4 bash -c ./verifier/run
step "bench as nobody (own copy)" $JN CB_SEED=1006 CB_PERF_BLOCKS=12 CB_PERF_MAX_DISPERSION=0.02 bash -c ./bench/run
cd "$T/ws"
echo "## judge tests on Linux"
(cd "$C/judge" && cargo test --locked --release --no-fail-fast -- --nocapture 2>&1 | grep -E -A12 '^error|test result|FAILED|failed|panicked|skipped|pqvbox|cpuid_fault|, check\):|^test .* (FAILED|ignored)' | head -600)
echo "## the sandbox image test, 15 more times (a flake seen once on a Neoverse-V3: the check child had one more unnamed rw-p line)"
(cd "$C/judge" && ok=0; for i in $(seq 1 15); do cargo test --locked --release --test sandbox a_child_holds_nothing -- --nocapture > /tmp/sbx.$i 2>&1 && ok=$((ok+1)) || { echo "run $i failed"; grep -A3 "panicked" /tmp/sbx.$i | cut -c1-1500; }; done; echo "sandbox image test: $ok of 15 passed")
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
