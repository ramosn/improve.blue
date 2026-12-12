#!/bin/bash
# p5 probe (standalone; does not use the judge): toolchain facts for the
# static-check and build-hermeticity fixes. Prints to stdout; ships the
# disassemblies of a shell replica of the judge's build of the baseline
# as a base64 tarball at the end.
set -u
P=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$P/../.." && pwd)
CH=$ROOT/challenges/mldsa44-verify
A=$(uname -m)
W=$(mktemp -d /tmp/p5.XXXXXX)
OUT=$W/ship
mkdir -p "$OUT"
sec() { echo; echo "================ $* ================"; }

sec versions
uname -srm; lsb_release -ds 2>/dev/null
gcc-13 --version | head -1; clang-18 --version | head -1; objdump --version | head -1
for t in llvm-objdump-18 llvm-objdump /usr/lib/llvm-18/bin/llvm-objdump llvm-readobj-18; do
  printf '%s: ' "$t"; command -v "$t" || ls -l "$t" 2>/dev/null || echo missing
done
dpkg -l | awk '/^ii/ && /llvm|clang|binutils/ {print $2, $3}' | head -30

sec install
export DEBIAN_FRONTEND=noninteractive
if [ "$A" = x86_64 ]; then
  PK="valgrind gcc-13-aarch64-linux-gnu libc6-dev-arm64-cross qemu-user-static"
  XO=objdump; AO=aarch64-linux-gnu-objdump
else
  PK="valgrind binutils-x86-64-linux-gnu"
  XO=x86_64-linux-gnu-objdump; AO=objdump
fi
sudo -n apt-get install -y --no-install-recommends $PK >/dev/null 2>&1 ||
  { sudo -n apt-get update >/dev/null 2>&1 && sudo -n apt-get install -y --no-install-recommends $PK >/dev/null 2>&1; }
echo "installed: $?"; $XO --version | head -1; $AO --version | head -1

sec objdump targets
for o in $XO $AO; do echo "-- $o -i (formats)"; $o -i 2>&1 | grep -E '^[a-z]' | sort -u | tr '\n' ' '; echo; done

sec x86 symbol cuts
cd "$W"
clang-18 -target x86_64-linux-gnu -c "$P/x86cut.S" -o x86cut.o && echo assembled
echo "-- symbol-aware, -M intel"
$XO -d -z -M intel --insn-width=16 x86cut.o | tee "$OUT/x86cut.sym.txt"
echo "-- symbol-aware, -M intel,intel64 (lines that differ)"
$XO -d -z -M intel,intel64 --insn-width=16 x86cut.o > x86cut.i64.txt
diff "$OUT/x86cut.sym.txt" x86cut.i64.txt
echo "-- symbol-aware, stop-address at the end (trailing prefix), last 3 lines"
END=$(readelf -SW x86cut.o | awk '$2==".text"{print $6}')
$XO -d -z -M intel --insn-width=16 --start-address=0 --stop-address=0x$END x86cut.o | tail -3
echo "-- raw, -b binary"
objcopy -O binary --only-section=.text x86cut.o x86cut.bin 2>/dev/null ||
  x86_64-linux-gnu-objcopy -O binary --only-section=.text x86cut.o x86cut.bin
$XO -D -b binary -m i386:x86-64 -M intel --insn-width=16 -z --adjust-vma=0x1000 x86cut.bin | tee "$OUT/x86cut.raw.txt"
echo "-- raw with start/stop inside"
$XO -D -b binary -m i386:x86-64 -M intel --insn-width=16 -z --adjust-vma=0x1000 --start-address=0x1001 --stop-address=0x1010 x86cut.bin

sec a64 symbol cuts
clang-18 -target aarch64-linux-gnu -march=armv8.2-a+fp16 -c "$P/a64cut.S" -o a64cut.o && echo assembled
$AO -d -z a64cut.o | tee "$OUT/a64cut.sym.txt"
aarch64-linux-gnu-objcopy -O binary --only-section=.text a64cut.o a64cut.bin 2>/dev/null || objcopy -O binary --only-section=.text a64cut.o a64cut.bin
echo "-- raw"
$AO -D -b binary -m aarch64 -z --adjust-vma=0x1000 a64cut.bin | tee "$OUT/a64cut.raw.txt"
echo "-- fp16 source forms with the default -march (gas/clang): does it assemble?"
printf '.text\nfadd v0.8h, v1.8h, v2.8h\n' > fp16.S
clang-18 -target aarch64-linux-gnu -c fp16.S -o fp16.o; echo "clang default: $?"
printf '.arch_extension fp16\n.text\nfadd v0.8h, v1.8h, v2.8h\nfadd h0,h1,h2\n' > fp16b.S
clang-18 -target aarch64-linux-gnu -c fp16b.S -o fp16b.o; echo "clang .arch_extension: $?"
$AO -d fp16b.o 2>/dev/null | tail -2
if command -v aarch64-linux-gnu-gcc-13 >/dev/null || [ "$A" = aarch64 ]; then
  G=gcc-13; [ "$A" = x86_64 ] && G=aarch64-linux-gnu-gcc-13
  $G -c fp16.S -o fp16g.o; echo "gcc default: $?"
  $G -c fp16b.S -o fp16bg.o; echo "gcc .arch_extension: $?"
  printf '.arch armv8.2-a+fp16\n.text\nfadd v0.8h, v1.8h, v2.8h\n' > fp16c.S
  $G -c fp16c.S -o fp16cg.o; echo "gcc .arch: $?"
  printf '.cpu cortex-a76\n.text\nfadd v0.8h, v1.8h, v2.8h\n' > fp16d.S
  $G -c fp16d.S -o fp16dg.o; echo "gcc .cpu: $?"
fi

sec flags accepted
printf 'int f(int x){switch(x){case 0:return 3;case 1:return 7;case 2:return 9;case 3:return 1;case 4:return 12;case 5:return 4;default:return 0;}}\n' > sw.c
for cc in gcc-13 clang-18; do
  for fl in -fno-jump-tables "-ffile-prefix-map=$W=/pqv" "-fmacro-prefix-map=$W=/pqv" -Wdate-time "-Werror=date-time"; do
    $cc -O2 -c sw.c -o sw.o $fl 2>&1 | head -2; echo "$cc $fl: $?"
  done
  $cc -O2 -fno-jump-tables -S -o - sw.c | grep -E 'jmp|\bbr\b|\.long|\.quad' | head -5
done
for t in x86_64-linux-gnu x86_64-apple-darwin x86_64-windows-gnu aarch64-linux-gnu aarch64-apple-darwin; do
  clang-18 -target $t -O2 -ffreestanding -nostdlibinc -fno-jump-tables "-ffile-prefix-map=$W=/pqv" -Wdate-time -Werror -c sw.c -o sw-$t.o; echo "clang-18 $t: $?"
done
if [ "$A" = x86_64 ]; then
  aarch64-linux-gnu-gcc-13 -O2 -fno-jump-tables "-ffile-prefix-map=$W=/pqv" -Wdate-time -Werror -c sw.c -o swa.o; echo "aarch64-linux-gnu-gcc-13: $?"
fi

sec "prefix map"
mkdir -p "$W/deep/dir/src/sub"
cat > "$W/deep/dir/src/sub/h.h" <<'EOF'
static const char *hfile = __FILE__;
EOF
cat > "$W/deep/dir/src/t.c" <<'EOF'
#include "sub/h.h"
const char *ffile = __FILE__;
const char *bfile = __BASE_FILE__;
const char *bfun(void) { return __builtin_FILE(); }
const char *hf(void) { return hfile; }
EOF
printf '#define S(x) #x\n#define X(x) S(x)\n.ascii X(__FILE__)\n' > "$W/deep/dir/src/a.S"
cd "$W/deep/dir/src"
for cc in gcc-13 clang-18; do
  for fl in "" "-fmacro-prefix-map=$W/deep/dir/src=/pqv/src" "-ffile-prefix-map=$W/deep/dir/src=/pqv/src"; do
    echo "-- $cc [$fl] -E"
    $cc $fl -E "$W/deep/dir/src/t.c" | grep -E '^#|file|FILE' | head -12
    echo "-- $cc [$fl] -S (strings)"
    $cc $fl -O2 -S -o - "$W/deep/dir/src/t.c" | grep -E '\.string|\.asciz|\.file' | head -8
    echo "-- $cc [$fl] .S"
    $cc $fl -E "$W/deep/dir/src/a.S" | grep -v '^$' | tail -2
  done
done
cd "$W"

sec -Wdate-time
cat > dt1.c <<'EOF'
const char *d = __DATE__;
EOF
cat > dt2.c <<'EOF'
const char *t = __TIME__;
EOF
cat > dt3.c <<'EOF'
const char *s = __TIMESTAMP__;
EOF
cat > dt4.c <<'EOF'
#define P(a, b) a##b
#define Q(a, b) P(a, b)
const char *d = Q(__DA, TE__);
EOF
cat > dt5.c <<'EOF'
#define P(a, b) a##b
#define Q(a, b) P(a, b)
const char *f = Q(__FI, LE__);
EOF
printf '#define S(x) #x\n#define X(x) S(x)\n.ascii X(__TIME__)\n' > dt6.S
for cc in gcc-13 clang-18; do
  for f in dt1.c dt2.c dt3.c dt4.c dt5.c dt6.S; do
    $cc -std=c99 -pedantic -Wall -Wextra -Werror -Wdate-time -E $f -o /dev/null 2>e.txt; r1=$?
    $cc -std=c99 -pedantic -Wall -Wextra -Werror -Wdate-time -c $f -o dt.o 2>>e.txt; r2=$?
    echo "$cc $f: -E $r1, -c $r2: $(head -1 e.txt)"
  done
done

sec decoy include
mkdir -p dec/src && : > dec/src/emmintrin.h
cat > dec/src/a.c <<'EOF'
#include <stdint.h>
#include "sanitizer/../emmintrin.h"
int f(void) { __m128i a = _mm_set1_epi32(1); a = _mm_add_epi32(a, a); return _mm_cvtsi128_si32(a); }
EOF
cat > dec/src/b.c <<'EOF'
#include "linux/../stdio.h"
int g(void) { return EOF; }
EOF
for cc in gcc-13 clang-18; do
  for u in a.c b.c; do
    echo "-- $cc $u"
    (cd dec/src && $cc -std=c99 -O2 -E "$PWD/$u" | grep -E '^# [0-9]+ "' | head -6)
    (cd dec/src && $cc -std=c99 -O2 -c "$PWD/$u" -o /dev/null 2>&1 | head -2; echo "compile: ${PIPESTATUS[0]}")
    (cd dec/src && $cc -std=c99 -O2 -H -E "$PWD/$u" -o /dev/null 2>&1 | head -4)
  done
done
echo "-- clang-18 cross (freestanding, -nostdlibinc)"
(cd dec/src && clang-18 -target x86_64-apple-darwin -ffreestanding -nostdlibinc -E "$PWD/a.c" 2>&1 | grep -E '^# [0-9]+ "|error' | head -6)
ls -d /usr/lib/gcc/*/13/include/sanitizer /usr/lib/llvm-18/lib/clang/18/include/sanitizer 2>&1

sec "rcpps, vendor fingerprint"
grep -m1 'vendor_id\|CPU implementer' /proc/cpuinfo; grep -m1 'model name' /proc/cpuinfo
if [ "$A" = x86_64 ]; then
cat > rcp.c <<'EOF'
#include <stdio.h>
#include <string.h>
#include <immintrin.h>
int main(void) { __m128 x = _mm_set_ps(3.0f, 1.0f/3.0f, 7.0f, 1.5f); __m128 r = _mm_rcp_ps(x), s = _mm_rsqrt_ps(x);
  unsigned u[8]; memcpy(u, &r, 16); memcpy(u + 4, &s, 16);
  for (int i = 0; i < 8; i++) printf("%08x ", u[i]); printf("\n"); return 0; }
EOF
gcc-13 -O0 rcp.c -o rcp && ./rcp
fi

sec relro in static executables
cat > relro.c <<'EOF'
#include <stdio.h>
#include <string.h>
#include <stdint.h>
static int x;
int *const tbl[2] = { &x, &x };
int main(void) {
  char line[512]; FILE *m = fopen("/proc/self/maps", "r"); uintptr_t a = (uintptr_t)&tbl;
  while (fgets(line, sizeof line, m)) { unsigned long lo, hi; char perm[8];
    if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perm) == 3 && a >= lo && a < hi) printf("tbl at %lx in %s", (unsigned long)a, line); }
  return 0; }
EOF
for fl in "" "-Wl,-z,relro,-z,now"; do
  gcc-13 -O2 $fl relro.c -o relro-dyn && echo "dynamic [$fl]: $(./relro-dyn)" && readelf -lW relro-dyn | grep -E 'GNU_RELRO' && readelf -SW relro-dyn | grep -E 'data.rel.ro'
  gcc-13 -O2 -static $fl relro.c -o relro-st && echo "static [$fl]: $(./relro-st)" && readelf -lW relro-st | grep -E 'GNU_RELRO' && readelf -SW relro-st | grep -E 'data.rel.ro'
done
if [ "$A" = x86_64 ]; then
  aarch64-linux-gnu-gcc-13 -O2 -static -Wl,-z,relro,-z,now relro.c -o relro-a64 && echo "static aarch64 under qemu: $(qemu-aarch64-static ./relro-a64)"; readelf -lW relro-a64 | grep GNU_RELRO
fi

# ---------------------------------------------------------------- baseline
COMMON="-std=c99 -pedantic -Wall -Wextra -Werror -O2 -fno-stack-protector -fstack-clash-protection -D_FORTIFY_SOURCE=0"
ASANF="-std=c99 -pedantic -Wall -Wextra -Werror -O1 -g -fno-omit-frame-pointer -fno-stack-protector -fstack-clash-protection -D_FORTIFY_SOURCE=0 -fsanitize=address,undefined -fno-sanitize-recover=all"
MERGE='SECTIONS { .text : { pqv_tree_text_begin = .; *(.text .text.*) pqv_tree_text_end = .; } }'
# build <base> <variant> <arch> <newflags:0|1>: a replica of ckit's build_variant
build() {
  local base=$1 v=$2 arch=$3 new=$4 cc flags tools="" isa="" xf="" pm=""
  local o=$base/o/$v; mkdir -p "$o"
  [ "$arch" = x86_64 ] && xf="-march=x86-64 -mtune=generic -fcf-protection=none" && isa="-mavx2 -mpopcnt -mbmi -mbmi2 -madx"
  [ "$arch" != "$A" ] && tools=aarch64-linux-gnu-
  case $v in
    gcc|portable|emu) cc=gcc-13; flags="$COMMON $xf";;
    clang) cc=clang-18; flags="$COMMON $xf";;
    asan) cc=gcc-13; flags="$ASANF";;
    ct) cc=gcc-13; flags="$COMMON $xf -g -DPQV_CT";;
  esac
  [ -n "$tools" ] && cc=${tools}gcc-13
  [ "$new" = 1 ] && flags="$flags -fno-jump-tables -Wdate-time" && pm="-ffile-prefix-map=$base/src=/pqv/src -ffile-prefix-map=$base/include=/pqv/include"
  local units="pqverify.c"
  if [ "$v" != portable ]; then
    for u in "$base/src/$arch"/*.c "$base/src/$arch"/*.S; do units="$units $arch/$(basename "$u")"; done
  fi
  local k=0 objs=""
  cd "$base/src"
  for u in $units; do
    local extra=""
    case $u in "$arch"/*) extra="$isa";; esac
    case $u in *.S) extra="$extra -Wa,--noexecstack";; esac
    $cc $flags $extra $pm -I "$base/include" -c "$base/src/$u" -o "$o/u$k.o" || { echo "BUILD FAIL $v $u"; cd "$W"; return 1; }
    objs="$objs $o/u$k.o"; k=$((k+1))
  done
  echo "$MERGE" > "$o/merge.ld"
  ${tools}ld -r -T "$o/merge.ld" -o "$o/tree.o" $objs || { cd "$W"; return 1; }
  local keep="--keep-global-symbol=mldsa44_verify"
  [ "$v" != portable ] && keep="$keep --keep-global-symbol=mldsa44_verify_$arch"
  ${tools}objcopy $keep "$o/tree.o"
  local rf
  rf=$(echo "$flags" | sed -e 's/-pedantic//' -e 's/-Werror//')
  local sl=""; [ "$v" = gcc ] && sl="-DPQV_STACK_LIMIT=65536"
  local rpm=""; [ "$new" = 1 ] && rpm="-ffile-prefix-map=$base/c=/pqv/c -ffile-prefix-map=$base/include=/pqv/include -ffile-prefix-map=$base/src=/pqv/src"
  $cc $rf -D_POSIX_C_SOURCE=200809L $sl $rpm -I "$base/include" -c "$base/c/runner.c" -o "$o/runner.o" || { echo "RUNNER FAIL $v"; cd "$W"; return 1; }
  local lf="-Wl,-z,noexecstack -Wl,-z,separate-code -Wl,--error-rwx-segments -Wl,--error-execstack"
  [ "$new" = 1 ] && lf="$lf -Wl,-z,relro -Wl,-z,now"
  local san=""; [ "$v" = asan ] && san="-fsanitize=address,undefined -fno-sanitize-recover=all"
  local st=""; [ -n "$tools" ] && st=-static
  $cc $san $lf "$o/runner.o" $st "$o/tree.o" -o "$o/run" -lpthread || { echo "LINK FAIL $v"; cd "$W"; return 1; }
  cd "$W"
}
mkbase() {
  mkdir -p "$1/src" "$1/include" "$1/c"
  cp -R "$CH/baseline/src/." "$1/src/"; cp "$CH/judge/c/include/pqverify.h" "$1/include/"; cp "$CH/judge/c/runner.c" "$1/c/"
}
B1=$W/b1; B2=$W/a-much-longer-directory-name/workspace-record-2
mkbase "$B1"; mkbase "$B2"; mkbase "$W/old"
VARS="gcc clang asan ct portable"
[ "$A" = x86_64 ] && VARS="$VARS emu"
IND=$'\t(notrack |bnd )?(jmp|call)[[:space:]]+([a-z]|QWORD|DWORD|FWORD)|\t(br|blr)\t|\tret\tx'
sec baseline: old flags, indirect branches in the tree range
for v in gcc clang asan; do
  build "$W/old" $v $A 0 || continue
  r=$W/old/o/$v/run
  b=$(nm "$r" | awk '$3=="pqv_tree_text_begin"{print $1}'); e=$(nm "$r" | awk '$3=="pqv_tree_text_end"{print $1}')
  echo "-- $v: indirect jmp/call/br/blr/ret xN"
  objdump -d -z -M intel --insn-width=16 --start-address=0x$b --stop-address=0x$e "$r" 2>/dev/null | grep -E "$IND" | head -8
  [ "$A" = aarch64 ] && objdump -d -z --start-address=0x$b --stop-address=0x$e "$r" | grep -E "$IND" | head -8
done

sec baseline: new flags, two directories
for v in $VARS; do
  arch=$A; [ "$v" = emu ] && arch=aarch64
  build "$B1" $v $arch 1 || continue
  build "$B2" $v $arch 1 || continue
  r1=$B1/o/$v/run; r2=$B2/o/$v/run
  if cmp -s "$r1" "$r2"; then echo "$v: runners byte-identical"; else
    echo "$v: runners DIFFER ($(cmp -l "$r1" "$r2" | wc -l) bytes); sections that differ:"
    for s in $(readelf -SW "$r1" | awk '/^ *\[ *[0-9]+\]/{sub(/^ *\[ *[0-9]+\] */,""); print $1}'); do
      objcopy -O binary -j "$s" "$r1" s1.bin 2>/dev/null; objcopy -O binary -j "$s" "$r2" s2.bin 2>/dev/null
      cmp -s s1.bin s2.bin || echo "   $s"
    done
    strings -a "$r1" | grep -F "$B1" | head -3
  fi
  od=objdump; nm=nm; [ "$arch" != "$A" ] && od=aarch64-linux-gnu-objdump && nm=aarch64-linux-gnu-nm
  b=$($nm "$r1" | awk '$3=="pqv_tree_text_begin"{print $1}'); e=$($nm "$r1" | awk '$3=="pqv_tree_text_end"{print $1}')
  M=""; [ "$arch" = x86_64 ] && M="-M intel --insn-width=16"
  $od -d -z $M --start-address=0x$b --stop-address=0x$e "$r1" > "$OUT/$v.sym.txt"
  ta=$(readelf -SW "$r1" | awk '$2==".text"{print $4}'); toff=$(readelf -SW "$r1" | awk '$2==".text"{print $5}')
  off=$(( 0x$toff + 0x$b - 0x$ta )); len=$(( 0x$e - 0x$b ))
  dd if="$r1" of="$W/$v.slice" bs=1 skip=$off count=$len status=none
  m=i386:x86-64; [ "$arch" = aarch64 ] && m=aarch64
  $od -D -b binary -m $m $M -z --adjust-vma=0x$b "$W/$v.slice" > "$OUT/$v.raw.txt"
  $nm -n "$r1" > "$OUT/$v.nm.txt"
  readelf -lW "$r1" > "$OUT/$v.readelf.txt"; readelf -SW "$r1" >> "$OUT/$v.readelf.txt"
  readelf -SW "$B1/o/$v/tree.o" > "$OUT/$v.tree-sections.txt"
  echo "$v: tree 0x$b..0x$e ($len bytes), begin%16=$(( 0x$b % 16 ))"
  echo "   relro: $(grep GNU_RELRO "$OUT/$v.readelf.txt" | awk '{print $3, $6}')  .data.rel.ro: $(grep -E 'data\.rel\.ro' "$OUT/$v.readelf.txt" | awk '{print $2, $4, $6}' | tr '\n' ' ')"
  echo "   tree.o writable sections: $(awk '$0 ~ / WA/ {print $2, $6}' "$OUT/$v.tree-sections.txt" | tr '\n' ' ')"
  echo "   indirect: $(grep -cE "$IND" "$OUT/$v.sym.txt")"
  grep -E "$IND" "$OUT/$v.sym.txt" | head -5
  echo "   mnemonics: $(awk -F'\t' 'NF>=3{split($3,w," "); m=w[1]; if (m ~ /^(rep|repz|repnz|data16|cs|ds|notrack|bnd|addr32)$/) m=m" "w[2]; print m}' "$OUT/$v.sym.txt" | sort -u | tr '\n' ' ')"
done

sec "cross objects, clang-18"
mkdir -p "$W/stub"; printf '#include <stddef.h>\nvoid *memcpy(void *, const void *, size_t);\nvoid *memset(void *, int, size_t);\nvoid *memmove(void *, const void *, size_t);\nint memcmp(const void *, const void *, size_t);\n' > "$W/stub/string.h"
for t in x86_64-linux-gnu x86_64-apple-darwin x86_64-windows-gnu aarch64-linux-gnu aarch64-apple-darwin; do
  arch=${t%%-*}; xf=""; isa=""
  [ "$arch" = x86_64 ] && xf="-march=x86-64 -mtune=generic -fcf-protection=none" && isa="-mavx2 -mpopcnt -mbmi -mbmi2 -madx"
  scp=""; case $t in *linux*) scp=-fstack-clash-protection;; esac
  f="-target $t -std=c99 -pedantic -Wall -Wextra -Werror -O2 -fno-stack-protector $scp -D_FORTIFY_SOURCE=0 $xf $isa -ffreestanding -nostdlibinc -isystem $W/stub -fno-jump-tables -Wdate-time"
  for u in "$B1/src/$arch"/*.c; do
    o=$W/x-$t-$(basename "$u" .c).o
    (cd "$B1/src" && clang-18 $f -I "$B1/include" -c "$u" -o "$o") || { echo "$t: compile failed"; continue; }
    if [ "$arch" = x86_64 ]; then od=$XO; M="-M intel --insn-width=16"; else od=$AO; M=""; fi
    $od -d -z $M "$o" > "$OUT/cross-$t.gnu.txt" 2>"$W/err.txt"; echo "$t: GNU $od exit $? $(head -c 200 "$W/err.txt") lines $(wc -l < "$OUT/cross-$t.gnu.txt")"
    head -12 "$OUT/cross-$t.gnu.txt" | tail -6
    for lo in llvm-objdump-18 /usr/lib/llvm-18/bin/llvm-objdump; do
      if command -v $lo >/dev/null 2>&1 || [ -x $lo ]; then
        $lo -d -z ${M:+--x86-asm-syntax=intel} "$o" > "$OUT/cross-$t.llvm.txt" 2>&1; echo "   $lo exit $? lines $(wc -l < "$OUT/cross-$t.llvm.txt")"; break
      fi
    done
    echo "   mnemonics: $(awk -F'\t' 'NF>=3{split($3,w," "); print w[1]}' "$OUT/cross-$t.gnu.txt" | sort -u | tr '\n' ' ')"
    echo "   indirect: $(grep -cE "$IND" "$OUT/cross-$t.gnu.txt")"
    echo "   sections: $($od -h "$o" 2>/dev/null | awk '/^ *[0-9]+ /{print $2}' | tr '\n' ' ')"
  done
done

sec ship
cd "$W" && tar czf ship.tgz ship && echo "ship.tgz $(wc -c < ship.tgz) bytes"
echo "-----BEGIN SHIP-----"; base64 -w0 ship.tgz; echo; echo "-----END SHIP-----"
