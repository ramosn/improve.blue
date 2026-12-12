#!/bin/bash
# p5b probe (standalone; does not use the judge): a shell replica of the
# fixed build (relative unit paths, path maps, -fno-jump-tables, -Wdate-time,
# relro/now), built in two directories; the header-closure preprocessing for
# every compiler/target; the fixtures' sources compiled and disassembled.
# Ships listings and -E outputs (base64 tarball) for the Rust checks.
set -u
P=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$P/../.." && pwd)
CH=$ROOT/challenges/mldsa44-verify
A=$(uname -m)
W=$(mktemp -d /tmp/p5b.XXXXXX)
OUT=$W/ship
mkdir -p "$OUT"
sec() { echo; echo "================ $* ================"; }

sec install
export DEBIAN_FRONTEND=noninteractive
if [ "$A" = x86_64 ]; then
  PK="valgrind gcc-13-aarch64-linux-gnu libc6-dev-arm64-cross qemu-user-static binutils-aarch64-linux-gnu"
  XO=objdump; AO=aarch64-linux-gnu-objdump
else
  PK="valgrind binutils-x86-64-linux-gnu"
  XO=x86_64-linux-gnu-objdump; AO=objdump
fi
sudo -n apt-get install -y --no-install-recommends $PK >/dev/null 2>&1 ||
  { sudo -n apt-get update >/dev/null 2>&1 && sudo -n apt-get install -y --no-install-recommends $PK >/dev/null 2>&1; }
echo "installed: $?"

COMMON="-std=c99 -pedantic -Wall -Wextra -Werror -O2 -fno-stack-protector -fstack-clash-protection -D_FORTIFY_SOURCE=0 -fno-jump-tables -Wdate-time"
ASANF="-std=c99 -pedantic -Wall -Wextra -Werror -O1 -g -fno-omit-frame-pointer -fno-stack-protector -fstack-clash-protection -D_FORTIFY_SOURCE=0 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-jump-tables -Wdate-time"
MERGE='SECTIONS { .text : { pqv_tree_text_begin = .; *(.text .text.*) pqv_tree_text_end = .; } }'
flags_for() { # <variant> <arch>
  local xf=""
  [ "$2" = x86_64 ] && xf="-march=x86-64 -mtune=generic -fcf-protection=none"
  case $1 in
    gcc|portable|emu|clang) echo "$COMMON $xf";;
    asan) echo "$ASANF";;
    ct) echo "$COMMON $xf -g -DPQV_CT";;
  esac
}
isa_for() { [ "$1" = x86_64 ] && echo "-mavx2 -mpopcnt -mbmi -mbmi2 -madx"; }
cc_for() { # <variant> <arch>
  local t=""; [ "$2" != "$A" ] && t=aarch64-linux-gnu-
  case $1 in clang) echo clang-18;; *) echo ${t}gcc-13;; esac
}
# build <base> <variant> <arch>: ckit's build_variant as fixed (relative units)
build() {
  local base=$1 v=$2 arch=$3 tools=""
  local o=$base/o/$v; mkdir -p "$o"
  [ "$arch" != "$A" ] && tools=aarch64-linux-gnu-
  local cc flags isa pm
  cc=$(cc_for $v $arch); flags=$(flags_for $v $arch); isa=$(isa_for $arch)
  pm="-ffile-prefix-map=$base/src=/pqv/src -ffile-prefix-map=$base/include=/pqv/include"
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
    $cc $flags $extra $pm -I "$base/include" -c "$u" -o "$o/u$k.o" || { echo "BUILD FAIL $v $u"; cd "$W"; return 1; }
    $cc $flags $extra $pm -I "$base/include" -E "$u" > "$o/u$k.i" 2>/dev/null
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
  cd "$base/c"
  $cc $rf -D_POSIX_C_SOURCE=200809L $sl $pm -ffile-prefix-map=$base/c=/pqv/c -I "$base/include" -c runner.c -o "$o/runner.o" || { echo "RUNNER FAIL $v"; cd "$W"; return 1; }
  local lf="-Wl,-z,noexecstack -Wl,-z,separate-code -Wl,--error-rwx-segments -Wl,--error-execstack -Wl,-z,relro -Wl,-z,now"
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
mkbase "$B1"; mkbase "$B2"
VARS="gcc clang asan ct portable"
[ "$A" = x86_64 ] && VARS="$VARS emu"

sec "baseline, fixed build, two directories"
for v in $VARS; do
  arch=$A; [ "$v" = emu ] && arch=aarch64
  build "$B1" $v $arch || continue
  build "$B2" $v $arch || continue
  r1=$B1/o/$v/run; r2=$B2/o/$v/run
  if cmp -s "$r1" "$r2"; then echo "$v: runners byte-identical"; else
    echo "$v: runners DIFFER ($(cmp -l "$r1" "$r2" | wc -l) bytes)"
    strings -a "$r1" | grep -F "$B1" | head -5
  fi
  echo "   absolute src path in runner: $(strings -a "$r1" | grep -cF "$B1")"
  od=objdump; nm=nm; [ "$arch" != "$A" ] && od=aarch64-linux-gnu-objdump && nm=aarch64-linux-gnu-nm
  b=$($nm "$r1" | awk '$3=="pqv_tree_text_begin"{print $1}'); e=$($nm "$r1" | awk '$3=="pqv_tree_text_end"{print $1}')
  M=""; [ "$arch" = x86_64 ] && M="-M intel --insn-width=16"
  $od -d -z $M --start-address=0x$b --stop-address=0x$e "$r1" > "$OUT/$v.sym.txt"
  read -r ta toff < <(readelf -SW "$r1" | sed 's/^ *\[ *[0-9]*\] *//' | awk '$1==".text"{print $3, $4}')
  off=$(( 0x$toff + 0x$b - 0x$ta )); len=$(( 0x$e - 0x$b ))
  dd if="$r1" of="$W/$v.slice" bs=1 skip=$off count=$len status=none
  m=i386:x86-64; [ "$arch" = aarch64 ] && m=aarch64
  $od -D -b binary -m $m $M -z --adjust-vma=0x$b "$W/$v.slice" > "$OUT/$v.raw.txt"
  echo "   tree 0x$b..0x$e, .text 0x$ta at file 0x$toff; raw lines $(wc -l < "$OUT/$v.raw.txt")"
  $nm "$r1" > "$OUT/$v.nm.txt"
  readelf -lW "$r1" > "$OUT/$v.readelf.txt"; readelf -SW "$r1" >> "$OUT/$v.readelf.txt"
  mkdir -p "$OUT/pre-$v"; cp "$B1/o/$v"/u*.i "$OUT/pre-$v/" 2>/dev/null
  head -3 "$B1/o/$v/u0.i" | sed 's/^/   -E: /'
done

sec "header closures (stdin), host and emulated gcc, clang"
mkdir -p "$W/stub"; printf '#include <stddef.h>\nvoid *memcpy(void *, const void *, size_t);\nvoid *memset(void *, int, size_t);\nvoid *memmove(void *, const void *, size_t);\nint memcmp(const void *, const void *, size_t);\n' > "$W/stub/string.h"
closure() { # <tag> <cc> <part-header or ""> <flags...>
  local tag=$1 cc=$2 h=$3; shift 3
  { printf '#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n'; [ -n "$h" ] && printf '#include <%s>\n' "$h"; printf '#include <pqverify.h>\n'; } |
    (cd "$B1/src" && $cc "$@" -I "$B1/include" -E -x c - > "$OUT/closure-$tag.i" 2> "$W/cl.err")
  echo "$tag: exit $? files $(grep -E '^# [0-9]+ "/' "$OUT/closure-$tag.i" | awk -F'"' '{print $2}' | sort -u | wc -l) $(head -c 300 "$W/cl.err")"
}
for v in gcc clang asan ct; do
  closure "$v-portable" $(cc_for $v $A) "" $(flags_for $v $A)
  h=immintrin.h; [ "$A" = aarch64 ] && h=arm_neon.h
  closure "$v-arch" $(cc_for $v $A) $h $(flags_for $v $A) $(isa_for $A)
done
if [ "$A" = x86_64 ]; then
  closure "emu-portable" aarch64-linux-gnu-gcc-13 "" $(flags_for emu aarch64)
  closure "emu-arch" aarch64-linux-gnu-gcc-13 arm_neon.h $(flags_for emu aarch64)
fi
for t in x86_64-linux-gnu x86_64-apple-darwin x86_64-windows-gnu x86_64-pc-windows-msvc aarch64-linux-gnu aarch64-apple-darwin; do
  arch=${t%%-*}; xf=""; isa=""; h=arm_neon.h
  [ "$arch" = x86_64 ] && xf="-march=x86-64 -mtune=generic -fcf-protection=none" && isa=$(isa_for x86_64) && h=immintrin.h
  scp=""; case $t in *linux*) scp=-fstack-clash-protection;; esac
  f="-target $t -std=c99 -pedantic -Wall -Wextra -Werror -O2 -fno-stack-protector $scp -D_FORTIFY_SOURCE=0 $xf -fno-jump-tables -Wdate-time -ffreestanding -nostdlibinc -isystem $W/stub"
  closure "$t-portable" clang-18 "" $f
  closure "$t-arch" clang-18 $h $f $isa
  for u in "$B1/src/$arch"/*.c "$B1/src"/*.c; do
    rel=${u#$B1/src/}; ex=""; case $rel in "$arch"/*) ex=$isa;; esac
    mkdir -p "$OUT/xpre-$t/$(dirname "$rel")"
    (cd "$B1/src" && clang-18 $f $ex -I "$B1/include" -E "$rel" > "$OUT/xpre-$t/$rel.i" 2>/dev/null) || echo "  $t $rel: -E failed"
  done
done

sec "fixtures: compile, disassemble"
FX=$P/fx
for d in "$FX"/*/; do
  p=$(basename "$d"); T=$W/fx-$p; mkbase "$T"; cp -R "$d/src/." "$T/src/"
  [ "$p" = decoy-include ] && : > "$T/src/emmintrin.h"
  for f in $(cd "$d/src" && find . -type f -name '*.[cS]' | sed 's|^\./||'); do
    arch=$A; case $f in x86_64/*) arch=x86_64;; aarch64/*) arch=aarch64;; esac
    if [ "$arch" = "$A" ]; then cc=gcc-13; xt=""; else cc=clang-18; xt="-target $arch-linux-gnu"; fi
    fl="$(flags_for gcc $arch) $(isa_for $arch)"; case $f in x86_64/*|aarch64/*) ;; *) fl="$(flags_for gcc $A)";; esac
    o=$W/fx-$p-$(echo "$f" | tr / -).o
    (cd "$T/src" && $cc $xt $fl -I "$T/include" -c "$f" -o "$o") > "$W/fx.err" 2>&1
    echo "$p $f ($cc $xt): exit $? $(grep -m2 -E 'error|warning' "$W/fx.err" | cut -c1-220 | tr '\n' ' ')"
    (cd "$T/src" && $cc $xt $fl -I "$T/include" -E "$f" > "$OUT/fx-$p-$(echo "$f" | tr / -).i" 2>/dev/null)
    if [ -s "$o" ]; then
      if [ "$arch" = x86_64 ]; then od=$XO; M="-M intel --insn-width=16"; else od=$AO; M=""; fi
      $od -d -z $M "$o" > "$OUT/fx-$p-$(echo "$f" | tr / -).txt"
      tail -n +7 "$OUT/fx-$p-$(echo "$f" | tr / -).txt" | head -14 | sed 's/^/   /'
    fi
  done
done
echo "-- the decoy's line markers (gcc-13, relative unit):"
grep -E '^# [0-9]+ "' "$OUT/fx-decoy-include-zz_decoy.c.i" | head -8
echo "-- -g working-directory marker (ct flags):"
(cd "$B1/src" && gcc-13 $(flags_for ct $A) -ffile-prefix-map=$B1/src=/pqv/src -I "$B1/include" -E pqverify.c | head -4)

sec ship
cd "$W" && tar czf ship.tgz ship && echo "ship.tgz $(wc -c < ship.tgz) bytes"
echo "-----BEGIN SHIP-----"; base64 -w0 ship.tgz; echo; echo "-----END SHIP-----"
