#!/usr/bin/env bash
# Builds the frozen judge once per source hash into a shared cache and
# installs it in judge/bin/: the Rust binaries (cbuild, verify, bench, cases),
# the Ed25519 calibration timer (ed25519-time, against libsodium), the
# judge's launcher (pqvbox, from judge/c/pqvbox.c: every run of tree code
# outside the runner's own sandbox goes through it) and the reference's
# runners (judge/bin/ref/{gcc,clang,asan,ct} and the scored runner's other
# layout phases gcc-16, gcc-32, gcc-48, the portable-only gcc-portable and,
# on x86_64, the static aarch64 gcc-aarch64, built from reference/src by
# cbuild). Nothing from candidate/ is built here. Then, every run, the
# launcher's self-test: the reference under each of its profiles.
#
# stdout: exactly one JSON object,
#   {"ok": true, "judge": "<key>", "cached": true|false, "secs": <n>}
# or {"ok": false, "detail": "..."} with a non-zero exit. Everything else
# (apt-get, rustup, cargo, the compilers) goes to stderr.
#
# Linux only (the judge needs gcc-13, clang-18, Valgrind and GNU binutils).
# Written for bash 3.2 / BSD tools and bash 5 / GNU tools alike, like the
# other challenges' setup.sh, so it fails cleanly anywhere else.
set -uo pipefail

exec 3>&1 1>&2 # fd 3 is the only way to stdout
start=$(date +%s)
BINS="cbuild verify bench cases"
EXTRA="ed25519-time pqvbox"
RUNNERS="gcc clang asan ct gcc-16 gcc-32 gcc-48 gcc-portable" # ckit::toolchain::outputs
tmp=""

json_str() { # a shell string as a JSON string literal
    printf '"%s"' "$(printf '%s' "$1" | tr '\n\r\t' '   ' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
}
fail() {
    printf '{"ok": false, "detail": %s}\n' "$(json_str "setup.sh: $1")" >&3
    exit 1
}
lock=""
private_cache=""
cleanup() {
    if [ -n "$tmp" ]; then rm -rf "$tmp"; fi
    if [ -n "$lock" ]; then rmdir "$lock" 2>/dev/null; fi
    if [ -n "$private_cache" ]; then rm -rf "$private_cache"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

has_bins() { # $1 holds every binary and runner
    for b in $BINS $EXTRA; do [ -f "$1/bin/$b" ] && [ -x "$1/bin/$b" ] || return 1; done
    for r in $RUNNERS; do [ -f "$1/bin/ref/$r" ] && [ -x "$1/bin/ref/$r" ] || return 1; done
}

here=$(cd "$(dirname "$0")" && pwd) || fail "cannot find the script's directory"
cd "$here" || fail "cannot enter $here"
[ -d judge ] && [ -d reference/src ] || fail "no judge/ or reference/src next to setup.sh"

# A calling `cargo test` (or a developer's shell) must not change the build:
# not the compiler, a wrapper around it, its flags or the release profile
# (which sets panic = "unwind" the judge relies on).
unset RUSTUP_TOOLCHAIN CARGO_TARGET_DIR CARGO_BUILD_TARGET RUSTFLAGS \
    CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS CARGO_BUILD_TARGET_DIR \
    RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER CARGO_BUILD_RUSTC \
    CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER
# Nor the C compilers' environment (the reference runners and ed25519-time
# are built here; cbuild passes its flags explicitly).
unset CPATH C_INCLUDE_PATH LIBRARY_PATH GCC_EXEC_PREFIX COMPILER_PATH \
    CFLAGS CPPFLAGS LDFLAGS
# Nor may it point git (the source hash below) at another repository: a
# calling git hook or `git -C` exports these.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_PREFIX
for var in $(compgen -v CARGO_PROFILE_); do unset "$var"; done

# The C toolchain. Valgrind (and its memcheck.h, for the constant-time
# build) and libsodium (the Ed25519 calibration point) are not on the
# ubuntu-24.04 runner image: install them where passwordless sudo works
# (GitHub runners); anywhere else, say what is missing.
[ "$(uname -s)" = Linux ] ||
    fail "the mldsa44-verify judge runs on Linux only (gcc-13, clang-18, Valgrind, GNU binutils); this is $(uname -s)"
# The other architecture's tools (cbuild, ckit::emulate): on x86_64 the
# static aarch64 build and the emulator verify runs its native path under
# (inside the launcher's qemu profile); on aarch64 a disassembler for the
# x86_64 cross objects.
case "$(uname -m)" in
x86_64)
    CROSS="aarch64-linux-gnu-gcc-13 aarch64-linux-gnu-objdump qemu-aarch64-static"
    PKGS="gcc-13-aarch64-linux-gnu libc6-dev-arm64-cross qemu-user-static"
    RUNNERS="$RUNNERS gcc-aarch64"
    ;;
*) CROSS="x86_64-linux-gnu-objdump" PKGS="binutils-x86-64-linux-gnu" ;;
esac
missing() {
    m=""
    # cc: the linker cargo drives for the Rust binaries.
    for t in cc gcc-13 clang-18 valgrind ld objcopy nm objdump readelf $CROSS; do
        command -v "$t" >/dev/null 2>&1 || m="$m $t"
    done
    [ -f /usr/include/valgrind/memcheck.h ] || m="$m valgrind/memcheck.h"
    [ -f /usr/include/sodium.h ] || m="$m sodium.h"
    printf '%s' "$m"
}
need=$(missing)
case "$need" in
*valgrind* | *sodium* | *-linux-gnu-* | *qemu*)
    if sudo -n true 2>/dev/null; then
        echo "setup.sh: installing valgrind libsodium-dev $PKGS"
        export DEBIAN_FRONTEND=noninteractive
        sudo -n apt-get install -y --no-install-recommends valgrind libsodium-dev $PKGS ||
            { sudo -n apt-get update && sudo -n apt-get install -y --no-install-recommends valgrind libsodium-dev $PKGS; } ||
            fail "apt-get install valgrind libsodium-dev $PKGS failed (see stderr)"
        need=$(missing)
    fi
    ;;
esac
[ -z "$need" ] ||
    fail "missing:$need (install a cc, gcc-13, clang-18, binutils, valgrind and libsodium-dev; on Ubuntu 24.04: apt-get install gcc gcc-13 clang-18 binutils valgrind libsodium-dev $PKGS)"

# Toolchain: rustup installs what rust-toolchain.toml names. Either way (with
# rustup or without it), the rustc and cargo that run here must be exactly
# that version: the cached binaries are taken as built by it.
channel=$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' judge/rust-toolchain.toml)
[ -n "$channel" ] || fail "no channel in judge/rust-toolchain.toml"
if command -v rustup >/dev/null 2>&1; then
    (cd judge && rustup toolchain install) || fail "rustup toolchain install failed (see stderr)"
fi
for tool in rustc cargo; do
    got=$(cd judge && "$tool" --version 2>/dev/null) ||
        fail "$tool is not on PATH: install rustup, or Rust $channel"
    case "$got" in
    "$tool $channel "*) ;;
    *) fail "$tool here is '$got', not $channel (judge/rust-toolchain.toml)" ;;
    esac
done

# Key: every source file of judge/ (never target/ or bin/) and of
# reference/, and this script (relative path + content), in a fixed order,
# then the OS and machine (`uname -s`, `uname -m`), the C compilers' and the
# linker's version lines (the reference runners are built and linked here)
# and libsodium's version (ed25519-time links it); independent of location,
# file modes and listing order. The interface header is
# judge/c/include/pqverify.h (a test checks reference/include and
# baseline/include hold the same bytes). In a
# git checkout that tracks judge/ and reference/, only the files git lists
# count, so an untracked or ignored file (.DS_Store, an editor's swap file)
# never changes the key: `git add` a new file before running setup.sh by
# hand. Anywhere else (a copy, a scoring workspace), every file counts. Both
# list the same files of a clean checkout the same way, so they share a
# cache entry.
if [ "$(git rev-parse --is-inside-work-tree 2>/dev/null)" = true ] &&
    git ls-files --error-unmatch judge/Cargo.toml judge/Cargo.lock reference/src/pqverify.c setup.sh >/dev/null 2>&1; then
    sources() {
        git ls-files -z -- judge reference setup.sh | tr '\0' '\n' | while IFS= read -r f; do
            case "$f" in judge/target/* | judge/bin/*) continue ;; esac
            if [ -f "$f" ]; then printf './%s\n' "$f"; fi
        done
    }
else
    sources() {
        find ./judge ./reference \( -path ./judge/target -o -path ./judge/bin \) -prune -o -type f -print
        printf './setup.sh\n'
    }
fi
sodium=$(sed -n 's/^#define SODIUM_VERSION_STRING *"\([^"]*\)".*/\1/p' /usr/include/sodium/version.h 2>/dev/null)
[ -n "$sodium" ] || fail "cannot read libsodium's version from /usr/include/sodium/version.h"
key=$({
    sources | LC_ALL=C sort | tr '\n' '\0' | xargs -0 shasum -a 256 &&
        printf '%s %s\n' "$(uname -s)" "$(uname -m)" &&
        gcc-13 --version | head -n 1 && clang-18 --version | head -n 1 &&
        ld --version | head -n 1 && printf 'libsodium %s\n' "$sodium"
} | shasum -a 256 | cut -c1-16) || fail "cannot hash judge/ and reference/ sources"
case "$key" in
[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
*) fail "bad judge key '$key'" ;;
esac

if [ -n "${CB_PQV_CACHE:-}" ]; then
    cache=$CB_PQV_CACHE
elif [ -n "${XDG_CACHE_HOME:-}" ]; then
    cache=$XDG_CACHE_HOME/cb-pqv-judge
elif [ -n "${HOME:-}" ]; then
    cache=$HOME/.cache/cb-pqv-judge
else
    fail "no cache directory: set CB_PQV_CACHE, XDG_CACHE_HOME or HOME"
fi
mkdir -p "$cache" || fail "cannot create cache directory $cache"
final=$cache/$key
# Trust: the cache directory, and its entry if there is one, must be this
# user's (not a link) and writable by no one else; otherwise another local
# user could have published judge binaries there. An untrusted cache is not
# used: this run builds into a private directory of its own and publishes
# nothing.
trusted_dir() { # $1
    [ -d "$1" ] && [ ! -L "$1" ] || return 1
    # Owner and permission bits: GNU stat, else BSD stat.
    # shellcheck disable=SC2046 # stat's two words
    set -- $(stat -c '%u %a' "$1" 2>/dev/null || stat -f '%u %Lp' "$1" 2>/dev/null) || return 1
    [ "${1:-}" = "$(id -u)" ] && [ $((0${2:-777} & 022)) -eq 0 ]
}
if ! trusted_dir "$cache" || { [ -e "$final" ] && ! trusted_dir "$final"; }; then
    echo "setup.sh: $cache (or its entry $key) is not this user's alone; building privately, publishing nothing" >&2
    private_cache=$(mktemp -d) || fail "mktemp -d failed"
    cache=$private_cache
    final=$cache/$key
fi

# Cache protocol (as plutus-ml-dsa-44's setup.sh). Runs may race on one key
# (preflight runs workspaces concurrently), so:
# - <key>/ is published only by an atomic rename(2) of a complete directory,
#   and a complete <key>/ is never deleted, moved or replaced by any run;
#   a run that finds one (before or after building) installs from it.
# - rename(2) refuses to replace a non-empty directory, so the first run to
#   publish wins and later ones use its entry.
# - A non-empty <key>/ without the binaries can only come from outside
#   interference (never from this script). One run at a time, holding the
#   <key>.repair lock, moves it aside and publishes over it; a run that
#   cannot take the lock installs from its own build instead.
rename() { perl -e 'rename($ARGV[0], $ARGV[1]) or exit 1' "$1" "$2" 2>/dev/null; }

cached=true
src=$final
if ! has_bins "$final"; then
    cached=false
    tmp=$cache/$key.tmp.$$.$RANDOM
    mkdir "$tmp" && mkdir "$tmp/bin" || fail "cannot create $tmp"
    (cd judge && cargo fetch --locked) || fail "cargo fetch --locked failed (see stderr)"
fi
if [ "$cached" = false ] && has_bins "$final"; then
    echo "setup.sh: $key was published by another run while fetching; using it"
    cached=true
fi
if [ "$cached" = false ]; then
    (cd judge && cargo build --locked --offline --release --target-dir "$tmp/target") ||
        fail "cargo build --locked --offline --release failed (see stderr)"
    for b in $BINS; do
        cp "$tmp/target/release/$b" "$tmp/bin/$b" && chmod 755 "$tmp/bin/$b" ||
            fail "cannot copy $b into the cache"
    done
    rm -rf "$tmp/target" # only the binaries are kept
    gcc-13 -std=c99 -O2 -Wall -Wextra -Werror judge/c/ed25519_time.c -o "$tmp/bin/ed25519-time" -lsodium &&
        chmod 755 "$tmp/bin/ed25519-time" ||
        fail "cannot build judge/c/ed25519_time.c against libsodium (see stderr)"
    "$tmp/bin/ed25519-time" 1 >/dev/null || fail "ed25519-time does not run (see stderr)"
    gcc-13 -std=c99 -O2 -Wall -Wextra -Werror judge/c/pqvbox.c -o "$tmp/bin/pqvbox" &&
        chmod 755 "$tmp/bin/pqvbox" || fail "cannot build judge/c/pqvbox.c (see stderr)"
    # The reference's runners: the same build (policy, flags, object checks)
    # a candidate gets, from reference/src.
    mkdir "$tmp/bin/ref" || fail "cannot create $tmp/bin/ref"
    "$tmp/bin/cbuild" reference/src "$tmp/bin/ref" ||
        fail "cannot build the reference's runners from reference/src (see stderr)"
    if rename "$tmp" "$final"; then
        echo "setup.sh: published $key"
        tmp=""
    elif has_bins "$final"; then
        echo "setup.sh: $key was published by another run; using it"
    elif mkdir "$final.repair" 2>/dev/null; then
        lock=$final.repair
        # Under the lock an incomplete <key>/ stays incomplete (no plain
        # rename can replace a non-empty directory), so what is moved aside
        # here is never a published entry.
        trash=$cache/$key.trash.$$.$RANDOM
        if ! has_bins "$final" && rename "$final" "$trash"; then
            if rename "$tmp" "$final"; then
                echo "setup.sh: replaced an incomplete $key"
                tmp=""
            fi
            rm -rf "$trash"
        fi
        rmdir "$lock"
        lock=""
    fi
    if [ -n "$tmp" ] && ! has_bins "$final"; then
        echo "setup.sh: $key is incomplete and being repaired elsewhere; using this run's build"
        src=$tmp
    fi
fi

mkdir -p judge/bin/ref && chmod 755 judge/bin judge/bin/ref || fail "cannot create judge/bin/ref"
for b in $BINS $EXTRA; do
    cp "$src/bin/$b" "judge/bin/$b.tmp.$$" && chmod 755 "judge/bin/$b.tmp.$$" &&
        mv -f "judge/bin/$b.tmp.$$" "judge/bin/$b" || fail "cannot install $b into judge/bin"
done
for r in $RUNNERS; do
    cp "$src/bin/ref/$r" "judge/bin/ref/$r.tmp.$$" && chmod 755 "judge/bin/ref/$r.tmp.$$" &&
        mv -f "judge/bin/ref/$r.tmp.$$" "judge/bin/ref/$r" || fail "cannot install ref/$r into judge/bin"
done

# The launcher's self-test: the reference under each profile, on the first
# eight verify cases, must give the answers of its own sandboxed run, so a
# filter (or Landlock rule) too tight for this host is the judge's failure
# here, never an entrant's at verify or bench. The asan profile wants an
# absolute program path.
ref=$here/judge/bin/ref
st_dir=$(mktemp -d) || fail "mktemp -d failed"
selftest() { # $1: what failed; the rest: the self-test
    what=$1
    shift
    "$@" || {
        rm -rf "$st_dir"
        fail "$what"
    }
}
answers() { grep -x '[012]' "$1" | tr '\n' ' '; }
judge/bin/cases --raw verify 1 >"$st_dir/all" &&
    head -c $((3764 * 8)) "$st_dir/all" >"$st_dir/cases" ||
    selftest "cannot write the self-test's cases" false
for path in native portable; do
    "$ref/gcc" $path check <"$st_dir/cases" >"$st_dir/want" ||
        selftest "the reference's sandboxed check ($path) failed on this host (see stderr)" false
    want=$(answers "$st_dir/want")
    [ -n "$want" ] || selftest "the reference's sandboxed check ($path) gave no answers" false
    judge/bin/pqvbox asan "$ref/asan" $path check <"$st_dir/cases" >"$st_dir/got" &&
        [ "$(answers "$st_dir/got")" = "$want" ] ||
        selftest "the reference's sanitizer build ($path) failed under judge/bin/pqvbox's asan profile on this host (see stderr)" false
    for tool in memcheck ct callgrind; do
        case $tool in
        memcheck) args="--tool=memcheck --error-exitcode=99 -q $ref/gcc" ;;
        ct) args="--tool=memcheck --error-exitcode=99 --track-origins=yes -q $ref/ct" ;;
        callgrind) args="--tool=callgrind --toggle-collect=pqv_measured --collect-atstart=no --callgrind-out-file=/dev/null $ref/gcc" ;;
        esac
        mkdir -m 700 "$st_dir/vg" && : >"$st_dir/log" && chmod 600 "$st_dir/log" ||
            selftest "cannot make a scratch directory" false
        # Valgrind's log (the launcher's fd 1023): a file outside the
        # scratch directory; the launcher's own stderr after it.
        # shellcheck disable=SC2086 # $args: words
        if ! judge/bin/pqvbox valgrind "$st_dir/vg" "$st_dir/log" $args $path check \
            <"$st_dir/cases" >"$st_dir/got" 2>>"$st_dir/log" ||
            [ "$(answers "$st_dir/got")" != "$want" ] ||
            { [ $tool = callgrind ] &&
                [ "$(grep -c '^==[0-9]*== Collected : [0-9][0-9]*$' "$st_dir/log")" != 1 ]; }; then
            cat "$st_dir/log" >&2
            selftest "the reference under Valgrind ($tool, $path) failed under judge/bin/pqvbox's valgrind profile on this host (see stderr)" false
        fi
        rm -rf "$st_dir/vg"
    done
done
case "$RUNNERS" in *gcc-aarch64*)
    "$ref/gcc" portable check <"$st_dir/cases" >"$st_dir/want" &&
        judge/bin/pqvbox qemu "$ref/gcc-aarch64" native check-plain <"$st_dir/cases" >"$st_dir/got" &&
        [ -n "$(answers "$st_dir/want")" ] &&
        [ "$(answers "$st_dir/got")" = "$(answers "$st_dir/want")" ] ||
        selftest "the emulated aarch64 run of the reference failed under judge/bin/pqvbox's qemu profile on this host (see stderr)" false
    ;;
esac
rm -rf "$st_dir"
echo "setup.sh: the launcher's self-test passed ($(judge/bin/pqvbox landlock) on this kernel)"

secs=$(($(date +%s) - start))
printf '{"ok": true, "judge": "%s", "cached": %s, "secs": %s}\n' "$key" "$cached" "$secs" >&3
