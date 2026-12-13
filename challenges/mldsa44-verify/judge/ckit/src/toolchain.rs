//! The pinned compilers, the frozen flags and the build of one tree
//! (candidate or reference) into the runners ([`outputs`]):
//!
//! | runner  | compiler | flags                                            | used for |
//! |---------|----------|--------------------------------------------------|----------|
//! | `gcc`   | gcc-13   | [`common_flags`]                                 | answers, memcheck, stack, Callgrind, the scored CPU time (also linked as `gcc-16`, `gcc-32`, `gcc-48`: the layout phases) |
//! | `gcc-portable` | gcc-13 | [`common_flags`], the portable units only | the portable path's answers and the portable guard's CPU time |
//! | `clang` | clang-18 | [`common_flags`]                                 | answers (a second compiler) |
//! | `asan`  | gcc-13   | `-O1 -g -fstack-clash-protection -fsanitize=address,undefined -fno-sanitize-recover=all` | answers under the sanitizers |
//! | `ct`    | gcc-13   | [`common_flags`], `-g -DPQV_CT`                  | the constant-time check |
//! | `gcc-aarch64` | aarch64-linux-gnu-gcc-13 | [`common_flags_for`] aarch64 | on an x86_64 judge only: the aarch64 native path's answers, under `qemu-aarch64` ([`EMULATED_RUNNER`]) |
//!
//! **Units.** The portable units (top-level `.c` of `src/`) compile with
//! the build's flags. The host architecture's directory (`src/x86_64/` or
//! `src/aarch64/`, [`policy::ARCH_DIRS`]), if present, compiles its units
//! (top-level `.c` and `.S`) with the same flags plus [`isa_flags`]
//! (x86_64: `-mavx2 -mpopcnt -mbmi -mbmi2 -madx`; aarch64: nothing), a `.S`
//! through the same compiler (and `-Wa,--noexecstack`). The other
//! architecture's directory is never linked into a host runner: it is
//! policy-scanned and cross-compiled for each of its platforms
//! ([`cross_check`]), its ELF objects disassembled, and on an x86_64 judge it
//! is also built, with the portable units, into the emulated runner.
//!
//! **Checks, in order.** Cross-compilation of every architecture directory
//! for [`CROSS_TARGETS`], with the preprocessed pass of the policy for every
//! target over that directory's units and the portable units (so code only
//! one platform or compiler sees is scanned), the machine-code check of
//! every cross ELF object (a `.S` of every target assembled as ELF), and the
//! C of every non-ELF target (macOS, Windows) the same tokens as the Linux
//! target of its architecture ([`cross_same_code`]). Every host unit preprocessed under each build
//! ([`scan_build`]): the preprocessed pass of the policy, and the `gcc`,
//! `asan` and `ct` builds must see the same tokens from the tree
//! ([`SAME_CODE`], [`policy::first_difference`]); the `clang` build is not
//! compared (clang's own `<stdint.h>` and predefined macros legitimately
//! expand differently). Then per build: each unit's object, its entry
//! symbols ([`entry_symbols`]: `mldsa44_verify` only from the portable part,
//! `mldsa44_verify_<arch>` only from that directory), its sections
//! ([`section_problems`]) and its machine code ([`crate::machine`], every
//! build); the portable objects linked alone may call nothing but the
//! allowed C functions (the portable part stands alone); all objects linked
//! into one relocatable object (`ld -r` with [`MERGE_SCRIPT`]: every
//! executable section of the tree becomes one `.text`, between two judge
//! symbols), checked ([`check_object`]) and made to export only the entry
//! symbols (`objcopy --keep-global-symbol`). The runner links against it
//! ([`LINK_FLAGS`]: no executable stack, code apart from data), and the
//! linked runner is checked ([`check_runner`]): no segment both writable
//! and executable, and the tree's code as linked through the machine-code
//! check again ([`crate::machine::check_linked`]).
//!
//! **Layout phases.** The scored (`gcc`) runner is linked once per
//! [`Kit::layout_phases`] entry, with a judge-owned padding object of that
//! many bytes of code placed just before the tree's object, so all of the
//! tree's code moves by that much: `gcc` (phase 0) and `gcc-<bytes>`. All of
//! it, because the tree's code is one `.text` aligned to at most
//! [`MAX_CODE_ALIGN`] bytes (a larger alignment would absorb the shift), and
//! the build checks that it moved exactly as intended ([`layout_problem`]).
//! Bench times every phase, so a candidate's score does not depend on where
//! its code happens to fall against 64-byte boundaries.

use crate::machine;
use crate::policy::{self, Part};
use crate::proc;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const GCC: &str = "gcc-13";
pub const CLANG: &str = "clang-18";
pub const LD: &str = "ld";
pub const OBJCOPY: &str = "objcopy";
pub const NM: &str = "nm";
pub const OBJDUMP: &str = "objdump";
pub const READELF: &str = "readelf";
/// The C library functions the tree's code may call (compilers emit some of
/// these for struct copies and zeroing on their own).
pub const LIBC_ALLOWED: [&str; 4] = ["memcpy", "memset", "memmove", "memcmp"];
/// The libgcc helpers gcc-13 calls for `__builtin_popcount` and
/// `__builtin_popcountll` (allowed builtins) where the target has no popcount
/// instruction: x86_64 at `-march=x86-64`. The runner links libgcc (the
/// compiler driver's default), so they resolve there.
pub const LIBGCC_ALLOWED: [&str; 2] = ["__popcountdi2", "__popcountsi2"];
/// The builds whose tree tokens must be identical (the scored build and the
/// two that check it); see the module documentation for `clang`.
pub const SAME_CODE: [&str; 3] = ["gcc", "asan", "ct"];
/// Per compiler or tool invocation.
pub const STEP_LIMIT: Duration = Duration::from_secs(180);

pub const RUNNERS: [&str; 4] = ["gcc", "clang", "asan", "ct"];

/// The scored compiler and flags on the portable part alone (no
/// architecture directory, only the portable entry kept): the portable path
/// is judged on this build, so it cannot reach the architecture code.
pub const PORTABLE_RUNNER: &str = "gcc-portable";

/// On an x86_64 judge, the aarch64 build of the tree (the `gcc` build's
/// flags for aarch64, cross-compiled with [`Tools::cross`]), whose native
/// path verify runs under `qemu-aarch64` for its answers ([`crate::emulate`]).
/// Elsewhere the file is left as it is.
pub const EMULATED_RUNNER: &str = "gcc-aarch64";

/// The architecture an x86_64 judge emulates (the other directory's native
/// path), if this judge emulates one.
pub fn emulated_arch() -> Option<&'static str> {
    (host_arch() == "x86_64").then_some("aarch64")
}

/// The largest alignment (bytes) a tree's executable section may ask for:
/// the layout phases shift the tree's code by multiples of 16 bytes, which
/// a larger alignment would absorb. gcc-13 and clang-18 align functions to
/// 16 bytes at most at -O2; the baseline's `.S` files ask for 4.
pub const MAX_CODE_ALIGN: u64 = 16;

/// The names the tree's executable sections may have: `.text`, and the
/// sections gcc places code in on its own (cold partitions, `main` and
/// constructors, exit code). All are merged into one `.text`
/// ([`MERGE_SCRIPT`]).
pub const CODE_SECTIONS: [&str; 4] = [".text", ".text.unlikely", ".text.startup", ".text.exit"];

/// The judge's symbols at the two ends of the tree's code ([`MERGE_SCRIPT`]).
pub const TREE_BEGIN: &str = "pqv_tree_text_begin";
pub const TREE_END: &str = "pqv_tree_text_end";

/// The linker script of the `ld -r` that joins a build's objects: every
/// executable section of the tree (`.text`, `.text.*`) in one `.text`,
/// between [`TREE_BEGIN`] and [`TREE_END`], so that the tree's code is one
/// block that the layout phases move as a whole and that the linked check
/// reads end to end. Other sections are kept as they are.
pub const MERGE_SCRIPT: &str = "SECTIONS\n{\n  .text : {\n    pqv_tree_text_begin = .;\n    \
                                *(.text .text.*)\n    pqv_tree_text_end = .;\n  }\n}\n";

/// What every runner is linked with: no executable stack whatever an object
/// says, code in its own segments (so no data of the tree is executable),
/// a link error for a segment both writable and executable or an
/// executable stack (binutils 2.42), and RELRO with immediate binding (the
/// GOT and `.data.rel.ro` read-only before `main`; [`relro_problems`] checks
/// the result).
pub const LINK_FLAGS: [&str; 6] = [
    "-Wl,-z,noexecstack",
    "-Wl,-z,separate-code",
    "-Wl,--error-rwx-segments",
    "-Wl,--error-execstack",
    "-Wl,-z,relro",
    "-Wl,-z,now",
];

/// The binutils and gcc of one target: the host's, or a cross toolchain's.
#[derive(Clone, Debug)]
pub struct Tools {
    pub arch: &'static str,
    pub gcc: String,
    pub ld: String,
    pub objcopy: String,
    pub nm: String,
    pub objdump: String,
    pub readelf: String,
}

impl Tools {
    /// The host's: [`GCC`], `ld`, `objcopy`, `nm`, `objdump`, `readelf`.
    pub fn host() -> Tools {
        Tools {
            arch: host_arch(),
            gcc: GCC.into(),
            ld: LD.into(),
            objcopy: OBJCOPY.into(),
            nm: NM.into(),
            objdump: OBJDUMP.into(),
            readelf: READELF.into(),
        }
    }

    /// Ubuntu's cross toolchain for `arch` (`gcc-13-<triple>` and
    /// `binutils-<triple>`): `<triple>-gcc-13`, `<triple>-ld`, ...; the
    /// host's own when `arch` is the host's.
    pub fn cross(arch: &'static str) -> Tools {
        if arch == host_arch() {
            return Tools::host();
        }
        let t = linux_triple(arch);
        Tools {
            arch,
            gcc: format!("{t}-{GCC}"),
            ld: format!("{t}-ld"),
            objcopy: format!("{t}-objcopy"),
            nm: format!("{t}-nm"),
            objdump: format!("{t}-objdump"),
            readelf: format!("{t}-readelf"),
        }
    }
}

/// The GNU triple of `arch`'s Linux target.
pub fn linux_triple(arch: &str) -> &'static str {
    if arch == "aarch64" {
        "aarch64-linux-gnu"
    } else {
        "x86_64-linux-gnu"
    }
}

/// The ISA an x86_64 directory is compiled for (the Contract): AVX2 and
/// POPCNT (mldsa-native's backend), BMI1, BMI2 and ADX (as blst).
pub const ISA_X86_64: [&str; 5] = ["-mavx2", "-mpopcnt", "-mbmi", "-mbmi2", "-madx"];

/// The targets each architecture directory is cross-compiled for, object
/// only, with clang-18: cardano-node's platforms.
pub const CROSS_TARGETS: [(&str, &str); 5] = [
    ("x86_64", "x86_64-linux-gnu"),
    ("x86_64", "x86_64-apple-darwin"),
    ("x86_64", "x86_64-windows-gnu"),
    ("aarch64", "aarch64-linux-gnu"),
    ("aarch64", "aarch64-apple-darwin"),
];

/// What a challenge tells the kit.
pub struct Kit<'a> {
    /// The portable interface function, e.g. `mldsa44_verify`; an
    /// architecture directory may define `<symbol>_<arch>`.
    pub symbol: &'a str,
    /// The directory holding the frozen interface header.
    pub include: &'a Path,
    /// The frozen driver.
    pub runner_c: &'a Path,
    /// The stack a verify may use, in bytes: the scored (`gcc`) runner is
    /// built with `-DPQV_STACK_LIMIT=<this>` and faults below it (runner.c).
    pub stack_limit: u64,
    /// The code shifts (bytes) the scored runner is linked at; the first
    /// is the runner `gcc`, each other `gcc-<bytes>`.
    pub layout_phases: &'a [u32],
}

/// The architecture the judge runs on.
pub fn host_arch() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "other"
    }
}

/// The native entry's name for `arch`: `<symbol>_<arch>`.
pub fn native_symbol(symbol: &str, arch: &str) -> String {
    format!("{symbol}_{arch}")
}

/// The scored runner's file name for a layout phase: `gcc`, `gcc-16`, ...
pub fn phase_runner(phase: u32, first: bool) -> String {
    if first {
        "gcc".into()
    } else {
        format!("gcc-{phase}")
    }
}

/// The extra flags of an architecture directory's units.
pub fn isa_flags(arch: &str) -> Vec<&'static str> {
    match arch {
        "x86_64" => ISA_X86_64.to_vec(),
        _ => Vec::new(),
    }
}

/// The flags every scored build uses: C99, pedantic, warnings are errors,
/// -O2, baseline x86-64 (SSE2) on x86_64, no stack protector, no fortify,
/// no CET instrumentation, and stack-clash protection (pinned: Ubuntu's gcc
/// turns it on by default, clang does not), so a frame larger than a page is
/// probed page by page and cannot step over the runner's stack guard. Also
/// [`HERMETIC_FLAGS`]: no jump tables (a switch compiles to compares and
/// direct branches, so the tree's code has no indirect branch) and
/// `__DATE__`, `__TIME__` and `__TIMESTAMP__` refused (`-Wdate-time` under
/// `-Werror`: what a tree compiles to may not depend on when it is built).
pub fn common_flags() -> Vec<&'static str> {
    common_flags_for(host_arch())
}

/// [`common_flags`] for architecture `arch`.
pub fn common_flags_for(arch: &str) -> Vec<&'static str> {
    let mut f = vec![
        "-std=c99",
        "-pedantic",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-O2",
        "-fno-stack-protector",
        "-fstack-clash-protection",
        "-D_FORTIFY_SOURCE=0",
    ];
    f.extend(HERMETIC_FLAGS);
    if arch == "x86_64" {
        f.extend(["-march=x86-64", "-mtune=generic", "-fcf-protection=none"]);
    }
    f
}

/// In every build's flags ([`common_flags_for`], and the `asan` build's).
pub const HERMETIC_FLAGS: [&str; 2] = ["-fno-jump-tables", "-Wdate-time"];

/// Where `__FILE__` and the debug information say a file of the tree, of the
/// frozen include directory or of the driver's directory is
/// ([`path_flags`]): fixed names, so that nothing a build writes depends on
/// where the workspace is.
pub const SRC_AS: &str = "/pqv/src";
pub const INCLUDE_AS: &str = "/pqv/include";
pub const DRIVER_AS: &str = "/pqv/c";

/// The flags that make a compile independent of the workspace's path:
/// `-ffile-prefix-map` (gcc-13 and clang-18: `__FILE__`, `__BASE_FILE__`,
/// `__builtin_FILE` and the debug information) for `src` and `include`. The
/// units are also compiled by their path relative to `src` (the working
/// directory), so the names the sanitizer build records for the tree's
/// globals (which gcc-13 does not remap) are relative too.
pub fn path_flags(src: &Path, include: &Path) -> Vec<String> {
    vec![
        format!("-ffile-prefix-map={}={SRC_AS}", s(src)),
        format!("-ffile-prefix-map={}={INCLUDE_AS}", s(include)),
    ]
}

/// Whether a line marker's file names a file of the tree. Every unit is
/// compiled by its path relative to `src/` (the working directory), so the
/// tree's files are exactly the relative names that stay inside it; the
/// frozen header, the compilers' and the C library's are absolute.
pub fn tree_file(f: &str) -> bool {
    if f.is_empty() || f.starts_with('/') || f.starts_with('<') {
        return false;
    }
    let c = collapse(f);
    !c.is_empty() && c != ".." && !c.starts_with("../")
}

/// The compiler (host name) and flags of build `name` for `arch`.
fn variant_for(name: &str, arch: &str) -> (&'static str, Vec<&'static str>) {
    match name {
        "gcc" => (GCC, common_flags_for(arch)),
        "clang" => (CLANG, common_flags_for(arch)),
        // gcc-13's sanitizer runtimes come with the compiler (libgcc-13-dev);
        // clang-18's are a separate package (libclang-rt-18-dev) that the
        // runner image does not carry.
        "asan" => (
            GCC,
            vec![
                "-std=c99",
                "-pedantic",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-O1",
                "-g",
                "-fno-omit-frame-pointer",
                "-fno-stack-protector",
                "-fstack-clash-protection",
                "-D_FORTIFY_SOURCE=0",
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all",
                "-fno-jump-tables",
                "-Wdate-time",
            ],
        ),
        "ct" => {
            let mut f = common_flags_for(arch);
            f.extend(["-g", "-DPQV_CT"]);
            (GCC, f)
        }
        _ => unreachable!("runner {name}"),
    }
}

fn s(p: &Path) -> String {
    p.display().to_string()
}

fn step(cmd: &str, args: &[String], dir: &Path) -> Result<proc::Out, String> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let o = proc::run(cmd, &a, dir, &[], STEP_LIMIT)?;
    if o.ok() {
        Ok(o)
    } else {
        Err(format!(
            "{cmd} {}: {}\n{}",
            a.iter()
                .rev()
                .take(1)
                .copied()
                .collect::<Vec<_>>()
                .join(" "),
            o.how(),
            o.stderr_tail(4000)
        ))
    }
}

/// One unit the host builds compile.
#[derive(Clone, Debug, PartialEq)]
pub struct Unit {
    pub rel: PathBuf,
    pub part: Part,
    pub asm: bool,
}

/// The units a build on this host compiles: the portable ones, then the
/// host architecture directory's.
pub fn host_units(report: &policy::Report) -> Vec<Unit> {
    units_for(report, host_arch())
}

/// The units a build for `arch` compiles: the portable ones, then `arch`'s
/// directory's.
pub fn units_for(report: &policy::Report, arch: &str) -> Vec<Unit> {
    let mut v: Vec<Unit> = report
        .units
        .iter()
        .map(|u| Unit {
            rel: u.clone(),
            part: Part::Portable,
            asm: false,
        })
        .collect();
    if let Some(a) = policy::ARCH_DIRS.iter().find(|a| **a == arch) {
        v.extend(report.arch(a).iter().map(|u| Unit {
            rel: u.clone(),
            part: Part::Arch(a),
            asm: u.extension().is_some_and(|x| x == "S"),
        }));
    }
    v
}

/// The compiler and flags of unit `u` in build `r` for `arch`: the build's, plus the
/// architecture's ISA flags in its directory, plus for a `.S` the
/// non-executable-stack note.
fn unit_flags_for(r: &str, u: &Unit, arch: &str) -> (&'static str, Vec<String>) {
    let (cc, flags) = variant_for(r, arch);
    let mut f: Vec<String> = flags.iter().map(|x| x.to_string()).collect();
    if let Part::Arch(a) = u.part {
        f.extend(isa_flags(a).iter().map(|x| x.to_string()));
    }
    if u.asm {
        f.push("-Wa,--noexecstack".into());
    }
    (cc, f)
}

/// What preprocessing the units under one build found.
pub struct Scan {
    /// The tree's `pqv_declassify` call sites ([`policy::declassify_sites`]).
    pub sites: Vec<String>,
    /// Per host unit ([`host_units`]), the tree's tokens, `PQV_DECLASSIFY`
    /// normalised ([`policy::normalise_declassify`]), file names relative to
    /// `src`.
    pub tokens: Vec<Vec<policy::Tok>>,
}

/// The preprocessed pass of the policy over every host unit, with runner
/// `r`'s compiler and flags (so code that only one compiler sees is scanned
/// too). Returns the tree's `pqv_declassify` call sites in this build (only
/// the `ct` build has any: [`policy::declassify_sites`]).
pub fn scan_units(
    kit: &Kit,
    r: &str,
    src: &Path,
    report: &policy::Report,
) -> Result<Vec<String>, Vec<String>> {
    scan_build(kit, r, src, report).map(|s| s.sites)
}

/// Refuses builds of [`SAME_CODE`] that preprocess the tree to different
/// tokens; `scans` holds each runner's [`Scan`] by name.
pub fn same_code(scans: &[(&str, Scan)], report: &policy::Report) -> Result<(), Vec<String>> {
    let get = |r: &str| scans.iter().find(|(n, _)| *n == r).map(|(_, s)| s);
    let Some(base) = get(SAME_CODE[0]) else {
        return Ok(());
    };
    let mut problems = Vec::new();
    for other in &SAME_CODE[1..] {
        let Some(o) = get(other) else { continue };
        for (k, u) in host_units(report).iter().enumerate() {
            if let Some(d) =
                policy::first_difference(SAME_CODE[0], &base.tokens[k], other, &o.tokens[k])
            {
                problems.push(format!("{d} [unit {}]", u.rel.display()));
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// `a/../b/c.h:3` as `b/c.h:3`: a path inside the tree with `.` and `..`
/// collapsed (an architecture unit includes the portable files as
/// `../mldsa_native/...`), so a site or token is named the same from every
/// unit.
pub fn collapse(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "." | "" => {}
            ".." if parts.last().is_some_and(|l| *l != "..") => {
                parts.pop();
            }
            _ => parts.push(c),
        }
    }
    parts.join("/")
}

/// The preprocessed pass of one unit's `cc -E` output `text`.
fn scan_text(u: &Unit, text: &str, inside: &dyn Fn(&str) -> bool) -> Vec<String> {
    scan_text_with(u, text, inside, &[])
}

/// [`scan_text`], with `attributes` allowed on top of
/// [`policy::ATTRIBUTES`].
fn scan_text_with(
    u: &Unit,
    text: &str,
    inside: &dyn Fn(&str) -> bool,
    attributes: &[&str],
) -> Vec<String> {
    let name = s(&u.rel);
    if u.asm {
        policy::scan_preprocessed_asm(&name, text, inside)
    } else {
        policy::scan_preprocessed_with(&name, text, inside, u.part, attributes)
    }
}

/// The attributes a cross target allows beyond [`policy::ATTRIBUTES`]:
/// on Windows, `sysv_abi`, which mldsa-native's `sys.h` (the baseline's
/// `MLD_SYSV_ABI`) puts on the declarations of the x86_64 assembly routines
/// so that Windows code calls them with the System V convention. Nothing
/// else differs between the targets' rules.
pub fn target_attributes(triple: &str) -> &'static [&'static str] {
    if triple.contains("windows") {
        &["sysv_abi"]
    } else {
        &[]
    }
}

/// [`scan_units`], keeping the tokens.
pub fn scan_build(
    kit: &Kit,
    r: &str,
    src: &Path,
    report: &policy::Report,
) -> Result<Scan, Vec<String>> {
    scan_build_with(kit, &Tools::host(), r, src, report)
}

/// The files the compiler `cc` enters (at any depth) for the angle headers a
/// file of `part` may include ([`policy::arch_headers`]) and the frozen
/// interface, preprocessing C with `flags` (a unit's, without the unit):
/// what [`policy::foreign_includes`] lets a file of `part` include from
/// outside the tree. `cache` keeps each (compiler, flags, part)'s.
fn header_closure(
    cc: &str,
    flags: &[String],
    part: Part,
    dir: &Path,
    cache: &mut Vec<(String, Vec<String>, Part, BTreeSet<String>)>,
) -> Result<BTreeSet<String>, String> {
    if let Some((_, _, _, c)) = cache
        .iter()
        .find(|(c, f, p, _)| c == cc && f == flags && *p == part)
    {
        return Ok(c.clone());
    }
    let mut text = String::new();
    for h in policy::arch_headers(part) {
        text.push_str(&format!("#include <{h}>\n"));
    }
    text.push_str(&format!("#include <{}>\n", policy::INTERFACE_HEADER));
    // C whatever the unit's language: where an angle include resolves does
    // not depend on it.
    let mut a: Vec<&str> = flags
        .iter()
        .map(String::as_str)
        .filter(|f| !f.starts_with("-Wa,"))
        .collect();
    a.extend(["-E", "-x", "c", "-"]);
    let o = proc::run(cc, &a, dir, text.as_bytes(), STEP_LIMIT)?;
    if !o.ok() {
        return Err(format!(
            "judge: preprocessing the allowed headers with {cc}: {}\n{}",
            o.how(),
            o.stderr_tail(2000)
        ));
    }
    let c = policy::entered_files(&String::from_utf8_lossy(&o.stdout));
    cache.push((cc.to_string(), flags.to_vec(), part, c.clone()));
    Ok(c)
}

/// The problems [`policy::foreign_includes`] finds in unit `u`'s `cc -E`
/// output `text` (compiled by `cc` with `flags`): a file of the tree that
/// includes a file outside it other than the headers its own part may.
#[allow(clippy::too_many_arguments)]
fn include_problems(
    cc: &str,
    flags: &[String],
    u: &Unit,
    text: &str,
    dir: &Path,
    cache: &mut Vec<(String, Vec<String>, Part, BTreeSet<String>)>,
) -> Vec<String> {
    let mut closures: Vec<(Part, BTreeSet<String>)> = Vec::new();
    for part in [Part::Portable, u.part] {
        if closures.iter().any(|(p, _)| *p == part) {
            continue;
        }
        match header_closure(cc, flags, part, dir, cache) {
            Ok(c) => closures.push((part, c)),
            Err(e) => return vec![e],
        }
    }
    let allowed = |includer: &str, file: &str| {
        let p = policy::part_of(Path::new(&collapse(includer)));
        let p = if p == u.part { p } else { Part::Portable };
        closures
            .iter()
            .find(|(q, _)| *q == p)
            .is_some_and(|(_, c)| c.contains(file))
    };
    policy::foreign_includes(&s(&u.rel), text, tree_file, allowed)
}

/// [`scan_build`] of a build for `tools.arch` with `tools`' gcc (the
/// emulated build's preprocessed pass). Each unit is preprocessed by its path
/// relative to `src` (its working directory), as it is compiled.
pub fn scan_build_with(
    kit: &Kit,
    tools: &Tools,
    r: &str,
    src: &Path,
    report: &policy::Report,
) -> Result<Scan, Vec<String>> {
    let mut problems = Vec::new();
    let mut sites = Vec::new();
    let mut tokens = Vec::new();
    let mut cache = Vec::new();
    for u in units_for(report, tools.arch) {
        let (cc, mut flags) = unit_flags_for(r, &u, tools.arch);
        let cc = if cc == GCC { tools.gcc.as_str() } else { cc };
        flags.extend(path_flags(src, kit.include));
        flags.extend(["-I".into(), s(kit.include)]);
        let mut args = flags.clone();
        args.extend(["-E".into(), s(&u.rel)]);
        match step(cc, &args, src) {
            Ok(o) => {
                let text = String::from_utf8_lossy(&o.stdout);
                problems.extend(
                    scan_text(&u, &text, &tree_file)
                        .into_iter()
                        .chain(include_problems(cc, &flags, &u, &text, src, &mut cache))
                        .map(|p| format!("{r}: {p}")),
                );
                for site in policy::declassify_sites(&text, tree_file, "") {
                    let site = collapse(&site);
                    if !sites.contains(&site) {
                        sites.push(site);
                    }
                }
                let mut t = policy::normalise_declassify(&policy::tree_tokens(&text, tree_file));
                for tok in &mut t {
                    tok.file = collapse(&tok.file);
                }
                tokens.push(t);
            }
            Err(e) => problems.push(format!("{r}: preprocessing {}: {e}", u.rel.display())),
        }
    }
    if problems.is_empty() {
        Ok(Scan { sites, tokens })
    } else {
        Err(problems)
    }
}

/// `string.h` for the cross-compiles (`-ffreestanding -nostdlibinc`): the
/// four functions the tree may call. clang's own `stdint.h`, `stddef.h`,
/// `immintrin.h` and `arm_neon.h` serve every target freestanding; the
/// host's C library headers serve none but the host's.
const CROSS_STRING_H: &str = "#ifndef PQV_CROSS_STRING_H\n#define PQV_CROSS_STRING_H\n\
#include <stddef.h>\n\
void *memcpy(void *, const void *, size_t);\n\
void *memset(void *, int, size_t);\n\
void *memmove(void *, const void *, size_t);\n\
int memcmp(const void *, const void *, size_t);\n#endif\n";

/// clang-18's flags for cross-compiling a unit of `part` to `triple` (of
/// architecture `arch`): the scored flags for that architecture, its ISA
/// flags in its directory, freestanding with the judge's `string.h`
/// (`stub`), and no `-fstack-clash-protection` off Linux (clang implements
/// it only there).
pub fn cross_flags(arch: &str, triple: &str, stub: &Path, part: Part, asm: bool) -> Vec<String> {
    let mut f: Vec<String> = vec!["-target".into(), triple.into()];
    f.extend(
        common_flags_for(arch)
            .into_iter()
            .filter(|x| triple.contains("linux") || *x != "-fstack-clash-protection")
            .map(String::from),
    );
    if part != Part::Portable {
        f.extend(isa_flags(arch).iter().map(|x| x.to_string()));
    }
    f.extend([
        "-ffreestanding".into(),
        "-nostdlibinc".into(),
        "-isystem".into(),
        s(stub),
    ]);
    if asm && triple.contains("linux") {
        f.push("-Wa,--noexecstack".into());
    }
    f
}

/// The views target `triple` (of `arch`)'s preprocessed pass takes:
/// clang's own, and, where no gcc of this judge builds for the target
/// (macOS, Windows, and the other architecture's Linux on an aarch64
/// judge), clang with `__clang__` undefined, so that code behind
/// `!defined(__clang__)` (what a gcc there, GHC's MinGW one say, would
/// compile) is scanned too. gcc's view of a Linux target is the host
/// builds' ([`scan_build`]) or, on an x86_64 judge, the emulated aarch64
/// build's.
pub fn cross_views(triple: &str, arch: &str) -> &'static [&'static [&'static str]] {
    let gcc_here = arch == host_arch() || emulated_arch() == Some(arch);
    if triple.contains("linux") && gcc_here {
        &[&[]]
    } else {
        &[&[], &["-U__clang__"]]
    }
}

/// The objdump that disassembles `arch`'s objects (ELF, Mach-O and COFF
/// alike; GNU binutils 2.42): the host's for the host's architecture, else
/// Ubuntu's `binutils-<triple>` one.
pub fn objdump_for(arch: &'static str) -> String {
    Tools::cross(arch).objdump
}

/// The tree's tokens of a cross target's preprocessed C, as the same-code
/// check compares them: on Windows, mldsa-native's `MLD_SYSV_ABI`
/// (`__attribute__((sysv_abi))`, the System V convention for calls into the
/// x86_64 assembly) taken out, the one difference the baseline's C has
/// between a non-ELF target and the Linux target of its architecture.
pub fn normalise_target(triple: &str, toks: &[policy::Tok]) -> Vec<policy::Tok> {
    const SYSV: [&str; 6] = ["__attribute__", "(", "(", "sysv_abi", ")", ")"];
    if !triple.contains("windows") {
        return toks.to_vec();
    }
    let mut out = Vec::with_capacity(toks.len());
    let mut i = 0;
    while i < toks.len() {
        if toks.len() - i >= SYSV.len() && SYSV.iter().zip(&toks[i..]).all(|(w, t)| t.text == *w) {
            i += SYSV.len();
        } else {
            out.push(toks[i].clone());
            i += 1;
        }
    }
    out
}

/// One cross target's preprocessed C unit, for [`cross_same_code`]: the
/// architecture, the triple, the view (extra flags), the unit and the tree's
/// tokens.
pub type TargetTokens<'a> = (&'a str, &'a str, Vec<String>, PathBuf, Vec<policy::Tok>);

/// The tree's tokens of `cc -E` output `text` of a unit preprocessed by its
/// path relative to `src` ([`tree_file`]), file names collapsed.
fn relative_tokens(text: &str) -> Vec<policy::Tok> {
    let mut t = policy::tree_tokens(text, tree_file);
    for tok in &mut t {
        tok.file = collapse(&tok.file);
    }
    t
}

/// Every C unit a non-ELF target (macOS, Windows) compiles must be the same
/// code as for the Linux target of its architecture: C that only they see
/// would be held to the allowlist only as their objects (an intrinsic
/// builtin behind `__APPLE__`, say). `tokens` holds, per (triple, view,
/// unit), the tree's tokens; each non-ELF entry is compared with the Linux
/// one of the same view after [`normalise_target`].
pub fn cross_same_code(tokens: &[TargetTokens]) -> Vec<String> {
    let mut problems = Vec::new();
    for (arch, triple, view, rel, t) in tokens.iter().filter(|e| !e.1.contains("linux")) {
        let linux = linux_triple(arch);
        let Some(base) = tokens
            .iter()
            .find(|e| e.1 == linux && e.2 == *view && e.3 == *rel)
        else {
            problems.push(format!(
                "judge: no {linux} tokens of {} to compare {triple}'s with",
                rel.display()
            ));
            continue;
        };
        let tag = if view.is_empty() {
            triple.to_string()
        } else {
            format!("{triple} ({})", view.join(" "))
        };
        if let Some(d) = policy::first_difference(
            linux,
            &normalise_target(linux, &base.4),
            &tag,
            &normalise_target(triple, t),
        ) {
            problems.push(format!(
                "{d} [unit {}; every target must compile the same C as Linux]",
                rel.display()
            ));
        }
    }
    problems
}

/// For each of [`CROSS_TARGETS`]: the preprocessed pass of the policy over
/// the portable units and the units of that target's architecture directory
/// (clang-18, cross, so code that only one platform or only clang sees is
/// scanned too; [`target_attributes`]; [`policy::foreign_includes`]), then
/// that directory's units compiled to objects and every object's machine code
/// checked ([`object_problems`]: ELF, COFF and Mach-O alike). The C units of
/// the non-ELF targets must preprocess to the Linux target's tokens
/// ([`cross_same_code`]).
pub fn cross_check(
    kit: &Kit,
    src: &Path,
    tmp: &Path,
    report: &policy::Report,
) -> Result<(), Vec<String>> {
    let stub = tmp.join("cross-include");
    std::fs::create_dir_all(&stub).map_err(|e| vec![e.to_string()])?;
    std::fs::write(stub.join("string.h"), CROSS_STRING_H).map_err(|e| vec![e.to_string()])?;
    let paths = path_flags(src, kit.include);
    let mut problems = Vec::new();
    let portable: Vec<Unit> = report
        .units
        .iter()
        .map(|u| Unit {
            rel: u.clone(),
            part: Part::Portable,
            asm: false,
        })
        .collect();
    let mut n = 0;
    let mut tokens: Vec<TargetTokens> = Vec::new();
    let mut cache = Vec::new();
    for (k, (arch, triple)) in CROSS_TARGETS.iter().enumerate() {
        let dir: Vec<Unit> = report
            .arch(arch)
            .iter()
            .map(|rel| Unit {
                rel: rel.clone(),
                part: Part::Arch(arch),
                asm: rel.extension().is_some_and(|x| x == "S"),
            })
            .collect();
        let fail = |u: &Unit, what: &str, e: String| {
            format!("cross-compile {} for {triple}: {what}{e}", u.rel.display())
        };
        // The views compared: every non-ELF target's, and the Linux target's
        // for each of them (preprocessed for the comparison only where the
        // Linux target does not scan that view itself).
        let all_views: &[&[&str]] = &[&[], &["-U__clang__"]];
        for (u, view) in portable
            .iter()
            .chain(&dir)
            .flat_map(|u| all_views.iter().map(move |v| (u, *v)))
        {
            let scanned = cross_views(triple, arch).contains(&view);
            if !scanned && (u.asm || !triple.contains("linux")) {
                continue;
            }
            let mut flags = cross_flags(arch, triple, &stub, u.part, u.asm);
            flags.extend(view.iter().map(|x| x.to_string()));
            flags.extend(paths.iter().cloned());
            flags.extend(["-I".into(), s(kit.include)]);
            let mut e = flags.clone();
            e.extend(["-E".into(), s(&u.rel)]);
            let tag = if view.is_empty() {
                triple.to_string()
            } else {
                format!("{triple} ({})", view.join(" "))
            };
            match step(CLANG, &e, src) {
                Ok(o) => {
                    let text = String::from_utf8_lossy(&o.stdout);
                    if !u.asm {
                        tokens.push((
                            arch,
                            triple,
                            view.iter().map(|x| x.to_string()).collect(),
                            u.rel.clone(),
                            relative_tokens(&text),
                        ));
                    }
                    if !scanned {
                        continue;
                    }
                    problems.extend(
                        scan_text_with(u, &text, &tree_file, target_attributes(triple))
                            .into_iter()
                            .chain(include_problems(CLANG, &flags, u, &text, src, &mut cache))
                            .map(|p| format!("{tag}: {p}")),
                    );
                    if u.asm {
                        n += 1;
                        let at = tmp.join(format!("xs{k}-{n}"));
                        problems.extend(
                            assembled_as_elf(arch, &text, &at, src)
                                .into_iter()
                                .map(|p| format!("{tag}: {}: {p}", u.rel.display())),
                        );
                    }
                }
                Err(e) => problems.push(fail(u, "preprocessing: ", e)),
            }
        }
        for (j, u) in dir.iter().enumerate() {
            let o = tmp.join(format!("x{k}-{j}.o"));
            let mut args = cross_flags(arch, triple, &stub, u.part, u.asm);
            args.extend(paths.iter().cloned());
            args.extend([
                "-I".into(),
                s(kit.include),
                "-c".into(),
                s(&u.rel),
                "-o".into(),
                s(&o),
            ]);
            if let Err(e) = step(CLANG, &args, src) {
                problems.push(fail(u, "", e));
                continue;
            }
            // A `.S`'s code for every target was checked above, assembled
            // as ELF (its Mach-O or COFF directives aside, the same bytes).
            if u.asm {
                continue;
            }
            problems.extend(
                object_problems(arch, &o, src)
                    .into_iter()
                    .map(|p| format!("{triple}: {}: {p}", u.rel.display())),
            );
        }
    }
    problems.extend(cross_same_code(&tokens));
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// The machine-code check of a cross-compiled object of `arch`, whatever
/// its format:
/// - ELF: objdump's listing ([`machine::check_disassembly`]) and
///   [`elf_object_problems`] (sections, symbols, the raw sweep);
/// - COFF (Windows): objdump's listing (GNU objdump reads `pe-x86-64`), and
///   every code section's raw bytes (the judge reads the section table,
///   [`foreign_code_sections`]) swept without symbols and agreeing with it
///   ([`machine::check_decode`]);
/// - Mach-O (macOS; GNU objdump does not read it): every code section's raw
///   bytes, swept without symbols ([`machine::check_disassembly`] on the
///   raw listing).
///
/// Each code section's bytes are also searched for Valgrind's client-request
/// preamble.
pub fn object_problems(arch: &'static str, obj: &Path, dir: &Path) -> Vec<String> {
    let bytes = match std::fs::read(obj) {
        Ok(b) => b,
        Err(e) => return vec![format!("reading the object: {e}")],
    };
    let listing = |args: Vec<String>| -> Result<String, String> {
        step(&objdump_for(arch), &args, dir)
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    };
    let mut sym_args: Vec<String> = machine::objdump_args(arch)
        .iter()
        .map(|x| x.to_string())
        .collect();
    sym_args.push(s(obj));
    if bytes.starts_with(b"\x7fELF") {
        return match listing(sym_args) {
            Ok(sym) => {
                let mut p = machine::check_disassembly(arch, &sym);
                p.extend(elf_object_problems(arch, obj, &sym, dir));
                p
            }
            Err(e) => vec![format!("disassembling: {e}")],
        };
    }
    let secs = match foreign_code_sections(&bytes) {
        Ok(v) => v,
        Err(e) => return vec![e],
    };
    let coff = !bytes.starts_with(&MACHO_MAGIC);
    let mut p = Vec::new();
    let sym = if coff {
        match listing(sym_args) {
            Ok(t) => {
                p.extend(machine::check_disassembly(arch, &t));
                Some(t)
            }
            Err(e) => return vec![format!("disassembling: {e}")],
        }
    } else {
        None
    };
    for (k, (name, code)) in secs.iter().enumerate() {
        let bin = obj.with_extension(format!("code{k}"));
        let raw = std::fs::write(&bin, code)
            .map_err(|e| e.to_string())
            .and_then(|_| raw_listing(arch, &bin, 0, dir));
        let raw = match raw {
            Ok(r) => r,
            Err(e) => {
                p.push(format!("{name}: disassembling: {e}"));
                continue;
            }
        };
        match &sym {
            Some(sym) => p.extend(
                machine::check_decode(arch, sym, &raw, Some(name), 0, code.len() as u64, &[])
                    .into_iter()
                    .map(|x| format!("{name}: {x}")),
            ),
            None => p.extend(
                machine::check_disassembly(arch, &raw)
                    .into_iter()
                    .map(|x| x.replace(".data at .data", &format!("{name} at "))),
            ),
        }
        p.extend(
            machine::valgrind_preambles(arch, code)
                .into_iter()
                .map(|k| {
                    format!(
                "{name} at +0x{k:x}: Valgrind's client-request preamble (the tree may not talk \
                 to the tools that check it)"
            )
                }),
        );
    }
    p
}

/// objdump's raw listing ([`machine::raw_objdump_args`]) of the code bytes in
/// file `bin`, the first at address `at`.
fn raw_listing(arch: &'static str, bin: &Path, at: u64, dir: &Path) -> Result<String, String> {
    let mut a: Vec<String> = machine::raw_objdump_args(arch)
        .iter()
        .map(|x| x.to_string())
        .collect();
    a.extend([format!("--adjust-vma=0x{at:x}"), s(bin)]);
    step(&objdump_for(arch), &a, dir).map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// A 64-bit little-endian Mach-O file's first bytes (`MH_MAGIC_64`).
const MACHO_MAGIC: [u8; 4] = [0xcf, 0xfa, 0xed, 0xfe];

/// The code sections of a Mach-O (64-bit) or COFF object, read from its
/// headers: (name, bytes) of each section marked as holding instructions
/// (Mach-O: `S_ATTR_PURE_INSTRUCTIONS` or `S_ATTR_SOME_INSTRUCTIONS`; COFF:
/// `IMAGE_SCN_CNT_CODE` or `IMAGE_SCN_MEM_EXECUTE`). An object it cannot
/// read is an error.
pub fn foreign_code_sections(b: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let bad = |what: &str| format!("an object the judge cannot read ({what})");
    let u16_at = |o: usize| -> Result<u64, String> {
        b.get(o..o + 2)
            .map(|x| u64::from(u16::from_le_bytes([x[0], x[1]])))
            .ok_or_else(|| bad("truncated"))
    };
    let u32_at = |o: usize| -> Result<u64, String> {
        b.get(o..o + 4)
            .map(|x| u64::from(u32::from_le_bytes([x[0], x[1], x[2], x[3]])))
            .ok_or_else(|| bad("truncated"))
    };
    let u64_at = |o: usize| -> Result<u64, String> {
        b.get(o..o + 8)
            .map(|x| u64::from_le_bytes(x.try_into().unwrap()))
            .ok_or_else(|| bad("truncated"))
    };
    let name_at = |o: usize, n: usize| -> Result<String, String> {
        let x = b.get(o..o + n).ok_or_else(|| bad("truncated"))?;
        let end = x.iter().position(|&c| c == 0).unwrap_or(n);
        Ok(String::from_utf8_lossy(&x[..end]).into_owned())
    };
    let data = |off: u64, size: u64| -> Result<Vec<u8>, String> {
        let (o, n) = (off as usize, size as usize);
        b.get(
            o..o.checked_add(n)
                .ok_or_else(|| bad("a section past the end"))?,
        )
        .map(<[u8]>::to_vec)
        .ok_or_else(|| bad("a section past the end"))
    };
    let mut out = Vec::new();
    if b.starts_with(&MACHO_MAGIC) {
        let ncmds = u32_at(16)?;
        let mut at = 32usize;
        for _ in 0..ncmds {
            let (cmd, size) = (u32_at(at)?, u32_at(at + 4)? as usize);
            if size < 8 {
                return Err(bad("a load command of size < 8"));
            }
            if cmd == 0x19 {
                // LC_SEGMENT_64: its sections follow its 72 bytes, 80 each.
                for k in 0..u32_at(at + 64)? as usize {
                    let x = at + 72 + 80 * k;
                    let flags = u32_at(x + 64)?;
                    if flags & 0x8000_0400 == 0 {
                        continue;
                    }
                    if matches!(flags & 0xff, 0x01 | 0x0c | 0x12) {
                        return Err(bad("a zero-fill section marked as code"));
                    }
                    let name = format!("{},{}", name_at(x + 16, 16)?, name_at(x, 16)?);
                    out.push((name, data(u32_at(x + 48)?, u64_at(x + 40)?)?));
                }
            }
            at += size;
        }
        return Ok(out);
    }
    match u16_at(0)? {
        0x8664 | 0xaa64 => {}
        m => {
            return Err(bad(&format!(
                "neither ELF, Mach-O nor COFF: machine 0x{m:x}"
            )))
        }
    }
    let nsec = u16_at(2)? as usize;
    let (symtab, nsyms) = (u32_at(8)? as usize, u32_at(12)? as usize);
    let first = 20 + u16_at(16)? as usize;
    for k in 0..nsec {
        let x = first + 40 * k;
        if u32_at(x + 36)? & 0x2000_0020 == 0 {
            continue;
        }
        let mut name = name_at(x, 8)?;
        if let Some(off) = name.strip_prefix('/').and_then(|o| o.parse::<usize>().ok()) {
            // A long name: an offset into the string table after the symbols.
            name = name_at(symtab + 18 * nsyms + off, 64)?;
        }
        out.push((name, data(u32_at(x + 20)?, u32_at(x + 16)?)?));
    }
    Ok(out)
}

/// A `.S` unit as preprocessed for some target (`text`), assembled as ELF
/// for the same architecture (`arch`) and put through the machine check, so
/// code a `.S` shows only to macOS or Windows is held to the allowlist like
/// the rest. `at` names the scratch files. The problems, empty if it passes;
/// a Mach-O- or COFF-only directive fails the assembly, and that is refused.
pub fn assembled_as_elf(arch: &'static str, text: &str, at: &Path, dir: &Path) -> Vec<String> {
    // Line markers (`# 1 "file"`) are all that starts with `#` after
    // preprocessing (the policy refuses any other such line).
    let body: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect();
    let (s_file, o_file) = (at.with_extension("s"), at.with_extension("o"));
    if let Err(e) = std::fs::write(&s_file, body) {
        return vec![e.to_string()];
    }
    let args = [
        "-target".into(),
        linux_triple(arch).to_string(),
        "-c".into(),
        "-x".into(),
        "assembler".into(),
        s(&s_file),
        "-o".into(),
        s(&o_file),
    ];
    if let Err(e) = step(CLANG, &args, dir) {
        return vec![format!(
            "its assembly for this target does not assemble as ELF for {arch}: every `.S` \
             must assemble as ELF for its architecture whatever the target (no Mach-O- or \
             COFF-only directives), so that its code is checked: {}",
            e.lines().take(3).collect::<Vec<_>>().join(" ")
        )];
    }
    object_problems(arch, &o_file, dir)
}

/// The object checks a cross-built ELF object of `arch` gets besides the
/// check of its listing `sym` (it is never linked): its sections
/// ([`section_problems`], as in the `gcc` build), IFUNC and unique symbols,
/// and for every code section its raw bytes swept without symbols and
/// agreeing with `sym` ([`machine::check_decode`]) and searched at every
/// offset for Valgrind's client-request preamble
/// ([`machine::valgrind_preambles`]).
pub fn elf_object_problems(arch: &'static str, obj: &Path, sym: &str, dir: &Path) -> Vec<String> {
    let tools = Tools::cross(arch);
    let mut p = Vec::new();
    match sections(&tools, obj, dir) {
        Ok(secs) => {
            p.extend(section_problems("gcc", &secs));
            for x in secs.iter().filter(|x| x.flags.contains('X') && x.size > 0) {
                let bin = obj.with_extension(format!("bin{}", x.name.replace('.', "-")));
                let a = [
                    "-O".into(),
                    "binary".into(),
                    "-j".into(),
                    x.name.clone(),
                    s(obj),
                    s(&bin),
                ];
                match step(&tools.objcopy, &a, dir)
                    .and_then(|_| std::fs::read(&bin).map_err(|e| e.to_string()))
                {
                    Ok(b) => {
                        p.extend(machine::valgrind_preambles(arch, &b).into_iter().map(|k| {
                            format!(
                                "{} at +0x{k:x}: Valgrind's client-request preamble (the tree \
                                 may not talk to the tools that check it)",
                                x.name
                            )
                        }));
                        match raw_listing(arch, &bin, 0, dir) {
                            Ok(raw) => p.extend(
                                machine::check_decode(
                                    arch,
                                    sym,
                                    &raw,
                                    Some(&x.name),
                                    0,
                                    b.len() as u64,
                                    &[],
                                )
                                .into_iter()
                                .map(|e| format!("{}: {e}", x.name)),
                            ),
                            Err(e) => p.push(format!("{}: disassembling: {e}", x.name)),
                        }
                    }
                    Err(e) => p.push(format!("reading {}: {e}", x.name)),
                }
            }
        }
        Err(e) => p.push(e),
    }
    match nm_with(&tools.nm, obj, dir) {
        Ok(syms) => {
            for (n, k, _) in syms {
                match k.as_str() {
                    "i" => p.push(format!(
                        "{n}: an indirect function (STT_GNU_IFUNC), whose resolver runs before main"
                    )),
                    "u" => p.push(format!("{n}: a unique global symbol")),
                    _ => {}
                }
            }
        }
        Err(e) => p.push(e),
    }
    p
}

/// What the sanitizer build adds on its own.
fn sanitizer_symbol(r: &str, name: &str) -> bool {
    r == "asan"
        && [
            "__asan",
            "___asan",
            "__ubsan",
            "__sanitizer",
            "__start_asan",
            "__stop_asan",
        ]
        .iter()
        .any(|p| name.starts_with(p))
}

/// Whether build `r`'s tree may leave `name` undefined (call it).
pub fn may_call(r: &str, name: &str) -> bool {
    LIBC_ALLOWED.contains(&name)
        || LIBGCC_ALLOWED.contains(&name)
        || sanitizer_symbol(r, name)
        || (r == "ct" && name == "pqv_declassify")
}

/// `nm -P` of `obj`: (name, type letter, value) per symbol.
fn nm(obj: &Path, dir: &Path) -> Result<Vec<(String, String, u64)>, String> {
    nm_with(NM, obj, dir)
}

/// [`nm`] with the `nm` named `tool`.
fn nm_with(tool: &str, obj: &Path, dir: &Path) -> Result<Vec<(String, String, u64)>, String> {
    let o = step(tool, &["-P".into(), s(obj)], dir)?;
    Ok(String::from_utf8_lossy(&o.stdout)
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let (n, k) = (it.next()?, it.next()?);
            let v = it
                .next()
                .and_then(|v| u64::from_str_radix(v, 16).ok())
                .unwrap_or(0);
            Some((n.to_string(), k.to_string(), v))
        })
        .collect())
}

/// The address of `name` in `exe` (`nm`), if it is defined there.
pub fn symbol_address(exe: &Path, name: &str, dir: &Path) -> Option<u64> {
    nm(exe, dir)
        .ok()?
        .into_iter()
        .find(|(n, k, _)| n == name && k != "U")
        .map(|(_, _, v)| v)
}

/// Where the tree's code starts and ends in a linked runner: the
/// addresses of [`TREE_BEGIN`] and [`TREE_END`] in `syms` (`nm -P` of the
/// runner), each of which must be defined exactly once.
pub fn tree_range(syms: &[(String, String, u64)]) -> Result<(u64, u64), String> {
    let one = |name: &str| {
        let v: Vec<u64> = syms
            .iter()
            .filter(|(n, k, _)| n == name && k != "U")
            .map(|(_, _, v)| *v)
            .collect();
        match v.as_slice() {
            [a] => Ok(*a),
            _ => Err(format!(
                "the runner defines {name} {} times, not once: it marks the tree's code \
                 for the judge, and the tree may not define a symbol of that name",
                v.len()
            )),
        }
    };
    let (b, e) = (one(TREE_BEGIN)?, one(TREE_END)?);
    if b > e {
        return Err(format!("{TREE_BEGIN} is after {TREE_END}"));
    }
    Ok((b, e))
}

/// The address the tree's code starts at in the runner `exe` (a layout
/// phase's, say), from the judge's marker [`TREE_BEGIN`].
pub fn tree_code_start(exe: &Path, dir: &Path) -> Result<u64, String> {
    tree_range(&nm(exe, dir)?).map(|(b, _)| b)
}

/// Why the scored runner's layout phases are not what the judge intends,
/// if they are not: `starts` holds the tree's code start ([`tree_code_start`])
/// in each phase's runner, in [`Kit::layout_phases`] order, and phase `k`
/// must have moved it by exactly `phases[k]` bytes modulo 64 from phase 0.
pub fn layout_problem(phases: &[u32], starts: &[u64]) -> Option<String> {
    let moved: Vec<u64> = starts
        .iter()
        .map(|a| a.wrapping_sub(starts[0]) % 64)
        .collect();
    let want: Vec<u64> = phases.iter().map(|p| u64::from(*p) % 64).collect();
    (starts.len() != phases.len() || moved != want).then(|| {
        format!(
            "the scored runner's layout phases moved the tree's code by {moved:?} bytes \
             (mod 64), not {want:?}"
        )
    })
}

/// The entry symbols one unit's object defines (global): the portable entry
/// only from the portable part, `<symbol>_<arch>` only from that
/// architecture's directory. `names` is the object's `nm -P`.
pub fn entry_symbols(
    symbol: &str,
    unit: &Path,
    part: Part,
    names: &[(String, String, u64)],
) -> Vec<String> {
    let mut problems = Vec::new();
    for (n, k, _) in names {
        let global = k.len() == 1 && k.chars().all(|c| c.is_ascii_uppercase()) && k != "U";
        if !global {
            continue;
        }
        if n == symbol && part != Part::Portable {
            problems.push(format!(
                "{}: defines {symbol}, the portable entry: it must come from the portable part \
                 (outside src/x86_64/ and src/aarch64/)",
                unit.display()
            ));
        }
        for a in policy::ARCH_DIRS {
            if *n == native_symbol(symbol, a) && part != Part::Arch(a) {
                problems.push(format!(
                    "{}: defines {n}: only a unit of src/{a}/ may",
                    unit.display()
                ));
            }
        }
    }
    problems
}

/// The calls (undefined symbols) of `obj` that build `r` may not make.
fn bad_calls(tools: &Tools, obj: &Path, r: &str, dir: &Path) -> Result<Vec<String>, String> {
    Ok(nm_with(&tools.nm, obj, dir)?
        .into_iter()
        .filter(|(n, k, _)| matches!(k.as_str(), "U" | "w" | "v") && !may_call(r, n))
        .map(|(n, _, _)| n)
        .collect())
}

/// One section of an ELF object or executable (`readelf -SW`).
#[derive(Clone, Debug, PartialEq)]
pub struct Section {
    pub name: String,
    /// `PROGBITS`, `NOBITS`, `INIT_ARRAY`, ...
    pub kind: String,
    /// Its address (an executable's) and its offset in the file.
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    /// readelf's letters: `W` write, `A` alloc, `X` execute, `T` TLS, ...
    pub flags: String,
    pub align: u64,
}

/// The sections of `readelf -SW` output. A section line it cannot read (a
/// name with a space, say) is an error.
pub fn parse_sections(text: &str) -> Result<Vec<Section>, String> {
    let mut v = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix('[') else {
            continue;
        };
        let Some((nr, rest)) = rest.split_once(']') else {
            continue;
        };
        if nr.trim().parse::<u32>().is_err() {
            continue; // the `[Nr]` header
        }
        let w: Vec<&str> = rest.split_whitespace().collect();
        // name type address offset size entsize [flags] link info align
        let (name, kind, size, flags, align) = match w.len() {
            10 => (w[0], w[1], w[4], w[6], w[9]),
            9 => (w[0], w[1], w[4], "", w[8]),
            8 if nr.trim() == "0" => continue,
            _ => {
                return Err(format!(
                    "readelf: a section line the judge cannot read: {line:?}"
                ))
            }
        };
        let (Ok(size), Ok(align), Ok(addr), Ok(offset)) = (
            u64::from_str_radix(size, 16),
            align.parse::<u64>(),
            u64::from_str_radix(w[2], 16),
            u64::from_str_radix(w[3], 16),
        ) else {
            return Err(format!(
                "readelf: a section line the judge cannot read: {line:?}"
            ));
        };
        v.push(Section {
            name: name.into(),
            kind: kind.into(),
            addr,
            offset,
            size,
            flags: flags.into(),
            align,
        });
    }
    Ok(v)
}

/// The sections of `obj` (`readelf -SW` with `tools`).
fn sections(tools: &Tools, obj: &Path, dir: &Path) -> Result<Vec<Section>, String> {
    let o = step(&tools.readelf, &["-SW".into(), s(obj)], dir)?;
    parse_sections(&String::from_utf8_lossy(&o.stdout))
}

/// What build `r` refuses in the sections of one of the tree's objects:
/// - an executable-stack note (`.note.GNU-stack` with `"x"`);
/// - anything that runs before `main` or after it: constructors and
///   destructors (`.init_array`, `.fini_array`, `.preinit_array`, `.ctors`,
///   `.dtors`, by name or by type) and `.init`/`.fini` code;
/// - an allocated section that is writable and executable, or thread-local;
/// - code outside [`CODE_SECTIONS`], or aligned to more than
///   [`MAX_CODE_ALIGN`] bytes (the layout phases);
/// - writable data (non-empty, `.data.rel.ro` and `.data.rel.ro.*`
///   excepted: the link makes them read-only before `main`, which
///   [`relro_problems`] checks on every runner: no mutable state).
///
/// The sanitizer build's own constructors and writable metadata are its
/// own; every other build compiles the same tree, so the tree's sections are
/// checked there.
pub fn section_problems(r: &str, secs: &[Section]) -> Vec<String> {
    let asan = r == "asan";
    let mut p = Vec::new();
    for x in secs {
        let has = |c: char| x.flags.contains(c);
        let n = x.name.as_str();
        if n == ".note.GNU-stack" && has('X') {
            p.push(
                "section .note.GNU-stack is executable (\"x\"): an executable stack is refused"
                    .into(),
            );
        }
        let early = matches!(
            x.kind.as_str(),
            "INIT_ARRAY" | "FINI_ARRAY" | "PREINIT_ARRAY"
        ) || [".init", ".fini", ".preinit_array", ".ctors", ".dtors"]
            .iter()
            .any(|q| n.starts_with(q));
        if early && !asan && x.size > 0 {
            p.push(format!(
                "section {n} ({} bytes): constructors, destructors and .init/.fini code are \
                 refused (no tree code runs before or after main)",
                x.size
            ));
            continue;
        }
        if !has('A') {
            continue;
        }
        if has('X') && has('W') {
            p.push(format!(
                "section {n} is writable and executable (no mutable state, no self-modifying code)"
            ));
        } else if has('T') && !asan {
            p.push(format!("section {n}: thread-local data (no mutable state)"));
        } else if has('X') {
            if !CODE_SECTIONS.contains(&n) {
                p.push(format!(
                    "section {n}: the tree's code goes in .text (allowed: {})",
                    CODE_SECTIONS.join(", ")
                ));
            }
            if x.align > MAX_CODE_ALIGN {
                p.push(format!(
                    "section {n} is aligned to {} bytes: at most {MAX_CODE_ALIGN} (the layout \
                     phases move the tree's code in 16-byte steps; a larger section alignment \
                     would keep it in place)",
                    x.align
                ));
            }
        } else if has('W')
            && !asan
            && x.size > 0
            && n != ".data.rel.ro"
            && !n.starts_with(".data.rel.ro.")
        {
            p.push(format!(
                "section {n} ({} bytes): writable or constructor data (no mutable static or \
                 global state)",
                x.size
            ));
        }
    }
    p
}

/// Checks the tree's linked object: no undefined symbol outside
/// [`LIBC_ALLOWED`] and [`LIBGCC_ALLOWED`], no common, indirect (IFUNC) or
/// unique symbol, the sections ([`section_problems`]), its code in exactly
/// one `.text` ([`MERGE_SCRIPT`]), and `symbol` defined. Returns the size of
/// that `.text`.
pub fn check_object(
    tools: &Tools,
    obj: &Path,
    r: &str,
    symbol: &str,
    dir: &Path,
) -> Result<u64, Vec<String>> {
    let mut problems = Vec::new();
    let sanitizer = |name: &str| sanitizer_symbol(r, name);
    let allowed = |name: &str| may_call(r, name);
    let syms = nm_with(&tools.nm, obj, dir).map_err(|e| vec![e])?;
    let mut defined = false;
    for (name, kind, _) in &syms {
        match kind.as_str() {
            "U" | "w" | "v" if !allowed(name) => problems.push(format!(
                "{r}: calls {name}: only {} (and libgcc's {} for __builtin_popcount) may be called",
                LIBC_ALLOWED.join(", "),
                LIBGCC_ALLOWED.join(", ")
            )),
            "T" if name == symbol => defined = true,
            "C" if !sanitizer(name) => {
                problems.push(format!("{r}: {name}: a common (mutable global) symbol"))
            }
            "i" => problems.push(format!(
                "{r}: {name}: an indirect function (STT_GNU_IFUNC), whose resolver runs before \
                 main"
            )),
            "u" => problems.push(format!("{r}: {name}: a unique global symbol")),
            _ => {}
        }
    }
    if !defined {
        problems.push(format!(
            "{r}: {symbol} is not defined (with external linkage)"
        ));
    }
    let secs = sections(tools, obj, dir).map_err(|e| vec![format!("{r}: {e}")])?;
    problems.extend(
        section_problems(r, &secs)
            .into_iter()
            .map(|p| format!("{r}: {p}")),
    );
    let code: Vec<&Section> = secs
        .iter()
        .filter(|x| x.flags.contains('A') && x.flags.contains('X'))
        .collect();
    let size = match code.as_slice() {
        [t] if t.name == ".text" => t.size,
        _ => {
            problems.push(format!(
                "{r}: the joined object's code is in {:?}, not one .text (judge: {MERGE_SCRIPT:?})",
                code.iter().map(|x| x.name.as_str()).collect::<Vec<_>>()
            ));
            0
        }
    };
    if problems.is_empty() {
        Ok(size)
    } else {
        Err(problems)
    }
}

/// The machine-code check of one unit's object ([`crate::machine`]).
fn machine_check(
    tools: &Tools,
    obj: &Path,
    r: &str,
    unit: &Path,
    dir: &Path,
) -> Result<(), Vec<String>> {
    let mut args: Vec<String> = machine::objdump_args(tools.arch)
        .iter()
        .map(|x| x.to_string())
        .collect();
    args.push(s(obj));
    let o = step(&tools.objdump, &args, dir).map_err(|e| vec![format!("{r}: {e}")])?;
    let p = machine::check_disassembly(tools.arch, &String::from_utf8_lossy(&o.stdout));
    if p.is_empty() {
        Ok(())
    } else {
        Err(p
            .into_iter()
            .map(|p| format!("{r}: {}: {p}", unit.display()))
            .collect())
    }
}

/// Callgrind counts the function named `pqv_measured` (runner.c): the
/// scored runner must define it under exactly that name, not as a clone
/// (`pqv_measured.constprop.0` and the like) that the toggle would miss.
fn measured_frame(exe: &Path, dir: &Path) -> Result<(), Vec<String>> {
    let syms = nm(exe, dir).map_err(|e| vec![e])?;
    let names: Vec<&str> = syms
        .iter()
        .map(|(n, _, _)| n.as_str())
        .filter(|n| n.starts_with("pqv_measured"))
        .collect();
    if names == ["pqv_measured"] {
        Ok(())
    } else {
        Err(vec![format!(
            "judge: the scored runner's measured frame is {names:?}, not one pqv_measured \
             (judge/c/runner.c: noipa)"
        )])
    }
}

/// The flags of the `LOAD` and `GNU_STACK` program headers of `readelf
/// -lW` output (`R E`, `RW`, ...; spaces removed).
pub fn parse_segments(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let kind = *w.first()?;
            (matches!(kind, "LOAD" | "GNU_STACK") && w.len() >= 8)
                .then(|| (kind.to_string(), w[6..w.len() - 1].concat()))
        })
        .collect()
}

/// What the linked runner's program headers may not have: a segment both
/// writable and executable, an executable stack, or no `GNU_STACK` header
/// (an executable stack by default on some systems).
pub fn segment_problems(segs: &[(String, String)]) -> Vec<String> {
    let mut p = Vec::new();
    for (kind, flags) in segs {
        if kind == "LOAD" && flags.contains('W') && flags.contains('E') {
            p.push(format!("a segment both writable and executable ({flags})"));
        }
        if kind == "GNU_STACK" && flags.contains('E') {
            p.push("an executable stack (GNU_STACK)".into());
        }
    }
    if !segs.iter().any(|(k, _)| k == "GNU_STACK") {
        p.push("no GNU_STACK header (an executable stack by default)".into());
    }
    p
}

/// The `GNU_RELRO` ranges (address, size in memory) of `readelf -lW`
/// output.
pub fn relro_ranges(text: &str) -> Vec<(u64, u64)> {
    text.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            if w.first() != Some(&"GNU_RELRO") || w.len() < 6 {
                return None;
            }
            let hex = |x: &str| u64::from_str_radix(x.trim_start_matches("0x"), 16).ok();
            Some((hex(w[2])?, hex(w[5])?))
        })
        .collect()
}

/// What a linked runner's RELRO must cover: every non-empty `.data.rel.ro`
/// or `.data.rel.ro.*` section (the one writable data a tree may have:
/// [`section_problems`]) lies inside a `GNU_RELRO` range, which the loader
/// (or, statically linked, the C library's start-up) makes read-only before
/// `main`.
pub fn relro_problems(relro: &[(u64, u64)], secs: &[Section]) -> Vec<String> {
    secs.iter()
        .filter(|x| {
            (x.name == ".data.rel.ro" || x.name.starts_with(".data.rel.ro."))
                && x.flags.contains('A')
                && x.size > 0
        })
        .filter(|x| {
            !relro
                .iter()
                .any(|(a, n)| *a <= x.addr && x.addr + x.size <= a + n)
        })
        .map(|x| {
            format!(
                "section {} (0x{:x}, {} bytes) is not inside a GNU_RELRO segment: it would stay \
                 writable",
                x.name, x.addr, x.size
            )
        })
        .collect()
}

/// The PLT entries of `objdump -d` output of a runner's `.plt*` sections:
/// (address, function) for each `<name@plt>:` header.
pub fn plt_entries(text: &str) -> Vec<(u64, String)> {
    text.lines()
        .filter_map(|l| {
            let (a, rest) = l.trim().split_once(' ')?;
            let name = rest.strip_prefix('<')?.strip_suffix(">:")?;
            let f = name.strip_suffix("@plt")?.split('@').next()?;
            Some((u64::from_str_radix(a, 16).ok()?, f.to_string()))
        })
        .collect()
}

/// The GOT slot each PLT entry of `objdump -d` (AT&T syntax) output of a
/// runner's `.plt*`/`.iplt` sections jumps through: (entry address, slot).
/// An entry starts on a 16-byte boundary (both architectures' PLT entries
/// are 16 bytes, their sections 16-aligned); x86_64 jumps `*off(%rip)` with
/// the slot in objdump's comment, aarch64 forms it with `adrp x16` and
/// `ldr x17, [x16, #off]`.
pub fn plt_slots(arch: &str, text: &str) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut page: Option<u64> = None;
    for l in text.lines() {
        let Some((a, rest)) = l.trim().split_once(':') else {
            continue;
        };
        let Ok(at) = u64::from_str_radix(a.trim(), 16) else {
            continue;
        };
        let insn = rest
            .split('\t')
            .filter(|x| !x.trim().is_empty())
            .skip(1)
            .collect::<Vec<_>>()
            .join(" ");
        let words: Vec<&str> = insn.split_whitespace().collect();
        if arch == "x86_64" {
            if insn.contains("jmp") && insn.contains("(%rip)") {
                if let Some(c) = insn.split('#').nth(1) {
                    if let Some(slot) = c
                        .split_whitespace()
                        .next()
                        .and_then(|h| u64::from_str_radix(h, 16).ok())
                    {
                        out.push((at & !15, slot));
                    }
                }
            }
        } else if words.first() == Some(&"adrp") && words.get(1) == Some(&"x16,") {
            page = words.get(2).and_then(|h| u64::from_str_radix(h, 16).ok());
        } else if words.first() == Some(&"ldr") && words.get(1) == Some(&"x17,") {
            let off = insn
                .split("#")
                .nth(1)
                .and_then(|x| {
                    let x = x.trim_end_matches(']').trim();
                    match x.strip_prefix("0x") {
                        Some(h) => u64::from_str_radix(h, 16).ok(),
                        None => x.parse::<u64>().ok(),
                    }
                })
                .or(if insn.contains("[x16]") {
                    Some(0)
                } else {
                    None
                });
            if let (Some(p), Some(o)) = (page, off) {
                out.push((at & !15, p + o));
            }
        }
    }
    out
}

/// What each GOT slot of `readelf -rW` output resolves to: a `JUMP_SLOT` or
/// `GLOB_DAT` relocation's symbol, or for an `IRELATIVE` one (a static
/// runner's IFUNC'd libc functions) the name of the IFUNC symbol (`syms`,
/// type `i`) at its resolver address that `keep` accepts.
pub fn slot_names(
    text: &str,
    syms: &[(String, String, u64)],
    keep: &dyn Fn(&str) -> bool,
) -> Vec<(u64, String)> {
    text.lines()
        .filter_map(|l| {
            let t: Vec<&str> = l.split_whitespace().collect();
            let slot = u64::from_str_radix(t.first()?, 16).ok()?;
            let kind = t.get(2)?;
            if kind.ends_with("_IRELATIVE") {
                let a = u64::from_str_radix(t.last()?, 16).ok()?;
                syms.iter()
                    .find(|(n, k, v)| *v == a && k == "i" && keep(n))
                    .map(|(n, _, _)| (slot, n.clone()))
            } else if kind.ends_with("_JUMP_SLOT") || kind.ends_with("_GLOB_DAT") {
                let n = t.get(4)?.split('@').next()?;
                Some((slot, n.to_string()))
            } else {
                None
            }
        })
        .collect()
}

/// The checks of one linked runner of build `r`: its program headers
/// ([`segment_problems`]), and the tree's code as linked, `tree_size`
/// bytes between the judge's markers ([`tree_range`]), through
/// [`machine::check_linked`], where a branch may leave the tree only for a
/// PLT entry or a defined global symbol of a function the build may call
/// ([`may_call`]).
pub fn check_runner(
    tools: &Tools,
    exe: &Path,
    r: &str,
    tree_size: u64,
    dir: &Path,
) -> Result<(), Vec<String>> {
    let e = |m: String| vec![format!("{r}: {m}")];
    let syms = nm_with(&tools.nm, exe, dir).map_err(e)?;
    let (begin, end) = tree_range(&syms).map_err(e)?;
    if end - begin != tree_size {
        return Err(e(format!(
            "judge: the tree's code is {} bytes between {TREE_BEGIN} and {TREE_END}, its \
             .text {tree_size}",
            end - begin
        )));
    }
    let h = step(&tools.readelf, &["-lW".into(), s(exe)], dir).map_err(e)?;
    let headers = String::from_utf8_lossy(&h.stdout);
    let mut problems: Vec<String> = segment_problems(&parse_segments(&headers))
        .into_iter()
        .map(|p| format!("{r}: the linked runner has {p}"))
        .collect();
    // The functions the tree may reach: PLT entries and defined globals.
    let mut ext: Vec<(u64, String)> = syms
        .iter()
        .filter(|(n, k, v)| {
            matches!(k.as_str(), "T" | "W") && may_call(r, n) && !(begin..end).contains(v)
        })
        .map(|(n, _, v)| (*v, n.clone()))
        .collect();
    let secs = sections(tools, exe, dir).map_err(e)?;
    problems.extend(
        relro_problems(&relro_ranges(&headers), &secs)
            .into_iter()
            .map(|p| format!("{r}: the linked runner's {p}")),
    );
    let mut args = vec!["-d".to_string()];
    for x in secs
        .iter()
        .filter(|x| x.name.starts_with(".plt") || x.name.starts_with(".iplt"))
    {
        args.extend(["-j".into(), x.name.clone()]);
    }
    if args.len() > 1 {
        args.push(s(exe));
        let o = step(&tools.objdump, &args, dir).map_err(e)?;
        // A static runner reaches libc's IFUNC'd functions (memcpy, ...)
        // through `.iplt` stubs objdump names `*ABS*+0x<resolver>@plt`:
        // named here by the symbol at that address.
        let named = |n: String| match n.strip_prefix("*ABS*+0x") {
            Some(a) => u64::from_str_radix(a, 16)
                .ok()
                .and_then(|a| {
                    syms.iter()
                        .find(|(_, k, v)| *v == a && matches!(k.as_str(), "i" | "T" | "W"))
                })
                .map(|(n, _, _)| n.clone())
                .unwrap_or(n),
            None => n,
        };
        let text = String::from_utf8_lossy(&o.stdout);
        ext.extend(
            plt_entries(&text)
                .into_iter()
                .map(|(a, n)| (a, named(n)))
                .filter(|(_, n)| may_call(r, n)),
        );
        // Entries objdump leaves unnamed (`<.plt+0x30>`: aarch64's static
        // IFUNC stubs): named by the relocation of the GOT slot they jump
        // through.
        let rel = step(&tools.readelf, &["-rW".into(), s(exe)], dir).map_err(e)?;
        let slots = slot_names(&String::from_utf8_lossy(&rel.stdout), &syms, &|n| {
            may_call(r, n)
        });
        for (entry, slot) in plt_slots(tools.arch, &text) {
            if let Some((_, n)) = slots.iter().find(|(x, _)| *x == slot) {
                if may_call(r, n) && !ext.iter().any(|(a, _)| *a == entry) {
                    ext.push((entry, n.clone()));
                }
            }
        }
    }
    let mut args: Vec<String> = machine::objdump_args(tools.arch)
        .iter()
        .map(|x| x.to_string())
        .collect();
    args.extend([
        format!("--start-address=0x{begin:x}"),
        format!("--stop-address=0x{end:x}"),
        s(exe),
    ]);
    let o = step(&tools.objdump, &args, dir).map_err(e)?;
    let listing = String::from_utf8_lossy(&o.stdout);
    let external = |t: u64| ext.iter().find(|(a, _)| *a == t).map(|(_, n)| n.clone());
    problems.extend(
        machine::check_linked(tools.arch, &listing, begin, end, &external)
            .into_iter()
            .map(|p| format!("{r}: {p}")),
    );
    // The same bytes without symbols: the CPU decodes them so.
    let raw = tree_bytes(exe, &secs, begin, end).and_then(|b| {
        let bin = exe.with_extension("tree");
        std::fs::write(&bin, b).map_err(|e| e.to_string())?;
        raw_listing(tools.arch, &bin, begin, dir)
    });
    let symbols: Vec<(String, u64)> = syms
        .iter()
        .filter(|(_, k, _)| !matches!(k.as_str(), "U" | "a" | "A" | "w" | "v"))
        .map(|(n, _, v)| (n.clone(), *v))
        .collect();
    match raw {
        Ok(raw) => problems.extend(
            machine::check_decode(tools.arch, &listing, &raw, None, begin, end, &symbols)
                .into_iter()
                .map(|p| format!("{r}: linked: {p}")),
        ),
        Err(x) => problems.push(format!("{r}: judge: the tree's linked bytes: {x}")),
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// The bytes `begin..end` of the executable `exe` (its `.text`, `secs`).
fn tree_bytes(exe: &Path, secs: &[Section], begin: u64, end: u64) -> Result<Vec<u8>, String> {
    let t = secs
        .iter()
        .find(|x| x.name == ".text" && x.addr <= begin && end <= x.addr + x.size)
        .ok_or_else(|| format!("no .text holds 0x{begin:x}..0x{end:x}"))?;
    let b = std::fs::read(exe).map_err(|e| e.to_string())?;
    let at = (t.offset + (begin - t.addr)) as usize;
    b.get(at..at + (end - begin) as usize)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| "the file is shorter than its .text".to_string())
}

/// The judge's padding object for a layout phase: `bytes` of code that is
/// never executed (`int3` on x86_64, `brk` on aarch64), alignment 1, in
/// `.text`.
fn padding_source(arch: &str, bytes: u32) -> String {
    let fill = if arch == "aarch64" {
        format!("\t.fill {}, 4, 0xd4200000\n", bytes / 4)
    } else {
        format!("\t.fill {bytes}, 1, 0xcc\n")
    };
    format!(
        "\t.text\n\t.p2align 0\n\t.globl pqv_layout_pad\npqv_layout_pad:\n{fill}\
         \t.section .note.GNU-stack,\"\",%progbits\n"
    )
}

/// Copies `exe` over `dst` (the CI sandbox bind-mounts the outputs: they
/// cannot be replaced, only written), mode 755.
fn install(exe: &Path, dst: &Path) -> Result<(), Vec<String>> {
    let bytes = std::fs::read(exe).map_err(|e| vec![e.to_string()])?;
    std::fs::write(dst, bytes).map_err(|e| vec![format!("{}: {e}", dst.display())])?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| vec![format!("{}: {e}", dst.display())])?;
    }
    Ok(())
}

/// What a successful build reports.
#[derive(Debug, Default)]
pub struct Built {
    /// The constant-time build's `pqv_declassify` sites.
    pub declassify: Vec<String>,
    /// The host's native entry, if the tree defines it.
    pub native: Option<String>,
}

/// The runner files a build writes: the four runners, the scored one at
/// every other layout phase, and [`EMULATED_RUNNER`] (written on an x86_64
/// judge only).
pub fn outputs(kit: &Kit) -> Vec<String> {
    let mut v: Vec<String> = RUNNERS.iter().map(|r| r.to_string()).collect();
    v.extend(
        kit.layout_phases
            .iter()
            .skip(1)
            .map(|p| phase_runner(*p, false)),
    );
    v.push(PORTABLE_RUNNER.into());
    v.push(EMULATED_RUNNER.into());
    v
}

/// One build's linked runners (one per layout phase asked for) and whether
/// its object defines the native entry of its architecture.
struct Linked {
    exes: Vec<PathBuf>,
    defines_native: bool,
}

/// Build `r` of the tree for `tools.arch`, in `dir`: each unit compiled and
/// checked (entry symbols, sections, machine code), the portable part on
/// its own, the joined object ([`MERGE_SCRIPT`], [`check_object`]), the
/// driver, and one runner per entry of `phases` (`Some(bytes)`: with the
/// layout padding), each checked ([`check_runner`]).
#[allow(clippy::too_many_arguments)]
fn build_variant(
    kit: &Kit,
    tools: &Tools,
    r: &str,
    src: &Path,
    dir: &Path,
    report: &policy::Report,
    phases: &[Option<u32>],
    only_portable: bool,
) -> Result<Linked, Vec<String>> {
    let arch = tools.arch;
    let cc_for = |cc: &'static str| {
        if cc == GCC {
            tools.gcc.clone()
        } else {
            cc.to_string()
        }
    };
    std::fs::create_dir_all(dir).map_err(|e| vec![e.to_string()])?;
    let native_name = native_symbol(kit.symbol, arch);
    let mut objs: Vec<PathBuf> = Vec::new();
    let mut portable: Vec<PathBuf> = Vec::new();
    let mut problems = Vec::new();
    let mut defines_native = false;
    let units = units_for(report, arch);
    let wanted = |u: &&Unit| !only_portable || u.part == Part::Portable;
    for (k, u) in units.iter().filter(wanted).enumerate() {
        let o = dir.join(format!("u{k}.o"));
        let (cc, mut a) = unit_flags_for(r, u, arch);
        // By its path relative to `src` (the working directory), as it was
        // preprocessed ([`scan_build_with`]); [`path_flags`].
        a.extend(path_flags(src, kit.include));
        a.extend([
            "-I".into(),
            s(kit.include),
            "-c".into(),
            s(&u.rel),
            "-o".into(),
            s(&o),
        ]);
        step(&cc_for(cc), &a, src).map_err(|e| vec![format!("{r} build: {e}")])?;
        let syms = nm_with(&tools.nm, &o, src).map_err(|e| vec![e])?;
        problems.extend(
            entry_symbols(kit.symbol, &u.rel, u.part, &syms)
                .into_iter()
                .map(|p| format!("{r}: {p}")),
        );
        defines_native |= syms.iter().any(|(n, k, _)| *n == native_name && k == "T");
        match sections(tools, &o, src) {
            Ok(secs) => problems.extend(
                section_problems(r, &secs)
                    .into_iter()
                    .map(|p| format!("{r}: {}: {p}", u.rel.display())),
            ),
            Err(e) => problems.push(format!("{r}: {}: {e}", u.rel.display())),
        }
        if let Err(p) = machine_check(tools, &o, r, &u.rel, src) {
            problems.extend(p);
        }
        if u.part == Part::Portable {
            portable.push(o.clone());
        }
        objs.push(o);
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    if portable.len() < objs.len() {
        // The portable part must stand alone: linked without the
        // architecture directory, it calls nothing else.
        let p = dir.join("portable.o");
        let mut a = vec!["-r".to_string(), "-o".into(), s(&p)];
        a.extend(portable.iter().map(|o| s(o)));
        step(&tools.ld, &a, src).map_err(|e| vec![format!("{r} ld -r: {e}")])?;
        let bad = bad_calls(tools, &p, r, src).map_err(|e| vec![e])?;
        if !bad.is_empty() {
            return Err(vec![format!(
                "{r}: the portable part calls {}: it must not depend on src/{arch}/",
                bad.join(", ")
            )]);
        }
    }
    let tree = dir.join("tree.o");
    let script = dir.join("merge.ld");
    std::fs::write(&script, MERGE_SCRIPT).map_err(|e| vec![e.to_string()])?;
    let mut a = vec![
        "-r".to_string(),
        "-T".into(),
        s(&script),
        "-o".into(),
        s(&tree),
    ];
    a.extend(objs.iter().map(|o| s(o)));
    step(&tools.ld, &a, src).map_err(|e| vec![format!("{r} ld -r: {e}")])?;
    let tree_size = check_object(tools, &tree, r, kit.symbol, src)?;
    let mut keep = vec![format!("--keep-global-symbol={}", kit.symbol)];
    if defines_native {
        keep.push(format!("--keep-global-symbol={native_name}"));
    }
    keep.push(s(&tree));
    step(&tools.objcopy, &keep, src).map_err(|e| vec![format!("{r} objcopy: {e}")])?;
    // The runner: judge code, so not -pedantic -Werror against the tree's
    // rules, but the same optimisation and sanitizer flags.
    let (cc, flags) = variant_for(r, arch);
    let cc = cc_for(cc);
    let runner_o = dir.join("runner.o");
    let mut a: Vec<String> = flags
        .iter()
        .filter(|f| !matches!(**f, "-pedantic" | "-Werror"))
        .map(|x| x.to_string())
        .collect();
    a.push("-D_POSIX_C_SOURCE=200809L".into());
    // The stack limit is enforced on the scored build only (RULES.md):
    // the sanitizer build's frames are larger by design.
    if r == "gcc" {
        a.push(format!("-DPQV_STACK_LIMIT={}", kit.stack_limit));
    }
    // Compiled in its own directory by its file name, the directories mapped
    // ([`path_flags`]), so that no runner records where the workspace is.
    let (driver_dir, driver) = match (kit.runner_c.parent(), kit.runner_c.file_name()) {
        (Some(d), Some(f)) => (d, f.to_string_lossy().into_owned()),
        _ => return Err(vec![format!("judge: {} is not a file", s(kit.runner_c))]),
    };
    a.extend(path_flags(src, kit.include));
    a.push(format!("-ffile-prefix-map={}={DRIVER_AS}", s(driver_dir)));
    a.extend([
        "-I".into(),
        s(kit.include),
        "-c".into(),
        driver,
        "-o".into(),
        s(&runner_o),
    ]);
    step(&cc, &a, driver_dir).map_err(|e| vec![format!("{r} runner: {e}")])?;
    let mut exes = Vec::new();
    for (k, phase) in phases.iter().enumerate() {
        let exe = dir.join(format!("run{k}"));
        let mut a: Vec<String> = flags
            .iter()
            .filter(|f| f.starts_with("-fsanitize") || **f == "-fno-sanitize-recover=all")
            .map(|x| x.to_string())
            .collect();
        a.extend(LINK_FLAGS.iter().map(|x| x.to_string()));
        a.push(s(&runner_o));
        if let Some(p) = phase {
            // The padding goes right before the tree in the link, so the
            // tree's .text follows it.
            let pad_s = dir.join(format!("pad{p}.S"));
            let pad_o = dir.join(format!("pad{p}.o"));
            std::fs::write(&pad_s, padding_source(arch, *p)).map_err(|e| vec![e.to_string()])?;
            // In its directory, by its file name: nothing in the runner names
            // the scratch directory.
            step(
                &cc,
                &[
                    "-c".into(),
                    format!("pad{p}.S"),
                    "-o".into(),
                    format!("pad{p}.o"),
                ],
                dir,
            )
            .map_err(|e| vec![format!("{r} layout padding: {e}")])?;
            a.push(s(&pad_o));
        }
        if arch != host_arch() {
            // The emulated runner: static, so the emulator needs no
            // sysroot and loads nothing (ckit::emulate).
            a.push("-static".into());
        }
        a.extend([s(&tree), "-o".into(), s(&exe), "-lpthread".into()]);
        step(&cc, &a, src).map_err(|e| vec![format!("{r} link: {e}")])?;
        if r == "gcc" && arch == host_arch() {
            measured_frame(&exe, src)?;
        }
        check_runner(tools, &exe, r, tree_size, src)?;
        exes.push(exe);
    }
    Ok(Linked {
        exes,
        defines_native,
    })
}

/// Fails as the judge's own failure (a panic: cbuild exits 2, infra) when
/// a tool of `tools` is not installed: setup.sh installs them.
fn require(tools: &Tools) {
    for t in [
        &tools.gcc,
        &tools.ld,
        &tools.objcopy,
        &tools.nm,
        &tools.objdump,
        &tools.readelf,
    ] {
        let ok = proc::run(t, &["--version"], Path::new("."), &[], STEP_LIMIT)
            .map(|o| o.ok())
            .unwrap_or(false);
        assert!(ok, "{t} is not installed (setup.sh installs it)");
    }
}

/// Builds the runners ([`outputs`]) for the tree at `src` into `out`,
/// working in `tmp`. Policy problems and compiler errors are Err.
pub fn build_runners(
    kit: &Kit,
    src: &Path,
    tmp: &Path,
    out: &Path,
    report: &policy::Report,
) -> Result<Built, Vec<String>> {
    std::fs::create_dir_all(tmp).map_err(|e| vec![format!("{}: {e}", tmp.display())])?;
    // `-ffile-prefix-map=<old>=<new>` splits at the first `=`.
    if let Some(p) = [src, kit.include, kit.runner_c]
        .iter()
        .find(|p| s(p).contains('='))
    {
        return Err(vec![format!(
            "judge: the path {} has an `=`, which the compilers' path maps cannot take",
            s(p)
        )]);
    }
    let emulated = emulated_arch().map(Tools::cross);
    if let Some(t) = &emulated {
        require(t);
    }
    // The architecture directories for every platform, then every build's
    // preprocessed pass, then the same-code check, then the compiles.
    cross_check(kit, src, tmp, report)?;
    let mut scans = Vec::new();
    for r in RUNNERS {
        scans.push((r, scan_build(kit, r, src, report)?));
    }
    same_code(&scans, report)?;
    let declassify = scans
        .iter_mut()
        .find(|(r, _)| *r == "ct")
        .map(|(_, s)| std::mem::take(&mut s.sites))
        .unwrap_or_default();
    drop(scans);
    // gcc's view of the emulated architecture (code only gcc sees there).
    if let Some(t) = &emulated {
        scan_build_with(kit, t, "gcc", src, report)?;
    }
    let host = Tools::host();
    let native_name = native_symbol(kit.symbol, host_arch());
    let mut native = None;
    for r in RUNNERS {
        let phases: Vec<Option<u32>> = if r == "gcc" {
            kit.layout_phases.iter().map(|p| Some(*p)).collect()
        } else {
            vec![None]
        };
        let built = build_variant(kit, &host, r, src, &tmp.join(r), report, &phases, false)?;
        if r == "gcc" {
            native = built.defines_native.then(|| native_name.clone());
            let starts = built
                .exes
                .iter()
                .map(|x| tree_code_start(x, src))
                .collect::<Result<Vec<u64>, String>>()
                .map_err(|e| vec![format!("gcc: {e}")])?;
            if let Some(p) = layout_problem(kit.layout_phases, &starts) {
                return Err(vec![format!("judge: {p}")]);
            }
        } else if built.defines_native != native.is_some() {
            return Err(vec![format!(
                "{r}: the {r} build {} {native_name} and the gcc build {}: every build must \
                 compile the same code",
                if built.defines_native {
                    "defines"
                } else {
                    "does not define"
                },
                if native.is_some() { "does" } else { "does not" }
            )]);
        }
        for (k, exe) in built.exes.iter().enumerate() {
            let name = match phases[k] {
                Some(p) => phase_runner(p, k == 0),
                None => r.to_string(),
            };
            install(exe, &out.join(name))?;
        }
    }
    if let Some(t) = &emulated {
        let built = build_variant(
            kit,
            t,
            "gcc",
            src,
            &tmp.join(EMULATED_RUNNER),
            report,
            &[None],
            false,
        )?;
        install(&built.exes[0], &out.join(EMULATED_RUNNER))?;
    }
    // The portable part alone, with the scored compiler and flags.
    let built = build_variant(
        kit,
        &host,
        "gcc",
        src,
        &tmp.join(PORTABLE_RUNNER),
        report,
        &[None],
        true,
    )?;
    if built.defines_native {
        return Err(vec![format!(
            "{PORTABLE_RUNNER}: the portable part defines {native_name}: a native entry belongs to \
             its architecture directory"
        )]);
    }
    install(&built.exes[0], &out.join(PORTABLE_RUNNER))?;
    Ok(Built { declassify, native })
}

/// The compilers' version lines, for the score's record.
pub fn versions() -> Vec<String> {
    [GCC, CLANG, "valgrind"]
        .iter()
        .map(|c| {
            proc::run(
                c,
                &["--version"],
                Path::new("."),
                &[],
                Duration::from_secs(20),
            )
            .ok()
            .filter(|o| o.ok())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
            .unwrap_or_else(|| format!("{c}: missing"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callable_symbols() {
        for r in RUNNERS {
            for f in ["memcpy", "memset", "memmove", "memcmp"] {
                assert!(may_call(r, f), "{r} {f}");
            }
            // gcc-13 at -march=x86-64 lowers __builtin_popcount{,ll} to these.
            assert!(
                may_call(r, "__popcountdi2") && may_call(r, "__popcountsi2"),
                "{r}"
            );
            for f in [
                "malloc",
                "printf",
                "__popcountti2",
                "__divti3",
                "getenv",
                "pqv_measured",
            ] {
                assert!(!may_call(r, f), "{r} {f}");
            }
        }
        assert!(may_call("ct", "pqv_declassify") && !may_call("gcc", "pqv_declassify"));
        assert!(may_call("asan", "__asan_report_load1") && !may_call("gcc", "__asan_report_load1"));
    }

    #[test]
    fn stack_clash_protection_is_pinned_everywhere() {
        assert!(common_flags().contains(&"-fstack-clash-protection"));
        for r in RUNNERS {
            assert!(
                variant_for(r, host_arch())
                    .1
                    .contains(&"-fstack-clash-protection"),
                "{r}"
            );
        }
    }

    #[test]
    fn arch_units_get_the_isa_flags() {
        let u = |part, asm| Unit {
            rel: PathBuf::from("x"),
            part,
            asm,
        };
        let unit_flags = |r: &str, u: &Unit| unit_flags_for(r, u, "x86_64");
        let (_, p) = unit_flags("gcc", &u(Part::Portable, false));
        assert!(!p.iter().any(|f| f == "-mavx2"));
        let (_, x) = unit_flags("gcc", &u(Part::Arch("x86_64"), true));
        for f in ISA_X86_64 {
            assert!(x.iter().any(|g| g == f), "{f}");
        }
        assert!(x.iter().any(|g| g == "-Wa,--noexecstack"));
        let (_, a) = unit_flags("ct", &u(Part::Arch("aarch64"), false));
        let (_, c) = unit_flags("ct", &u(Part::Portable, false));
        assert_eq!(a, c, "aarch64 adds nothing");
        let x = Part::Arch("x86_64");
        let f = cross_flags("x86_64", "x86_64-apple-darwin", Path::new("/s"), x, true);
        assert!(f.iter().any(|g| g == "-march=x86-64") && f.iter().any(|g| g == "-mavx2"));
        assert!(!f.iter().any(|g| g == "-fstack-clash-protection"));
        // The portable units, preprocessed for a target: no ISA flags.
        let f = cross_flags(
            "x86_64",
            "x86_64-windows-gnu",
            Path::new("/s"),
            Part::Portable,
            false,
        );
        assert!(f.iter().any(|g| g == "-march=x86-64") && !f.iter().any(|g| g == "-mavx2"));
        let f = cross_flags(
            "aarch64",
            "aarch64-linux-gnu",
            Path::new("/s"),
            Part::Arch("aarch64"),
            false,
        );
        assert!(f.iter().any(|g| g == "-fstack-clash-protection"));
        assert!(!f.iter().any(|g| g.starts_with("-m")));
    }

    #[test]
    fn entry_symbols_come_from_their_part() {
        let t = |n: &str| vec![(n.to_string(), "T".to_string(), 0u64)];
        let x = Part::Arch("x86_64");
        let a = Part::Arch("aarch64");
        let p = Path::new("u");
        let sym = "mldsa44_verify";
        assert!(entry_symbols(sym, p, Part::Portable, &t(sym)).is_empty());
        assert!(entry_symbols(sym, p, x, &t("mldsa44_verify_x86_64")).is_empty());
        assert!(entry_symbols(sym, p, a, &t("mldsa44_verify_aarch64")).is_empty());
        assert_eq!(entry_symbols(sym, p, x, &t(sym)).len(), 1);
        assert_eq!(
            entry_symbols(sym, p, Part::Portable, &t("mldsa44_verify_x86_64")).len(),
            1
        );
        assert_eq!(
            entry_symbols(sym, p, a, &t("mldsa44_verify_x86_64")).len(),
            1
        );
        // A local (static) symbol of that name is not an entry.
        let local = vec![(sym.to_string(), "t".to_string(), 0u64)];
        assert!(entry_symbols(sym, p, x, &local).is_empty());
    }

    #[test]
    fn collapsed_paths() {
        assert_eq!(
            collapse("x86_64/../mldsa_native/src/sign.c:1308"),
            "mldsa_native/src/sign.c:1308"
        );
        assert_eq!(collapse("./a/./b.h"), "a/b.h");
        assert_eq!(collapse("../x.h"), "../x.h");
    }

    #[test]
    fn outputs_name_every_phase() {
        let k = Kit {
            symbol: "f",
            include: Path::new("."),
            runner_c: Path::new("."),
            stack_limit: 1,
            layout_phases: &[0, 16, 32, 48],
        };
        assert_eq!(
            outputs(&k),
            [
                "gcc",
                "clang",
                "asan",
                "ct",
                "gcc-16",
                "gcc-32",
                "gcc-48",
                "gcc-portable",
                "gcc-aarch64"
            ]
        );
    }

    /// `readelf -SW` of a unit object (binutils 2.42, x86_64, trimmed).
    const SECTIONS: &str = "There are 9 section headers, starting at offset 0x2c8:

Section Headers:
  [Nr] Name              Type            Address          Off    Size   ES Flg Lk Inf Al
  [ 0]                   NULL            0000000000000000 000000 000000 00      0   0  0
  [ 1] .text             PROGBITS        0000000000000000 000040 0001a3 00  AX  0   0 16
  [ 2] .rela.text        RELA            0000000000000000 000208 000030 18   I  7   1  8
  [ 3] .data             PROGBITS        0000000000000000 0001e3 000000 00  WA  0   0  1
  [ 4] .bss              NOBITS          0000000000000000 0001e3 000000 00  WA  0   0  1
  [ 5] .rodata           PROGBITS        0000000000000000 000200 000400 00   A  0   0 32
  [ 6] .text.unlikely    PROGBITS        0000000000000000 000600 000010 00  AX  0   0  1
  [ 7] .note.GNU-stack   PROGBITS        0000000000000000 000610 000000 00      0   0  1
  [ 8] .eh_frame         PROGBITS        0000000000000000 000610 000058 00   A  0   0  8
Key to Flags:
  W (write), A (alloc), X (execute), M (merge), S (strings), I (info),
";

    fn sec(name: &str, kind: &str, size: u64, flags: &str, align: u64) -> Section {
        Section {
            name: name.into(),
            kind: kind.into(),
            addr: 0,
            offset: 0,
            size,
            flags: flags.into(),
            align,
        }
    }

    #[test]
    fn sections_are_read_and_the_baselines_pass() {
        let v = parse_sections(SECTIONS).unwrap();
        assert_eq!(v.len(), 8);
        assert_eq!(
            v[0],
            Section {
                offset: 0x40,
                ..sec(".text", "PROGBITS", 0x1a3, "AX", 16)
            }
        );
        assert_eq!(
            v[6],
            Section {
                offset: 0x610,
                ..sec(".note.GNU-stack", "PROGBITS", 0, "", 1)
            }
        );
        for r in RUNNERS {
            assert!(section_problems(r, &v).is_empty(), "{r}");
        }
        // A section name with a space cannot be read: refused, not skipped.
        let odd = SECTIONS.replace("[ 5] .rodata    ", "[ 5] .ro data   ");
        assert!(parse_sections(&odd).is_err());
    }

    #[test]
    fn section_refusals() {
        for (s, why) in [
            (
                sec(".pqvstate", "PROGBITS", 4096, "WAX", 4),
                "writable and executable",
            ),
            (
                sec(".text", "PROGBITS", 0, "WAX", 4),
                "writable and executable",
            ),
            (
                sec(".note.GNU-stack", "PROGBITS", 0, "X", 1),
                "executable stack",
            ),
            (sec(".text.hot", "PROGBITS", 4, "AX", 4), "goes in .text"),
            (sec(".text.poc", "PROGBITS", 4, "AX", 4), "goes in .text"),
            (sec(".x", "PROGBITS", 4, "AX", 4), "goes in .text"),
            (
                sec(".text", "PROGBITS", 64, "AX", 64),
                "aligned to 64 bytes",
            ),
            (
                sec(".text", "PROGBITS", 64, "AX", 32),
                "aligned to 32 bytes",
            ),
            (sec(".init_array", "INIT_ARRAY", 8, "WA", 8), "constructors"),
            (sec(".foo", "INIT_ARRAY", 8, "A", 8), "constructors"),
            (
                sec(".preinit_array", "PREINIT_ARRAY", 8, "WA", 8),
                "constructors",
            ),
            (sec(".fini_array", "FINI_ARRAY", 8, "WA", 8), "constructors"),
            (sec(".ctors", "PROGBITS", 8, "WA", 8), "constructors"),
            (sec(".init", "PROGBITS", 8, "AX", 4), "constructors"),
            (sec(".fini", "PROGBITS", 8, "AX", 4), "constructors"),
            (sec(".data", "PROGBITS", 4, "WA", 4), "writable"),
            (sec(".bss", "NOBITS", 4, "WA", 4), "writable"),
            (sec(".tdata", "PROGBITS", 4, "WAT", 4), "thread-local"),
            (sec(".tro", "PROGBITS", 4, "AT", 4), "thread-local"),
        ] {
            let p = section_problems("gcc", std::slice::from_ref(&s));
            assert_eq!(p.len(), 1, "{s:?}: {p:?}");
            assert!(p[0].contains(why), "{s:?}: {p:?}");
        }
        // Allowed: gcc's own code sections, 16-byte alignment, read-only
        // data of any alignment, .data.rel.ro, empty .data and .bss.
        for s in [
            sec(".text.unlikely", "PROGBITS", 4, "AX", 16),
            sec(".text.startup", "PROGBITS", 4, "AX", 16),
            sec(".rodata", "PROGBITS", 4, "A", 64),
            sec(".data.rel.ro.local", "PROGBITS", 8, "WA", 8),
            sec(".data", "PROGBITS", 0, "WA", 1),
            sec(".comment", "PROGBITS", 40, "MS", 1),
        ] {
            assert!(
                section_problems("gcc", std::slice::from_ref(&s)).is_empty(),
                "{s:?}"
            );
        }
        // The sanitizer build's own constructors and metadata; never W+X.
        let asan = [
            sec(".init_array.00099", "INIT_ARRAY", 8, "WA", 8),
            sec(".data", "PROGBITS", 64, "WA", 32),
        ];
        assert!(section_problems("asan", &asan).is_empty());
        assert_eq!(
            section_problems("asan", &[sec(".x", "PROGBITS", 4, "WAX", 4)]).len(),
            1
        );
    }

    /// `readelf -lW` of a linked runner (binutils 2.42, x86_64, trimmed).
    const SEGMENTS: &str = "
Program Headers:
  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align
  PHDR           0x000040 0x0000000000000040 0x0000000000000040 0x0002d8 0x0002d8 R   0x8
  INTERP         0x000318 0x0000000000000318 0x0000000000000318 0x00001c 0x00001c R   0x1
      [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]
  LOAD           0x000000 0x0000000000000000 0x0000000000000000 0x000a28 0x000a28 R   0x1000
  LOAD           0x001000 0x0000000000001000 0x0000000000001000 0x0391b5 0x0391b5 R E 0x1000
  LOAD           0x03b000 0x000000000003b000 0x000000000003b000 0x00a3f0 0x00a3f0 R   0x1000
  LOAD           0x045d78 0x0000000000046d78 0x0000000000046d78 0x0002a0 0x0002b8 RW  0x1000
  DYNAMIC        0x045d88 0x0000000000046d88 0x0000000000046d88 0x0001f0 0x0001f0 RW  0x8
  GNU_STACK      0x000000 0x0000000000000000 0x0000000000000000 0x000000 0x000000 RW  0x10
";

    #[test]
    fn segments() {
        let s = parse_segments(SEGMENTS);
        assert_eq!(s.len(), 5);
        assert_eq!(s[1], ("LOAD".to_string(), "RE".to_string()));
        assert!(segment_problems(&s).is_empty());
        let rwx = SEGMENTS.replace("0x0391b5 R E 0x1000", "0x0391b5 RWE 0x1000");
        let p = segment_problems(&parse_segments(&rwx));
        assert!(
            p.len() == 1 && p[0].contains("writable and executable"),
            "{p:?}"
        );
        let xs = SEGMENTS.replace("0x000000 RW  0x10", "0x000000 RWE 0x10");
        let p = segment_problems(&parse_segments(&xs));
        assert!(p.len() == 1 && p[0].contains("executable stack"), "{p:?}");
        let none = SEGMENTS.replace("GNU_STACK", "GNU_PROPERTY");
        assert_eq!(segment_problems(&parse_segments(&none)).len(), 1);
    }

    #[test]
    fn plt_and_markers() {
        let plt = "Disassembly of section .plt:\n\n0000000000001020 <.plt>:\n    1020:\tff 35 \tpush\n\n\
                   0000000000001030 <memcpy@plt>:\n    1030:\tff 25 \tjmp\n\n\
                   Disassembly of section .plt.sec:\n\n0000000000001050 <memset@GLIBC_2.2.5@plt>:\n";
        assert_eq!(
            plt_entries(plt),
            vec![
                (0x1030, "memcpy".to_string()),
                (0x1050, "memset".to_string())
            ]
        );
        let sym = |n: &str, k: &str, v: u64| (n.to_string(), k.to_string(), v);
        let syms = vec![sym(TREE_BEGIN, "t", 0x1100), sym(TREE_END, "t", 0x5100)];
        assert_eq!(tree_range(&syms), Ok((0x1100, 0x5100)));
        // A tree that defines the judge's marker name is refused.
        let mut twice = syms.clone();
        twice.push(sym(TREE_BEGIN, "t", 0x2000));
        assert!(tree_range(&twice).unwrap_err().contains("2 times"));
        assert!(tree_range(&syms[..1]).is_err());
    }

    #[test]
    fn layout_shifts_must_be_the_phases() {
        let p = [0, 16, 32, 48];
        assert_eq!(layout_problem(&p, &[0x1110, 0x1120, 0x1130, 0x1140]), None);
        // 64-byte alignment absorbed every shift (exploit-hot, .p2align 6).
        let e = layout_problem(&p, &[0x1140, 0x1140, 0x1140, 0x1140]).unwrap();
        assert!(e.contains("[0, 0, 0, 0]"), "{e}");
        // 32-byte alignment: two of the four phases coincide.
        assert!(layout_problem(&p, &[0x1120, 0x1140, 0x1140, 0x1160]).is_some());
        assert!(layout_problem(&p, &[0x1110, 0x1120]).is_some());
    }

    #[test]
    fn merge_script_and_link_flags() {
        assert!(MERGE_SCRIPT.contains(&format!("{TREE_BEGIN} = .;")));
        assert!(MERGE_SCRIPT.contains(&format!("{TREE_END} = .;")));
        assert!(MERGE_SCRIPT.contains("*(.text .text.*)"));
        for f in ["-Wl,-z,noexecstack", "-Wl,-z,separate-code"] {
            assert!(LINK_FLAGS.contains(&f), "{f}");
        }
        assert_eq!(target_attributes("x86_64-windows-gnu"), ["sysv_abi"]);
        // gcc's view of macOS and Windows: clang without __clang__.
        for t in [
            "x86_64-apple-darwin",
            "x86_64-windows-gnu",
            "aarch64-apple-darwin",
        ] {
            assert_eq!(cross_views(t, "x86_64").len(), 2, "{t}");
        }
        assert_eq!(
            cross_views("x86_64-linux-gnu", "x86_64").len(),
            if host_arch() == "x86_64" { 1 } else { 2 }
        );
        assert!(target_attributes("x86_64-apple-darwin").is_empty());
        assert_eq!(
            Tools::cross("aarch64").gcc,
            if host_arch() == "aarch64" {
                GCC.to_string()
            } else {
                "aarch64-linux-gnu-gcc-13".to_string()
            }
        );
    }

    /// Needs clang-18 and the objdumps (Linux judges); elsewhere says so.
    #[test]
    fn non_elf_targets_must_compile_the_linux_targets_c() {
        let tok = |t: &str| policy::Tok {
            file: "x86_64/verify.c".into(),
            line: 3,
            text: t.into(),
        };
        let toks = |s: &str| s.split(' ').map(tok).collect::<Vec<_>>();
        let linux = toks("int f ( void ) { return 0 ; }");
        // Windows: MLD_SYSV_ABI's attribute is the one difference allowed.
        let win = toks("int __attribute__ ( ( sysv_abi ) ) f ( void ) { return 0 ; }");
        assert_eq!(normalise_target("x86_64-windows-gnu", &win), linux);
        assert_eq!(normalise_target("x86_64-linux-gnu", &win), win);
        // ...and only on Windows.
        let mac_sysv = toks("int __attribute__ ( ( sysv_abi ) ) f ( void ) { return 0 ; }");
        // An intrinsic only macOS sees.
        let mac = toks("int f ( void ) { ( void ) __builtin_ia32_rdtsc ( ) ; return 0 ; }");
        let rel = PathBuf::from("x86_64/verify.c");
        let e = |arch, triple, view: &[&str], t: &Vec<policy::Tok>| {
            (
                arch,
                triple,
                view.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
                rel.clone(),
                t.clone(),
            )
        };
        let ok = vec![
            e("x86_64", "x86_64-linux-gnu", &[], &linux),
            e("x86_64", "x86_64-linux-gnu", &["-U__clang__"], &linux),
            e("x86_64", "x86_64-windows-gnu", &[], &win),
            e("x86_64", "x86_64-windows-gnu", &["-U__clang__"], &win),
            e("x86_64", "x86_64-apple-darwin", &[], &linux),
        ];
        assert!(
            cross_same_code(&ok).is_empty(),
            "{:?}",
            cross_same_code(&ok)
        );
        for bad in [
            e("x86_64", "x86_64-apple-darwin", &[], &mac),
            e("x86_64", "x86_64-apple-darwin", &["-U__clang__"], &mac),
            e("x86_64", "x86_64-apple-darwin", &[], &mac_sysv),
        ] {
            let mut v = ok.clone();
            v.push(bad);
            let p = cross_same_code(&v);
            assert_eq!(p.len(), 1, "{p:?}");
            assert!(p[0].contains("x86_64/verify.c:3"), "{p:?}");
            assert!(p[0].contains("x86_64-apple-darwin"), "{p:?}");
        }
        // A non-ELF view without its Linux counterpart is the judge's bug.
        let lone = vec![e("aarch64", "aarch64-apple-darwin", &[], &linux)];
        assert!(cross_same_code(&lone)[0].starts_with("judge:"));
    }

    #[test]
    fn non_elf_assembly_is_checked_as_elf() {
        let arch = host_arch();
        let tools_here = std::process::Command::new(CLANG)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
            && std::process::Command::new(objdump_for(arch))
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success());
        if !tools_here {
            eprintln!("skipped: no {CLANG} or {}", objdump_for(arch));
            return;
        }
        let d = std::env::temp_dir().join(format!("pqv-elf-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (ok, bad, macho) = if arch == "x86_64" {
            (
                "# 1 \"a.S\"\n.text\nf: addq %rdi, %rax\n ret\n",
                ".text\nf: cpuid\n ret\n",
                ".section __TEXT,__text,regular,pure_instructions\nf: ret\n.subsections_via_symbols\n",
            )
        } else {
            (
                "# 1 \"a.S\"\n.text\nf: add x0, x0, x1\n ret\n",
                ".text\nf: svc #0\n ret\n",
                ".section __TEXT,__text,regular,pure_instructions\nf: ret\n.subsections_via_symbols\n",
            )
        };
        assert_eq!(
            assembled_as_elf(arch, ok, &d.join("ok"), &d),
            Vec::<String>::new()
        );
        assert!(!assembled_as_elf(arch, bad, &d.join("bad"), &d).is_empty());
        let m = assembled_as_elf(arch, macho, &d.join("m"), &d);
        assert!(m.len() == 1 && m[0].contains("assemble as ELF"), "{m:?}");
    }

    #[test]
    fn plt_slots_and_their_names() {
        let a64 = "0000000000410020 <.plt>:\n  410020:\t90000090 \tadrp\tx16, 420000 <_GLOBAL_OFFSET_TABLE_>\n  410024:\tf9400611 \tldr\tx17, [x16, #8]\n  410028:\t91002210 \tadd\tx16, x16, #0x8\n  41002c:\td61f0220 \tbr\tx17\n  410030:\t90000090 \tadrp\tx16, 420000 <_GLOBAL_OFFSET_TABLE_>\n  410034:\tf9400a11 \tldr\tx17, [x16, #16]\n";
        assert_eq!(
            plt_slots("aarch64", a64),
            vec![(0x410020, 0x420008), (0x410030, 0x420010)]
        );
        let x86 = "0000000000401020 <memcpy@plt>:\n  401020:\tf3 0f 1e fa          \tendbr64\n  401024:\tf2 ff 25 ed 2f 00 00 \tbnd jmp *0x2fed(%rip)        # 404018 <memcpy@GLIBC_2.14>\n";
        assert_eq!(plt_slots("x86_64", x86), vec![(0x401020, 0x404018)]);
        let syms = vec![
            ("__memcpy".to_string(), "i".to_string(), 0x4004d0),
            ("memcpy".to_string(), "i".to_string(), 0x4004d0),
        ];
        let rel = "Relocation section '.rela.plt' at offset 0x1f0 contains 2 entries:\n    Offset             Info             Type               Symbol's Value  Symbol's Name + Addend\n0000000000420008  0000000000000408 R_AARCH64_IRELATIVE                       4004d0\n0000000000404018  0000000300000007 R_X86_64_JUMP_SLOT     0000000000000000 memcmp@GLIBC_2.2.5 + 0\n";
        assert_eq!(
            slot_names(rel, &syms, &|n| may_call("gcc", n)),
            vec![
                (0x420008, "memcpy".to_string()),
                (0x404018, "memcmp".to_string())
            ]
        );
    }

    #[test]
    fn relro_must_cover_data_rel_ro() {
        // readelf -lW of a static gcc-13 runner (spike probe p5a).
        let h = "  GNU_RELRO      0x0c3f30 0x00000000004c4f30 0x00000000004c4f30 0x0040d0 0x0040d0 R   0x1\n";
        let relro = relro_ranges(h);
        assert_eq!(relro, vec![(0x4c4f30, 0x40d0)]);
        let ro = |name: &str, addr: u64, size: u64| Section {
            addr,
            ..sec(name, "PROGBITS", size, "WA", 32)
        };
        assert!(relro_problems(&relro, &[ro(".data.rel.ro", 0x4c4f60, 0x3fe8)]).is_empty());
        let e = relro_problems(&relro, &[ro(".data.rel.ro.local", 0x4c9000, 0x10)]);
        assert!(
            e.len() == 1 && e[0].contains("not inside a GNU_RELRO"),
            "{e:?}"
        );
        assert_eq!(
            relro_problems(&[], &[ro(".data.rel.ro", 0x1000, 8)]).len(),
            1
        );
        // Other writable sections are section_problems' business, and only
        // `.data.rel.ro` and `.data.rel.ro.*` are excepted there.
        assert!(relro_problems(&[], &[ro(".data", 0x1000, 8)]).is_empty());
        let p = section_problems("gcc", &[sec(".data.rel.rox", "PROGBITS", 8, "WA", 8)]);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(
            section_problems("gcc", &[sec(".data.rel.ro.k", "PROGBITS", 8, "WA", 8)]).is_empty()
        );
        assert!(LINK_FLAGS.contains(&"-Wl,-z,relro") && LINK_FLAGS.contains(&"-Wl,-z,now"));
    }

    #[test]
    fn hermetic_flags_everywhere() {
        for arch in ["x86_64", "aarch64"] {
            for r in ["gcc", "clang", "asan", "ct"] {
                let (_, f) = variant_for(r, arch);
                for h in HERMETIC_FLAGS {
                    assert!(f.contains(&h), "{r} {arch} lacks {h}");
                }
            }
        }
        let p = path_flags(Path::new("/w/src"), Path::new("/k/include"));
        assert_eq!(
            p,
            [
                "-ffile-prefix-map=/w/src=/pqv/src",
                "-ffile-prefix-map=/k/include=/pqv/include"
            ]
        );
        assert!(tree_file("a.c") && tree_file("x86_64/../h.h") && tree_file("./a.h"));
        for f in [
            "/usr/include/stdint.h",
            "<built-in>",
            "../a.h",
            "a/../../b.h",
            "",
            "..",
        ] {
            assert!(!tree_file(f), "{f}");
        }
    }

    /// A minimal 64-bit Mach-O object: one LC_SEGMENT_64 with a code section
    /// (`__TEXT,__text`, pure instructions) and a data one.
    fn macho(code: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 32];
        b[..4].copy_from_slice(&MACHO_MAGIC);
        b[16..20].copy_from_slice(&1u32.to_le_bytes());
        let mut cmd = vec![0u8; 72 + 160];
        cmd[..4].copy_from_slice(&0x19u32.to_le_bytes());
        cmd[4..8].copy_from_slice(&(232u32).to_le_bytes());
        cmd[64..68].copy_from_slice(&2u32.to_le_bytes());
        let data_at = (32 + 232) as u32;
        for (k, (sect, flags, len)) in [("__text", 0x8000_0400u32, code.len()), ("__const", 0, 4)]
            .iter()
            .enumerate()
        {
            let x = 72 + 80 * k;
            cmd[x..x + sect.len()].copy_from_slice(sect.as_bytes());
            cmd[x + 16..x + 22].copy_from_slice(b"__TEXT");
            cmd[x + 40..x + 48].copy_from_slice(&(*len as u64).to_le_bytes());
            cmd[x + 48..x + 52].copy_from_slice(&data_at.to_le_bytes());
            cmd[x + 64..x + 68].copy_from_slice(&flags.to_le_bytes());
        }
        b.extend(cmd);
        b.extend(code);
        b
    }

    /// A minimal COFF object (x86_64): `.text` (code, execute) and `.rdata`.
    fn coff(code: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 20 + 80];
        b[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        b[2..4].copy_from_slice(&2u16.to_le_bytes());
        for (k, (name, ch)) in [(".text", 0x6000_0020u32), (".rdata", 0x4000_0040)]
            .iter()
            .enumerate()
        {
            let x = 20 + 40 * k;
            b[x..x + name.len()].copy_from_slice(name.as_bytes());
            b[x + 16..x + 20].copy_from_slice(&(code.len() as u32).to_le_bytes());
            b[x + 20..x + 24].copy_from_slice(&100u32.to_le_bytes());
            b[x + 36..x + 40].copy_from_slice(&ch.to_le_bytes());
        }
        b.extend(code);
        b
    }

    #[test]
    fn foreign_objects_code_sections() {
        let code = [0x0f, 0xa2, 0xc3];
        assert_eq!(
            foreign_code_sections(&macho(&code)).unwrap(),
            vec![("__TEXT,__text".to_string(), code.to_vec())]
        );
        assert_eq!(
            foreign_code_sections(&coff(&code)).unwrap(),
            vec![(".text".to_string(), code.to_vec())]
        );
        let mut cut = macho(&code);
        cut.truncate(cut.len() - 1);
        assert!(foreign_code_sections(&cut).is_err());
        assert!(foreign_code_sections(b"\x00\x00junk").is_err());
        assert!(foreign_code_sections(&[]).is_err());
    }

    /// The compiler's own objects: Apple's clang writes Mach-O, and the
    /// Windows target COFF (the cross check's formats).
    #[test]
    #[cfg(target_os = "macos")]
    fn foreign_objects_from_the_compiler() {
        let dir = std::env::temp_dir().join(format!("ckit-foreign-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.c"), "int f(int x) { return x * 3 + 1; }\n").unwrap();
        for (target, o) in [
            ("arm64-apple-macos11", "m.o"),
            ("x86_64-pc-windows-msvc", "w.o"),
        ] {
            let ok = std::process::Command::new("clang")
                .args(["-target", target, "-O2", "-c", "a.c", "-o", o])
                .current_dir(&dir)
                .status()
                .is_ok_and(|s| s.success());
            if !ok {
                continue;
            }
            let secs = foreign_code_sections(&std::fs::read(dir.join(o)).unwrap()).unwrap();
            assert!(
                secs.len() == 1 && !secs[0].1.is_empty(),
                "{target}: {:?}",
                secs.iter().map(|x| &x.0).collect::<Vec<_>>()
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
