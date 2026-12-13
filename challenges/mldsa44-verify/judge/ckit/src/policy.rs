//! The C source policy (RULES.md), checked before anything is compiled and
//! again on the preprocessed output.
//!
//! **Source pass** ([`scan_tree`]), on every file of the editable tree after
//! line splicing and with comments removed:
//! - only `.c`, `.h` and `.inc` files, and `.S` files in the architecture
//!   directories (and files named `LICENSE`, which are neither scanned nor
//!   includable), at most [`MAX_FILES`], no symlinks, and
//!   no file named [`INTERFACE_HEADER`] (it would shadow the frozen one for
//!   `#include "pqverify.h"` from its directory);
//! - no trigraph (`??=` and friends: C99 turns them into `#`, `\`, ...)
//!   anywhere in a file, comments and literals included (they are replaced
//!   before comments are removed), and no `%:` digraph (another spelling of
//!   `#`) outside comments and literals;
//! - directives only from [`DIRECTIVES`] (no `pragma`, `line`, `embed`,
//!   `include_next`, `import`, `warning`, `ident`, `assert`, no GNU line
//!   markers `# 33 "file"`);
//! - `#include <h>` only for [`ANGLE_HEADERS`]; `#include "p"` only for a file
//!   that exists inside the tree, resolved from the including file's
//!   directory, or for `pqverify.h` (the frozen interface); never a macro;
//! - none of [`BUILD_DETECTION`] (names that tell the builds apart) and none
//!   of [`FILE_PROBES`] (`__has_include` and `__has_include_next`, evaluated
//!   inside `#if`, so they never reach the preprocessed output).
//!
//! **Preprocessed pass** ([`scan_preprocessed`]), on `cc -E` of each top-level
//! `.c`, counting only tokens whose line markers say they come from the tree
//! (so token pasting and macros cannot assemble a refused word, and the
//! system headers' own extensions are not counted):
//! - no `asm`, `__asm`, `__asm__`, `_Pragma`, `#pragma`, `__declspec`,
//!   `__extension__`, `__thread`, `_Thread_local`, `__has_include`,
//!   `__has_include_next`, `__builtin_*` outside [`BUILTINS`], no `__int128`;
//! - `__attribute__((...))` only with names from [`ATTRIBUTES`].
//!
//! **Same code in every checked build** ([`tree_tokens`],
//! [`first_difference`]): the tokens from the tree in the `cc -E` output of
//! the `gcc`, `asan` and `ct` builds (literal contents included) must be
//! identical, once the `ct` build's expansion of `PQV_DECLASSIFY` is written
//! back in the scored build's form ([`normalise_declassify`]). So no
//! predefined macro, stringified expansion or file probe can make the checked
//! builds compile other code than the scored one.
//!
//! **Architecture directories** ([`ARCH_DIRS`]): `src/x86_64/` and
//! `src/aarch64/` hold platform code; everything else is the portable part.
//! Their units are the directory's top-level `.c` and `.S` files (`.S`, GNU
//! assembler run through the C preprocessor, only there). On top of the rules
//! above:
//! - each may include its intrinsics header ([`arch_headers`]:
//!   `immintrin.h` in `x86_64/`, `arm_neon.h` in `aarch64/`), and any file of
//!   the tree by relative path, but not a file of the other architecture's
//!   directory; a portable file may not include a file of either (so the
//!   portable part never sees an intrinsics header);
//! - in their units' preprocessed output, the builtins and `__extension__`
//!   that the compilers' intrinsics headers expand to at the call site
//!   ([`ARCH_BUILTIN_PREFIXES`], [`ARCH_BUILTINS`]) are allowed: the
//!   intrinsic macros of clang's headers (`_mm256_shuffle_epi32`, `vgetq_lane_u32`
//!   ...) are macros, so their expansion is counted as the tree's. What they
//!   compile to is checked on the object ([`crate::machine`]). Inline `asm` stays
//!   refused in every `.c`;
//! - a `.S` file ([`scan_asm`]): a line that starts with `#` must be one of
//!   the allowed directives, as everywhere (so write comments as C comments;
//!   a `#` later in a line is the x86 assembler's comment and is not
//!   checked), no `.include` or `.incbin` (they read files at build time),
//!   no `.reloc` (it rewrites any bytes of the object at link time, where
//!   the object's machine-code check cannot see them), and none of GNU as's
//!   text macros (`.macro`, `.irp`, `.irpc`, `.altmacro`, ...: they can
//!   assemble a directive name below the preprocessor), checked on the
//!   source and again on the preprocessed output; the source rules for
//!   directives, includes and build detection apply as to C.
//!
//! Every `PQV_DECLASSIFY` in the source is reported (file:line) for review.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

pub const ANGLE_HEADERS: [&str; 3] = ["stdint.h", "stddef.h", "string.h"];
pub const DIRECTIVES: [&str; 9] = [
    "include", "define", "undef", "if", "ifdef", "ifndef", "elif", "else", "endif",
];
/// `#error` is allowed too (configuration checks); it only stops a build.
pub const DIRECTIVE_ERROR: &str = "error";
pub const BUILTINS: [&str; 18] = [
    "__builtin_expect",
    "__builtin_unreachable",
    "__builtin_memcpy",
    "__builtin_memset",
    "__builtin_memmove",
    "__builtin_memcmp",
    "__builtin_offsetof",
    "__builtin_bswap16",
    "__builtin_bswap32",
    "__builtin_bswap64",
    "__builtin_clz",
    "__builtin_clzl",
    "__builtin_clzll",
    "__builtin_ctz",
    "__builtin_ctzl",
    "__builtin_ctzll",
    "__builtin_popcount",
    "__builtin_popcountll",
];
pub const ATTRIBUTES: [&str; 9] = [
    "unused",
    "always_inline",
    "noinline",
    "aligned",
    "const",
    "pure",
    "warn_unused_result",
    "noreturn",
    "nonnull",
];
const REFUSED_WORDS: [&str; 13] = [
    // The judge's measured frame: Callgrind toggles collection on any
    // function of this name, so a function of the tree with it could switch
    // counting off inside a verify.
    "pqv_measured",
    "asm",
    "__asm",
    "__asm__",
    "_Pragma",
    "__declspec",
    "__extension__",
    "__thread",
    "_Thread_local",
    "__has_include",
    "__has_include_next",
    "__int128",
    "__int128_t",
];
/// Identifiers that would let the tree compile differently in the
/// constant-time or sanitizer builds than in the scored one (RULES.md: every
/// build compiles the same code). Refused anywhere in the source.
pub const BUILD_DETECTION: [&str; 9] = [
    "PQV_CT",
    "pqv_declassify",
    "__SANITIZE_ADDRESS__",
    "__SANITIZE_THREAD__",
    "__has_feature",
    "__has_extension",
    "__OPTIMIZE__",
    "__OPTIMIZE_SIZE__",
    "__NO_INLINE__",
];
/// Preprocessor operators that look at files at build time. They are
/// evaluated inside `#if` and never reach the `cc -E` output, so the
/// preprocessed pass cannot see them: refused in the source.
pub const FILE_PROBES: [&str; 2] = ["__has_include", "__has_include_next"];
pub const MAX_FILES: usize = 512;
/// The nine trigraphs (C99 5.2.1.1), refused anywhere in a file.
pub const TRIGRAPHS: [&str; 9] = [
    "??=", "??(", "??/", "??)", "??'", "??<", "??!", "??>", "??-",
];
/// The architecture directories of `src/` (the Contract's native parts).
pub const ARCH_DIRS: [&str; 2] = ["x86_64", "aarch64"];
/// In an architecture directory's units' preprocessed output: builtins with
/// these prefixes (what the intrinsics headers' macros expand to).
pub const ARCH_BUILTIN_PREFIXES: [&str; 3] =
    ["__builtin_ia32_", "__builtin_neon_", "__builtin_aarch64_"];
/// ... and these builtins (vector shuffles and conversions in clang's and
/// gcc's intrinsic macros).
pub const ARCH_BUILTINS: [&str; 3] = [
    "__builtin_shufflevector",
    "__builtin_convertvector",
    "__builtin_constant_p",
];
/// GNU as directives refused in a `.S` file (case-insensitive): file reads
/// at build time, text macros that could assemble a directive's name,
/// `.reloc` (a relocation of any type at any offset: bytes the object shows
/// one way and the link writes another), and the ISA selection (`.arch`,
/// `.arch_extension`, `.cpu`: the assembler's defaults are the ISA the rules
/// allow, ARMv8.0 on aarch64).
pub const ASM_REFUSED: [&str; 13] = [
    "include",
    "incbin",
    "macro",
    "endm",
    "irp",
    "irpc",
    "altmacro",
    "purgem",
    "exitm",
    "reloc",
    "arch",
    "arch_extension",
    "cpu",
];

/// Which part of the tree a file belongs to: the portable part, or the
/// architecture directory of that name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Portable,
    Arch(&'static str),
}

/// The part `rel` (a path inside `src/`) belongs to.
pub fn part_of(rel: &Path) -> Part {
    let first = rel
        .components()
        .next()
        .map(|c| c.as_os_str().to_string_lossy().into_owned());
    match first {
        Some(f) if rel.components().count() > 1 => ARCH_DIRS
            .iter()
            .find(|a| **a == f)
            .map_or(Part::Portable, |a| Part::Arch(a)),
        _ => Part::Portable,
    }
}

/// The angle-bracket headers a file of `part` may include: the three C
/// headers, and in an architecture directory its intrinsics header.
pub fn arch_headers(part: Part) -> Vec<&'static str> {
    let mut v = ANGLE_HEADERS.to_vec();
    match part {
        Part::Arch("x86_64") => v.push("immintrin.h"),
        Part::Arch("aarch64") => v.push("arm_neon.h"),
        _ => {}
    }
    v
}

fn is_asm(rel: &Path) -> bool {
    rel.extension().is_some_and(|x| x == "S")
}
pub const INTERFACE_HEADER: &str = "pqverify.h";
/// The one other file name allowed in the tree (a vendored licence).
pub const LICENSE_FILE: &str = "LICENSE";

/// What the source pass found: the top-level `.c` files to compile and the
/// `PQV_DECLASSIFY` uses to list for review.
#[derive(Debug, Default, PartialEq)]
pub struct Report {
    /// The portable units: the top-level `.c` files.
    pub units: Vec<PathBuf>,
    /// Per architecture directory present, its units (top-level `.c` and
    /// `.S`), paths relative to `src/`.
    pub arch_units: Vec<(&'static str, Vec<PathBuf>)>,
    pub declassify: Vec<String>,
}

impl Report {
    /// The units of architecture `arch`'s directory (empty if absent).
    pub fn arch(&self, arch: &str) -> &[PathBuf] {
        self.arch_units
            .iter()
            .find(|(a, _)| *a == arch)
            .map_or(&[], |(_, u)| u.as_slice())
    }
}

/// Joins lines ending in a backslash (translation phase 2), keeping the line
/// count: each spliced newline is re-emitted after the joined line, so
/// reported line numbers stay those of the file.
fn splice(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending = 0;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let mut ahead = chars.clone();
            if ahead.peek() == Some(&'\r') {
                ahead.next();
            }
            if ahead.peek() == Some(&'\n') {
                ahead.next();
                chars = ahead;
                pending += 1;
                continue;
            }
        }
        if c == '\n' {
            out.push('\n');
            for _ in 0..pending {
                out.push('\n');
            }
            pending = 0;
        } else {
            out.push(c);
        }
    }
    out
}

/// Comments become one space; string and character literals are kept when
/// `keep_literals`, else their contents become spaces. Newlines are kept.
/// An unterminated comment or literal is an error.
fn strip(text: &str, keep_literals: bool) -> Result<String, String> {
    let b: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == '/' && b.get(i + 1) == Some(&'*') {
            let mut j = i + 2;
            loop {
                if j + 1 >= b.len() {
                    return Err("unterminated comment".into());
                }
                if b[j] == '*' && b[j + 1] == '/' {
                    break;
                }
                j += 1;
            }
            out.push(' ');
            for &k in &b[i..j] {
                if k == '\n' {
                    out.push('\n');
                }
            }
            i = j + 2;
        } else if c == '/' && b.get(i + 1) == Some(&'/') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
            out.push(' ');
        } else if c == '"' || c == '\'' {
            let mut j = i + 1;
            loop {
                match b.get(j) {
                    None | Some('\n') => return Err("unterminated literal".into()),
                    Some('\\') => j += 2,
                    Some(&d) if d == c => break,
                    _ => j += 1,
                }
            }
            if keep_literals {
                out.extend(&b[i..=j]);
            } else {
                out.push(c);
                out.extend(std::iter::repeat_n(' ', j - i - 1));
                out.push(c);
            }
            i = j + 1;
        } else {
            out.push(c);
            i += 1;
        }
    }
    Ok(out)
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Identifiers in `line`, with their byte offsets.
fn idents(line: &str) -> Vec<(usize, &str)> {
    let mut v = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if is_ident_start(c) && (i == 0 || !is_ident(bytes[i - 1] as char)) {
            let start = i;
            while i < bytes.len() && is_ident(bytes[i] as char) {
                i += 1;
            }
            // Not part of a number (1e10, 0x1fULL).
            let in_number = start > 0 && {
                let mut k = start;
                while k > 0 && (is_ident(bytes[k - 1] as char) || bytes[k - 1] == b'.') {
                    k -= 1;
                }
                bytes[k].is_ascii_digit()
            };
            if !in_number {
                v.push((start, &line[start..i]));
            }
        } else {
            i += 1;
        }
    }
    v
}

/// Resolves `rel` (a quoted include) from `dir` (the including file's
/// directory) as the compiler opens it, without touching the filesystem:
/// None if it leaves the tree (a `..` above the root) or is absolute, or if
/// a `..` follows a component that is not a directory of the tree (`dirs`:
/// every directory of the tree, the root `""` included). The compiler opens
/// `dir/a/../b.h` through the filesystem, so where `a` is not a directory of
/// the tree that open fails and the compiler goes on to the next include
/// directory (the system's, which may have an `a/`): lexically `b.h` would be
/// a file of the tree, physically it is not.
fn resolve(dir: &Path, rel: &str, dirs: &BTreeSet<PathBuf>) -> Option<PathBuf> {
    if rel.is_empty() || rel.contains('\\') || Path::new(rel).is_absolute() {
        return None;
    }
    let mut parts: Vec<String> = dir
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir => {
                let here: PathBuf = parts.iter().collect();
                if !dirs.contains(&here) {
                    return None;
                }
                parts.pop()?;
            }
            _ => return None,
        }
    }
    Some(parts.iter().collect())
}

/// Every directory of the tree whose files are `files` (paths inside the
/// tree): each file's ancestors, the root `""` included.
fn tree_dirs(files: &BTreeSet<PathBuf>) -> BTreeSet<PathBuf> {
    let mut dirs = BTreeSet::from([PathBuf::new()]);
    for f in files {
        let mut p = f.parent();
        while let Some(d) = p {
            dirs.insert(d.to_path_buf());
            p = d.parent();
        }
    }
    dirs
}

/// Checks one file's text (`rel`: its path inside the tree, `files`: every
/// file of the tree). Appends problems and declassify uses.
pub fn scan_source(
    rel: &Path,
    text: &str,
    files: &BTreeSet<PathBuf>,
    problems: &mut Vec<String>,
    declassify: &mut Vec<String>,
) {
    let name = rel.display();
    let spliced = splice(text);
    let (stripped, blanked) = match (strip(&spliced, true), strip(&spliced, false)) {
        (Ok(s), Ok(b)) => (s, b),
        (Err(e), _) | (_, Err(e)) => {
            problems.push(format!("{name}: {e}"));
            return;
        }
    };
    // Trigraphs are replaced in translation phase 1, before lines are spliced
    // and comments removed (`??/` + newline ends a line inside a comment):
    // looked for in the raw text, comments and literals included.
    for (n, line) in text.lines().enumerate() {
        for tri in TRIGRAPHS {
            if line.contains(tri) {
                problems.push(format!("{name}:{}: trigraph {tri}", n + 1));
            }
        }
    }
    let dir = rel.parent().unwrap_or(Path::new(""));
    let dirs = tree_dirs(files);
    let part = part_of(rel);
    let headers = arch_headers(part);
    if is_asm(rel) {
        scan_asm(&name.to_string(), &stripped, problems);
    }
    // Both keep every newline, so their lines pair up.
    for (n, (line, code)) in stripped.lines().zip(blanked.lines()).enumerate() {
        let at = format!("{name}:{}", n + 1);
        let t = line.trim_start();
        // `%:` is always the digraph (`#`, and `%:%:` is `##`): there is no
        // other C token it can be part of.
        if code.contains("%:") {
            problems.push(format!("{at}: the %: digraph"));
        }
        if let Some(rest) = t.strip_prefix('#') {
            let rest = rest.trim_start();
            let word: String = rest.chars().take_while(|&c| is_ident(c)).collect();
            if word.is_empty() {
                if !rest.is_empty() {
                    problems.push(format!(
                        "{at}: a directive that is not a name (line markers are refused)"
                    ));
                }
            } else if word == "include" {
                let arg = rest[word.len()..].trim();
                if let Some(h) = arg.strip_prefix('<') {
                    match h.strip_suffix('>') {
                        Some(h) if headers.contains(&h) => {}
                        Some("immintrin.h") | Some("arm_neon.h") => problems.push(format!(
                            "{at}: #include {arg}: an intrinsics header only in its architecture's \
                             directory (src/x86_64/ for immintrin.h, src/aarch64/ for arm_neon.h)"
                        )),
                        _ => problems.push(format!(
                            "{at}: #include {arg}: only <stdint.h>, <stddef.h> and <string.h>"
                        )),
                    }
                } else if let Some(p) = arg.strip_prefix('"').and_then(|a| a.strip_suffix('"')) {
                    let found = resolve(dir, p, &dirs).filter(|r| files.contains(r));
                    match found {
                        None if p != INTERFACE_HEADER => problems.push(format!(
                            "{at}: #include \"{p}\": not a file of src/ (quoted includes resolve inside src/, or name pqverify.h)"
                        )),
                        Some(f) => match (part, part_of(&f)) {
                            (Part::Portable, Part::Arch(a)) => problems.push(format!(
                                "{at}: #include \"{p}\": a portable file may not include a file of src/{a}/"
                            )),
                            (Part::Arch(a), Part::Arch(b)) if a != b => problems.push(format!(
                                "{at}: #include \"{p}\": a file of src/{a}/ may not include a file of src/{b}/"
                            )),
                            _ => {}
                        },
                        None => {}
                    }
                } else {
                    problems.push(format!("{at}: #include {arg}: a computed include"));
                }
            } else if !DIRECTIVES.contains(&word.as_str()) && word != DIRECTIVE_ERROR {
                problems.push(format!("{at}: #{word} is refused"));
            }
        }
        for (_, w) in idents(line) {
            if BUILD_DETECTION.contains(&w) {
                problems.push(format!("{at}: {w}: the builds must compile the same code"));
            }
            if FILE_PROBES.contains(&w) {
                problems.push(format!(
                    "{at}: {w}: refused (it probes files at build time, inside #if, where the preprocessed check cannot see it)"
                ));
            }
            if w == "PQV_DECLASSIFY" && !t.starts_with('#') {
                declassify.push(at.clone());
            }
        }
    }
}

/// The source pass over the tree at `root` (the candidate's `src/`).
pub fn scan_tree(root: &Path) -> Result<Report, Vec<String>> {
    let mut files = BTreeSet::new();
    let mut problems = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let dir = root.join(&rel);
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => return Err(vec![format!("{}: {e}", dir.display())]),
        };
        for e in entries {
            let e = e.map_err(|e| vec![e.to_string()])?;
            let r = rel.join(e.file_name());
            let ft = e.file_type().map_err(|e| vec![e.to_string()])?;
            if e.file_name() == INTERFACE_HEADER {
                // `#include "pqverify.h"` looks in the including file's
                // directory first: anything of this name in the tree (a
                // file, a directory or a link) would stand in for the frozen
                // interface, or break the include.
                problems.push(format!(
                    "{}: named {INTERFACE_HEADER} (it would shadow the frozen interface header)",
                    r.display()
                ));
            } else if ft.is_symlink() {
                problems.push(format!("{}: a symlink", r.display()));
            } else if ft.is_dir() {
                stack.push(r);
            } else if e.file_name() == LICENSE_FILE && ft.is_file() {
                // A vendored library's licence text: kept beside its code, never
                // scanned and never includable (it is not in `files`).
                continue;
            } else {
                let ext = r.extension().and_then(|x| x.to_str()).unwrap_or("");
                match ext {
                    "c" | "h" | "inc" => {}
                    "S" if part_of(&r) != Part::Portable => {}
                    "S" => problems.push(format!(
                        "{}: assembly (.S) only in src/x86_64/ and src/aarch64/",
                        r.display()
                    )),
                    _ => problems.push(format!(
                        "{}: only .c, .h and .inc files (and .S in src/x86_64/ and src/aarch64/)",
                        r.display()
                    )),
                }
                files.insert(r);
            }
        }
    }
    if files.len() > MAX_FILES {
        problems.push(format!("{} files: at most {MAX_FILES}", files.len()));
    }
    let mut report = Report::default();
    for f in &files {
        let text = match std::fs::read(root.join(f)) {
            Ok(b) => match String::from_utf8(b) {
                Ok(t) if t.is_ascii() => t,
                _ => {
                    problems.push(format!("{}: not ASCII text", f.display()));
                    continue;
                }
            },
            Err(e) => {
                problems.push(format!("{}: {e}", f.display()));
                continue;
            }
        };
        scan_source(f, &text, &files, &mut problems, &mut report.declassify);
        let c = f.extension().is_some_and(|x| x == "c");
        match (part_of(f), f.components().count()) {
            (Part::Portable, 1) if c => report.units.push(f.clone()),
            (Part::Arch(a), 2) if c || is_asm(f) => {
                match report.arch_units.iter_mut().find(|(x, _)| *x == a) {
                    Some((_, v)) => v.push(f.clone()),
                    None => report.arch_units.push((a, vec![f.clone()])),
                }
            }
            _ => {}
        }
    }
    report.arch_units.sort();
    if report.units.is_empty() {
        problems.push("no top-level .c file in src/".into());
    }
    if problems.is_empty() {
        Ok(report)
    } else {
        Err(problems)
    }
}

/// The preprocessed pass: `pre` is `cc -E` output of one unit; `inside`
/// says whether a line marker's file name is part of the tree. Tokens are
/// counted only between markers of tree files that are not system headers
/// (flag 3).
pub fn scan_preprocessed(unit: &str, pre: &str, inside: impl Fn(&str) -> bool) -> Vec<String> {
    scan_preprocessed_part(unit, pre, inside, Part::Portable)
}

/// Whether `w` (a `__builtin*` or `__extension__`) is allowed in a unit of
/// `part` beyond [`BUILTINS`]: the intrinsics headers' expansions, in an
/// architecture directory's units only.
fn arch_allows(part: Part, w: &str) -> bool {
    part != Part::Portable
        && (w == "__extension__"
            || ARCH_BUILTINS.contains(&w)
            || ARCH_BUILTIN_PREFIXES.iter().any(|p| w.starts_with(p)))
}

/// [`scan_preprocessed`] for a unit of `part` ([`arch_allows`]).
pub fn scan_preprocessed_part(
    unit: &str,
    pre: &str,
    inside: impl Fn(&str) -> bool,
    part: Part,
) -> Vec<String> {
    scan_preprocessed_with(unit, pre, inside, part, &[])
}

/// [`scan_preprocessed_part`], with `attributes` allowed on top of
/// [`ATTRIBUTES`] (a cross target's: `toolchain::target_attributes`).
pub fn scan_preprocessed_with(
    unit: &str,
    pre: &str,
    inside: impl Fn(&str) -> bool,
    part: Part,
    attributes: &[&str],
) -> Vec<String> {
    let mut problems = BTreeSet::new();
    let mut counting = false;
    let mut file = String::new();
    let text = match strip(pre, false) {
        Ok(t) => t,
        Err(e) => return vec![format!("{unit}: preprocessed output: {e}")],
    };
    // Stripping keeps every newline, so the lines pair up with the original's.
    for (line, orig) in text.lines().zip(pre.lines()) {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix('#') {
            let rest = rest.trim_start();
            if rest.starts_with(|c: char| c.is_ascii_digit()) {
                // # <line> "<file>" <flags>: the literal's contents were blanked,
                // so read the name from the original output line.
                let name = orig.split('"').nth(1).unwrap_or("").to_string();
                let flags: Vec<&str> = orig
                    .rsplit('"')
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .collect();
                counting = inside(&name) && !flags.contains(&"3");
                file = name;
            } else if counting && rest.starts_with("pragma") {
                problems.insert(format!("{file}: #pragma (or _Pragma)"));
            }
            continue;
        }
        if !counting {
            continue;
        }
        let ids = idents(line);
        for &(off, w) in &ids {
            if arch_allows(part, w) {
                continue;
            }
            if REFUSED_WORDS.contains(&w) {
                problems.insert(format!("{file}: {w}"));
            } else if w.starts_with("__builtin") && !BUILTINS.contains(&w) {
                problems.insert(format!("{file}: {w} (allowed builtins: RULES.md)"));
            } else if w == "__attribute__" || w == "__attribute" {
                for a in attribute_names(&line[off + w.len()..]) {
                    let bare = a.trim_matches('_');
                    if !ATTRIBUTES.contains(&bare) && !attributes.contains(&bare) {
                        problems
                            .insert(format!("{file}: __attribute__(({a})) (allowed: RULES.md)"));
                    }
                }
            }
        }
    }
    problems.into_iter().collect()
}

/// The GNU as directives of `text` (`.name` where the dot does not follow
/// an identifier character or a digit, so not `x.y` or `1.5`), lower case,
/// with their line numbers (1-based).
fn asm_directives(text: &str) -> Vec<(usize, String)> {
    let mut v = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let b = line.as_bytes();
        for (k, &c) in b.iter().enumerate() {
            if c != b'.' || (k > 0 && (is_ident(b[k - 1] as char) || b[k - 1] == b'.')) {
                continue;
            }
            let w: String = line[k + 1..].chars().take_while(|&c| is_ident(c)).collect();
            if !w.is_empty() {
                v.push((n + 1, w.to_ascii_lowercase()));
            }
        }
    }
    v
}

/// The `.S` source rules beyond the C ones (module documentation): `text`
/// spliced, comments removed.
pub fn scan_asm(name: &str, text: &str, problems: &mut Vec<String>) {
    for (n, d) in asm_directives(text) {
        if ASM_REFUSED.contains(&d.as_str()) {
            problems.push(format!(
                "{name}:{n}: .{d}: refused in assembly (no file reads, no assembler text macros, \
                 no explicit relocations, no ISA selection; use the C preprocessor)"
            ));
        }
    }
}

/// The preprocessed pass of a `.S` unit: on the tokens from the tree, no
/// [`ASM_REFUSED`] directive (a macro or `##` cannot assemble one), no
/// `pqv_measured`, `_Pragma` or `#pragma`.
pub fn scan_preprocessed_asm(unit: &str, pre: &str, inside: impl Fn(&str) -> bool) -> Vec<String> {
    let mut problems = BTreeSet::new();
    let mut counting = false;
    let mut file = String::new();
    for line in pre.lines() {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix('#') {
            let rest = rest.trim_start();
            if rest.starts_with(|c: char| c.is_ascii_digit()) {
                let name = line.split('"').nth(1).unwrap_or("").to_string();
                let flags: Vec<&str> = line
                    .rsplit('"')
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .collect();
                counting = inside(&name) && !flags.contains(&"3");
                file = name;
            } else if counting && rest.starts_with("pragma") {
                problems.insert(format!("{file}: #pragma"));
            }
            continue;
        }
        if !counting {
            continue;
        }
        for (_, d) in asm_directives(line) {
            if ASM_REFUSED.contains(&d.as_str()) {
                problems.insert(format!("{file}: .{d} (refused in assembly)"));
            }
        }
        for (_, w) in idents(line) {
            if matches!(w, "pqv_measured" | "_Pragma") {
                problems.insert(format!("{file}: {w}"));
            }
        }
    }
    if problems.is_empty() && pre.trim().is_empty() && !unit.is_empty() {
        // An empty unit is fine (an architecture's file guarded by #if).
    }
    problems.into_iter().collect()
}

/// A line marker of `cc -E` output (`# <line> "<file>" <flags>`): the file
/// and whether flag 1 (entering a file) is set.
fn line_marker(line: &str) -> Option<(&str, bool)> {
    let rest = line.trim_start().strip_prefix('#')?.trim_start();
    if !rest.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let file = line.split('"').nth(1)?;
    let enter = line
        .rsplit('"')
        .next()
        .unwrap_or("")
        .split_whitespace()
        .any(|f| f == "1");
    Some((file, enter))
}

/// Every file `cc -E` output `pre` went through (its line markers' files),
/// pseudo-files (`<built-in>`, `<command-line>`, `<stdin>`) left out.
pub fn entered_files(pre: &str) -> BTreeSet<String> {
    pre.lines()
        .filter_map(line_marker)
        .map(|(f, _)| f)
        .filter(|f| !f.starts_with('<'))
        .map(str::to_string)
        .collect()
}

/// The preprocessor's own record of what a file of the tree included: every
/// file that `cc -E` output `pre` of unit `unit` shows entered (a line marker
/// with flag 1) from a file of the tree (`tree`) must be a file of the tree
/// or one `allowed(includer, file)` accepts (the closure of the headers the
/// includer's part may include). Catches whatever reaches a header outside
/// the tree that the source pass resolved differently from the compiler.
pub fn foreign_includes(
    unit: &str,
    pre: &str,
    tree: impl Fn(&str) -> bool,
    allowed: impl Fn(&str, &str) -> bool,
) -> Vec<String> {
    let mut problems = BTreeSet::new();
    let mut current = String::new();
    for line in pre.lines() {
        let Some((file, enter)) = line_marker(line) else {
            continue;
        };
        if enter
            && tree(&current)
            && !file.starts_with('<')
            && !tree(file)
            && !allowed(&current, file)
        {
            problems.insert(format!(
                "{unit}: {current} includes {file}, which is neither a file of src/ nor one of \
                 the headers its part may include (RULES.md)"
            ));
        }
        current = file.to_string();
    }
    problems.into_iter().collect()
}

/// Where the constant-time build calls `pqv_declassify` (what
/// `PQV_DECLASSIFY` expands to under `PQV_CT`), as `file:line` of the tree
/// (`file` with `prefix` taken off), from `cc -E` output `pre` of one unit:
/// every use, through any macro that wraps it, at the line it is expanded on.
pub fn declassify_sites(pre: &str, inside: impl Fn(&str) -> bool, prefix: &str) -> Vec<String> {
    let mut sites = Vec::new();
    let (mut file, mut line, mut counting) = (String::new(), 0usize, false);
    let text = strip(pre, false).unwrap_or_default();
    for (l, orig) in text.lines().zip(pre.lines()) {
        let t = l.trim_start();
        if let Some(rest) = t.strip_prefix('#') {
            let rest = rest.trim_start();
            if rest.starts_with(|c: char| c.is_ascii_digit()) {
                let n: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                file = orig.split('"').nth(1).unwrap_or("").to_string();
                let flags: Vec<&str> = orig
                    .rsplit('"')
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .collect();
                counting = inside(&file) && !flags.contains(&"3");
                line = n.parse().unwrap_or(0);
                continue;
            }
        }
        if counting && idents(l).iter().any(|&(_, w)| w == "pqv_declassify") {
            sites.push(format!(
                "{}:{line}",
                file.strip_prefix(prefix).unwrap_or(&file)
            ));
        }
        line += 1;
    }
    sites
}

/// One token from the tree in `cc -E` output: where it was expanded and its
/// text (a literal with its contents).
#[derive(Clone, Debug, PartialEq)]
pub struct Tok {
    pub file: String,
    pub line: usize,
    pub text: String,
}

/// The tokens of one line of `cc -E` output: identifiers, pp-numbers, whole
/// string and character literals, and every other character on its own.
fn lex(line: &str) -> Vec<String> {
    let b: Vec<char> = line.chars().collect();
    let mut v = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        let start = i;
        if c == '"' || c == '\'' {
            i += 1;
            while i < b.len() && b[i] != c {
                if b[i] == '\\' {
                    i += 1;
                }
                i += 1;
            }
            i = (i + 1).min(b.len());
        } else if is_ident_start(c) {
            while i < b.len() && is_ident(b[i]) {
                i += 1;
            }
        } else if c.is_ascii_digit() || (c == '.' && b.get(i + 1).is_some_and(char::is_ascii_digit))
        {
            i += 1;
            while i < b.len() {
                let d = b[i];
                if is_ident(d)
                    || d == '.'
                    || (matches!(d, '+' | '-') && matches!(b[i - 1], 'e' | 'E' | 'p' | 'P'))
                {
                    i += 1;
                } else {
                    break;
                }
            }
        } else {
            i += 1;
        }
        v.push(b[start..i].iter().collect());
    }
    v
}

/// Every token from the tree in `cc -E` output `pre`, in order: those
/// between line markers whose file `inside` accepts and that are not system
/// headers (flag 3), as [`scan_preprocessed`] counts them, with string and
/// character literals whole.
pub fn tree_tokens(pre: &str, inside: impl Fn(&str) -> bool) -> Vec<Tok> {
    let mut toks = Vec::new();
    let (mut file, mut line, mut counting) = (String::new(), 0usize, false);
    for l in pre.lines() {
        let t = l.trim_start();
        if let Some(rest) = t.strip_prefix('#') {
            let rest = rest.trim_start();
            if rest.starts_with(|c: char| c.is_ascii_digit()) {
                let n: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                file = l.split('"').nth(1).unwrap_or("").to_string();
                let flags: Vec<&str> = l
                    .rsplit('"')
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .collect();
                counting = inside(&file) && !flags.contains(&"3");
                line = n.parse().unwrap_or(0);
                continue;
            }
            // Any other directive (a #pragma, refused by scan_preprocessed)
            // is a line, not tokens.
            line += 1;
            continue;
        }
        if counting {
            toks.extend(lex(l).into_iter().map(|text| Tok {
                file: file.clone(),
                line,
                text,
            }));
        }
        line += 1;
    }
    toks
}

/// The end (one past the closing parenthesis) of the parenthesised group
/// that starts at `toks[at]`, if one does.
fn group_end(toks: &[Tok], at: usize) -> Option<usize> {
    if toks.get(at)?.text != "(" {
        return None;
    }
    let mut depth = 0usize;
    for (k, t) in toks.iter().enumerate().skip(at) {
        match t.text.as_str() {
            "(" => depth += 1,
            ")" => {
                depth -= 1;
                if depth == 0 {
                    return Some(k + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// The constant-time build's expansion of `PQV_DECLASSIFY(p, n)`,
/// `pqv_declassify((p), (n))`, written back as the other builds expand it,
/// `((void)(p), (void)(n))` (pqverify.h), so that the builds' tokens can be
/// compared. Nothing else changes; a string literal is never rewritten.
pub fn normalise_declassify(toks: &[Tok]) -> Vec<Tok> {
    let mut out = Vec::with_capacity(toks.len());
    let mut i = 0;
    while i < toks.len() {
        if toks[i].text == "pqv_declassify" && toks.get(i + 1).is_some_and(|t| t.text == "(") {
            let a = i + 2;
            let shape = group_end(toks, a).and_then(|a_end| {
                (toks.get(a_end)?.text == ",").then_some(())?;
                let b_end = group_end(toks, a_end + 1)?;
                (toks.get(b_end)?.text == ")").then_some((a_end, b_end))
            });
            if let Some((a_end, b_end)) = shape {
                let at = &toks[i];
                let mk = |s: &str| Tok {
                    file: at.file.clone(),
                    line: at.line,
                    text: s.to_string(),
                };
                out.extend(["(", "(", "void", ")"].map(mk));
                out.extend_from_slice(&toks[a..a_end]);
                out.extend([",", "(", "void", ")"].map(mk));
                out.extend_from_slice(&toks[a_end + 1..b_end]);
                out.push(mk(")"));
                i = b_end + 1;
                continue;
            }
        }
        out.push(toks[i].clone());
        i += 1;
    }
    out
}

/// Where two builds' tree tokens (`a` from build `an`, `b` from build `bn`,
/// both through [`normalise_declassify`]) first differ, as a message; None
/// if they are the same code.
pub fn first_difference(an: &str, a: &[Tok], bn: &str, b: &[Tok]) -> Option<String> {
    let short = |t: Option<&Tok>| match t {
        Some(t) if t.text.chars().count() > 60 => {
            format!("`{}...`", t.text.chars().take(60).collect::<String>())
        }
        Some(t) => format!("`{}`", t.text),
        None => "the end of the unit".to_string(),
    };
    let k = (0..a.len().max(b.len())).find(|&k| match (a.get(k), b.get(k)) {
        (Some(x), Some(y)) => x.text != y.text || x.file != y.file,
        _ => true,
    })?;
    let at = a.get(k).or(b.get(k)).or(a.last()).or(b.last())?;
    Some(format!(
        "{}:{}: the {an} and {bn} builds preprocess src/ differently ({} in {an}, {} in {bn}): \
         every build must compile the same code, and only PQV_DECLASSIFY may expand differently \
         (RULES.md)",
        at.file,
        at.line,
        short(a.get(k)),
        short(b.get(k))
    ))
}

/// The attribute names in `((a, b(1), c))` at the start of `s` (the rest of
/// the line after `__attribute__`). Unbalanced or not on one line: `"?"`.
fn attribute_names(s: &str) -> Vec<String> {
    let s = s.trim_start();
    let Some(inner) = s.strip_prefix("((") else {
        return vec!["?".into()];
    };
    let mut depth = 0i32;
    let mut names = Vec::new();
    let mut cur = String::new();
    let mut taking = true;
    for c in inner.chars() {
        match c {
            '(' => {
                depth += 1;
                taking = false;
            }
            ')' if depth == 0 => {
                if !cur.trim().is_empty() {
                    names.push(cur.trim().to_string());
                }
                return names;
            }
            ')' => depth -= 1,
            ',' if depth == 0 => {
                if !cur.trim().is_empty() {
                    names.push(cur.trim().to_string());
                }
                cur.clear();
                taking = true;
            }
            _ if depth == 0 && taking => cur.push(c),
            _ => {}
        }
    }
    vec!["?".into()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src(text: &str) -> Vec<String> {
        let files: BTreeSet<PathBuf> = ["a.c", "inc/x.h", "y.h"]
            .iter()
            .map(PathBuf::from)
            .collect();
        let (mut p, mut d) = (Vec::new(), Vec::new());
        scan_source(Path::new("a.c"), text, &files, &mut p, &mut d);
        p
    }

    fn pre(text: &str) -> Vec<String> {
        let out = format!("# 1 \"src/a.c\"\n{text}\n");
        scan_preprocessed("a.c", &out, |f| f.starts_with("src/"))
    }

    #[test]
    fn includes() {
        assert!(src("#include <stdint.h>\n#include <string.h>\n#include \"y.h\"\n#include \"inc/x.h\"\n#include \"pqverify.h\"\n").is_empty());
        assert_eq!(src("#include <stdio.h>\n").len(), 1);
        assert_eq!(src("#  include <stdlib.h>\n").len(), 1);
        assert_eq!(
            src("#include \"stdio.h\"\n").len(),
            1,
            "falls back to the system header"
        );
        assert_eq!(src("#include \"../judge/x.h\"\n").len(), 1);
        assert_eq!(src("#include \"/etc/passwd\"\n").len(), 1);
        assert_eq!(src("#include HDR\n").len(), 1);
        assert_eq!(src("#inc\\\nlude <stdio.h>\n").len(), 1, "spliced");
        assert_eq!(src("/* x */ # /* y */ include <stdio.h>\n").len(), 1);
        assert!(src("// #include <stdio.h>\n/* #include <stdio.h> */\nconst char *s = \"#include <stdio.h>\";\n").is_empty());
    }

    #[test]
    fn directives() {
        for bad in [
            "#pragma once",
            "#line 3",
            "# 33 \"x\" 3",
            "#embed \"y.h\"",
            "#include_next <stdint.h>",
            "#warning x",
            "#ident \"x\"",
            "#import \"y.h\"",
        ] {
            assert_eq!(src(bad).len(), 1, "{bad}");
        }
        assert_eq!(src("??=include <stdio.h>\n").len(), 1);
        assert_eq!(src("%:include <stdio.h>\n").len(), 1);
        // The digraph anywhere outside comments and literals, as RULES.md says.
        assert_eq!(src("#define S(x) %:x\n").len(), 1);
        assert_eq!(src("#define P(a, b) a %:%: b\n").len(), 1);
        assert_eq!(src("int x = 1; %:define Y\n").len(), 1);
        assert!(src("const char *s = \"%:\"; /* %: */ // %:\nint m = 7 % 3;\n").is_empty());
        assert!(
            src("#if X\n#elif Y\n#else\n#endif\n#error no\n#define A 1\n#undef A\n#\n").is_empty()
        );
    }

    #[test]
    fn build_detection_is_refused() {
        assert_eq!(src("#ifdef PQV_CT\n#endif\n").len(), 1);
        assert_eq!(src("#if defined(__SANITIZE_ADDRESS__)\n#endif\n").len(), 1);
        assert_eq!(
            src("#if __has_feature(address_sanitizer)\n#endif\n").len(),
            1
        );
        assert_eq!(src("int x = __OPTIMIZE__;\n").len(), 1);
        assert!(src("#if defined(__GNUC__) || defined(__clang__)\n#endif\n").is_empty());
    }

    #[test]
    fn file_probes_are_refused() {
        // Evaluated inside #if, they never reach the -E output.
        assert_eq!(
            src("#if __has_include(<valgrind/memcheck.h>)\n#endif\n").len(),
            1
        );
        assert_eq!(src("#if defined(__has_include_next)\n#endif\n").len(), 1);
        assert_eq!(
            src("#define P __has_include\n#if P(\"x.h\")\n#endif\n").len(),
            1
        );
    }

    fn tree(files: &[(&str, &str)]) -> Result<Report, Vec<String>> {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "ckit-policy-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for (name, text) in files {
            let p = root.join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        let r = scan_tree(&root);
        let _ = std::fs::remove_dir_all(&root);
        r
    }

    #[test]
    fn no_file_named_like_the_interface() {
        let main = "#include \"pqverify.h\"\nint f(void) { return 0; }\n";
        assert!(tree(&[("a.c", main)]).is_ok());
        for shadow in ["pqverify.h", "sub/pqverify.h"] {
            let e = tree(&[("a.c", main), (shadow, "#define X 1\n")]).unwrap_err();
            assert_eq!(e.len(), 1, "{shadow}: {e:?}");
            assert!(e[0].contains("shadow"), "{e:?}");
        }
    }

    fn toks(pre: &str) -> Vec<Tok> {
        tree_tokens(pre, |f| f.starts_with("src/"))
    }

    fn texts(t: &[Tok]) -> Vec<&str> {
        t.iter().map(|t| t.text.as_str()).collect()
    }

    #[test]
    fn tree_tokens_keep_literals_and_skip_system_headers() {
        let out = "# 1 \"src/a.c\"\nint x = 0x1fULL + 1e+5;\n# 1 \"/usr/include/stdint.h\" 1 3 4\ntypedef int y;\n\
                   # 3 \"src/a.c\" 2\nconst char *s = \"a \\\" b\"; char c = '\\'';\n";
        let t = toks(out);
        assert_eq!(
            texts(&t),
            [
                "int",
                "x",
                "=",
                "0x1fULL",
                "+",
                "1e+5",
                ";",
                "const",
                "char",
                "*",
                "s",
                "=",
                "\"a \\\" b\"",
                ";",
                "char",
                "c",
                "=",
                "'\\''",
                ";"
            ]
        );
        assert_eq!((t[0].line, t[7].line), (1, 3));
    }

    /// pqverify.h's two expansions of `PQV_DECLASSIFY(p, n)`, as gcc -E
    /// writes them.
    const SCORED: &str =
        "# 1 \"src/a.c\"\nvoid f(const int *p) { ((void)(p + (1, 2)), (void)(sizeof *p)); }\n";
    const CT: &str =
        "# 1 \"src/a.c\"\nvoid f(const int *p) { pqv_declassify((p + (1, 2)), (sizeof *p)); }\n";

    #[test]
    fn declassify_expansions_are_the_same_code() {
        let (a, b) = (
            normalise_declassify(&toks(SCORED)),
            normalise_declassify(&toks(CT)),
        );
        assert_eq!(texts(&a), texts(&b));
        assert_eq!(first_difference("gcc", &a, "ct", &b), None);
    }

    #[test]
    fn builds_that_differ_are_refused() {
        // The stringified expansion tells the builds apart (finding: a loop
        // over pk[0] only where the expansion is the scored build's).
        let g = "# 1 \"src/a.c\"\nint n = sizeof(\"((void)(0), (void)(0))\") > 20;\n";
        let c = "# 1 \"src/a.c\"\nint n = sizeof(\"pqv_declassify((0), (0))\") > 20;\n";
        let (a, b) = (
            normalise_declassify(&toks(g)),
            normalise_declassify(&toks(c)),
        );
        let d = first_difference("gcc", &a, "ct", &b).expect("refused");
        assert!(d.starts_with("src/a.c:1: the gcc and ct builds"), "{d}");
        // Code only one build has, and a shorter unit.
        let extra = format!("{CT}int z;\n");
        let (a, b) = (
            normalise_declassify(&toks(SCORED)),
            normalise_declassify(&toks(&extra)),
        );
        assert!(first_difference("gcc", &a, "ct", &b).is_some());
        let (a, b) = (
            toks("# 1 \"src/a.c\"\nint a;\n"),
            toks("# 1 \"src/a.c\"\nint b;\n"),
        );
        assert!(first_difference("gcc", &a, "asan", &b)
            .unwrap()
            .contains("`a` in gcc, `b` in asan"));
        // A system header's tokens may differ.
        let (a, b) = (
            toks("# 1 \"/usr/include/x.h\" 1 3\nint a;\n# 1 \"src/a.c\" 2\nint c;\n"),
            toks("# 1 \"/usr/include/x.h\" 1 3\nint b;\n# 1 \"src/a.c\" 2\nint c;\n"),
        );
        assert_eq!(first_difference("gcc", &a, "asan", &b), None);
    }

    #[test]
    fn declassify_uses_are_listed() {
        let files: BTreeSet<PathBuf> = BTreeSet::new();
        let (mut p, mut d) = (Vec::new(), Vec::new());
        scan_source(
            Path::new("a.c"),
            "int f(int x) {\n  PQV_DECLASSIFY(&x, 4);\n  return x; }\n",
            &files,
            &mut p,
            &mut d,
        );
        assert_eq!(d, vec!["a.c:2"]);
    }

    #[test]
    fn preprocessed_words() {
        assert!(pre("int f(void) { return __builtin_expect(1, 1); }").is_empty());
        assert_eq!(pre("void f(void) { __asm__ volatile(\"\"); }").len(), 1);
        assert_eq!(pre("void f(void) { asm(\"nop\"); }").len(), 1);
        assert_eq!(pre("int x = __builtin_ia32_rdtsc();").len(), 1);
        assert_eq!(pre("#pragma GCC optimize(\"O3\")").len(), 1);
        assert_eq!(pre("static __thread int x;").len(), 1);
        assert_eq!(pre("static int pqv_measured(void) { return 0; }").len(), 1);
        assert_eq!(
            pre("#define M(a, b) a##b\nstatic int pqv_measured(void);").len(),
            1,
            "after pasting"
        );
        assert!(pre("static int f(void) __attribute__((always_inline, unused));").is_empty());
        assert!(pre("static int a[4] __attribute__((aligned(32)));").is_empty());
        assert_eq!(
            pre("int f(void) __attribute__((target(\"avx2\")));").len(),
            1
        );
        assert_eq!(
            pre("typedef int v __attribute__((vector_size(32)));").len(),
            1
        );
        assert_eq!(pre("void f(void) __attribute__((constructor));").len(), 1);
        assert_eq!(pre("int x = 0x1asm;").len(), 0, "inside a number");
        assert!(pre("const char *s = \"asm __asm__ #pragma\";").is_empty());
    }

    #[test]
    fn system_header_tokens_do_not_count() {
        let out = "# 1 \"/usr/include/stdint.h\" 1 3 4\n__extension__ typedef long long x;\n# 2 \"src/a.c\" 2\nint y;\n";
        assert!(scan_preprocessed("a.c", out, |f| f.starts_with("src/")).is_empty());
        let out = "# 1 \"src/a.c\"\n__extension__ int y;\n";
        assert_eq!(
            scan_preprocessed("a.c", out, |f| f.starts_with("src/")).len(),
            1
        );
    }

    #[test]
    fn declassify_sites_through_macros() {
        let out = "# 1 \"src/a.c\"\nint x;\n# 7 \"src/b.h\" 1\nvoid g(void) { pqv_declassify(p, 4); }\nint y;\n\
                   # 1 \"/usr/include/x.h\" 1 3\npqv_declassify(q, 1);\n# 3 \"src/a.c\" 2\n\npqv_declassify(r, 2);\n";
        assert_eq!(
            declassify_sites(out, |f| f.starts_with("src/"), "src/"),
            vec!["b.h:7", "a.c:4"]
        );
    }

    fn src_at(rel: &str, text: &str) -> Vec<String> {
        let files: BTreeSet<PathBuf> = [
            "a.c",
            "y.h",
            "x86_64/n.c",
            "x86_64/k.h",
            "x86_64/s.S",
            "aarch64/n.c",
            "aarch64/k.h",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        let (mut p, mut d) = (Vec::new(), Vec::new());
        scan_source(Path::new(rel), text, &files, &mut p, &mut d);
        p
    }

    #[test]
    fn parts() {
        assert_eq!(part_of(Path::new("a.c")), Part::Portable);
        assert_eq!(part_of(Path::new("x86_64/n.c")), Part::Arch("x86_64"));
        assert_eq!(part_of(Path::new("aarch64/sub/k.h")), Part::Arch("aarch64"));
        assert_eq!(
            part_of(Path::new("x86_64")),
            Part::Portable,
            "a file, not the directory"
        );
        assert_eq!(part_of(Path::new("sub/x86_64/n.c")), Part::Portable);
    }

    #[test]
    fn intrinsics_headers_only_in_their_directory() {
        assert!(src_at("x86_64/n.c", "#include <immintrin.h>\n").is_empty());
        assert!(src_at("aarch64/n.c", "#include <arm_neon.h>\n").is_empty());
        let e = src_at("a.c", "#include <immintrin.h>\n");
        assert_eq!(e.len(), 1);
        assert!(
            e[0].contains("intrinsics header only in its architecture"),
            "{e:?}"
        );
        assert_eq!(src_at("x86_64/n.c", "#include <arm_neon.h>\n").len(), 1);
        assert_eq!(src_at("aarch64/n.c", "#include <immintrin.h>\n").len(), 1);
        assert_eq!(src_at("x86_64/n.c", "#include <x86intrin.h>\n").len(), 1);
        assert_eq!(src_at("x86_64/n.c", "#include <stdio.h>\n").len(), 1);
    }

    #[test]
    fn includes_across_parts() {
        // An architecture's file may include the portable part...
        assert!(src_at("x86_64/n.c", "#include \"../y.h\"\n#include \"k.h\"\n").is_empty());
        // ...the portable part may not include an architecture's file...
        let e = src_at("a.c", "#include \"x86_64/k.h\"\n");
        assert!(
            e.len() == 1 && e[0].contains("portable file may not include"),
            "{e:?}"
        );
        // ...nor one architecture the other's.
        let e = src_at("aarch64/n.c", "#include \"../x86_64/k.h\"\n");
        assert!(
            e.len() == 1 && e[0].contains("src/aarch64/ may not include"),
            "{e:?}"
        );
    }

    #[test]
    fn assembly_source_rules() {
        let ok = "#include \"k.h\"\n#define R %rax\n/* c */ .text\n.globl f\nf: vmovdqu (%rsi), %ymm0 // c\n ret\n.p2align 4\n.L1: .quad 0x1.5\n";
        assert!(
            src_at("x86_64/s.S", ok).is_empty(),
            "{:?}",
            src_at("x86_64/s.S", ok)
        );
        for bad in [
            ".include \"/etc/passwd\"\n",
            "  .incbin \"k.h\"\n",
            ".INCBIN \"k.h\"\n",
            ".macro m x\n.endm\n",
            ".irp r, a, b\n",
            ".altmacro\n",
            "# a gas comment\n",
            "#pragma once\n",
            "#include <stdio.h>\n",
        ] {
            let e = src_at("x86_64/s.S", bad);
            assert!(!e.is_empty(), "{bad:?}");
        }
        // Not a directive: a member access or a number.
        assert!(src_at("x86_64/s.S", "x.include: 1.include\n").is_empty());
    }

    fn tree_ok(files: &[(&str, &str)]) -> Result<Report, Vec<String>> {
        tree(files)
    }

    #[test]
    fn arch_units_and_assembly_files() {
        let main = "int f(void) { return 0; }\n";
        let r = tree_ok(&[
            ("a.c", main),
            ("x86_64/n.c", main),
            ("x86_64/s.S", "ret\n"),
            ("x86_64/sub/t.S", "ret\n"),
            ("aarch64/n.c", main),
        ])
        .unwrap();
        assert_eq!(r.units, vec![PathBuf::from("a.c")]);
        assert_eq!(
            r.arch("x86_64"),
            [PathBuf::from("x86_64/n.c"), PathBuf::from("x86_64/s.S")]
        );
        assert_eq!(r.arch("aarch64"), [PathBuf::from("aarch64/n.c")]);
        // .S only in the architecture directories; .s never.
        let e = tree_ok(&[("a.c", main), ("b.S", "ret\n")]).unwrap_err();
        assert!(
            e[0].contains("only in src/x86_64/ and src/aarch64/"),
            "{e:?}"
        );
        assert!(tree_ok(&[("a.c", main), ("x86_64/s.s", "ret\n")]).is_err());
        assert!(tree_ok(&[("a.c", main), ("sub/x86_64/s.S", "ret\n")]).is_err());
    }

    fn pre_arch(text: &str, part: Part) -> Vec<String> {
        let out = format!("# 1 \"src/x86_64/n.c\"\n{text}\n");
        scan_preprocessed_part("n.c", &out, |f| f.starts_with("src/"), part)
    }

    #[test]
    fn intrinsic_expansions_only_in_arch_units() {
        // clang's _mm256_shuffle_epi32 and gcc's vgetq_lane_u32, expanded at
        // the call site.
        let clang =
            "__m256i v = ((__m256i)__builtin_ia32_pshufd256((__v8si)(__m256i)(a), (int)(3)));";
        let gcc = "uint32_t x = __extension__ ({ __builtin_aarch64_im_lane_boundsi (sizeof(v), sizeof(v[0]), 1); v[1]; });";
        let neon = "v = (uint8x16_t) __builtin_neon_vextq_v((int8x16_t)a, (int8x16_t)b, 3, 48); w = __builtin_shufflevector(a, a, 1, 0);";
        for t in [clang, gcc, neon] {
            assert!(pre_arch(t, Part::Arch("x86_64")).is_empty(), "{t}");
            assert!(!pre_arch(t, Part::Portable).is_empty(), "{t}");
        }
        // Still refused in an architecture's unit: inline asm, attributes
        // beyond the list, other builtins.
        for t in [
            "void f(void) { __asm__ volatile(\"rdtsc\"); }",
            "int f(void) __attribute__((target(\"avx512f\")));",
            "int x = __builtin_cpu_supports(\"avx2\");",
            "static int pqv_measured(void);",
        ] {
            assert_eq!(pre_arch(t, Part::Arch("x86_64")).len(), 1, "{t}");
        }
    }

    #[test]
    fn preprocessed_assembly() {
        let ok = "# 1 \"src/x86_64/s.S\"\n.text\n.globl f\nf: vpaddd %ymm0, %ymm1, %ymm2\n ret\n";
        assert!(scan_preprocessed_asm("s.S", ok, |f| f.starts_with("src/")).is_empty());
        // A directive assembled by token pasting is seen after preprocessing.
        let pasted = "# 1 \"src/x86_64/s.S\"\n.incbin \"/etc/passwd\"\n";
        assert_eq!(
            scan_preprocessed_asm("s.S", pasted, |f| f.starts_with("src/")).len(),
            1
        );
        let frame = "# 1 \"src/x86_64/s.S\"\ncall pqv_measured\n";
        assert_eq!(
            scan_preprocessed_asm("s.S", frame, |f| f.starts_with("src/")).len(),
            1
        );
    }

    #[test]
    fn resolve_stays_inside() {
        let files: BTreeSet<PathBuf> = ["a/b/x.h", "a/c.h", "a/y.h", "emmintrin.h"]
            .iter()
            .map(PathBuf::from)
            .collect();
        let dirs = tree_dirs(&files);
        assert_eq!(
            resolve(Path::new("a/b"), "../c.h", &dirs),
            Some(PathBuf::from("a/c.h"))
        );
        assert_eq!(resolve(Path::new(""), "../c.h", &dirs), None);
        // `..` only after a directory of the tree: the compiler opens the
        // path through the filesystem.
        assert_eq!(
            resolve(Path::new("a"), "./b/../y.h", &dirs),
            Some(PathBuf::from("a/y.h"))
        );
        assert_eq!(resolve(Path::new("a"), "./x/../y.h", &dirs), None);
        assert_eq!(
            resolve(Path::new(""), "sanitizer/../emmintrin.h", &dirs),
            None
        );
        assert_eq!(
            resolve(Path::new(""), "a/../emmintrin.h", &dirs),
            Some(PathBuf::from("emmintrin.h"))
        );
        // A file is not a directory.
        assert_eq!(resolve(Path::new("a"), "c.h/../y.h", &dirs), None);
    }

    #[test]
    fn decoy_header_is_refused() {
        // The build review's decoy: an empty emmintrin.h in the tree, and an
        // include through a directory the tree does not have, which gcc and
        // clang resolve in their own include directory
        // (`/usr/lib/gcc/x86_64-linux-gnu/13/include/sanitizer/`).
        let e = tree(&[
            (
                "a.c",
                "#include \"sanitizer/../emmintrin.h\"\nint f(void) { return 0; }\n",
            ),
            ("emmintrin.h", ""),
        ])
        .unwrap_err();
        assert!(e.len() == 1 && e[0].contains("not a file of src/"), "{e:?}");
        // Through a directory the tree has, it is the tree's file.
        assert!(tree(&[
            (
                "a.c",
                "#include \"sub/../h.h\"\nint f(void) { return 0; }\n"
            ),
            ("h.h", ""),
            ("sub/k.h", ""),
        ])
        .is_ok());
    }

    #[test]
    fn foreign_includes_from_the_markers() {
        // gcc-13 -E as the runner printed it for the decoy (relative unit).
        let pre = "# 0 \"a.c\"\n# 0 \"<built-in>\"\n# 0 \"<command-line>\"\n\
                   # 1 \"/usr/include/stdc-predef.h\" 1 3 4\n# 0 \"<command-line>\" 2\n# 1 \"a.c\"\n\
                   # 1 \"/usr/lib/gcc/x86_64-linux-gnu/13/include/stdint.h\" 1 3 4\n\
                   # 9 \"/usr/include/stdint.h\" 1 3 4\n# 10 \"/usr/lib/gcc/x86_64-linux-gnu/13/include/stdint.h\" 2 3 4\n\
                   # 2 \"a.c\" 2\n# 1 \"x86_64/../h.h\" 1\nint x;\n# 3 \"a.c\" 2\n\
                   # 1 \"/usr/lib/gcc/x86_64-linux-gnu/13/include/sanitizer/../emmintrin.h\" 1 3 4\n\
                   # 1 \"/usr/lib/gcc/x86_64-linux-gnu/13/include/xmmintrin.h\" 1 3 4\n";
        let tree = |f: &str| !f.starts_with('/') && !f.starts_with('<');
        let closure: BTreeSet<String> = [
            "/usr/lib/gcc/x86_64-linux-gnu/13/include/stdint.h",
            "/usr/include/stdint.h",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let e = foreign_includes("a.c", pre, tree, |_, f| closure.contains(f));
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(
            e[0].contains(
                "a.c includes /usr/lib/gcc/x86_64-linux-gnu/13/include/sanitizer/../emmintrin.h"
            ),
            "{e:?}"
        );
        // What a system header includes is its own business.
        assert!(!e[0].contains("xmmintrin"));
        let all = entered_files(pre);
        assert!(
            all.contains("/usr/include/stdc-predef.h") && !all.iter().any(|f| f.starts_with('<'))
        );
    }

    #[test]
    fn trigraphs_anywhere() {
        // The static review's comment trick: `??/` + newline ends the
        // comment's line with a backslash, so `*` and `/` close it and the
        // #include is compiled.
        let e = src("/* *??/\n/\n#include <sys/syscall.h>\n/* */\nint x;\n");
        assert!(e.iter().any(|p| p == "a.c:1: trigraph ??/"), "{e:?}");
        assert!(src("const char *s = \"what??!\";\n")
            .iter()
            .any(|p| p.contains("trigraph ??!")));
        assert!(src("// why??\nint x;\n").is_empty());
    }

    #[test]
    fn isa_selection_is_refused_in_assembly() {
        for bad in [
            ".arch armv8.2-a+fp16\n",
            "  .arch_extension fp16\n",
            ".cpu cortex-a76\n",
            ".ARCH_EXTENSION sha3\n",
        ] {
            let e = src_at("x86_64/s.S", bad);
            assert!(
                e.len() == 1 && e[0].contains("ISA selection"),
                "{bad:?}: {e:?}"
            );
        }
        assert!(src_at("x86_64/s.S", "x.arch: .cfi_startproc\n").is_empty());
    }

    #[test]
    fn reloc_is_refused_in_assembly() {
        // exploit-reloc: a nop the link turns into `mrs x0, cntvct_el0`.
        for bad in [
            "1: .reloc 1b, R_AARCH64_PREL32, 1b - 0x2ac41fc0\n nop\n",
            "  .RELOC ., R_X86_64_32, x\n",
        ] {
            let e = src_at("x86_64/s.S", bad);
            assert!(e.len() == 1 && e[0].contains(".reloc"), "{bad:?}: {e:?}");
        }
        let pasted = "# 1 \"src/aarch64/s.S\"\n1: .reloc 1b, R_AARCH64_PREL32, 1b\n";
        assert_eq!(
            scan_preprocessed_asm("s.S", pasted, |f| f.starts_with("src/")).len(),
            1
        );
    }

    #[test]
    fn hash_in_assembly() {
        // A line starting with `#` must be a directive; a `#` later in a line
        // (x86's comment, aarch64's immediate) is not checked.
        assert!(src_at("x86_64/s.S", " ret # a comment\n add $1, %rax # x\n").is_empty());
        assert!(src_at("x86_64/s.S", " ror x12, x12, #3\n").is_empty());
        assert_eq!(src_at("x86_64/s.S", "  # a comment\n").len(), 1);
    }

    #[test]
    fn target_attributes_extend_the_list() {
        // The baseline's MLD_SYSV_ABI as the Windows target expands it.
        let t = "int f(void) __attribute__((sysv_abi));";
        let out = format!("# 1 \"src/x86_64/n.c\"\n{t}\n");
        let inside = |f: &str| f.starts_with("src/");
        let x = Part::Arch("x86_64");
        assert_eq!(scan_preprocessed_part("n.c", &out, inside, x).len(), 1);
        assert!(scan_preprocessed_with("n.c", &out, inside, x, &["sysv_abi"]).is_empty());
        // Only what is listed.
        let o = "# 1 \"src/x86_64/n.c\"\nint f(void) __attribute__((ms_abi));\n";
        assert_eq!(
            scan_preprocessed_with("n.c", o, inside, x, &["sysv_abi"]).len(),
            1
        );
    }

    #[test]
    fn os_conditional_inline_asm_is_seen_by_that_targets_scan() {
        // exploit-osasm, as clang -E for aarch64-apple-darwin writes it.
        let out = "# 1 \"src/aarch64/verify.c\"\nunsigned long pqv_poc_ticks(void)\n{\n  unsigned long t;\n  \
                   __asm__ volatile(\"mrs %0, cntvct_el0\" : \"=r\"(t));\n  return t;\n}\n";
        let e = scan_preprocessed_part(
            "verify.c",
            out,
            |f| f.starts_with("src/"),
            Part::Arch("aarch64"),
        );
        assert!(e.len() == 1 && e[0].contains("__asm__"), "{e:?}");
    }
}
