//! What the judge may say about a run of the tree's code. Public output
//! (verify's `detail`, bench's `error` and metrics) never carries bytes the
//! process that ran the tree's code produced, except through these parsers,
//! which accept only what the judge itself defines and rebuild every message
//! from the judge's own words:
//!
//! - answers `0`, `1`, `2` and numbers (the runner's output parsers);
//! - a run's position: the number of answers it gave before it failed, so a
//!   case index, named from the judge's own case list ([`case_at`]);
//! - Valgrind's log, in a file the client cannot write (the launcher opens
//!   a file the judge made outside the run's scratch directory on fd 1023,
//!   inside Valgrind's own reserve of descriptors, and gives Valgrind
//!   `--log-fd=1023`; Valgrind refuses the client's calls on it, the
//!   launcher's filter refuses an `F_DUPFD` of it out of the reserve, and
//!   Landlock refuses reopening it): only lines `==<pid>== ` of the process the judge
//!   started, and in them only a memcheck error's kind from a fixed list
//!   ([`memcheck_kind`]), a location in the tree ([`Tree::location`]), and
//!   Callgrind's one `Collected` total ([`callgrind_total`]);
//! - a sanitizer's report (on the client's own stderr, so the client could
//!   forge one, which can only mislabel its own failure): the kind from a
//!   fixed list ([`sanitizer_kind`]) and a location in the tree, from
//!   UBSan's `file:line` or from ASan's module offset as the judge's own
//!   `addr2line` resolves it.
//!
//! A location is printed as `src/<file>:<line>` only when `<file>` is one of
//! the tree's own files ([`Tree`]) and the line is a number.

use std::path::Path;

/// The relative paths (with `/`) of every file in the tree's `src/`.
#[derive(Clone, Debug, Default)]
pub struct Tree {
    pub files: Vec<String>,
}

impl Tree {
    /// Every file under `src`, recursively (none when it cannot be read).
    pub fn of(src: &Path) -> Tree {
        let mut files = Vec::new();
        let mut stack = vec![String::new()];
        while let Some(rel) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(src.join(&rel)) else {
                continue;
            };
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let r = if rel.is_empty() {
                    name
                } else {
                    format!("{rel}/{name}")
                };
                match e.file_type() {
                    Ok(t) if t.is_dir() => stack.push(r),
                    Ok(t) if t.is_file() => files.push(r),
                    _ => {}
                }
            }
        }
        files.sort();
        Tree { files }
    }

    /// `src/<file>:<line>` when `path` names one of the tree's files (it is
    /// that file's relative path, or ends with `/` and it; the longest such
    /// file wins; `.` and `..` collapsed) and `line` is a number of at most
    /// seven digits.
    pub fn location(&self, path: &str, line: &str) -> Option<String> {
        if line.is_empty() || line.len() > 7 || !line.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let p = crate::toolchain::collapse(path);
        let f = self
            .files
            .iter()
            .filter(|f| p == **f || p.ends_with(&format!("/{f}")))
            .max_by_key(|f| f.len())?;
        let n: u32 = line.parse().ok()?;
        Some(format!("src/{f}:{n}"))
    }
}

/// "case <k> (<name>)", or "after the last case" when `k` is past the list.
pub fn case_at(k: usize, names: &[String]) -> String {
    match names.get(k) {
        Some(n) => format!("case {k} ({n})"),
        None => "after the last case".into(),
    }
}

/// The answer lines (`0`, `1`, `2`) right after the first line of a run's
/// stdout: how many cases had answered before the run ended.
pub fn answered(stdout: &[u8]) -> usize {
    stdout
        .split(|&b| b == b'\n')
        .skip(1)
        .take_while(|l| matches!(*l, b"0" | b"1" | b"2"))
        .count()
}

/// The lines of a Valgrind log that belong to process `pid`: their text
/// after `==<pid>== ` (or `==<pid>==` alone: an empty line).
pub fn valgrind_lines(log: &[u8], pid: u32) -> Vec<String> {
    let tag = format!("=={pid}==");
    String::from_utf8_lossy(log)
        .lines()
        .filter_map(|l| {
            let rest = l.strip_prefix(&tag)?;
            if rest.is_empty() {
                Some(String::new())
            } else {
                rest.strip_prefix(' ').map(str::to_string)
            }
        })
        .collect()
}

fn digits(s: &str) -> Option<&str> {
    (!s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_digit())).then_some(s)
}

/// A memcheck error headline as the judge words it, or None for a line
/// that is not one.
pub fn memcheck_kind(line: &str) -> Option<String> {
    let l = line.trim();
    for p in [
        "Invalid read of size ",
        "Invalid write of size ",
        "Use of uninitialised value of size ",
    ] {
        if let Some(n) = l.strip_prefix(p).and_then(digits) {
            return Some(format!("{p}{n}"));
        }
    }
    for exact in [
        "Conditional jump or move depends on uninitialised value(s)",
        "Invalid free() / delete / delete[] / realloc()",
        "Mismatched free() / delete / delete []",
        "Jump to the invalid address stated on the next line",
    ] {
        if l == exact {
            return Some(exact.into());
        }
    }
    if l.starts_with("Syscall param ") {
        return Some("a system call's argument is uninitialised or unaddressable".into());
    }
    if l.starts_with("Source and destination overlap in ") {
        return Some("source and destination overlap in a memory copy".into());
    }
    if let Some(rest) = l.strip_prefix("Process terminating with default action of signal ") {
        let n = rest.split(' ').next().and_then(digits)?;
        return Some(format!("the process was killed by signal {n}"));
    }
    None
}

/// A frame line of a Valgrind stack trace (`at 0x...: f (file:line)` or
/// `by ...`): its location in the tree, if it is one.
fn frame_location(line: &str, tree: &Tree) -> Option<String> {
    let l = line.trim();
    if !(l.starts_with("at 0x") || l.starts_with("by 0x")) || !l.ends_with(')') {
        return None;
    }
    let open = l.rfind('(')?;
    let inner = &l[open + 1..l.len() - 1];
    let (path, line) = inner.rsplit_once(':')?;
    tree.location(path, line)
}

/// memcheck's first error in its log (lines of process `pid`): its kind
/// and, when one of the first frames is in the tree, where.
pub fn memcheck_error(log: &[u8], pid: u32, tree: &Tree) -> Option<String> {
    let lines = valgrind_lines(log, pid);
    let k = lines.iter().position(|l| memcheck_kind(l).is_some())?;
    let kind = memcheck_kind(&lines[k])?;
    let at = lines[k + 1..]
        .iter()
        .take_while(|l| !l.trim().is_empty())
        .take(30)
        .find_map(|l| frame_location(l, tree));
    Some(match at {
        Some(a) => format!("{kind}, at {a}"),
        None => kind,
    })
}

/// Callgrind's instruction total from its log (process `pid`): exactly one
/// `Collected : <n>` line, else no measurement.
pub fn callgrind_total(log: &[u8], pid: u32) -> Result<u64, String> {
    let totals: Vec<u64> = valgrind_lines(log, pid)
        .iter()
        .filter_map(|l| l.strip_prefix("Collected : "))
        .map(|n| digits(n.trim_end()).and_then(|d| d.parse().ok()))
        .collect::<Option<Vec<_>>>()
        .ok_or("a malformed Collected line in Callgrind's log")?;
    match totals.as_slice() {
        [t] => Ok(*t),
        _ => Err(format!(
            "{} Collected lines in Callgrind's log (one expected)",
            totals.len()
        )),
    }
}

/// ASan's bug types the judge names.
const ASAN_KINDS: [&str; 22] = [
    "heap-buffer-overflow",
    "stack-buffer-overflow",
    "stack-buffer-underflow",
    "global-buffer-overflow",
    "dynamic-stack-buffer-overflow",
    "use-after-poison",
    "stack-use-after-return",
    "stack-use-after-scope",
    "heap-use-after-free",
    "use-after-free",
    "double-free",
    "attempting free on address which was not malloc()-ed",
    "SEGV",
    "BUS",
    "FPE",
    "ILL",
    "stack-overflow",
    "unknown-crash",
    "container-overflow",
    "negative-size-param",
    "memcpy-param-overlap",
    "calloc-overflow",
];

/// UBSan's checks the judge names (a `runtime error:` text's start).
const UBSAN_KINDS: [&str; 22] = [
    "signed integer overflow",
    "unsigned integer overflow",
    "shift exponent",
    "left shift of",
    "division by zero",
    "integer divide by zero",
    "load of misaligned address",
    "store to misaligned address",
    "member access within misaligned address",
    "load of null pointer",
    "store to null pointer",
    "member access within null pointer",
    "index",
    "load of value",
    "execution reached",
    "variable length array bound",
    "negation of",
    "pointer index expression",
    "applying zero offset to null pointer",
    "applying non-zero offset",
    "addition of unsigned offset",
    "subtraction of unsigned offset",
];

/// The kind of a sanitizer report line, as the judge words it.
pub fn sanitizer_kind(line: &str) -> Option<String> {
    if let Some(rest) = line.split_once("ERROR: AddressSanitizer: ").map(|x| x.1) {
        let k = ASAN_KINDS
            .iter()
            .filter(|k| rest.starts_with(**k))
            .max_by_key(|k| k.len())?;
        return Some(format!("AddressSanitizer: {k}"));
    }
    if let Some(rest) = line.split_once(": runtime error: ").map(|x| x.1) {
        let k = UBSAN_KINDS
            .iter()
            .filter(|k| rest.starts_with(**k))
            .max_by_key(|k| k.len())
            .map_or("undefined behaviour", |k| k);
        return Some(format!("UBSan: {k}"));
    }
    None
}

/// UBSan's `path:line:col: runtime error:` as a tree location.
fn ubsan_location(line: &str, tree: &Tree) -> Option<String> {
    let head = line.split_once(": runtime error: ")?.0;
    let mut it = head.rsplitn(3, ':');
    let _col = it.next()?;
    let ln = it.next()?;
    let path = it.next()?;
    tree.location(path, ln)
}

/// ASan's frames `#n 0x... (<module>+0x<off>)` in module `exe`: the
/// offsets, in order.
pub fn asan_offsets(text: &str, exe: &str) -> Vec<String> {
    text.lines()
        .filter(|l| l.trim_start().starts_with('#'))
        .filter_map(|l| {
            let inner = l.trim_end().strip_suffix(')')?;
            let inner = &inner[inner.rfind('(')? + 1..];
            let (module, off) = inner.rsplit_once("+0x")?;
            (module == exe
                && !off.is_empty()
                && off.len() <= 16
                && off.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| format!("0x{off}"))
        })
        .take(16)
        .collect()
}

/// The sanitizer's report on a run's stderr: its kind and, where the judge
/// can place it, its location in the tree (UBSan's own, or the first of
/// ASan's frames in `exe` that the judge's `addr2line` puts in the tree).
pub fn sanitizer_error(stderr: &[u8], exe: &Path, tree: &Tree, dir: &Path) -> Option<String> {
    let text = String::from_utf8_lossy(stderr);
    let line = text.lines().find(|l| sanitizer_kind(l).is_some())?;
    let kind = sanitizer_kind(line)?;
    let at = ubsan_location(line, tree).or_else(|| {
        let offs = asan_offsets(&text, &exe.display().to_string());
        if offs.is_empty() {
            return None;
        }
        let mut args = vec!["-e".to_string(), exe.display().to_string()];
        args.extend(offs);
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        let o = crate::proc::run(
            "addr2line",
            &a,
            dir,
            b"",
            std::time::Duration::from_secs(60),
        )
        .ok()?;
        String::from_utf8_lossy(&o.stdout).lines().find_map(|l| {
            let l = l.split(" (discriminator").next()?;
            let (p, n) = l.rsplit_once(':')?;
            tree.location(p, n)
        })
    });
    Some(match at {
        Some(a) => format!("{kind}, at {a}"),
        None => kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> Tree {
        Tree {
            files: vec![
                "pqverify.c".into(),
                "mldsa_native/src/poly.c".into(),
                "x86_64/verify.c".into(),
            ],
        }
    }

    #[test]
    fn locations_are_the_trees_files_only() {
        let t = tree();
        assert_eq!(
            t.location("/w/candidate/src/mldsa_native/src/poly.c", "12"),
            Some("src/mldsa_native/src/poly.c:12".into())
        );
        assert_eq!(
            t.location("/w/candidate/src/x86_64/../mldsa_native/src/poly.c", "7"),
            Some("src/mldsa_native/src/poly.c:7".into())
        );
        assert_eq!(t.location("poly.c", "12"), None, "a bare base name");
        assert_eq!(t.location("/etc/passwd", "1"), None);
        assert_eq!(t.location("/w/candidate/src/pqverify.c", "1x"), None);
        assert_eq!(t.location("/w/candidate/src/pqverify.c", "12345678"), None);
        assert_eq!(
            t.location("pqverify.c: secret text pqverify.c", "3"),
            None,
            "only a path that ends with the file"
        );
    }

    #[test]
    fn answers_and_cases() {
        assert_eq!(answered(b"ready\n1\n0\n2\nstack 5\n"), 3);
        assert_eq!(answered(b"ready\n1\n0\nhello\n1\n"), 2);
        assert_eq!(answered(b"ready\n"), 0);
        let names = vec!["a".to_string()];
        assert_eq!(case_at(0, &names), "case 0 (a)");
        assert_eq!(case_at(1, &names), "after the last case");
    }

    #[test]
    fn memcheck_logs_are_read_for_their_own_pid_and_kinds_only() {
        let log = b"==77== Invalid read of size 8\n\
            ==77==    at 0x4001: mld_poly_ntt (/w/candidate/src/mldsa_native/src/poly.c:120)\n\
            ==77==    by 0x4002: pqv_measured (runner.c:400)\n\
            ==77==  Address 0x1 is 0 bytes after a block\n";
        assert_eq!(
            memcheck_error(log, 77, &tree()).unwrap(),
            "Invalid read of size 8, at src/mldsa_native/src/poly.c:120"
        );
        // Another pid's lines (a forgery on another channel) are not read.
        assert_eq!(memcheck_error(log, 78, &tree()), None);
        // Free text never passes: an unknown headline is no error kind.
        assert_eq!(memcheck_kind("Invalid read of size 8 and secrets"), None);
        assert_eq!(
            memcheck_kind("Conditional jump or move depends on uninitialised value(s)").unwrap(),
            "Conditional jump or move depends on uninitialised value(s)"
        );
        assert_eq!(
            memcheck_kind("Syscall param write(buf) points to uninitialised byte(s)").unwrap(),
            "a system call's argument is uninitialised or unaddressable"
        );
        assert_eq!(
            memcheck_kind("Process terminating with default action of signal 11 (SIGSEGV)")
                .unwrap(),
            "the process was killed by signal 11"
        );
        // A frame outside the tree gives no location.
        let log = b"==5== Invalid write of size 4\n==5==    at 0x1: f (/etc/shadow:3)\n";
        assert_eq!(
            memcheck_error(log, 5, &tree()).unwrap(),
            "Invalid write of size 4"
        );
    }

    #[test]
    fn callgrind_needs_exactly_one_total_of_its_own_process() {
        let log = b"==9== Callgrind, a call-graph generating cache profiler\n\
            ==9== Events    : Ir\n==9== Collected : 123456\n==9==\n==9== I   refs:      123456\n";
        assert_eq!(callgrind_total(log, 9), Ok(123456));
        // Another process's line (as the client's stderr would carry it) is
        // not read; two of the process's own are no measurement.
        let mut forged = log.to_vec();
        forged.extend_from_slice(b"==10== Collected : 1\nCollected : 1\n");
        assert_eq!(callgrind_total(&forged, 9), Ok(123456));
        let mut two = log.to_vec();
        two.extend_from_slice(b"==9== Collected : 1\n");
        assert!(callgrind_total(&two, 9).is_err());
        assert!(callgrind_total(b"==9== Events    : Ir\n", 9).is_err());
        assert!(callgrind_total(b"==9== Collected : 12x\n", 9).is_err());
    }

    #[test]
    fn sanitizer_reports_give_a_kind_and_a_tree_location_only() {
        let t = tree();
        let e = b"==3==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60 at pc 0x5\n";
        assert_eq!(
            sanitizer_error(e, Path::new("/nonexistent"), &t, Path::new("/")).unwrap(),
            "AddressSanitizer: heap-buffer-overflow"
        );
        let u =
            b"/w/candidate/src/pqverify.c:41:9: runtime error: signed integer overflow: 1 + 2\n";
        assert_eq!(
            sanitizer_error(u, Path::new("/x"), &t, Path::new("/")).unwrap(),
            "UBSan: signed integer overflow, at src/pqverify.c:41"
        );
        let other = b"/w/candidate/src/pqverify.c:41:9: runtime error: my secret here\n";
        assert_eq!(
            sanitizer_error(other, Path::new("/x"), &t, Path::new("/")).unwrap(),
            "UBSan: undefined behaviour, at src/pqverify.c:41"
        );
        assert_eq!(
            sanitizer_kind("==3==ERROR: AddressSanitizer: a secret"),
            None
        );
        assert_eq!(
            sanitizer_error(b"anything else\n", Path::new("/x"), &t, Path::new("/")),
            None
        );
        assert_eq!(
            asan_offsets(
                "    #0 0x55 (/w/.bin/asan+0x1a2b)\n    #1 0x56 (/lib/libc.so.6+0x10)\n",
                "/w/.bin/asan"
            ),
            vec!["0x1a2b".to_string()]
        );
    }
}
