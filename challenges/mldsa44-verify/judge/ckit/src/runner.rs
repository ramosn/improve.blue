//! Driving a built runner (`judge/c/runner.c`): the case encoding, the code
//! path ([`CodePath`]: the portable entry or the native one), the sandboxed
//! check and timing runs (CPU time of the runner's children, one case at a
//! time), the calibration of the protocol's per-case cost, and, inside the
//! judge's launcher ([`crate::launcher`]), the sanitizer build's check,
//! Valgrind's memcheck (with and without the constant-time marking) and
//! Callgrind's instruction total.
//!
//! Public output never carries what the process that ran the tree's code
//! wrote, but through [`crate::diag`]'s parsers: the answers (`0`, `1`, `2`),
//! numbers, a case index, a fixed kind of error and a location in the tree.

use crate::diag::{self, Tree};
use crate::launcher::{self, Profile, LAUNCHER_FAILED, SIGSYS};
use crate::proc;
use std::path::Path;
use std::time::Duration;

/// One input to the verify function.
#[derive(Clone, Debug, PartialEq)]
pub struct Input {
    pub pk: Vec<u8>,
    pub msg: Vec<u8>,
    pub sig: Vec<u8>,
}

/// The runner's stdin: per case `pk ‖ sig ‖ msg`, no length prefix (the
/// driver reads fixed-size cases: 1,312 + 2,420 + 32 = 3,764 bytes for
/// mldsa44-verify). Every input must have the length the driver was built
/// for; a short last case is the driver's failure (exit 70).
pub fn encode(inputs: &[Input]) -> Vec<u8> {
    let mut v = Vec::new();
    for c in inputs {
        v.extend(&c.pk);
        v.extend(&c.sig);
        v.extend(&c.msg);
    }
    v
}

/// Which entry the driver calls: `mldsa44_verify` (`Portable`) or the
/// host's native entry `mldsa44_verify_<arch>` (`Native`; the portable one
/// when the object defines no native entry). The driver's first argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodePath {
    Portable,
    Native,
}

impl CodePath {
    pub const BOTH: [CodePath; 2] = [CodePath::Portable, CodePath::Native];

    pub fn arg(self) -> &'static str {
        match self {
            CodePath::Portable => "portable",
            CodePath::Native => "native",
        }
    }
}

impl std::fmt::Display for CodePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.arg())
    }
}

/// Why a run gave no answers: the candidate's doing (`Candidate`) or the
/// judge's environment (`Infra`).
#[derive(Debug, PartialEq)]
pub enum Fail {
    Candidate(String),
    Infra(String),
}

impl Fail {
    pub fn text(&self) -> &str {
        match self {
            Fail::Candidate(s) | Fail::Infra(s) => s,
        }
    }
}

/// runner.c's exit code for its own failures (memory, stdin or stdout,
/// usage, a CPU without the native path's ISA, CPU pinning, starting a
/// child, a sandbox that could not be set up before the first case): the judge's environment, never the candidate,
/// unless the tree's code ran in the runner's own process (see [`Header`]).
pub const RUNNER_FAILED: i32 = 70;
/// runner.c's exit code when the verify reached the stack guard (built with
/// `PQV_STACK_LIMIT`): the candidate's failure.
pub const STACK_OVER: i32 = 3;
/// runner.c's exit code when a sandboxed child failed after the tree's code
/// could have run (killed by a signal, SIGSYS from the seccomp filter
/// included, a non-zero exit, a broken protocol): the candidate's.
pub const CHILD_FAILED: i32 = 4;
/// runner.c in one process: a write to the slot, an access past a field's
/// end, an access to another case.
pub const INPUT_WRITE: i32 = 72;
pub const PAST_END: i32 = 73;
pub const OTHER_CASE: i32 = 74;

/// The first line a runner prints, before the tree's code can run: who
/// prints the rest and so who a failure belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Header {
    /// `sandbox`: the supervisor prints everything and never calls the
    /// tree's code; the tree runs only in children it reaps. Its exit
    /// [`STACK_OVER`] or [`CHILD_FAILED`] is the candidate's failure (the
    /// time limit too: a child that hangs); anything else that goes wrong
    /// (exit 70, a signal, odd output) is the judge's.
    Sandbox,
    /// `ready`: the tree's code runs in this process after the line
    /// (Valgrind, `check-plain`, the sanitizer build), so from there on
    /// anything that goes wrong is the candidate's, exit 70 included.
    Ready,
    /// No header: the runner failed before the tree's code could run (or
    /// printed something else): the judge's.
    None,
}

/// The header of a run's stdout.
pub fn header(stdout: &[u8]) -> Header {
    match stdout.split(|&b| b == b'\n').next() {
        Some(b"sandbox") if stdout.contains(&b'\n') => Header::Sandbox,
        Some(b"ready") if stdout.contains(&b'\n') => Header::Ready,
        _ => Header::None,
    }
}

/// Text the judge's own processes wrote (the runner's supervisor, which
/// never runs the tree's code; a run before the tree's code could run) as it
/// may go into a message: printable ASCII only, the last `n` bytes.
fn judge_text(stderr: &[u8], n: usize) -> String {
    let s: String = String::from_utf8_lossy(stderr)
        .chars()
        .map(|c| {
            if c == '\n' {
                ' '
            } else if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect();
    let s = s.trim();
    if s.len() > n {
        format!("...{}", &s[s.len() - n..])
    } else {
        s.to_string()
    }
}

/// The supervisor's one line on a child's failure, "runner: case <k>:
/// <what>" (or "runner: after the last case: <what>"): the case named from
/// `names`, the supervisor's own words.
fn supervisor_failure(stderr: &[u8], names: &[String]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text.lines().rev().find(|l| l.starts_with("runner: "));
    let Some(line) = line else {
        return "the runner's supervisor said nothing".into();
    };
    let rest = &line["runner: ".len()..];
    let (at, what) = match rest.strip_prefix("case ").and_then(|r| r.split_once(": ")) {
        Some((k, what)) => match k.parse::<usize>() {
            Ok(k) => (diag::case_at(k, names), what),
            Err(_) => ("an unknown case".into(), what),
        },
        None => match rest.strip_prefix("after the last case: ") {
            Some(what) => ("after the last case".into(), what),
            None => ("an unknown case".into(), rest),
        },
    };
    format!("{at}: {}", judge_text(what.as_bytes(), 300))
}

/// A failed run of a sandboxed runner (`check`, `time`): the supervisor
/// printed `sandbox`; its exit [`STACK_OVER`] or [`CHILD_FAILED`] (or the
/// time limit: a hung child) is the candidate's.
fn failed_sandbox(o: &proc::Out, what: &str, names: &[String]) -> Fail {
    match (header(&o.stdout), o.status) {
        (Header::Sandbox, _) if o.timed_out => Fail::Candidate(format!(
            "{what}{} (a child that stopped answering)",
            o.how()
        )),
        (Header::Sandbox, Some(STACK_OVER) | Some(CHILD_FAILED)) => {
            Fail::Candidate(format!("{what}{}", supervisor_failure(&o.stderr, names)))
        }
        (Header::Sandbox, _) => Fail::Infra(format!(
            "{what}the runner's supervisor failed ({}): {}",
            o.how(),
            judge_text(&o.stderr, 1000)
        )),
        (_, _) => Fail::Infra(format!(
            "{what}the runner failed before the tree's code ran ({}): {}",
            o.how(),
            judge_text(&o.stderr, 1000)
        )),
    }
}

/// A failed run in one process (under the launcher: Valgrind, the sanitizer
/// build, the emulator): before `ready`, the judge's (the run's stderr goes
/// to the judge's own stderr only); after it, the candidate's, described by
/// the judge: `facts` (a parser's finding), the exit status or signal, and
/// the case that was running.
fn failed_in_process(o: &proc::Out, what: &str, names: &[String], facts: Option<String>) -> Fail {
    if header(&o.stdout) != Header::Ready {
        if !o.stderr.is_empty() {
            eprintln!(
                "judge: {what}stderr of a run that failed before the tree's code ran:\n{}",
                o.stderr_tail(4000)
            );
        }
        let who = if o.status == Some(LAUNCHER_FAILED) {
            "the judge's launcher failed"
        } else {
            "the run failed before the tree's code ran"
        };
        return Fail::Infra(format!("{what}{who} ({})", o.how()));
    }
    let at = diag::case_at(diag::answered(&o.stdout), names);
    let how = if o.timed_out {
        o.how()
    } else if let Some(f) = facts {
        f
    } else {
        match (o.signal, o.status) {
            (Some(SIGSYS), _) => {
                "killed by the launcher's system-call filter (SIGSYS): a system call the run \
                 does not allow"
                    .into()
            }
            (Some(s), _) => format!("killed by signal {s}"),
            (_, Some(STACK_OVER)) => "the stack went over its limit (the guard)".into(),
            (_, Some(INPUT_WRITE)) => "wrote to its read-only inputs".into(),
            (_, Some(PAST_END)) => "read or wrote past the end of an input".into(),
            (_, Some(OTHER_CASE)) => "touched another case's input".into(),
            (_, Some(RUNNER_FAILED)) => format!(
                "exited {RUNNER_FAILED} (the runner's own failure code) after the tree's code \
                 started, in the runner's process: the candidate's failure"
            ),
            (_, Some(c)) => format!("exited {c}"),
            (None, None) => o.how(),
        }
    };
    Fail::Candidate(format!("{what}{how}, {at}"))
}

/// The result of a run in one process under the launcher: its answers, or
/// its failure ([`failed_in_process`]).
pub fn in_process_result(
    o: &proc::Out,
    what: &str,
    names: &[String],
    facts: Option<String>,
) -> Result<Checked, Fail> {
    if !o.ok() {
        return Err(failed_in_process(o, what, names, facts));
    }
    parse_check(&o.stdout, names.len()).map_err(|e| match e {
        Fail::Candidate(e) => Fail::Candidate(format!("{what}{e}")),
        Fail::Infra(e) => Fail::Infra(format!("{what}{e}")),
    })
}

/// The answers of a `check` run and its stack high-water mark.
#[derive(Debug)]
pub struct Checked {
    pub answers: Vec<i64>,
    pub stack: u64,
}

/// A malformed output: the judge's when the supervisor printed it, the
/// candidate's when the tree's code shared the process.
fn malformed(h: Header, e: String) -> Fail {
    match h {
        Header::Sandbox | Header::None => Fail::Infra(format!("the runner's output: {e}")),
        Header::Ready => Fail::Candidate(format!("the runner's output: {e}")),
    }
}

/// An answer line: exactly `0`, `1` or `2`.
fn answer(l: &str) -> Option<i64> {
    match l {
        "0" => Some(0),
        "1" => Some(1),
        "2" => Some(2),
        _ => None,
    }
}

fn parse_check(stdout: &[u8], n: usize) -> Result<Checked, Fail> {
    let h = header(stdout);
    let text = String::from_utf8_lossy(stdout);
    let lines: Vec<&str> = text.lines().collect();
    if h == Header::None {
        return Err(malformed(h, "no sandbox or ready line".into()));
    }
    let lines = &lines[1..];
    if lines.len() != n + 1 {
        return Err(malformed(
            h,
            format!("{} lines of output for {n} cases", lines.len()),
        ));
    }
    let answers = lines[..n]
        .iter()
        .enumerate()
        .map(|(i, l)| answer(l).ok_or_else(|| format!("answer line {i} is not 0, 1 or 2")))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| malformed(h, e))?;
    let stack = lines[n]
        .strip_prefix("stack ")
        .filter(|s| !s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| malformed(h, "no stack line".into()))?;
    Ok(Checked { answers, stack })
}

/// `exe <path> check` natively, in the runner's sandbox, on the encoded
/// cases `bytes` (`names`, one per case). Failures are classified by the
/// run's [`Header`].
pub fn check(
    exe: &Path,
    path: CodePath,
    bytes: &[u8],
    names: &[String],
    dir: &Path,
    limit: Duration,
) -> Result<Checked, Fail> {
    let o = run_runner(exe, &[path.arg(), "check"], dir, bytes, limit)?;
    if !o.ok() {
        return Err(match header(&o.stdout) {
            Header::Ready => failed_in_process(&o, "", names, None),
            _ => failed_sandbox(&o, "", names),
        });
    }
    parse_check(&o.stdout, names.len())
}

/// `exe <path> check-plain` bare: the tree's code in the runner's own
/// process, outside any sandbox. Tests only; never for a verdict.
pub fn check_plain_bare(
    exe: &Path,
    path: CodePath,
    bytes: &[u8],
    names: &[String],
    dir: &Path,
    limit: Duration,
) -> Result<Checked, Fail> {
    let o = run_runner(exe, &[path.arg(), "check-plain"], dir, bytes, limit)?;
    in_process_result(&o, "", names, None)
}

/// The sanitizer build's `exe <path> check`, inside the launcher's `asan`
/// profile (`root`: the challenge directory): the runtime's report gives a
/// kind and a place in `tree` ([`diag::sanitizer_error`]), nothing else.
pub fn check_asan(
    root: &Path,
    exe: &Path,
    path: CodePath,
    bytes: &[u8],
    names: &[String],
    tree: &Tree,
    limit: Duration,
) -> Result<Checked, Fail> {
    let exe_s = exe.display().to_string();
    let o = launcher::run(
        root,
        Profile::Asan,
        &[&exe_s, path.arg(), "check"],
        root,
        bytes,
        limit,
    )?;
    let facts = (!o.ok())
        .then(|| diag::sanitizer_error(&o.stderr, exe, tree, root))
        .flatten();
    in_process_result(&o, "", names, facts)
}

/// Runs runner `exe` (under [`proc::Limits::RUNNER`]).
fn run_runner(
    exe: &Path,
    args: &[&str],
    dir: &Path,
    stdin: &[u8],
    limit: Duration,
) -> Result<proc::Out, Fail> {
    let e = exe.display().to_string();
    proc::run_limited(&e, args, dir, stdin, limit, proc::Limits::RUNNER).map_err(Fail::Infra)
}

/// `exe entries`: the native entry the runner's object defines (the
/// driver's weak reference), or None. No code of the tree runs, so a
/// failure is the judge's.
pub fn native_entry(exe: &Path, dir: &Path, limit: Duration) -> Result<Option<String>, Fail> {
    let o = run_runner(exe, &["entries"], dir, b"", limit)?;
    if !o.ok() {
        return Err(Fail::Infra(format!(
            "listing the entries: {}: {}",
            o.how(),
            judge_text(&o.stderr, 1000)
        )));
    }
    let text = String::from_utf8_lossy(&o.stdout);
    match text.trim().strip_prefix("native ") {
        Some("none") => Ok(None),
        Some(s)
            if !s.is_empty()
                && s.len() <= 64
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
        {
            Ok(Some(s.to_string()))
        }
        _ => Err(Fail::Infra(format!(
            "the runner's entries line is {:?}",
            judge_text(text.trim().as_bytes(), 100)
        ))),
    }
}

/// Valgrind memcheck's exit code for "errors found".
pub const MEMCHECK_ERRORS: i32 = 99;

/// Runs `exe <path> check` under memcheck, inside the launcher's `valgrind`
/// profile. For the constant-time build the runner marks the inputs
/// undefined, so a branch or index on them is a memcheck error. The verdict
/// rests on Valgrind's exit status (`--error-exitcode`) and its log, on a
/// descriptor the client cannot write: an error's kind and place in `tree`
/// ([`diag::memcheck_error`]).
pub fn memcheck(
    root: &Path,
    exe: &Path,
    path: CodePath,
    bytes: &[u8],
    names: &[String],
    tree: &Tree,
    limit: Duration,
) -> Result<Checked, Fail> {
    let code = format!("--error-exitcode={MEMCHECK_ERRORS}");
    let exe_s = exe.display().to_string();
    let args = [
        "--tool=memcheck",
        code.as_str(),
        "--exit-on-first-error=yes",
        "--track-origins=yes",
        "--leak-check=no",
        "--num-callers=30",
        "--fullpath-after=",
        "-q",
        exe_s.as_str(),
        path.arg(),
        "check",
    ];
    let o = launcher::run(root, Profile::Valgrind, &args, root, bytes, limit)?;
    let facts = if o.status == Some(MEMCHECK_ERRORS) {
        Some(match diag::memcheck_error(&o.stderr, o.pid, tree) {
            Some(f) => format!("memcheck reported an error: {f}"),
            None => "memcheck reported an error".into(),
        })
    } else {
        None
    };
    in_process_result(&o, "under memcheck: ", names, facts)
}

/// The instructions Callgrind collected in the measured frame
/// (`--toggle-collect=pqv_measured`) over every call of a `check` run,
/// inside the launcher's `valgrind` profile: the one `Collected` total of
/// its log ([`diag::callgrind_total`]; divide by the cases for a mean). Its
/// output file goes to /dev/null. A clean run whose log has not exactly one
/// total is the judge's failure, unless `reference_counted` (the
/// reference's run in the same bench, under the same tool and launcher, gave
/// exactly one): then it is the candidate's, whose code ran in the process
/// that writes the log.
#[allow(clippy::too_many_arguments)]
pub fn callgrind(
    root: &Path,
    exe: &Path,
    path: CodePath,
    bytes: &[u8],
    names: &[String],
    limit: Duration,
    reference_counted: bool,
) -> Result<u64, Fail> {
    let exe_s = exe.display().to_string();
    let args = [
        "--tool=callgrind",
        "--toggle-collect=pqv_measured",
        "--collect-atstart=no",
        "--separate-threads=no",
        "--callgrind-out-file=/dev/null",
        exe_s.as_str(),
        path.arg(),
        "check",
    ];
    let o = launcher::run(root, Profile::Valgrind, &args, root, bytes, limit)?;
    in_process_result(&o, "under callgrind: ", names, None)?;
    diag::callgrind_total(&o.stderr, o.pid).map_err(|e| {
        if reference_counted {
            Fail::Candidate(format!(
                "under callgrind: {e}, where the reference's run gave exactly one"
            ))
        } else {
            Fail::Infra(format!("callgrind: {e}"))
        }
    })
}

/// One sandboxed child of a `time` run: its CPU time from the moment it
/// locked itself down (the kernel's `ru_utime + ru_stime` from `wait4`, less
/// the child's CPU clock when it wrote `L`), the wall time from `L` to its
/// reaping (reported only) and its answers, one per case in order.
#[derive(Clone, Debug, PartialEq)]
pub struct Timed {
    pub cpu_ns: u64,
    pub wall_ns: u64,
    pub answers: Vec<i64>,
}

/// `exe <path> time <children> <cpu>`: pinned to CPU `cpu`, the runner's
/// supervisor starts `children` fresh sandboxed children one after another, each
/// calling every case (`names`, one per case) exactly once, in order, and
/// prints per child its CPU and wall time and its answers. The supervisor
/// prints everything, so output it should not have printed is the judge's
/// failure.
#[allow(clippy::too_many_arguments)]
pub fn time(
    exe: &Path,
    path: CodePath,
    bytes: &[u8],
    names: &[String],
    children: u32,
    cpu: usize,
    dir: &Path,
    limit: Duration,
) -> Result<Vec<Timed>, Fail> {
    time_word(exe, path.arg(), bytes, names, children, cpu, dir, limit)
}

/// The calibration: [`time`] on the runner's `empty` path, the same
/// protocol around a judge-owned function that returns at once. Its
/// children's CPU time per case is the protocol's own cost. No code of the
/// tree runs, so any failure is the judge's.
pub fn calibrate(
    exe: &Path,
    bytes: &[u8],
    names: &[String],
    children: u32,
    cpu: usize,
    dir: &Path,
    limit: Duration,
) -> Result<Vec<Timed>, Fail> {
    time_word(exe, EMPTY, bytes, names, children, cpu, dir, limit)
        .map_err(|e| Fail::Infra(format!("the calibration: {}", e.text())))
}

/// The runner's path word of the calibration's empty function.
pub const EMPTY: &str = "empty";

#[allow(clippy::too_many_arguments)]
fn time_word(
    exe: &Path,
    word: &str,
    bytes: &[u8],
    names: &[String],
    children: u32,
    cpu: usize,
    dir: &Path,
    limit: Duration,
) -> Result<Vec<Timed>, Fail> {
    let (k, c) = (children.to_string(), cpu.to_string());
    let o = run_runner(exe, &[word, "time", &k, &c], dir, bytes, limit)?;
    if !o.ok() {
        return Err(failed_sandbox(&o, "timing run: ", names));
    }
    parse_times(&o.stdout, names.len(), children as usize)
        .map_err(|e| Fail::Infra(format!("timing run: {e}")))
}

/// An answer as messages say it: the runner reports 0, 1, or 2 for any
/// other return value.
pub fn answer_text(a: i64) -> String {
    match a {
        2 => "something other than 0 or 1".into(),
        a => a.to_string(),
    }
}

fn parse_times(stdout: &[u8], n: usize, children: usize) -> Result<Vec<Timed>, String> {
    if header(stdout) != Header::Sandbox {
        return Err("the timing run's output does not start with its sandbox line".into());
    }
    let text = String::from_utf8_lossy(stdout);
    let runs = text
        .lines()
        .skip(1)
        .enumerate()
        .map(|(k, l)| {
            let mut it = l.split(' ');
            if it.next() != Some("run") {
                return Err(format!("line {k} is not a run line"));
            }
            let mut num = |what: &str| -> Result<u64, String> {
                it.next()
                    .and_then(|x| x.parse().ok())
                    .ok_or_else(|| format!("no {what} in run line {k}"))
            };
            let (cpu_ns, wall_ns) = (num("CPU time")?, num("wall time")?);
            let answers = it
                .map(|x| answer(x).ok_or_else(|| format!("a bad answer in run line {k}")))
                .collect::<Result<Vec<_>, _>>()?;
            if answers.len() != n || cpu_ns == 0 {
                return Err(format!(
                    "a run line with {} answers for {n} cases, CPU time {cpu_ns} ns",
                    answers.len()
                ));
            }
            Ok(Timed {
                cpu_ns,
                wall_ns,
                answers,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if runs.len() != children {
        return Err(format!("{} run lines for {children} children", runs.len()));
    }
    Ok(runs)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn names(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("c{i}")).collect()
    }

    #[test]
    fn encoding() {
        let i = Input {
            pk: vec![1, 2],
            msg: vec![9; 3],
            sig: vec![7],
        };
        assert_eq!(encode(&[i]), vec![1, 2, 7, 9, 9, 9]);
        assert_eq!(CodePath::Native.arg(), "native");
        assert_eq!(CodePath::Portable.to_string(), "portable");
    }

    #[test]
    fn headers() {
        assert_eq!(header(b"sandbox\n1\n"), Header::Sandbox);
        assert_eq!(header(b"ready\n"), Header::Ready);
        assert_eq!(header(b"ready"), Header::None, "an unfinished line");
        assert_eq!(header(b""), Header::None);
        assert_eq!(header(b"1\nready\n"), Header::None);
    }

    #[test]
    fn time_output() {
        let t = parse_times(b"sandbox\nrun 10 12 1 0 1\nrun 9 11 1 0 2\n", 3, 2).unwrap();
        assert_eq!(
            t[0],
            Timed {
                cpu_ns: 10,
                wall_ns: 12,
                answers: vec![1, 0, 1]
            }
        );
        assert_eq!(t[1].answers, vec![1, 0, 2]);
        // Wrong counts, garbage, no header, a zero CPU time, an answer the
        // protocol does not have.
        assert!(parse_times(b"sandbox\nrun 10 12 1 0 1\nrun 9 11 1 0\n", 3, 2).is_err());
        assert!(parse_times(b"sandbox\nrun 10 12 1 0 1\n", 3, 2).is_err());
        assert!(parse_times(b"sandbox\nrun 10 12 1 x 1\n", 3, 1).is_err());
        assert!(parse_times(b"sandbox\nrun 10 12 1 7 1\n", 3, 1).is_err());
        assert!(parse_times(b"run 10 12 1 0 1\n", 3, 1).is_err());
        assert!(parse_times(b"ready\nrun 10 12 1 0 1\n", 3, 1).is_err());
        assert!(parse_times(b"sandbox\nrun 0 12 1 0 1\n", 3, 1).is_err());
        assert!(parse_times(b"sandbox\nrun 10 12 1 0 1\nstack 3\n", 3, 1).is_err());
    }

    #[test]
    fn check_output() {
        let c = parse_check(b"sandbox\n1\n0\n2\nstack 1234\n", 3).unwrap();
        assert_eq!(c.answers, vec![1, 0, 2]);
        assert_eq!(c.stack, 1234);
        assert_eq!(
            parse_check(b"ready\n1\nstack 3\n", 1).unwrap().answers,
            vec![1]
        );
        // Malformed: the judge's when the supervisor printed it, the
        // candidate's when the tree shared the process.
        assert!(matches!(
            parse_check(b"sandbox\n1\nstack 3\n", 2),
            Err(Fail::Infra(_))
        ));
        assert!(matches!(
            parse_check(b"ready\n1\nx\nstack 3\n", 2),
            Err(Fail::Candidate(_))
        ));
        assert!(matches!(
            parse_check(b"ready\n1\n1\n1\nstack 3\n", 2),
            Err(Fail::Candidate(_))
        ));
        assert!(matches!(
            parse_check(b"ready\n1\n7\nstack 3\n", 2),
            Err(Fail::Candidate(_))
        ));
        assert!(matches!(
            parse_check(b"1\n1\nstack 3\n", 2),
            Err(Fail::Infra(_))
        ));
        // What a client printed never appears in a message.
        match parse_check(b"ready\n1\nSECRET\nstack 3\n", 2) {
            Err(Fail::Candidate(e)) => assert!(!e.contains("SECRET"), "{e}"),
            other => panic!("{other:?}"),
        }
    }

    fn out(stdout: &str, stderr: &str, status: Option<i32>, signal: Option<i32>) -> proc::Out {
        proc::Out {
            pid: 1,
            status,
            signal,
            timed_out: false,
            overflow: false,
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            secs: 0.0,
        }
    }

    #[test]
    fn in_process_failures_are_described_by_the_judge() {
        let n = names(3);
        let f = |o: &proc::Out| failed_in_process(o, "x: ", &n, None);
        // Before ready: the judge's, and nothing of stderr in the message.
        match f(&out("", "SECRET", Some(1), None)) {
            Fail::Infra(e) => assert!(!e.contains("SECRET"), "{e}"),
            o => panic!("{o:?}"),
        }
        match f(&out("", "", Some(LAUNCHER_FAILED), None)) {
            Fail::Infra(e) => assert!(e.contains("launcher"), "{e}"),
            o => panic!("{o:?}"),
        }
        // After ready: the candidate's, the case named, no stderr.
        match f(&out("ready\n1\n0\n", "SECRET", Some(1), None)) {
            Fail::Candidate(e) => {
                assert!(e.contains("case 2 (c2)") && !e.contains("SECRET"), "{e}")
            }
            o => panic!("{o:?}"),
        }
        match f(&out("ready\n", "", None, Some(SIGSYS))) {
            Fail::Candidate(e) => assert!(e.contains("filter") && e.contains("case 0"), "{e}"),
            o => panic!("{o:?}"),
        }
        for (code, want) in [
            (OTHER_CASE, "another case"),
            (PAST_END, "past the end"),
            (INPUT_WRITE, "read-only"),
            (STACK_OVER, "stack"),
            (RUNNER_FAILED, "exited 70"),
        ] {
            match f(&out("ready\n1\n", "", Some(code), None)) {
                Fail::Candidate(e) => assert!(e.contains(want), "{e}"),
                o => panic!("{o:?}"),
            }
        }
    }

    #[test]
    fn supervisor_lines() {
        let n = names(2);
        assert_eq!(
            supervisor_failure(b"runner: case 1: the verify was killed by signal 11\n", &n),
            "case 1 (c1): the verify was killed by signal 11"
        );
        assert_eq!(
            supervisor_failure(b"runner: after the last case: more bytes\n", &n),
            "after the last case: more bytes"
        );
        assert!(supervisor_failure(b"", &n).contains("said nothing"));
    }

    /// A stand-in runner: a shell script that prints `out` and exits `code`.
    #[cfg(unix)]
    pub(crate) fn fake_runner(tag: &str, out: &str, code: i32) -> std::path::PathBuf {
        fake_script(
            tag,
            &format!("printf '{out}'\necho 'runner: case 0: x' >&2\nexit {code}\n"),
        )
    }

    /// A stand-in runner running `body` (sh) after reading its stdin.
    #[cfg(unix)]
    pub(crate) fn fake_script(tag: &str, body: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ckit-runner-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("run");
        // Written by another process: a file this one had open for writing
        // can be inherited, open, by a child another test thread forks at
        // that moment, and its exec then fails with ETXTBSY.
        let src = dir.join("run.txt");
        std::fs::write(&src, format!("#!/bin/sh\ncat >/dev/null\n{body}")).unwrap();
        let ok = std::process::Command::new("cp")
            .arg(&src)
            .arg(&p)
            .status()
            .unwrap()
            .success();
        assert!(ok, "cp {}", p.display());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[cfg(unix)]
    #[test]
    fn failures_are_classified_by_who_could_have_caused_them() {
        let t = Duration::from_secs(20);
        let d = std::env::temp_dir();
        let p = CodePath::Native;
        let none: Vec<String> = Vec::new();
        let infra = |exe: &Path| matches!(check(exe, p, b"", &none, &d, t), Err(Fail::Infra(_)));
        let cand = |exe: &Path| matches!(check(exe, p, b"", &none, &d, t), Err(Fail::Candidate(_)));
        // Before any header: the tree's code has not run.
        assert!(infra(&fake_runner("none70", "", RUNNER_FAILED)));
        assert!(infra(&fake_runner("none1", "", 1)));
        // The supervisor's own failure, and anything odd about it.
        assert!(infra(&fake_runner("sb70", "sandbox\\n", RUNNER_FAILED)));
        assert!(infra(&fake_runner("sb1", "sandbox\\n", 1)));
        assert!(infra(&fake_script(
            "sbsig",
            "printf 'sandbox\\n'\nkill -9 $$\n"
        )));
        // A child's failure: the candidate's, in the supervisor's words.
        let exe = fake_runner("child", "sandbox\\n", CHILD_FAILED);
        let one = vec!["first".to_string()];
        match check(&exe, p, b"", &one, &d, t) {
            Err(Fail::Candidate(e)) => assert!(e.contains("case 0 (first): x"), "{e}"),
            other => panic!("{other:?}"),
        }
        assert!(cand(&fake_runner("stack", "sandbox\\n", STACK_OVER)));
        // In the runner's own process after "ready": exit 70 is the
        // candidate's (the tree can call exit(70) there), as is a signal.
        assert!(cand(&fake_runner("ready70", "ready\\n", RUNNER_FAILED)));
        assert!(cand(&fake_script(
            "readysig",
            "printf 'ready\\n'\nkill -9 $$\n"
        )));
        // Answers.
        let exe = fake_runner("ok", "sandbox\\n1\\nstack 7\\n", 0);
        assert_eq!(check(&exe, p, b"", &one, &d, t).unwrap().answers, vec![1]);
        let exe = fake_runner("ent", "native mldsa44_verify_x86_64\\n", 0);
        assert_eq!(
            native_entry(&exe, &d, t).unwrap().as_deref(),
            Some("mldsa44_verify_x86_64")
        );
        let exe = fake_runner("ent0", "native none\\n", 0);
        assert_eq!(native_entry(&exe, &d, t).unwrap(), None);
        assert!(matches!(
            native_entry(&fake_runner("ent70", "", RUNNER_FAILED), &d, t),
            Err(Fail::Infra(_))
        ));
    }

    /// A challenge-shaped root whose launcher is a shell script: it prints a
    /// clean one-case run and writes `totals` Callgrind totals of its own pid
    /// into the log file (its third argument).
    #[cfg(unix)]
    fn fake_valgrind_root(tag: &str, totals: usize) -> std::path::PathBuf {
        let mut body = String::from("printf 'ready\\n1\\nstack 3\\n'\n");
        for _ in 0..totals {
            body.push_str("echo \"==$$== Collected : 1234\" >> \"$3\"\n");
        }
        let script = fake_script(&format!("cg-{tag}"), &body);
        let root = script.parent().unwrap().join("root");
        std::fs::create_dir_all(root.join("judge/bin")).unwrap();
        // By another process (see fake_script).
        let ok = std::process::Command::new("cp")
            .arg(&script)
            .arg(root.join(launcher::LAUNCHER))
            .status()
            .unwrap()
            .success();
        assert!(ok);
        root
    }

    #[cfg(unix)]
    #[test]
    fn a_callgrind_run_without_one_total_is_the_candidates_once_the_reference_had_one() {
        let t = Duration::from_secs(20);
        let one = vec!["first".to_string()];
        let exe = Path::new("/bin/true");
        let cg = |root: &Path, reference_counted| {
            callgrind(root, exe, CodePath::Native, b"", &one, t, reference_counted)
        };
        let r = fake_valgrind_root("one", 1);
        assert_eq!(cg(&r, false), Ok(1234));
        assert_eq!(cg(&r, true), Ok(1234));
        for n in [0, 2] {
            let r = fake_valgrind_root(&format!("n{n}"), n);
            assert!(matches!(cg(&r, false), Err(Fail::Infra(_))), "{n}");
            match cg(&r, true) {
                Err(Fail::Candidate(e)) => assert!(e.contains("Collected"), "{e}"),
                other => panic!("{n}: {other:?}"),
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn timing_failures() {
        let t = Duration::from_secs(20);
        let d = std::env::temp_dir();
        let p = CodePath::Native;
        let names = vec!["a".to_string(), "b".to_string()];
        let time = |exe: &Path| time(exe, p, b"", &names, 1, 0, &d, t);
        assert!(matches!(
            time(&fake_runner("t70", "sandbox\\n", RUNNER_FAILED)),
            Err(Fail::Infra(_))
        ));
        // A child killed by the filter (the supervisor exits CHILD_FAILED).
        assert!(matches!(
            time(&fake_runner("tsys", "sandbox\\n", CHILD_FAILED)),
            Err(Fail::Candidate(_))
        ));
        // Garbage from the supervisor is the judge's.
        assert!(matches!(
            time(&fake_runner("tgarbage", "sandbox\\nrun 1 x\\n", 0)),
            Err(Fail::Infra(_))
        ));
        let ok = time(&fake_runner("tok", "sandbox\\nrun 5 6 1 0\\n", 0)).unwrap();
        assert_eq!(ok[0].answers, vec![1, 0]);
        // The calibration's failures are the judge's, whatever the runner says.
        assert!(matches!(
            calibrate(
                &fake_runner("cal", "sandbox\\n", CHILD_FAILED),
                b"",
                &names,
                1,
                0,
                &d,
                t
            ),
            Err(Fail::Infra(_))
        ));
    }
}
