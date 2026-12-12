//! Driving a built runner (`judge/c/runner.c`): the case encoding, the code
//! path ([`CodePath`]: the portable entry or the native one), plain check
//! runs, Valgrind's memcheck (with and without the constant-time marking),
//! Callgrind per-call instruction counts and wall time.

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
/// usage, a CPU without the native path's ISA, CPU pinning, fork, a sandbox
/// that could not be set up): the judge's environment, never the candidate,
/// unless the tree's code ran in the runner's own process (see [`Header`]).
pub const RUNNER_FAILED: i32 = 70;
/// runner.c's exit code when the verify reached the stack guard (built with
/// `PQV_STACK_LIMIT`): the candidate's failure.
pub const STACK_OVER: i32 = 3;
/// runner.c's exit code when a sandboxed child failed after the tree's code
/// could have run (killed by a signal, SIGSYS from the seccomp filter
/// included, a non-zero exit, answers left unwritten): the candidate's.
pub const CHILD_FAILED: i32 = 4;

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

/// A failed run of a runner (directly or under Valgrind, which exits with
/// its client's code), classified by its [`Header`]; `what` prefixes the
/// message.
fn failed(o: &proc::Out, what: &str, stderr: String) -> Fail {
    match header(&o.stdout) {
        Header::Sandbox => match o.status {
            _ if o.timed_out => Fail::Candidate(format!("{what}{}\n{stderr}", o.how())),
            Some(STACK_OVER) | Some(CHILD_FAILED) => Fail::Candidate(format!("{what}{stderr}")),
            _ => Fail::Infra(format!(
                "{what}the runner's supervisor failed ({}): {stderr}",
                o.how()
            )),
        },
        Header::Ready => match o.status {
            Some(STACK_OVER) if !o.timed_out => Fail::Candidate(format!("{what}{stderr}")),
            Some(RUNNER_FAILED) if !o.timed_out => Fail::Candidate(format!(
                "{what}exited {RUNNER_FAILED} (the runner's own failure code) after the tree's \
                 code started, in the runner's process: the candidate's failure\n{stderr}"
            )),
            _ => Fail::Candidate(format!("{what}{}\n{stderr}", o.how())),
        },
        Header::None => Fail::Infra(format!(
            "{what}the runner failed before the tree's code ran ({}): {stderr}",
            o.how()
        )),
    }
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
        .map(|l| {
            l.trim()
                .parse::<i64>()
                .map_err(|_| format!("bad answer line {l:?}"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| malformed(h, e))?;
    let stack = lines[n]
        .strip_prefix("stack ")
        .and_then(|s| s.trim().parse().ok())
        .ok_or_else(|| malformed(h, "no stack line".into()))?;
    Ok(Checked { answers, stack })
}

#[allow(clippy::too_many_arguments)]
fn run_check(
    wrapper: Option<(&str, &[&str])>,
    word: &str,
    exe: &Path,
    path: CodePath,
    bytes: &[u8],
    n: usize,
    dir: &Path,
    limit: Duration,
) -> Result<(Checked, proc::Out), Fail> {
    let exe_s = exe.display().to_string();
    let (cmd, args): (&str, Vec<&str>) = match wrapper {
        Some((w, a)) => (
            w,
            a.iter()
                .copied()
                .chain([exe_s.as_str(), path.arg(), word])
                .collect(),
        ),
        None => (exe_s.as_str(), vec![path.arg(), word]),
    };
    let o = proc::run(cmd, &args, dir, bytes, limit).map_err(Fail::Infra)?;
    if !o.ok() {
        return Err(failed(&o, "", o.stderr_excerpt(3000)));
    }
    let c = parse_check(&o.stdout, n)?;
    Ok((c, o))
}

/// Runs `exe <path> check` (optionally under `wrapper` and its arguments)
/// on `n` encoded cases: natively in the runner's sandbox, under Valgrind
/// (or in the sanitizer build) in its own process. Failures are classified
/// by the run's [`Header`].
pub fn check_with(
    wrapper: Option<(&str, &[&str])>,
    exe: &Path,
    path: CodePath,
    bytes: &[u8],
    n: usize,
    dir: &Path,
    limit: Duration,
) -> Result<(Checked, proc::Out), Fail> {
    run_check(wrapper, "check", exe, path, bytes, n, dir, limit)
}

/// `exe <path> check-plain`: [`check_with`] without the sandbox, the tree's
/// code in the runner's own process. For emulated runs (where seccomp
/// cannot work); never for a verdict that is scored.
pub fn check_plain_with(
    wrapper: Option<(&str, &[&str])>,
    exe: &Path,
    path: CodePath,
    bytes: &[u8],
    n: usize,
    dir: &Path,
    limit: Duration,
) -> Result<(Checked, proc::Out), Fail> {
    run_check(wrapper, "check-plain", exe, path, bytes, n, dir, limit)
}

pub fn check(
    exe: &Path,
    path: CodePath,
    bytes: &[u8],
    n: usize,
    dir: &Path,
    limit: Duration,
) -> Result<Checked, Fail> {
    check_with(None, exe, path, bytes, n, dir, limit).map(|(c, _)| c)
}

/// `exe entries`: the native entry the runner's object defines (the
/// driver's weak reference), or None. No code of the tree runs, so a
/// failure is the judge's.
pub fn native_entry(exe: &Path, dir: &Path, limit: Duration) -> Result<Option<String>, Fail> {
    let o = proc::run(&exe.display().to_string(), &["entries"], dir, b"", limit)
        .map_err(Fail::Infra)?;
    if !o.ok() {
        return Err(Fail::Infra(format!(
            "listing the entries: {}: {}",
            o.how(),
            o.stderr_tail(2000)
        )));
    }
    let text = String::from_utf8_lossy(&o.stdout);
    match text.trim().strip_prefix("native ") {
        Some("none") => Ok(None),
        Some(s) if !s.is_empty() && !s.contains(char::is_whitespace) => Ok(Some(s.to_string())),
        _ => Err(Fail::Infra(format!(
            "the runner's entries line is {:?}",
            text.trim()
        ))),
    }
}

/// Valgrind memcheck's exit code for "errors found".
const MEMCHECK_ERRORS: i32 = 99;

/// Runs `exe check` under memcheck. For the constant-time build the
/// runner marks the inputs undefined, so a branch or index on them is a
/// memcheck error ("Conditional jump or move depends on uninitialised
/// value(s)", "Use of uninitialised value").
pub fn memcheck(
    exe: &Path,
    path: CodePath,
    bytes: &[u8],
    n: usize,
    dir: &Path,
    limit: Duration,
) -> Result<Checked, Fail> {
    let code = format!("--error-exitcode={MEMCHECK_ERRORS}");
    let args = [
        "--tool=memcheck",
        code.as_str(),
        "--exit-on-first-error=yes",
        "--track-origins=yes",
        "--leak-check=no",
        "--num-callers=30",
        "-q",
    ];
    let exe_s = exe.display().to_string();
    let mut a: Vec<&str> = args.to_vec();
    a.extend([exe_s.as_str(), path.arg(), "check"]);
    let o = proc::run("valgrind", &a, dir, bytes, limit).map_err(Fail::Infra)?;
    if o.status == Some(MEMCHECK_ERRORS) {
        return Err(Fail::Candidate(format!(
            "memcheck: {}",
            o.stderr_tail(6000)
        )));
    }
    if !o.ok() {
        return Err(failed(&o, "under memcheck: ", o.stderr_tail(3000)));
    }
    parse_check(&o.stdout, n).map_err(|e| match e {
        Fail::Candidate(e) => Fail::Candidate(format!("under memcheck: {e}")),
        Fail::Infra(e) => Fail::Infra(format!("under memcheck: {e}")),
    })
}

/// The instructions Callgrind collected in the measured frame
/// (`--toggle-collect=pqv_measured`) over every call of a `check` run: its
/// "Collected" total at exit (one figure for the whole run; divide by the
/// cases for a mean).
pub fn callgrind(
    exe: &Path,
    path: CodePath,
    bytes: &[u8],
    n: usize,
    work: &Path,
    limit: Duration,
) -> Result<u64, Fail> {
    std::fs::create_dir_all(work).map_err(|e| Fail::Infra(e.to_string()))?;
    let out = work.join("cg.out");
    let out_arg = format!("--callgrind-out-file={}", out.display());
    let exe_s = exe.display().to_string();
    let args = [
        "--tool=callgrind",
        "--toggle-collect=pqv_measured",
        "--collect-atstart=no",
        "--separate-threads=no",
        out_arg.as_str(),
        exe_s.as_str(),
        path.arg(),
        "check",
    ];
    let o = proc::run("valgrind", &args, work, bytes, limit).map_err(Fail::Infra)?;
    if !o.ok() {
        return Err(failed(&o, "under callgrind: ", o.stderr_tail(3000)));
    }
    parse_check(&o.stdout, n)?;
    collected(&o.stderr).ok_or_else(|| Fail::Infra("callgrind printed no Collected total".into()))
}

/// Callgrind's "Collected : <n>" line (its log, at exit).
pub fn collected(log: &[u8]) -> Option<u64> {
    String::from_utf8_lossy(log).lines().find_map(|l| {
        let rest = l.split_once("Collected : ")?.1.trim();
        if !rest.is_empty() && rest.len() <= 20 && rest.bytes().all(|b| b.is_ascii_digit()) {
            rest.parse().ok()
        } else {
            None
        }
    })
}

/// One sandboxed child of a `time` run: its CPU time (the kernel's
/// `ru_utime + ru_stime` from `wait4`), the wall time from fork to reap
/// (reported only) and its answers, one per case in order.
#[derive(Clone, Debug, PartialEq)]
pub struct Timed {
    pub cpu_ns: u64,
    pub wall_ns: u64,
    pub answers: Vec<i64>,
}

/// `exe <path> time <children> <cpu>`: pinned to CPU `cpu`, the runner's
/// supervisor forks `children` sandboxed children one after another, each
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
/// protocol around a judge-owned function that returns at once. Its children's
/// CPU time per case is the protocol's own cost. No code of the tree runs,
/// so any failure is the judge's.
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
    let n = names.len();
    let (k, c) = (children.to_string(), cpu.to_string());
    let o = proc::run(
        &exe.display().to_string(),
        &[word, "time", &k, &c],
        dir,
        bytes,
        limit,
    )
    .map_err(Fail::Infra)?;
    if !o.ok() {
        return Err(failed(&o, "timing run: ", o.stderr_tail(2000)));
    }
    parse_times(&o.stdout, n, children as usize)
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
        .map(|l| {
            let mut it = l.split(' ');
            if it.next() != Some("run") {
                return Err(format!("not a run line: {:.60?}", l));
            }
            let mut num = |what: &str| -> Result<u64, String> {
                it.next()
                    .and_then(|x| x.parse().ok())
                    .ok_or_else(|| format!("no {what} in {:.60?}", l))
            };
            let (cpu_ns, wall_ns) = (num("CPU time")?, num("wall time")?);
            let answers = it
                .map(|x| x.parse::<i64>().map_err(|_| format!("bad answer {x:?}")))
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
        let t = parse_times(b"sandbox\nrun 10 12 1 0 1\nrun 9 11 1 0 7\n", 3, 2).unwrap();
        assert_eq!(
            t[0],
            Timed {
                cpu_ns: 10,
                wall_ns: 12,
                answers: vec![1, 0, 1]
            }
        );
        assert_eq!(t[1].answers, vec![1, 0, 7]);
        // Wrong counts, garbage, no header, a zero CPU time.
        assert!(parse_times(b"sandbox\nrun 10 12 1 0 1\nrun 9 11 1 0\n", 3, 2).is_err());
        assert!(parse_times(b"sandbox\nrun 10 12 1 0 1\n", 3, 2).is_err());
        assert!(parse_times(b"sandbox\nrun 10 12 1 x 1\n", 3, 1).is_err());
        assert!(parse_times(b"run 10 12 1 0 1\n", 3, 1).is_err());
        assert!(parse_times(b"ready\nrun 10 12 1 0 1\n", 3, 1).is_err());
        assert!(parse_times(b"sandbox\nrun 0 12 1 0 1\n", 3, 1).is_err());
        assert!(parse_times(b"sandbox\nrun 10 12 1 0 1\nstack 3\n", 3, 1).is_err());
    }

    #[test]
    fn callgrind_totals() {
        assert_eq!(
            collected(b"==12== Events    : Ir\n==12== Collected : 123456\n==12==\n"),
            Some(123456)
        );
        assert_eq!(collected(b"==12== Collected : 12x\n"), None);
        assert_eq!(collected(b"==12== Collected : \n"), None);
        assert_eq!(collected(b""), None);
    }

    #[test]
    fn check_output() {
        let c = parse_check(b"sandbox\n1\n0\n7\nstack 1234\n", 3).unwrap();
        assert_eq!(c.answers, vec![1, 0, 7]);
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
            parse_check(b"1\n1\nstack 3\n", 2),
            Err(Fail::Infra(_))
        ));
    }

    /// A stand-in runner: a shell script that prints `out` and exits `code`.
    #[cfg(unix)]
    pub(crate) fn fake_runner(tag: &str, out: &str, code: i32) -> std::path::PathBuf {
        fake_script(
            tag,
            &format!("printf '{out}'\necho 'runner: x' >&2\nexit {code}\n"),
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
        let infra = |exe: &Path| matches!(check(exe, p, b"", 0, &d, t), Err(Fail::Infra(_)));
        let cand = |exe: &Path| matches!(check(exe, p, b"", 0, &d, t), Err(Fail::Candidate(_)));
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
        // A child's failure: the candidate's.
        let exe = fake_runner("child", "sandbox\\n", CHILD_FAILED);
        match check(&exe, p, b"", 0, &d, t) {
            Err(Fail::Candidate(e)) => assert!(e.contains("runner: x"), "{e}"),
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
        assert_eq!(check(&exe, p, b"", 1, &d, t).unwrap().answers, vec![1]);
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
    }
}
