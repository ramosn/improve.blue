//! The other architecture's native path, run for its answers under
//! user-mode emulation, inside the judge's launcher. Submissions are judged
//! on x86_64, where `src/aarch64/` would otherwise only be compiled and
//! read: there the build also links the tree, statically, for aarch64
//! ([`crate::toolchain::EMULATED_RUNNER`], the `gcc` build's flags,
//! Ubuntu's `gcc-13-aarch64-linux-gnu`), and verify runs its native path
//! under `qemu-aarch64-static` (Ubuntu's `qemu-user-static`) on the verify
//! cases and a slice of the differential set. Answers only: no timing, no
//! Valgrind, no stack figure.
//!
//! Under user-mode emulation a guest `svc` is a host system call, so the
//! emulator never runs tree code bare: `judge/c/emubox.c` ([`LAUNCHER`])
//! runs it under a seccomp allowlist (no new process, no signal to another,
//! no write but to stdout and stderr, no file opened for writing, no
//! socket, no ptrace; FIX-NOTES.md lists every entry). setup.sh builds the
//! launcher and runs the reference's emulated runner under it, so a filter
//! too tight for this host fails setup (infra), never an entrant.
//!
//! Verdicts: a wrong answer, a crash, or the emulator killed by the filter
//! (SIGSYS) is the candidate's failure; the launcher or the emulator
//! missing, the launcher failing before its exec ([`LAUNCHER_FAILED`]), or
//! the runner's own failure exit is the judge's.
//!
//! An aarch64 judge (CI's arm job) does not emulate x86_64: there
//! `src/x86_64/` stays cross-compiled, policy-scanned and disassembled only.

use crate::proc;
use crate::runner::{Fail, RUNNER_FAILED};
use crate::toolchain;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The runner's command word for a check in one process, without its own
/// sandbox: the runner's sandboxed check cannot run under the emulator (its
/// filter would apply to the emulator itself), so the launcher is the
/// sandbox here. The runner prints `ready` before the tree's code runs.
pub const EMULATED_CHECK: &str = "check-plain";
/// The line the runner prints before the tree's code can run.
const READY: &str = "ready";
/// The static emulator (no sysroot, no dynamic loading).
pub const QEMU: &str = "/usr/bin/qemu-aarch64-static";
/// The judge's launcher, built by setup.sh from `judge/c/emubox.c`,
/// relative to the challenge directory.
pub const LAUNCHER: &str = "judge/bin/emubox";
/// The launcher's own failure exit (before its exec).
pub const LAUNCHER_FAILED: i32 = 125;
/// Every this-many-th differential case is run emulated (about 2,000 of
/// 10,031, every class).
pub const DIFFERENTIAL_STRIDE: usize = 5;
/// SIGSYS: the filter killed the emulator.
const SIGSYS: i32 = 31;

/// The emulated runner of the build in `bin` (`.bin/`), on a judge that
/// emulates one ([`toolchain::emulated_arch`]).
pub fn runner(bin: &Path) -> Option<PathBuf> {
    toolchain::emulated_arch().map(|_| bin.join(toolchain::EMULATED_RUNNER))
}

/// The differential cases run emulated: every [`DIFFERENTIAL_STRIDE`]-th.
pub fn slice<T: Clone>(cases: &[T]) -> Vec<T> {
    cases.iter().step_by(DIFFERENTIAL_STRIDE).cloned().collect()
}

/// The answers of the emulated runner `exe` on its native path for `n`
/// cases (`bytes`, as `runner::encode` writes them); `root` is the
/// challenge directory (the launcher's).
pub fn check(
    exe: &Path,
    bytes: &[u8],
    n: usize,
    root: &Path,
    limit: Duration,
) -> Result<Vec<i64>, Fail> {
    let launcher = root.join(LAUNCHER);
    for t in [launcher.as_path(), Path::new(QEMU)] {
        if !t.is_file() {
            return Err(Fail::Infra(format!(
                "{} is missing (setup.sh builds the launcher and installs qemu-user-static)",
                t.display()
            )));
        }
    }
    let exe_s = exe.display().to_string();
    let args = [QEMU, exe_s.as_str(), "native", EMULATED_CHECK];
    let o = proc::run(&launcher.display().to_string(), &args, root, bytes, limit)
        .map_err(Fail::Infra)?;
    // Before the runner's `ready` line the tree's code has not run: a
    // failure there is the judge's. After it, exit 70 included, it is the
    // candidate's.
    let ready = o.stdout.starts_with(READY.as_bytes());
    if !o.timed_out
        && !ready
        && (matches!(o.status, Some(LAUNCHER_FAILED) | Some(RUNNER_FAILED)) || o.ok())
    {
        return Err(Fail::Infra(format!(
            "the emulated run failed before the tree ran (exit {:?}): {}",
            o.status,
            o.stderr_tail(2000)
        )));
    }
    if o.signal == Some(SIGSYS) {
        return Err(Fail::Candidate(
            "the emulator was killed by the launcher's system-call filter: the aarch64 code \
             made a system call the run does not allow"
                .into(),
        ));
    }
    if !o.ok() {
        return Err(Fail::Candidate(format!(
            "{}\n{}",
            o.how(),
            o.stderr_excerpt(2000)
        )));
    }
    answers(&o.stdout, n).map_err(|e| Fail::Candidate(format!("runner output: {e}")))
}

/// The `n` lines after the `ready` line of a check's output as answers
/// (what follows, the stack line, is not read).
pub fn answers(stdout: &[u8], n: usize) -> Result<Vec<i64>, String> {
    let text = String::from_utf8_lossy(stdout);
    let mut lines = text.lines();
    if lines.next() != Some(READY) {
        return Err("no ready line".into());
    }
    let v: Vec<i64> = lines
        .take(n)
        .map(|l| {
            l.trim()
                .parse::<i64>()
                .map_err(|_| format!("bad answer line {l:?}"))
        })
        .collect::<Result<_, _>>()?;
    if v.len() == n {
        Ok(v)
    } else {
        Err(format!("{} answers for {n} cases", v.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_and_slices() {
        assert_eq!(answers(b"ready\n1\n0\nstack 100\n", 2), Ok(vec![1, 0]));
        assert!(answers(b"1\n0\nstack 100\n", 2).is_err());
        assert!(answers(b"1\n", 2).is_err());
        assert!(answers(b"1\nx\n", 2).is_err());
        let v: Vec<usize> = (0..10_031).collect();
        let s = slice(&v);
        assert_eq!(s.len(), 2007);
        assert_eq!((s[0], s[1]), (0, 5));
        assert_eq!(EMULATED_CHECK, "check-plain");
    }
}
