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
//! emulator never runs tree code bare: the judge's launcher
//! ([`crate::launcher`], profile `qemu`) runs it under a seccomp allowlist
//! (no new process, no signal to another, no write but to stdout and
//! stderr, no file opened for writing, no socket, no ptrace;
//! `judge/c/pqvbox.c` lists every entry, `judge/ckit/README.md` explains
//! them). setup.sh runs the reference's emulated runner under it, so a
//! filter too tight for this host fails setup (infra), never an entrant.
//!
//! Verdicts: a wrong answer, a crash, or the emulator killed by the filter
//! (SIGSYS) after the runner's `ready` line is the candidate's failure,
//! described by the judge (no output of the run is quoted); the launcher or
//! the emulator missing, or any failure before `ready`, is the judge's.
//!
//! An aarch64 judge (CI's arm job) does not emulate x86_64: there
//! `src/x86_64/` stays cross-compiled, policy-scanned and disassembled only.

use crate::launcher::{self, Profile};
use crate::runner::{self, Checked, CodePath, Fail};
use crate::toolchain;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The runner's command word for a check in one process, without its own
/// sandbox: the runner's sandboxed check cannot run under the emulator (its
/// filter would apply to the emulator itself), so the launcher is the
/// sandbox here. The runner prints `ready` before the tree's code runs.
pub const EMULATED_CHECK: &str = "check-plain";
/// The static emulator (no sysroot, no dynamic loading).
pub const QEMU: &str = "/usr/bin/qemu-aarch64-static";
/// Every this-many-th differential case of the presented order is run
/// emulated (2,020 of 10,096, every class).
pub const DIFFERENTIAL_STRIDE: usize = 5;

/// The emulated runner of the build in `bin` (`.bin/`), on a judge that
/// emulates one ([`toolchain::emulated_arch`]).
pub fn runner(bin: &Path) -> Option<PathBuf> {
    toolchain::emulated_arch().map(|_| bin.join(toolchain::EMULATED_RUNNER))
}

/// The differential cases run emulated: every [`DIFFERENTIAL_STRIDE`]-th.
pub fn slice<T: Clone>(cases: &[T]) -> Vec<T> {
    cases.iter().step_by(DIFFERENTIAL_STRIDE).cloned().collect()
}

/// The answers of the emulated runner `exe` on its native path for the
/// cases `bytes` (as `runner::encode` writes them), `names` one per case;
/// `root` is the challenge directory (the launcher's).
pub fn check(
    exe: &Path,
    bytes: &[u8],
    names: &[String],
    root: &Path,
    limit: Duration,
) -> Result<Vec<i64>, Fail> {
    if !Path::new(QEMU).is_file() {
        return Err(Fail::Infra(format!(
            "{QEMU} is missing (setup.sh installs qemu-user-static)"
        )));
    }
    let exe_s = exe.display().to_string();
    let args = [exe_s.as_str(), CodePath::Native.arg(), EMULATED_CHECK];
    let o = launcher::run(root, Profile::Qemu, &args, root, bytes, limit)?;
    runner::in_process_result(&o, "emulated: ", names, None).map(|c: Checked| c.answers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slices() {
        let v: Vec<usize> = (0..10_031).collect();
        let s = slice(&v);
        assert_eq!(s.len(), 2007);
        assert_eq!((s[0], s[1]), (0, 5));
        assert_eq!(EMULATED_CHECK, "check-plain");
    }
}
