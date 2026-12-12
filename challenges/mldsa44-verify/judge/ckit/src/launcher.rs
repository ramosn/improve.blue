//! The judge's launcher (`judge/c/pqvbox.c`, built by setup.sh into
//! [`LAUNCHER`]): every run of the tree's code that is not inside the
//! runner's own sandboxed child goes through it, under the seccomp filter
//! and Landlock rules of its [`Profile`]: the emulated aarch64 run, the
//! Valgrind runs (memcheck, the constant-time check, Callgrind) and the
//! sanitizer build's check. No profile lets the code create a process,
//! signal or trace another, open a socket, change any process's scheduling or
//! priority or another's limits, or create, write, rename, remove or chmod a
//! file (Valgrind: only regular files beneath a fresh scratch directory of
//! the run's own, which the judge deletes and never reads; and /dev/null).
//! setup.sh runs the reference under every profile, so a filter too tight for
//! the host is the judge's failure there, never an entrant's.

use crate::proc;
use crate::runner::Fail;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The launcher, relative to the challenge directory.
pub const LAUNCHER: &str = "judge/bin/pqvbox";
/// The launcher's own failure exit (before its exec).
pub const LAUNCHER_FAILED: i32 = 125;
/// SIGSYS: a profile's filter killed the process.
pub const SIGSYS: i32 = 31;

/// What runs under the launcher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// `/usr/bin/qemu-aarch64-static <guest> ...` (x86_64 judges).
    Qemu,
    /// `/usr/bin/valgrind --log-fd=1023 --vgdb=no ...`: its log on the run's
    /// stderr (the client's own stderr goes to /dev/null), TMPDIR a fresh
    /// private directory.
    Valgrind,
    /// The sanitizer build's runner, run directly.
    Asan,
}

impl Profile {
    pub fn word(self) -> &'static str {
        match self {
            Profile::Qemu => "qemu",
            Profile::Valgrind => "valgrind",
            Profile::Asan => "asan",
        }
    }
}

/// A fresh private (0700) directory under the system temp dir (one Valgrind
/// run's; the timed runs' private copies of the runners, [`crate::guard`]):
/// made with a name no other process could have taken first (create, not
/// create-or-reuse), `<prefix>-<pid>-<nanos>-<k>`.
pub(crate) fn scratch_dir(prefix: &str) -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    static K: AtomicU64 = AtomicU64::new(0);
    for _ in 0..16 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d = std::env::temp_dir().join(format!(
            "{prefix}-{}-{nanos}-{}",
            std::process::id(),
            K.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::DirBuilder::new().mode(0o700).create(&d) {
            Ok(()) => return Ok(d),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot make a scratch directory: {e}")),
        }
    }
    Err("cannot make a scratch directory".into())
}

/// Runs `args` under profile `p` of the launcher in `root` (the challenge
/// directory), in `dir`, with `stdin`. A missing launcher, or one that cannot
/// be started, is the judge's failure. The caller classifies the result
/// ([`LAUNCHER_FAILED`] before the runner's `ready`: the judge's).
pub fn run(
    root: &Path,
    p: Profile,
    args: &[&str],
    dir: &Path,
    stdin: &[u8],
    limit: Duration,
) -> Result<proc::Out, Fail> {
    let launcher = root.join(LAUNCHER);
    if !launcher.is_file() {
        return Err(Fail::Infra(format!(
            "{} is missing (setup.sh builds it)",
            launcher.display()
        )));
    }
    let scratch = match p {
        Profile::Valgrind => Some(scratch_dir("pqvbox").map_err(Fail::Infra)?),
        _ => None,
    };
    let s = scratch.as_ref().map(|d| d.display().to_string());
    let mut a: Vec<&str> = vec![p.word()];
    if let Some(s) = &s {
        a.push(s);
    }
    a.extend_from_slice(args);
    let o = proc::run(&launcher.display().to_string(), &a, dir, stdin, limit);
    if let Some(d) = &scratch {
        let _ = std::fs::remove_dir_all(d);
    }
    o.map_err(Fail::Infra)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_and_scratch() {
        assert_eq!(
            [Profile::Qemu, Profile::Valgrind, Profile::Asan].map(Profile::word),
            ["qemu", "valgrind", "asan"]
        );
        let a = scratch_dir("pqvbox").unwrap();
        let b = scratch_dir("pqvbox").unwrap();
        assert_ne!(a, b);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&a).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for d in [a, b] {
            std::fs::remove_dir(d).unwrap();
        }
        // No launcher: the judge's failure.
        assert!(matches!(
            run(
                Path::new("/nonexistent"),
                Profile::Asan,
                &["/bin/true"],
                Path::new("/"),
                b"",
                Duration::from_secs(5)
            ),
            Err(Fail::Infra(_))
        ));
    }
}
