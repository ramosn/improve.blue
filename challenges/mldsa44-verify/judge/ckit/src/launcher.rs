//! The judge's launcher (`judge/c/pqvbox.c`, built by setup.sh into
//! [`LAUNCHER`]): every run of the tree's code that is not inside the
//! runner's own sandboxed child goes through it, under the seccomp filter
//! and Landlock rules of its [`Profile`]: the emulated aarch64 run, the
//! Valgrind runs (memcheck, the constant-time check, Callgrind) and the
//! sanitizer build's check. No profile lets the code create a process,
//! signal or trace another, open a socket, change any process's scheduling or
//! priority or another's limits, or create, write, rename, remove or chmod a
//! file (Valgrind: only regular files beneath a fresh scratch directory of
//! the run's own, which the judge deletes and never reads; and /dev/null),
//! or execute any file but the profile's own (Landlock). Valgrind's log is a
//! regular file the judge makes beside that scratch directory, outside it,
//! and reads after the run: the run's [`proc::Out::stderr`] is the launcher's
//! own stderr followed by that log. setup.sh runs the reference under every
//! profile, so a filter too tight for the host is the judge's failure there,
//! never an entrant's.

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
    /// Valgrind's tool (`--tool=memcheck` or `--tool=callgrind` among the
    /// options), `--log-fd=1023 --vgdb=no --trace-children=yes ...`: its log
    /// in a file the judge reads (the client's own stderr goes to
    /// /dev/null), TMPDIR a fresh private directory.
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

/// A fresh private (0700) directory under the system temp dir, for one
/// Valgrind run: made with a name no other process could have taken first
/// (create, not create-or-reuse).
fn scratch_dir() -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    static K: AtomicU64 = AtomicU64::new(0);
    for _ in 0..16 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d = std::env::temp_dir().join(format!(
            "pqvbox-{}-{nanos}-{}",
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
    // Valgrind: <d>/tmp, the client's TMPDIR (Landlock lets it write
    // there), and <d>/log, Valgrind's log (outside it: the client cannot
    // reopen it for writing).
    let d = match p {
        Profile::Valgrind => Some(scratch_dir().map_err(Fail::Infra)?),
        _ => None,
    };
    let files = match &d {
        Some(d) => Some(valgrind_files(d).map_err(|e| {
            let _ = std::fs::remove_dir_all(d);
            Fail::Infra(e)
        })?),
        None => None,
    };
    let names: Option<(String, String)> = files
        .as_ref()
        .map(|(t, l)| (t.display().to_string(), l.display().to_string()));
    let mut a: Vec<&str> = vec![p.word()];
    if let Some((t, l)) = &names {
        a.extend([t.as_str(), l.as_str()]);
    }
    a.extend_from_slice(args);
    let o = proc::run_limited(
        &launcher.display().to_string(),
        &a,
        dir,
        stdin,
        limit,
        proc::Limits::LAUNCHER,
    );
    let log = files.as_ref().map(|(_, l)| read_capped(l));
    if let Some(d) = &d {
        let _ = std::fs::remove_dir_all(d);
    }
    let mut o = o.map_err(Fail::Infra)?;
    if let Some(log) = log {
        o.stderr.extend(log.map_err(Fail::Infra)?);
    }
    Ok(o)
}

/// In a fresh private directory `d`: `tmp/` (0700) and the empty log file
/// `log` (0600, made new).
fn valgrind_files(d: &Path) -> Result<(PathBuf, PathBuf), String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let t = d.join("tmp");
    let l = d.join("log");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&t)
        .map_err(|e| format!("cannot make a scratch directory: {e}"))?;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&l)
        .map_err(|e| format!("cannot make Valgrind's log file: {e}"))?;
    Ok((t, l))
}

/// At most [`proc::OUTPUT_CAP`] bytes of file `f` (Valgrind writes it under
/// RLIMIT_FSIZE anyway).
fn read_capped(f: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut v = Vec::new();
    std::fs::File::open(f)
        .and_then(|h| h.take(proc::OUTPUT_CAP as u64).read_to_end(&mut v))
        .map_err(|e| format!("cannot read Valgrind's log: {e}"))?;
    Ok(v)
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
        let a = scratch_dir().unwrap();
        let b = scratch_dir().unwrap();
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
