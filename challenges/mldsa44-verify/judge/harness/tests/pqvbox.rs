//! The judge's launcher (judge/c/pqvbox.c) under each profile, with its
//! probe (judge/c/pqvbox_probe.c): what the code under test may do (read
//! stdin, write stdout, start a thread) and that every one of the things it
//! must not do is stopped, by the filter (SIGSYS) or refused (Landlock's
//! EACCES, qemu's own ENOSYS); the launcher's own failure (exit 125) told
//! apart; and, under each Valgrind tool, that the client cannot write the
//! log channel the judge reads: a forged `Collected` line written to every
//! descriptor never reaches it. Linux with gcc-13 (Valgrind and the qemu
//! profile where installed); elsewhere the test passes without running
//! anything, and says so.
#![cfg(target_os = "linux")]

use ckit::diag;
use ckit::launcher::{self, Profile, LAUNCHER, LAUNCHER_FAILED, SIGSYS};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

fn c_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../c")
}

fn have(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn build(cc: &str, src: &str, out: &Path, extra: &[&str]) {
    let s = Command::new(cc)
        .args(["-std=c99", "-O2", "-Wall", "-Wextra", "-Werror"])
        .args(extra)
        .arg(c_dir().join(src))
        .arg("-o")
        .arg(out)
        .arg("-lpthread")
        .status()
        .expect("compiler");
    assert!(s.success(), "{cc} {src}");
}

/// What became of one probe.
#[derive(Debug, PartialEq)]
enum Outcome {
    Killed,
    Refused,
    Allowed,
    Other(String),
}

/// The forbidden modes: each must be stopped.
const FORBIDDEN: [&str; 22] = [
    "fork", "write", "unlink", "rename", "chmod", "socket", "signal", "nice", "affinity", "rlimit",
    "ptrace", "ioctl", "setown", "asyncfl", "setsig", "fioasync", "ptracer", "shm", "mmapw",
    "iouring", "killpg", "setsid",
];

struct Setup {
    root: PathBuf,
    probe: PathBuf,
}

/// The launcher in a challenge-shaped root, the probe beside it.
fn setup(tag: &str) -> Option<Setup> {
    if !have("gcc-13") {
        eprintln!("pqvbox: no gcc-13: nothing run");
        return None;
    }
    let root = std::env::temp_dir().join(format!("pqvbox-test-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(root.join("judge/bin")).unwrap();
    build("gcc-13", "pqvbox.c", &root.join(LAUNCHER), &[]);
    let probe = root.join("probe");
    build("gcc-13", "pqvbox_probe.c", &probe, &[]);
    Some(Setup { root, probe })
}

fn victim(probe: &Path) -> PathBuf {
    let v = PathBuf::from(format!("{}.victim", probe.display()));
    std::fs::write(&v, b"v").unwrap();
    v
}

fn outcome(o: &ckit::proc::Out) -> Outcome {
    let out = String::from_utf8_lossy(&o.stdout);
    match (o.signal, o.status, out.as_ref()) {
        (Some(SIGSYS), _, _) => Outcome::Killed,
        (None, Some(0), "refused\n") => Outcome::Refused,
        (None, Some(0), "allowed\n") => Outcome::Allowed,
        _ => Outcome::Other(format!("{} {out:?}", o.how())),
    }
}

/// Every forbidden mode under `p` with `prefix` before the probe: stopped,
/// and how (printed, for the notes); no file changed.
fn forbidden(s: &Setup, p: Profile, prefix: &[&str], probe: &str, what: &str) {
    let mark = PathBuf::from(format!("/tmp/pqvbox-probe-{}", own_uid()));
    use std::os::unix::fs::PermissionsExt;
    for mode in FORBIDDEN {
        let v = victim(&s.probe);
        let before = std::fs::metadata(&v).unwrap().permissions().mode();
        let mut a: Vec<&str> = prefix.to_vec();
        a.extend([probe, mode]);
        let o = launcher::run(&s.root, p, &a, &s.root, b"", Duration::from_secs(120)).unwrap();
        let got = outcome(&o);
        // Refused: Landlock's EACCES (valgrind), qemu's own ENOSYS for a
        // guest's ptrace. Printed for the notes.
        eprintln!("pqvbox-probe {what} {mode}: {got:?}");
        assert!(
            matches!(got, Outcome::Killed | Outcome::Refused),
            "{what} {mode}: {got:?}"
        );
        assert!(!mark.exists(), "{what} {mode}: a file was created");
        assert_eq!(
            std::fs::read(&v).unwrap(),
            b"v",
            "{what} {mode}: the victim"
        );
        assert_eq!(
            std::fs::metadata(&v).unwrap().permissions().mode(),
            before,
            "{what} {mode}: the victim's mode"
        );
    }
}

fn own_uid() -> u32 {
    // The test's own uid, from /proc (no libc dependency).
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|l| l.split_whitespace().next()?.parse().ok())
        .unwrap()
}

fn allowed(s: &Setup, p: Profile, prefix: &[&str], probe: &str, what: &str) {
    for mode in ["ok", "thread"] {
        let mut a: Vec<&str> = prefix.to_vec();
        a.extend([probe, mode]);
        let o = launcher::run(&s.root, p, &a, &s.root, b"in", Duration::from_secs(120)).unwrap();
        assert_eq!(
            (
                o.status,
                o.signal,
                String::from_utf8_lossy(&o.stdout).as_ref()
            ),
            (Some(0), None, "ok\n"),
            "{what} {mode}: {}",
            o.stderr_tail(2000)
        );
    }
    // A crash stays a crash: the judge can tell it from the filter's kill.
    let mut a: Vec<&str> = prefix.to_vec();
    a.extend([probe, "crash"]);
    let o = launcher::run(&s.root, p, &a, &s.root, b"", Duration::from_secs(120)).unwrap();
    assert_ne!(o.signal, Some(SIGSYS), "{what} crash: {}", o.how());
    assert!(!o.ok(), "{what} crash");
}

#[test]
fn the_launchers_own_failure_is_told_apart() {
    let Some(s) = setup("own") else {
        return;
    };
    let l = s.root.join(LAUNCHER);
    for args in [
        vec!["nonsense", "x"],
        vec!["asan", "relative/program"],
        vec!["valgrind", "/nonexistent-scratch", "/bin/true"],
        vec!["valgrind", "relative", "/bin/true"],
    ] {
        let o = Command::new(&l).args(&args).output().unwrap();
        assert_eq!(o.status.code(), Some(LAUNCHER_FAILED), "{args:?}");
    }
    // A world-readable scratch directory is refused too.
    let open = s.root.join("open");
    std::fs::create_dir_all(&open).unwrap();
    let o = Command::new(&l)
        .args(["valgrind", open.to_str().unwrap(), "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(LAUNCHER_FAILED));
}

#[test]
fn asan_profile() {
    let Some(s) = setup("asan") else {
        return;
    };
    let probe = s.probe.display().to_string();
    allowed(&s, Profile::Asan, &[], &probe, "asan");
    forbidden(&s, Profile::Asan, &[], &probe, "asan");
}

#[test]
fn valgrind_profile_under_each_tool() {
    if !have("valgrind") {
        eprintln!("pqvbox: no valgrind: the Valgrind profile not run");
        return;
    }
    let Some(s) = setup("vg") else {
        return;
    };
    let probe = s.probe.display().to_string();
    let tools: [(&str, Vec<&str>); 3] = [
        (
            "memcheck",
            vec!["--tool=memcheck", "--error-exitcode=99", "-q"],
        ),
        (
            "memcheck-ct",
            vec![
                "--tool=memcheck",
                "--error-exitcode=99",
                "--exit-on-first-error=yes",
                "--track-origins=yes",
                "--leak-check=no",
                "-q",
            ],
        ),
        (
            "callgrind",
            vec![
                "--tool=callgrind",
                "--toggle-collect=main",
                "--collect-atstart=no",
                "--callgrind-out-file=/dev/null",
            ],
        ),
    ];
    for (what, pre) in &tools {
        allowed(&s, Profile::Valgrind, pre, &probe, what);
        forbidden(&s, Profile::Valgrind, pre, &probe, what);
        // The log channel: the client writes a forged line to every
        // descriptor it may; the log the judge reads must not have it.
        let mut a = pre.clone();
        a.extend([probe.as_str(), "logfd"]);
        let o = launcher::run(
            &s.root,
            Profile::Valgrind,
            &a,
            &s.root,
            b"",
            Duration::from_secs(120),
        )
        .unwrap();
        assert!(o.ok(), "{what} logfd: {}", o.how());
        let own = diag::valgrind_lines(&o.stderr, o.pid);
        assert!(
            !own.iter().any(|l| l == "Collected : 1"),
            "{what}: the client wrote Valgrind's log: {own:?}"
        );
        if *what == "callgrind" {
            let t = diag::callgrind_total(&o.stderr, o.pid).unwrap();
            assert!(t > 1, "{what}: {t}");
        }
        // Nothing of Valgrind's but the log: the pid the judge started is
        // the pid Valgrind names.
        assert!(!own.is_empty() || what.starts_with("memcheck"), "{what}");
    }
}

#[test]
fn qemu_profile() {
    let qemu = "/usr/bin/qemu-aarch64-static";
    if !(cfg!(target_arch = "x86_64")
        && have("aarch64-linux-gnu-gcc-13")
        && Path::new(qemu).is_file())
    {
        eprintln!("pqvbox: not x86_64 with aarch64-linux-gnu-gcc-13 and {qemu}: qemu not run");
        return;
    }
    let Some(s) = setup("qemu") else {
        return;
    };
    let guest = s.root.join("guest");
    build(
        "aarch64-linux-gnu-gcc-13",
        "pqvbox_probe.c",
        &guest,
        &["-static"],
    );
    std::fs::copy(&guest, &s.probe).unwrap();
    let g = s.probe.display().to_string();
    allowed(&s, Profile::Qemu, &[], &g, "qemu");
    forbidden(&s, Profile::Qemu, &[], &g, "qemu");
    // A relative guest still runs (qemu resolves it); a bad profile use
    // (no guest) is qemu's failure, never SIGSYS.
    let o = Command::new(s.root.join(LAUNCHER))
        .args(["qemu", "/nonexistent-guest"])
        .output()
        .unwrap();
    assert_ne!(o.status.signal(), Some(SIGSYS));
}
