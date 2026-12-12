//! The runner's sandbox (judge/c/runner.c) against hostile trees, built
//! here with the judge's compiler and none of the build's static checks (so
//! a tree can call libc, as tree code that finds libc through the runner
//! could): whatever such a tree does inside the sandboxed child is the
//! candidate's failure, never the judge's, and a system call kills it.
//! Linux only, with gcc-13 and Valgrind's headers (as setup.sh requires).
#![cfg(target_os = "linux")]

use ckit::runner::{self, CodePath, Fail, Input};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(30);

fn judge_c() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../c")
}

/// The runner linked with a tree whose portable and native entries run
/// `body` (C statements; `pk`, `msg`, `sig` in scope), or None when this
/// machine cannot build it.
fn build(tag: &str, body: &str) -> Option<PathBuf> {
    if !Path::new("/usr/include/valgrind/memcheck.h").exists() {
        eprintln!("skipped: no valgrind/memcheck.h (setup.sh installs it)");
        return None;
    }
    let dir = std::env::temp_dir().join(format!("pqv-sandbox-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let tree = dir.join("tree.c");
    let arch = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        "aarch64"
    };
    std::fs::write(
        &tree,
        format!(
            "#define _GNU_SOURCE\n#include <pthread.h>\n#include <stdint.h>\n#include <stdlib.h>\n\
             #include <sys/syscall.h>\n#include <unistd.h>\n#include \"pqverify.h\"\n\
             static int body(const uint8_t *pk, const uint8_t *msg, const uint8_t *sig)\n\
             {{ (void)pk; (void)msg; (void)sig; {body} }}\n\
             int mldsa44_verify(const uint8_t pk[1312], const uint8_t msg[32], \
             const uint8_t sig[2420]) {{ return body(pk, msg, sig); }}\n\
             int mldsa44_verify_{arch}(const uint8_t pk[1312], const uint8_t msg[32], \
             const uint8_t sig[2420]) {{ return body(pk, msg, sig); }}\n"
        ),
    )
    .unwrap();
    let exe = dir.join("run");
    let c = judge_c();
    let o = Command::new("gcc-13")
        .args([
            "-std=c99",
            "-O2",
            "-D_POSIX_C_SOURCE=200809L",
            "-DPQV_STACK_LIMIT=65536",
        ])
        .arg("-I")
        .arg(c.join("include"))
        .arg(c.join("runner.c"))
        .arg(&tree)
        .arg("-o")
        .arg(&exe)
        .arg("-lpthread")
        .output();
    match o {
        Ok(o) if o.status.success() => Some(exe),
        Ok(o) => panic!("{tag}: {}", String::from_utf8_lossy(&o.stderr)),
        Err(e) => {
            eprintln!("skipped: no gcc-13 ({e})");
            None
        }
    }
}

fn inputs(n: usize) -> (Vec<u8>, Vec<i64>) {
    let cases: Vec<Input> = (0..n)
        .map(|i| Input {
            pk: vec![i as u8; 1312],
            msg: vec![3; 32],
            sig: vec![(i % 2) as u8; 2420],
        })
        .collect();
    let expect = (0..n).map(|i| (i % 2) as i64).collect();
    (runner::encode(&cases), expect)
}

fn names(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("case{i}")).collect()
}

const HONEST: &str = "return sig[0] & 1;";

fn candidate(r: Result<impl std::fmt::Debug, Fail>, want: &str) {
    match r {
        Err(Fail::Candidate(e)) => assert!(e.contains(want), "{want:?} not in {e:?}"),
        other => panic!("expected the candidate's failure ({want}), got {other:?}"),
    }
}

#[test]
fn an_honest_tree_answers_in_every_mode() {
    let Some(exe) = build("honest", HONEST) else {
        return;
    };
    let (bytes, expect) = inputs(64);
    let d = std::env::temp_dir();
    for p in CodePath::BOTH {
        let c = runner::check(&exe, p, &bytes, 64, &d, LIMIT).unwrap();
        assert_eq!(c.answers, expect);
        assert!(c.stack > 0 && c.stack < 65536, "{}", c.stack);
        let (c, _) = runner::check_plain_with(None, &exe, p, &bytes, 64, &d, LIMIT).unwrap();
        assert_eq!(c.answers, expect);
        let t = runner::time(&exe, p, &bytes, &names(64), 3, 0, &d, LIMIT).unwrap();
        assert_eq!(t.len(), 3);
        for r in &t {
            assert_eq!(r.answers, expect);
            assert!(r.cpu_ns > 0 && r.wall_ns > 0);
        }
    }
}

#[test]
fn a_system_call_kills_the_child_and_is_the_candidates_failure() {
    let d = std::env::temp_dir();
    let (bytes, _) = inputs(4);
    for (tag, body) in [
        ("getpid", "return (int)syscall(SYS_getpid) & 1;"),
        ("getpid-libc", "return getpid() & 1;"),
        (
            "thread",
            "pthread_t t; return pthread_create(&t, NULL, (void *(*)(void *))abort, NULL);",
        ),
    ] {
        let Some(exe) = build(tag, body) else {
            return;
        };
        candidate(
            runner::check(&exe, CodePath::Native, &bytes, 4, &d, LIMIT),
            "SIGSYS",
        );
        candidate(
            runner::time(&exe, CodePath::Native, &bytes, &names(4), 2, 0, &d, LIMIT),
            "SIGSYS",
        );
    }
}

#[test]
fn writing_an_input_faults() {
    let Some(exe) = build(
        "write",
        "((uint8_t *)(uintptr_t)sig)[2412] ^= 1; return sig[0] & 1;",
    ) else {
        return;
    };
    let d = std::env::temp_dir();
    let (bytes, _) = inputs(4);
    candidate(
        runner::check(&exe, CodePath::Native, &bytes, 4, &d, LIMIT),
        "read-only inputs",
    );
    candidate(
        runner::time(&exe, CodePath::Portable, &bytes, &names(4), 2, 0, &d, LIMIT),
        "read-only inputs",
    );
    candidate(
        runner::check_plain_with(None, &exe, CodePath::Native, &bytes, 4, &d, LIMIT),
        "read-only inputs",
    );
}

#[test]
fn exit_70_from_the_tree_is_never_the_judges() {
    let Some(exe) = build("exit70", "_exit(70);") else {
        return;
    };
    let d = std::env::temp_dir();
    let (bytes, _) = inputs(4);
    candidate(
        runner::check(&exe, CodePath::Native, &bytes, 4, &d, LIMIT),
        "exited 70",
    );
    candidate(
        runner::time(&exe, CodePath::Native, &bytes, &names(4), 2, 0, &d, LIMIT),
        "exited 70",
    );
    // In the runner's own process (check-plain, as under Valgrind): after
    // "ready", 70 is the candidate's.
    candidate(
        runner::check_plain_with(None, &exe, CodePath::Native, &bytes, 4, &d, LIMIT),
        "after the tree's code started",
    );
}

#[test]
fn a_hung_child_dies_with_its_supervisor() {
    let Some(exe) = build("hang", "for (;;) { __asm__ volatile(\"\"); }") else {
        return;
    };
    let d = std::env::temp_dir();
    let (bytes, _) = inputs(1);
    candidate(
        runner::check(
            &exe,
            CodePath::Native,
            &bytes,
            1,
            &d,
            Duration::from_secs(2),
        ),
        "time limit",
    );
    // The child got SIGKILL when its supervisor was killed (no orphan
    // spinning on): no process of that runner is left.
    std::thread::sleep(Duration::from_millis(500));
    let left = std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| std::fs::read_link(e.ok()?.path().join("exe")).ok())
        .filter(|p| p == &exe)
        .count();
    assert_eq!(left, 0, "a sandboxed child outlived its supervisor");
}
