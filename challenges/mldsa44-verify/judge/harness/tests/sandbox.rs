//! The runner's sandbox (judge/c/runner.c) against hostile trees, built
//! here with the judge's compiler and none of the build's static checks (so
//! a tree can call libc, as tree code that finds libc through the runner
//! could): whatever such a tree does inside the sandboxed child is the
//! candidate's failure, never the judge's, and a system call outside the
//! protocol kills it. One case at a time: while the tree runs on a case, no
//! other case's bytes are anywhere in the child's memory (nor in the
//! supervisor's). A clean image: a sandboxed child holds nothing of the
//! judge (no environment, no `CB_SEED`, no earlier child's answers or slot),
//! a `check` child and a `time` child are started alike, the vDSO is gone,
//! and on x86_64 the time stamp counter faults. Linux only, with gcc-13 and
//! Valgrind's headers (as setup.sh requires).
#![cfg(target_os = "linux")]

use ckit::runner::{self, CodePath, Fail, Input};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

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
             #include <sys/auxv.h>\n#include <sys/syscall.h>\n#include <time.h>\n#include <unistd.h>\n\
             #include \"pqverify.h\"\n\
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

/// The marker each case carries in its signature (bytes 100..), so a scan
/// of memory can say which cases are there.
const MARK: &[u8] = b"PQVCASEMARK";

fn case(i: usize) -> Input {
    let mut sig = vec![(i % 2) as u8; 2420];
    let mut m = MARK.to_vec();
    m.extend(format!("{i:05}").bytes());
    sig[100..100 + m.len()].copy_from_slice(&m);
    Input {
        pk: vec![i as u8; 1312],
        msg: vec![3; 32],
        sig,
    }
}

fn inputs(n: usize) -> (Vec<u8>, Vec<i64>) {
    let cases: Vec<Input> = (0..n).map(case).collect();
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
    let n = names(64);
    for p in CodePath::BOTH {
        let c = runner::check(&exe, p, &bytes, &n, &d, LIMIT).unwrap();
        assert_eq!(c.answers, expect);
        assert!(c.stack > 0 && c.stack < 65536, "{}", c.stack);
        let c = runner::check_plain_bare(&exe, p, &bytes, &n, &d, LIMIT).unwrap();
        assert_eq!(c.answers, expect);
        let t = runner::time(&exe, p, &bytes, &n, 3, 0, &d, LIMIT).unwrap();
        assert_eq!(t.len(), 3);
        for r in &t {
            assert_eq!(r.answers, expect);
            assert!(r.cpu_ns > 0 && r.wall_ns > 0);
        }
    }
    // The calibration's empty function: the same protocol, answers 0.
    let t = runner::calibrate(&exe, &bytes, &n, 2, 0, &d, LIMIT).unwrap();
    assert!(t.iter().all(|r| r.answers.iter().all(|&a| a == 0)));
}

#[test]
fn a_system_call_kills_the_child_and_is_the_candidates_failure() {
    let d = std::env::temp_dir();
    let (bytes, _) = inputs(4);
    let n = names(4);
    for (tag, body) in [
        ("getpid", "return (int)syscall(SYS_getpid) & 1;"),
        ("getpid-libc", "return getpid() & 1;"),
        (
            "thread",
            "pthread_t t; return pthread_create(&t, NULL, (void *(*)(void *))abort, NULL);",
        ),
        // read and write are the protocol's, on its two descriptors only.
        ("read0", "char b; return (int)read(0, &b, 1) & 1;"),
        ("write2", "return (int)write(2, \"x\", 1) & 1;"),
    ] {
        let Some(exe) = build(tag, body) else {
            return;
        };
        candidate(
            runner::check(&exe, CodePath::Native, &bytes, &n, &d, LIMIT),
            "SIGSYS",
        );
        candidate(
            runner::time(&exe, CodePath::Native, &bytes, &n, 2, 0, &d, LIMIT),
            "SIGSYS",
        );
    }
}

#[test]
fn bytes_outside_the_protocol_are_the_candidates_failure() {
    let d = std::env::temp_dir();
    let (bytes, _) = inputs(4);
    let n = names(4);
    for (tag, body) in [
        // An extra answer byte on every descriptor the child could hold (a
        // forged answer for the next case among them).
        (
            "forge",
            "for (int fd = 3; fd < 16; fd++) { uint8_t b = 0x11; \
             if (syscall(SYS_write, fd, &b, 1)) {} } return sig[0] & 1;",
        ),
        // Taking the next token: the run stops answering (a hang, which
        // meets the time limit) or the protocol breaks.
        (
            "steal",
            "for (int fd = 3; fd < 16; fd++) { uint8_t b; \
             if (syscall(SYS_read, fd, &b, 1)) {} } return sig[0] & 1;",
        ),
    ] {
        let Some(exe) = build(tag, body) else {
            return;
        };
        let short = Duration::from_secs(5);
        match runner::check(&exe, CodePath::Native, &bytes, &n, &d, short) {
            Err(Fail::Candidate(e)) => assert!(
                e.contains("case 0") || e.contains("time limit"),
                "{tag}: {e}"
            ),
            other => panic!("{tag}: {other:?}"),
        }
        match runner::time(&exe, CodePath::Native, &bytes, &n, 1, 0, &d, short) {
            Err(Fail::Candidate(_)) => {}
            other => panic!("{tag} (time): {other:?}"),
        }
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
    let n = names(4);
    candidate(
        runner::check(&exe, CodePath::Native, &bytes, &n, &d, LIMIT),
        "read-only inputs",
    );
    candidate(
        runner::time(&exe, CodePath::Portable, &bytes, &n, 2, 0, &d, LIMIT),
        "read-only inputs",
    );
    candidate(
        runner::check_plain_bare(&exe, CodePath::Native, &bytes, &n, &d, LIMIT),
        "read-only inputs",
    );
}

#[test]
fn reading_past_a_field_faults() {
    for (tag, body) in [
        ("pastpk", "return pk[1312] & 1;"),
        ("pastsig", "return sig[2420] & 1;"),
        ("pastmsg", "return msg[32] & 1;"),
    ] {
        let Some(exe) = build(tag, body) else {
            return;
        };
        let d = std::env::temp_dir();
        let (bytes, _) = inputs(2);
        let n = names(2);
        candidate(
            runner::check(&exe, CodePath::Native, &bytes, &n, &d, LIMIT),
            "case 0",
        );
        candidate(
            runner::check_plain_bare(&exe, CodePath::Native, &bytes, &n, &d, LIMIT),
            "past the end",
        );
    }
}

#[test]
fn exit_70_from_the_tree_is_never_the_judges() {
    let Some(exe) = build("exit70", "_exit(70);") else {
        return;
    };
    let d = std::env::temp_dir();
    let (bytes, _) = inputs(4);
    let n = names(4);
    candidate(
        runner::check(&exe, CodePath::Native, &bytes, &n, &d, LIMIT),
        "exited 70",
    );
    candidate(
        runner::time(&exe, CodePath::Native, &bytes, &n, 2, 0, &d, LIMIT),
        "exited 70",
    );
    // In the runner's own process (check-plain, as under Valgrind): after
    // "ready", 70 is the candidate's.
    candidate(
        runner::check_plain_bare(&exe, CodePath::Native, &bytes, &n, &d, LIMIT),
        "the candidate's failure",
    );
}

/// The runner processes of `exe`: (pid, parent pid).
fn processes_of(exe: &Path) -> Vec<(u32, u32)> {
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| {
            let p = e.ok()?.path();
            let pid: u32 = p.file_name()?.to_str()?.parse().ok()?;
            if std::fs::read_link(p.join("exe")).ok()? != exe {
                return None;
            }
            let stat = std::fs::read_to_string(p.join("stat")).ok()?;
            let after = &stat[stat.rfind(')')? + 2..];
            let ppid = after.split(' ').nth(1)?.parse().ok()?;
            Some((pid, ppid))
        })
        .collect()
}

/// Every mapping of `pid`'s memory, readable or not (/proc/<pid>/mem reads
/// pages the process has made inaccessible, too): (its maps line, bytes).
fn memory_of(pid: u32) -> Vec<(String, Vec<u8>)> {
    use std::io::{Read, Seek, SeekFrom};
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let mut mem = std::fs::File::open(format!("/proc/{pid}/mem")).unwrap();
    let mut v = Vec::new();
    for l in maps.lines() {
        let range = l.split(' ').next().unwrap();
        let (a, b) = range.split_once('-').unwrap();
        let (a, b) = (
            u64::from_str_radix(a, 16).unwrap(),
            u64::from_str_radix(b, 16).unwrap(),
        );
        if l.ends_with("[vsyscall]") || b - a > 1 << 30 {
            continue;
        }
        let mut buf = vec![0u8; (b - a) as usize];
        if mem.seek(SeekFrom::Start(a)).is_err() || mem.read_exact(&mut buf).is_err() {
            continue;
        }
        v.push((l.to_string(), buf));
    }
    v
}

/// The mappings of `pid` that hold `needle`.
fn holding(pid: u32, needle: &[u8]) -> Vec<String> {
    memory_of(pid)
        .into_iter()
        .filter(|(_, b)| b.windows(needle.len()).any(|w| w == needle))
        .map(|(l, _)| l)
        .collect()
}

/// The case numbers whose markers are anywhere in `pid`'s memory.
fn cases_in_memory(pid: u32) -> Vec<usize> {
    let mut found = std::collections::BTreeSet::new();
    for (_, buf) in memory_of(pid) {
        let mut k = 0;
        while let Some(at) = buf[k..].windows(MARK.len()).position(|w| w == MARK) {
            let s = k + at + MARK.len();
            if let Some(Ok(i)) = buf
                .get(s..s + 5)
                .map(|d| std::str::from_utf8(d).unwrap_or("x").parse())
            {
                found.insert(i);
            }
            k = s;
        }
    }
    found.into_iter().collect()
}

#[test]
fn only_the_current_case_is_in_the_childs_memory() {
    // The tree spins on case 5 (msg[0] == 0x5a), so the child is caught
    // while it runs on that case.
    let Some(exe) = build(
        "isolate",
        "if (msg[0] == 0x5a) { for (;;) { __asm__ volatile(\"\"); } } return sig[0] & 1;",
    ) else {
        return;
    };
    let n = 12;
    let mut cases: Vec<Input> = (0..n).map(case).collect();
    cases[5].msg[0] = 0x5a;
    let bytes = runner::encode(&cases);
    let nm = names(n);
    for mode in ["check", "time"] {
        let (exe2, bytes2, nm2) = (exe.clone(), bytes.clone(), nm.clone());
        let timed = mode == "time";
        let run = std::thread::spawn(move || {
            let d = std::env::temp_dir();
            let lim = Duration::from_secs(8);
            if timed {
                runner::time(&exe2, CodePath::Native, &bytes2, &nm2, 1, 0, &d, lim).map(|_| ())
            } else {
                runner::check(&exe2, CodePath::Native, &bytes2, &nm2, &d, lim).map(|_| ())
            }
        });
        // The child: a runner process whose parent is one too.
        let t0 = Instant::now();
        let (child, sup) = loop {
            let ps = processes_of(&exe);
            if let Some(&(c, p)) = ps.iter().find(|(_, pp)| ps.iter().any(|(q, _)| q == pp)) {
                break (c, p);
            }
            assert!(t0.elapsed() < Duration::from_secs(6), "{mode}: no child");
            std::thread::sleep(Duration::from_millis(20));
        };
        // Spinning on case 5 by now (cases 0 to 4 answer at once).
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(
            cases_in_memory(child),
            vec![5],
            "{mode}: the child's memory"
        );
        // The supervisor maps the shared slot to fill it, so it holds the
        // current case too; no other (the rest are in the memfd, unmapped).
        let s = cases_in_memory(sup);
        assert!(
            s.is_empty() || s == vec![5],
            "{mode}: the supervisor's memory: {s:?}"
        );
        candidate(run.join().unwrap(), "time limit");
    }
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
            &names(1),
            &d,
            Duration::from_secs(2),
        ),
        "time limit",
    );
    // The child got SIGKILL when its supervisor was killed (no orphan
    // spinning on): no process of that runner is left.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        processes_of(&exe).len(),
        0,
        "a sandboxed child outlived its supervisor"
    );
}

/// /proc/<pid>/<file>, or None once the process is gone.
fn proc_file(pid: u32, file: &str) -> Option<Vec<u8>> {
    std::fs::read(format!("/proc/{pid}/{file}")).ok()
}

/// What a sandboxed child looks like from inside, while it runs on a case:
/// everything a tree could read about itself that the judge controls.
#[derive(Debug, PartialEq, Eq, Clone)]
struct Image {
    cmdline: Vec<u8>,
    environ: Vec<u8>,
    fds: Vec<String>,
    /// The mappings, sorted: each named one's permissions and name, once;
    /// for the unnamed ones, each permission's total size in bytes. Not
    /// their addresses, order or number, which address-space randomisation
    /// decides per exec (measured: an anonymous pair lands below or above
    /// libc, either way round in either mode, and two unnamed mappings that
    /// land next to each other with the same permissions are one line of
    /// /proc/<pid>/maps).
    maps: Vec<String>,
}

fn image_of(pid: u32) -> Option<Image> {
    let mut fds: Vec<String> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .ok()?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .collect();
    fds.sort();
    let text = String::from_utf8(proc_file(pid, "maps")?).ok()?;
    let mut named = std::collections::BTreeSet::new();
    let mut unnamed = std::collections::BTreeMap::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        match f.get(5) {
            Some(name) => {
                named.insert(format!("{} {name}", f[1]));
            }
            None => {
                let (lo, hi) = f[0].split_once('-')?;
                let size = u64::from_str_radix(hi, 16).ok()? - u64::from_str_radix(lo, 16).ok()?;
                *unnamed.entry(f[1].to_string()).or_insert(0u64) += size;
            }
        }
    }
    let mut maps: Vec<String> = named.into_iter().collect();
    maps.extend(
        unnamed
            .iter()
            .map(|(p, n)| format!("{p} unnamed, {n} bytes")),
    );
    maps.sort();
    Some(Image {
        cmdline: proc_file(pid, "cmdline")?,
        environ: proc_file(pid, "environ")?,
        fds,
        maps,
    })
}

/// What one child held while it ran on the spinning case.
#[derive(Debug)]
struct Seen {
    pid: u32,
    image: Image,
    cases: Vec<usize>,
    /// Mappings holding the seed's bytes or a `CB_SEED` / `CB_PERF_*` name.
    secrets: Vec<String>,
    /// The cases in the slot (its mapping of the memfd), and its inode.
    slot_cases: Vec<usize>,
    slot_inode: u64,
}

const SEED: &str = "CB_SEED=1844674407370955161";
const SEED_BYTES: &[u8] = b"1844674407370955161";

/// Runs `mode` ("check" or "time" with `children` children) of a tree that
/// spins a while (no system call) on case 5, and looks at every child while
/// it spins.
fn watch(exe: &Path, mode: &'static str, children: u32) -> Vec<Seen> {
    let n = 12;
    let mut cases: Vec<Input> = (0..n).map(case).collect();
    cases[5].msg[0] = 0x5a;
    let bytes = runner::encode(&cases);
    let nm = names(n);
    let exe2 = exe.to_path_buf();
    let run = std::thread::spawn(move || {
        let d = std::env::temp_dir();
        let lim = Duration::from_secs(120);
        if mode == "time" {
            runner::time(&exe2, CodePath::Native, &bytes, &nm, children, 0, &d, lim)
                .map(|t| t.len())
        } else {
            runner::check(&exe2, CodePath::Native, &bytes, &nm, &d, lim).map(|_| 1)
        }
    });
    let mut seen: Vec<Seen> = Vec::new();
    let mut done = std::collections::BTreeSet::new();
    while !run.is_finished() {
        let ps = processes_of(exe);
        for &(c, _) in ps.iter().filter(|(_, pp)| ps.iter().any(|(q, _)| q == pp)) {
            if done.contains(&c) {
                continue;
            }
            // Past cases 0 to 4 (which answer at once), on case 5 by now.
            std::thread::sleep(Duration::from_millis(300));
            let Some(image) = image_of(c) else { continue };
            if std::fs::metadata(format!("/proc/{c}")).is_err() {
                continue;
            }
            let mut secrets = holding(c, SEED_BYTES);
            // (Not a bare "CB_": glibc's read-only data holds one.)
            secrets.extend(holding(c, b"CB_SEED"));
            secrets.extend(holding(c, b"CB_PERF"));
            // The slot: the child's one mapping of the memfd "pqv-slot" (it
            // closed the descriptor once mapped); its inode from the maps line.
            let slots: Vec<(String, Vec<u8>)> = memory_of(c)
                .into_iter()
                .filter(|(l, _)| l.contains("pqv-slot"))
                .collect();
            // Its fields and the guard pages between them: one memfd, never
            // writable (r--s fields, ---s guards).
            assert!(!slots.is_empty(), "{c}: {:?}", image.maps);
            let field = |l: &str, k: usize| l.split_whitespace().nth(k).unwrap_or("").to_string();
            for (l, _) in &slots {
                let perms = field(l, 1);
                assert!(perms == "r--s" || perms == "---s", "{c}: {l}");
                assert_eq!(field(l, 4), field(&slots[0].0, 4), "{c}: one memfd");
            }
            let slot_inode: u64 = field(&slots[0].0, 4).parse().unwrap_or(0);
            let slot: Vec<u8> = slots.iter().flat_map(|(_, b)| b.clone()).collect();
            let slot_cases = (0..n)
                .filter(|i| {
                    let mut m = MARK.to_vec();
                    m.extend(format!("{i:05}").bytes());
                    slot.windows(m.len()).any(|w| w == m)
                })
                .collect();
            done.insert(c);
            seen.push(Seen {
                pid: c,
                image,
                cases: cases_in_memory(c),
                secrets,
                slot_cases,
                slot_inode,
            });
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let r = run.join().unwrap();
    match r {
        Ok(k) => assert_eq!(k, children as usize, "{mode}"),
        Err(e) => panic!("{mode}: {e:?}"),
    }
    seen
}

#[test]
fn a_child_holds_nothing_of_the_judge_and_check_and_time_children_look_alike() {
    // The judge's seed in this process's environment: no child (nor its
    // supervisor) may hold it. (Set before any runner starts in this test;
    // other tests do not read it.)
    std::env::set_var("CB_SEED", &SEED[8..]);
    std::env::set_var("CB_PERF_BLOCKS", "12");
    // About a second of spinning on case 5, with no system call.
    let Some(exe) = build(
        "image",
        "if (msg[0] == 0x5a) { for (volatile uint64_t i = 0; i < 1500000000u; i++) { } } \
         return sig[0] & 1;",
    ) else {
        return;
    };
    let checked = watch(&exe, "check", 1);
    let timed = watch(&exe, "time", 3);
    assert!(!checked.is_empty(), "no checked child seen");
    assert!(timed.len() >= 2, "{} timed children seen", timed.len());
    for s in checked.iter().chain(&timed) {
        // Only the current case, anywhere in its memory or in its slot.
        assert_eq!(s.cases, vec![5], "{}: cases in memory", s.pid);
        assert_eq!(s.slot_cases, vec![5], "{}: cases in its slot", s.pid);
        assert!(s.secrets.is_empty(), "{}: {:?}", s.pid, s.secrets);
        // Its whole environment and argument list.
        assert_eq!(s.image.cmdline, b"pqv-child\0", "{}", s.pid);
        assert_eq!(
            s.image.environ, b"GLIBC_TUNABLES=glibc.pthread.rseq=0\0",
            "{}",
            s.pid
        );
        // The two pipes, nothing else (the slot's descriptor is closed once
        // it is mapped, read-only).
        assert_eq!(s.image.fds, ["3", "4"], "{}", s.pid);
        // No vDSO, no vvar.
        assert!(
            !s.image
                .maps
                .iter()
                .any(|m| m.contains("[vdso]") || m.contains("[vvar")),
            "{}: {:?}",
            s.pid,
            s.image.maps
        );
    }
    // A check child and a time child look alike from inside.
    for t in &timed {
        assert_eq!(
            t.image, checked[0].image,
            "check {} / time {}",
            checked[0].pid, t.pid
        );
    }
    // Each child its own slot: none sees an earlier child's.
    let mut inodes: Vec<u64> = checked.iter().chain(&timed).map(|s| s.slot_inode).collect();
    inodes.sort();
    inodes.dedup();
    assert_eq!(inodes.len(), checked.len() + timed.len(), "slots shared");
}

#[test]
fn the_time_stamp_counter_and_the_vdso_are_gone() {
    let d = std::env::temp_dir();
    let (bytes, expect) = inputs(2);
    let n = names(2);
    // The vDSO: its pages, and glibc's clock_gettime through them.
    let mut probes = vec![
        (
            "vdso-read",
            "const volatile uint8_t *v = (const uint8_t *)getauxval(AT_SYSINFO_EHDR); \
             return v != 0 && v[0] == 0x7f ? 1 : 0;",
        ),
        (
            "vdso-clock",
            "struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (int)(t.tv_nsec & 1);",
        ),
    ];
    if cfg!(target_arch = "x86_64") {
        probes.push((
            "rdtsc",
            "uint32_t lo, hi; __asm__ volatile(\"rdtsc\" : \"=a\"(lo), \"=d\"(hi)); \
             return (int)((lo ^ hi) & 1);",
        ));
        probes.push((
            "rdtscp",
            "uint32_t lo, hi, c; __asm__ volatile(\"rdtscp\" : \"=a\"(lo), \"=d\"(hi), \"=c\"(c)); \
             return (int)((lo ^ hi ^ c) & 1);",
        ));
    }
    for (tag, body) in probes {
        let Some(exe) = build(tag, body) else {
            return;
        };
        for p in CodePath::BOTH {
            match runner::check(&exe, p, &bytes, &n, &d, LIMIT) {
                Err(Fail::Candidate(e)) => eprintln!("{tag} ({p}, check): {e}"),
                other => panic!("{tag} ({p}, check): {other:?}"),
            }
            match runner::time(&exe, p, &bytes, &n, 1, 0, &d, LIMIT) {
                Err(Fail::Candidate(_)) => {}
                other => panic!("{tag} ({p}, time): {other:?}"),
            }
        }
    }
    // CPUID faults where the CPU can make it fault (cpuid_fault); elsewhere
    // it answers (FIX7-NOTES.md).
    if cfg!(target_arch = "x86_64") {
        let faults = std::fs::read_to_string("/proc/cpuinfo")
            .unwrap()
            .split_whitespace()
            .any(|w| w == "cpuid_fault");
        let Some(exe) = build(
            "cpuid",
            "uint32_t a = 0, b, c = 0, dd; \
             __asm__ volatile(\"cpuid\" : \"+a\"(a), \"=b\"(b), \"+c\"(c), \"=d\"(dd)); \
             return (int)((b ^ dd) & 0) | (sig[0] & 1);",
        ) else {
            return;
        };
        let r = runner::check(&exe, CodePath::Native, &bytes, &n, &d, LIMIT);
        eprintln!("cpuid_fault: {faults}; a CPUID in the child: {r:?}");
        if faults {
            assert!(matches!(r, Err(Fail::Candidate(_))), "{r:?}");
        } else {
            assert_eq!(r.unwrap().answers, expect);
        }
    }
}
