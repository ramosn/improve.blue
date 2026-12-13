//! Running a command with a time limit, its output captured.
//!
//! Every process the judge starts (compilers, binutils, the runners, the
//! launcher, and through it Valgrind and the emulator) gets:
//!
//! - a fixed environment ([`environment`]): `PATH` (the caller's absolute
//!   entries), `LC_ALL=C` and the caller's `TMPDIR`; nothing else of the
//!   judge's, so neither `CB_SEED` nor any other `CB_*` variable, nor a
//!   compiler variable such as `CPATH` or `GCC_EXEC_PREFIX`, reaches a tool
//!   or a run of the tree's code;
//! - its own process group, killed whole when the command ends or meets its
//!   time limit (no grandchild, such as gcc's cc1, as or ld, outlives it or
//!   holds its pipes), and on Linux the parent-death signal (it does not
//!   outlive the judge);
//! - hard resource limits ([`Limits`]): a file size and, on Linux unless the
//!   caller says otherwise, an address space;
//! - at most [`OUTPUT_CAP`] bytes of each of stdout and stderr captured: a
//!   command that writes more is killed and its run is not `ok`.
//!
//! The judge's own process is made non-dumpable on the first call (Linux):
//! no other process of the same user can then read its memory or its
//! `/proc/<pid>/environ` (which holds `CB_SEED`).

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

/// The most of stdout, and of stderr, a run's output may be: more kills the
/// command (its process group) and makes the run fail.
pub const OUTPUT_CAP: usize = 256 << 20;
/// How long to wait, after the command's process group was killed, for the
/// last bytes of its pipes (a process that left the group could hold them
/// open); what was read by then is the output.
const DRAIN: Duration = Duration::from_secs(5);
/// `PATH` when the caller has none.
const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// Hard resource limits of a command (and of everything it starts).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// RLIMIT_FSIZE: the largest file it may write (SIGXFSZ, or EFBIG).
    pub file_size: u64,
    /// RLIMIT_AS (Linux only), or none.
    pub address_space: Option<u64>,
}

impl Limits {
    /// Every command but the launcher's (FIX7-NOTES.md: the honest build's
    /// largest file and largest tool, measured on the runners, are far
    /// below these).
    pub const DEFAULT: Limits = Limits {
        file_size: 256 << 20,
        address_space: Some(4 << 30),
    };
    /// The launcher (`judge/bin/pqvbox`), which sets each profile's limits
    /// itself, lower: no address-space limit here, as the sanitizer
    /// runtime reserves terabytes of address space.
    pub const LAUNCHER: Limits = Limits {
        file_size: 256 << 20,
        address_space: None,
    };
    /// A runner the judge starts itself (`check`, `time`, `entries`): no
    /// address-space limit, as the `asan` build's runner reserves terabytes
    /// of shadow memory (measured: it aborts under any limit up to 64 GiB),
    /// and every runner writes no file.
    pub const RUNNER: Limits = Limits {
        file_size: 256 << 20,
        address_space: None,
    };
}

#[derive(Debug)]
pub struct Out {
    /// The process id of the command started (a launcher's exec keeps it).
    pub pid: u32,
    pub status: Option<i32>,
    /// Killed by a signal (the signal number), the time limit's included.
    pub signal: Option<i32>,
    pub timed_out: bool,
    /// It wrote more than [`OUTPUT_CAP`] bytes on stdout or stderr (and was
    /// killed for it): never `ok`.
    pub overflow: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub secs: f64,
}

impl Out {
    pub fn ok(&self) -> bool {
        self.status == Some(0) && !self.overflow
    }

    /// The last `n` bytes of stderr, as text, for messages. Only for output
    /// of the judge's own processes (or a process before it could run the
    /// tree's code, and then on the judge's own stderr, never in public
    /// output): see [`crate::diag`].
    pub fn stderr_tail(&self, n: usize) -> String {
        let s = String::from_utf8_lossy(&self.stderr);
        let s = s.trim();
        if s.len() > n {
            let mut k = s.len() - n;
            while !s.is_char_boundary(k) {
                k += 1;
            }
            format!("...{}", &s[k..])
        } else {
            s.to_string()
        }
    }

    /// What went wrong, in a few words: a status, a signal or the time limit.
    pub fn how(&self) -> String {
        if self.timed_out {
            format!("ran over its time limit ({:.0} s)", self.secs)
        } else if self.overflow {
            format!(
                "wrote more than {} MiB of output (killed)",
                OUTPUT_CAP >> 20
            )
        } else if let Some(s) = self.signal {
            format!("killed by signal {s}")
        } else {
            format!("exited {}", self.status.unwrap_or(-1))
        }
    }
}

/// The environment of every command: `PATH` (the caller's absolute
/// entries, else [`DEFAULT_PATH`]), `LC_ALL=C`, and `TMPDIR` if the caller
/// has one. Nothing else of the judge's.
pub fn environment() -> Vec<(&'static str, String)> {
    let path = std::env::var("PATH")
        .ok()
        .map(|p| {
            p.split(':')
                .filter(|d| d.starts_with('/'))
                .collect::<Vec<_>>()
                .join(":")
        })
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| DEFAULT_PATH.to_string());
    let mut v = vec![("PATH", path), ("LC_ALL", "C".to_string())];
    if let Some(t) = std::env::var_os("TMPDIR") {
        if !t.is_empty() {
            v.push(("TMPDIR", t.to_string_lossy().into_owned()));
        }
    }
    v
}

#[cfg(unix)]
mod sys {
    extern "C" {
        pub fn kill(pid: i32, sig: i32) -> i32;
        pub fn setrlimit(resource: i32, rlim: *const [u64; 2]) -> i32;
    }
    pub const SIGKILL: i32 = 9;
    pub const RLIMIT_FSIZE: i32 = 1;

    #[cfg(target_os = "linux")]
    extern "C" {
        pub fn getppid() -> i32;
        pub fn prctl(option: i32, a2: u64, a3: u64, a4: u64, a5: u64) -> i32;
        pub fn waitid(idtype: u32, id: u32, infop: *mut u8, options: i32) -> i32;
    }
    #[cfg(target_os = "linux")]
    pub const RLIMIT_AS: i32 = 9;
    #[cfg(target_os = "linux")]
    pub const PR_SET_PDEATHSIG: i32 = 1;
    #[cfg(target_os = "linux")]
    pub const PR_SET_DUMPABLE: i32 = 4;

    /// SIGKILL to process group `g`.
    pub fn kill_group(g: u32) {
        // SAFETY: kill(2) with a negative pid signals that group only.
        unsafe {
            kill(-(g as i32), SIGKILL);
        }
    }

    /// Has child `pid` (not yet reaped) ended? It is left waitable, so its
    /// process group id cannot be reused meanwhile. An error (no such
    /// child) counts as ended: the caller then reaps it.
    #[cfg(target_os = "linux")]
    pub fn ended(pid: u32) -> bool {
        const P_PID: u32 = 1;
        const WEXITED: i32 = 4;
        const WNOHANG: i32 = 1;
        const WNOWAIT: i32 = 0x0100_0000;
        let mut info = [0u8; 128];
        // SAFETY: info is a zeroed siginfo_t-sized buffer; si_pid (offset 16
        // on x86_64 and aarch64) stays 0 when the child has not ended.
        let r = unsafe { waitid(P_PID, pid, info.as_mut_ptr(), WEXITED | WNOHANG | WNOWAIT) };
        r != 0 || i32::from_ne_bytes([info[16], info[17], info[18], info[19]]) != 0
    }
}

/// Makes this process non-dumpable (Linux; a no-op elsewhere): no process of
/// the same user can then read its memory or its `/proc/<pid>/environ`, or
/// trace it. A program it execs is dumpable again (exec resets the flag).
pub fn undumpable() {
    #[cfg(target_os = "linux")]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            // SAFETY: prctl(PR_SET_DUMPABLE, 0) changes only this process's flag.
            unsafe {
                sys::prctl(sys::PR_SET_DUMPABLE, 0, 0, 0, 0);
            }
        });
    }
}

type Captured = (Arc<Mutex<Vec<u8>>>, mpsc::Receiver<()>);

/// A reader of one of the command's pipes, at most [`OUTPUT_CAP`] bytes
/// kept; past that it kills process group `group` and sets `overflow`.
fn reader<R: Read + Send + 'static>(mut r: R, group: u32, overflow: Arc<AtomicBool>) -> Captured {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let (tx, rx) = mpsc::channel();
    let b = Arc::clone(&buf);
    std::thread::spawn(move || {
        let mut chunk = vec![0u8; 64 << 10];
        loop {
            match r.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let mut v = b.lock().unwrap_or_else(|e| e.into_inner());
                    if v.len() + n > OUTPUT_CAP {
                        if !overflow.swap(true, Ordering::SeqCst) {
                            #[cfg(unix)]
                            sys::kill_group(group);
                        }
                    } else {
                        v.extend_from_slice(&chunk[..n]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send(());
    });
    #[cfg(not(unix))]
    let _ = group;
    (buf, rx)
}

/// Runs `cmd` in `dir` with `stdin` as its input, killing it after `limit`,
/// under [`Limits::DEFAULT`]. Err only if it cannot be started.
pub fn run(
    cmd: &str,
    args: &[&str],
    dir: &Path,
    stdin: &[u8],
    limit: Duration,
) -> Result<Out, String> {
    run_limited(cmd, args, dir, stdin, limit, Limits::DEFAULT)
}

/// [`run`] under the given resource limits.
pub fn run_limited(
    cmd: &str,
    args: &[&str],
    dir: &Path,
    stdin: &[u8],
    limit: Duration,
    limits: Limits,
) -> Result<Out, String> {
    undumpable();
    let start = Instant::now();
    let mut c = Command::new(cmd);
    c.args(args)
        .current_dir(dir)
        .env_clear()
        .envs(environment())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
        #[cfg(target_os = "linux")]
        let (parent, aspace) = (std::process::id() as i32, limits.address_space);
        let fsize = limits.file_size;
        // SAFETY: between fork and exec only async-signal-safe system calls
        // (prctl, getppid, setrlimit) run.
        unsafe {
            c.pre_exec(move || {
                #[cfg(target_os = "linux")]
                {
                    if sys::prctl(sys::PR_SET_PDEATHSIG, sys::SIGKILL as u64, 0, 0, 0) != 0
                        || sys::getppid() != parent
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    if let Some(a) = aspace {
                        if sys::setrlimit(sys::RLIMIT_AS, &[a, a]) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                }
                if sys::setrlimit(sys::RLIMIT_FSIZE, &[fsize, fsize]) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    #[cfg(not(unix))]
    let _ = limits;
    let mut child = c.spawn().map_err(|e| format!("cannot start {cmd}: {e}"))?;
    let pid = child.id();
    let mut sin = child.stdin.take().expect("piped stdin");
    let input = stdin.to_vec();
    // Not joined: a process that keeps stdin open without reading it must not
    // hold the judge.
    std::thread::spawn(move || {
        let _ = sin.write_all(&input);
    });
    let overflow = Arc::new(AtomicBool::new(false));
    let sout = child.stdout.take().expect("piped stdout");
    let serr = child.stderr.take().expect("piped stderr");
    let (out_b, out_done) = reader(sout, pid, Arc::clone(&overflow));
    let (err_b, err_done) = reader(serr, pid, Arc::clone(&overflow));
    let mut timed_out = false;
    let status = loop {
        #[cfg(target_os = "linux")]
        let done = sys::ended(pid);
        #[cfg(not(target_os = "linux"))]
        let done = match child.try_wait() {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(e) => return Err(format!("{cmd}: {e}")),
        };
        if done {
            // The command ended (on Linux not yet reaped, so its group id is
            // still its own): whatever it left running goes too.
            #[cfg(unix)]
            sys::kill_group(pid);
            break child.wait().map_err(|e| format!("{cmd}: {e}"))?;
        }
        if start.elapsed() > limit {
            timed_out = true;
            #[cfg(unix)]
            sys::kill_group(pid);
            let _ = child.kill();
            break child.wait().map_err(|e| format!("{cmd}: {e}"))?;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let deadline = Instant::now() + DRAIN;
    for rx in [&out_done, &err_done] {
        let _ = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    }
    let take =
        |b: &Arc<Mutex<Vec<u8>>>| std::mem::take(&mut *b.lock().unwrap_or_else(|e| e.into_inner()));
    let stdout = take(&out_b);
    let stderr = take(&err_b);
    #[cfg(unix)]
    let signal = std::os::unix::process::ExitStatusExt::signal(&status);
    #[cfg(not(unix))]
    let signal = None;
    Ok(Out {
        pid,
        status: status.code(),
        signal,
        timed_out,
        overflow: overflow.load(Ordering::SeqCst),
        stdout,
        stderr,
        secs: start.elapsed().as_secs_f64(),
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str, limit: Duration) -> Out {
        run("/bin/sh", &["-c", script], Path::new("/"), b"", limit).unwrap()
    }

    #[test]
    fn the_environment_is_fixed() {
        let names: Vec<&str> = environment().iter().map(|(k, _)| *k).collect();
        assert!(names
            .iter()
            .all(|k| ["PATH", "LC_ALL", "TMPDIR"].contains(k)));
        // What the command sees: nothing of the caller's but these (and what
        // the shell sets itself).
        let o = sh("env", Duration::from_secs(20));
        assert!(o.ok(), "{}", o.how());
        let text = String::from_utf8_lossy(&o.stdout);
        for l in text.lines() {
            let k = l.split('=').next().unwrap();
            assert!(
                ["PATH", "LC_ALL", "TMPDIR", "PWD", "SHLVL", "_", "OLDPWD"].contains(&k),
                "{l}"
            );
        }
        assert!(text.lines().any(|l| l == "LC_ALL=C"), "{text}");
    }

    #[test]
    fn a_time_limit_kills_the_whole_process_group() {
        // A grandchild that holds the pipes and would run for a minute.
        let t0 = Instant::now();
        let o = sh("sleep 60 & sleep 60", Duration::from_millis(500));
        assert!(o.timed_out && !o.ok(), "{}", o.how());
        assert!(t0.elapsed() < Duration::from_secs(15), "{:?}", t0.elapsed());
        // One left behind by a command that ended goes too, and does not
        // hold its output.
        let t0 = Instant::now();
        let o = sh("sleep 60 & echo done", Duration::from_secs(30));
        assert!(o.ok(), "{}", o.how());
        assert_eq!(o.stdout, b"done\n");
        assert!(t0.elapsed() < Duration::from_secs(15), "{:?}", t0.elapsed());
    }

    #[test]
    fn output_is_capped() {
        let o = sh(
            "head -c 300000000 /dev/zero; echo never",
            Duration::from_secs(60),
        );
        assert!(o.overflow && !o.ok(), "{}", o.how());
        assert!(o.stdout.len() <= OUTPUT_CAP);
        assert!(o.how().contains("output"), "{}", o.how());
    }

    #[test]
    fn files_are_size_limited() {
        let f = std::env::temp_dir().join(format!("ckit-proc-fsize-{}", std::process::id()));
        let _ = std::fs::remove_file(&f);
        let o = run_limited(
            "/bin/sh",
            &[
                "-c",
                &format!("head -c 3000000 /dev/zero > {}", f.display()),
            ],
            Path::new("/"),
            b"",
            Duration::from_secs(20),
            Limits {
                file_size: 1 << 20,
                address_space: None,
            },
        )
        .unwrap();
        let len = std::fs::metadata(&f).map(|m| m.len()).unwrap_or(0);
        let _ = std::fs::remove_file(&f);
        assert!(!o.ok(), "{}", o.how());
        assert!(len <= 1 << 20, "{len}");
    }
}
