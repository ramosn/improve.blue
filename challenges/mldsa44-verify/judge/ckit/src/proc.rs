//! Running a command with a time limit, its output captured.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct Out {
    /// The process id of the command started (a launcher's exec keeps it).
    pub pid: u32,
    pub status: Option<i32>,
    /// Killed by a signal (the signal number), the time limit's included.
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub secs: f64,
}

impl Out {
    pub fn ok(&self) -> bool {
        self.status == Some(0)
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
        } else if let Some(s) = self.signal {
            format!("killed by signal {s}")
        } else {
            format!("exited {}", self.status.unwrap_or(-1))
        }
    }
}

/// Runs `cmd` in `dir` with `stdin` as its input, killing it after `limit`.
/// Err only if it cannot be started.
pub fn run(
    cmd: &str,
    args: &[&str],
    dir: &Path,
    stdin: &[u8],
    limit: Duration,
) -> Result<Out, String> {
    let start = Instant::now();
    // A file the judge has just written (a timed run's private copy) can be
    // briefly open for writing in a child another thread is forking (until
    // that child's exec closes it): its exec then fails with ETXTBSY, a
    // passing state, so it is tried again a few times.
    let mut busy = 0;
    let mut child = loop {
        match Command::new(cmd)
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && busy < 50 => {
                busy += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            r => break r.map_err(|e| format!("cannot start {cmd}: {e}"))?,
        }
    };
    let pid = child.id();
    let mut sin = child.stdin.take().expect("piped stdin");
    let input = stdin.to_vec();
    let feeder = std::thread::spawn(move || {
        let _ = sin.write_all(&input);
    });
    let mut sout = child.stdout.take().expect("piped stdout");
    let mut serr = child.stderr.take().expect("piped stderr");
    let out_t = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = sout.read_to_end(&mut b);
        b
    });
    let err_t = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = serr.read_to_end(&mut b);
        b
    });
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() > limit => {
                timed_out = true;
                let _ = child.kill();
                break child.wait().map_err(|e| e.to_string())?;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => return Err(format!("{cmd}: {e}")),
        }
    };
    let _ = feeder.join();
    let stdout = out_t.join().unwrap_or_default();
    let stderr = err_t.join().unwrap_or_default();
    #[cfg(unix)]
    let signal = std::os::unix::process::ExitStatusExt::signal(&status);
    #[cfg(not(unix))]
    let signal = None;
    Ok(Out {
        pid,
        status: status.code(),
        signal,
        timed_out,
        stdout,
        stderr,
        secs: start.elapsed().as_secs_f64(),
    })
}
