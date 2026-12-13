//! What the binaries share: paths, limits, the seed and JSON output.

use std::path::{Path, PathBuf};
use std::time::Duration;

/// The interface symbol.
pub const SYMBOL: &str = "mldsa44_verify";
/// The candidate's tree and the build's outputs, relative to the workspace
/// (the challenge directory `cb` runs the commands in).
pub const CANDIDATE_SRC: &str = "candidate/src";
pub const CANDIDATE_BIN: &str = ".bin";
/// The reference's runners, built by setup.sh from reference/src.
pub const REFERENCE_SRC: &str = "reference/src";
pub const REFERENCE_BIN: &str = "judge/bin/ref";
pub const INCLUDE: &str = "judge/c/include";
pub const RUNNER_C: &str = "judge/c/runner.c";
/// The Ed25519 calibration timer (judge/c/ed25519_time.c), built by setup.sh.
pub const ED25519_TIME: &str = "judge/bin/ed25519-time";
/// Plutus's CPU intercept of verifyEd25519Signature (picoseconds on the
/// Plutus benchmark machine): the calibration point of implied_cpu_units.
pub const ED25519_CPU_UNITS: f64 = 53_384_111.0;
/// The stack a verify may use (RULES.md).
pub const STACK_LIMIT: u64 = 64 * 1024;

/// The scored runner's code-layout phases (bytes of padding before the
/// tree's code; `ckit::toolchain` module documentation): `.bin/gcc` is phase
/// 0, `.bin/gcc-16` ... the others. Bench's blocks cycle through them.
pub const LAYOUT_PHASES: [u32; 4] = [0, 16, 32, 48];

// The score (SCORING.md), all its parameters here.
/// The scored runs: each a fresh runner process whose supervisor starts this
/// many sandboxed children one after another, each verifying every case of
/// the workload once; the run's value is the least CPU time per verify of
/// its children (the kernel's accounting: `wait4`'s `ru_utime + ru_stime`,
/// from the child's `L`), net of the per-case overhead.
/// On 40 GitHub VMs the minimum of whole-pass totals had an A/A sd of 12-15
/// bips, as good as per-case medians (the wall-time spike, 2026-12-11).
pub const SCORED: ckit::guard::Formula = ckit::guard::Formula { children: 5 };
/// The portable guard's runs.
pub const PORTABLE: ckit::guard::Formula = ckit::guard::Formula { children: 3 };
/// The calibration of the protocol's per-case overhead (`ckit::guard::overhead`):
/// each comparison runs the reference's `empty` path before every second
/// block (`ckit::guard::CALIBRATE_EVERY`) and after the last, each run this
/// many groups of the comparison's children (30 children a run for the
/// scored comparison: 7 runs, 42 groups; 18 for the portable: 5 runs, 30
/// groups); the overhead is the median of the groups' least child. One
/// calibration of 5 children per bench had a within-VM sd of 74 to 102 ns on
/// AMD and arm VMs; this one 26 to 35 ns (FIX4-NOTES, run g4c, with four
/// groups before every block).
pub const CALIBRATION_GROUPS: u32 = 6;
/// Blocks of the scored (native-path) comparison, unless CB_PERF_BLOCKS
/// says otherwise (challenge.toml sets it): 12 gave an A/A sd of 12-17 bips.
pub const SCORED_BLOCKS: usize = 12;
/// Blocks of the portable-path guard, on its one runner (`gcc-portable`):
/// enough for its own within-run spread (an 8% bar).
pub const PORTABLE_BLOCKS: usize = 8;
/// `unstable` above this within-phase cross-block spread of a comparison,
/// unless CB_PERF_MAX_DISPERSION says otherwise.
pub const MAX_DISPERSION: f64 = 0.02;
/// Callgrind's instruction count (reported only) is taken on this many
/// cases from the start of the workload: a dump per call, 50 times slower
/// than native.
pub const CALLGRIND_CASES: usize = 256;

/// Time limits per runner invocation. A verify of the baseline takes about
/// 0.1 to 0.3 ms natively and 50 times that under Valgrind; these are far
/// above both, to tell a hang from a slow runner.
pub const NATIVE_LIMIT: Duration = Duration::from_secs(120);
pub const VALGRIND_LIMIT: Duration = Duration::from_secs(900);

pub fn kit(root: &Path) -> (PathBuf, PathBuf) {
    (root.join(INCLUDE), root.join(RUNNER_C))
}

/// CB_SEED (cb sets it): 1 if it is not set (a run by hand), said on stderr
/// so it is never silent; an error (the caller's infra failure) if it is set
/// but not a u64, so that a garbled seed is never replaced by seed 1.
pub fn seed() -> Result<u64, String> {
    let v = std::env::var_os("CB_SEED").map(|v| v.to_string_lossy().into_owned());
    if v.is_none() {
        eprintln!("{UNSET_SEED}");
    }
    parse_seed(v)
}

/// What [`seed`] says on stderr when CB_SEED is not set.
pub const UNSET_SEED: &str =
    "CB_SEED is not set: using seed 1 (a run by hand; cb sets a fresh seed for every run)";

pub fn parse_seed(v: Option<String>) -> Result<u64, String> {
    match v {
        None => Ok(1),
        Some(s) => s.parse().map_err(|_| {
            format!("CB_SEED is set but is not a seed (an unsigned 64-bit integer): {s:?}")
        }),
    }
}

/// Which JSON object a binary prints when it fails.
#[derive(Clone, Copy)]
pub enum Shape {
    /// verify and cbuild: `{"ok": false, "infra": true, "detail": ...}`.
    Verdict,
    /// bench: `{"error": ..., "infra": true}`.
    Bench,
}

/// The infra object of `shape` for a panic with message `msg`.
pub fn panic_json(shape: Shape, msg: &str) -> String {
    let detail = json_str(&format!("the judge panicked (a judge bug): {msg}"));
    match shape {
        Shape::Verdict => format!("{{\"ok\": false, \"infra\": true, \"detail\": {detail}}}"),
        Shape::Bench => format!("{{\"error\": {detail}, \"infra\": true}}"),
    }
}

/// A panic anywhere in the binary (any thread) prints the infra object of
/// `shape` on stdout and exits 2, after the default report on stderr:
/// a judge bug is never the candidate's failure (without this a panic exits
/// 101 with nothing on stdout, which cb counts as a failed verify).
pub fn on_panic(shape: Shape) {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default(info);
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "(no message)".into());
        let at = info
            .location()
            .map(|l| format!(" at {}:{}", l.file(), l.line()))
            .unwrap_or_default();
        use std::io::Write;
        let mut out = std::io::stdout();
        let _ = writeln!(out, "{}", panic_json(shape, &format!("{msg}{at}")));
        let _ = out.flush();
        std::process::exit(2);
    }));
}

/// The environment variable `name` parsed as a `T`: `default` if it is not
/// set; an error (the caller's infra failure, as for CB_SEED) if it is set
/// but does not parse, so a garbled value is never silently replaced.
pub fn env_or<T: std::str::FromStr>(name: &str, default: T) -> Result<T, String> {
    parse_env(
        name,
        std::env::var_os(name).map(|v| v.to_string_lossy().into_owned()),
        default,
    )
}

pub fn parse_env<T: std::str::FromStr>(
    name: &str,
    v: Option<String>,
    default: T,
) -> Result<T, String> {
    match v {
        None => Ok(default),
        Some(s) => s
            .trim()
            .parse()
            .map_err(|_| format!("{name} is set but is not a valid value: {s:?}")),
    }
}

pub fn json_str(s: &str) -> String {
    serde_json::Value::String(s.to_string()).to_string()
}

/// Prints verify's one JSON object and exits: 0 passed, 1 the candidate
/// failed, 2 the judge or its environment failed.
pub fn verdict(ok: bool, infra: bool, detail: &str) -> ! {
    if infra {
        println!(
            "{{\"ok\": false, \"infra\": true, \"detail\": {}}}",
            json_str(detail)
        );
        std::process::exit(2);
    }
    println!("{{\"ok\": {ok}, \"detail\": {}}}", json_str(detail));
    std::process::exit(if ok { 0 } else { 1 });
}

/// Prints bench's error object and exits 1 (candidate) or 2 (infra).
pub fn bench_error(infra: bool, e: &str) -> ! {
    if infra {
        println!("{{\"error\": {}, \"infra\": true}}", json_str(e));
        std::process::exit(2);
    }
    println!("{{\"error\": {}}}", json_str(e));
    std::process::exit(1);
}

/// A fresh scratch directory under the system temp dir.
pub fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pqv-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::create_dir_all(&d);
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds() {
        assert_eq!(parse_seed(None), Ok(1));
        assert_eq!(parse_seed(Some("1000".into())), Ok(1000));
        assert!(parse_seed(Some("".into())).is_err());
        assert!(parse_seed(Some("12x".into())).is_err());
        assert!(parse_seed(Some("-1".into())).is_err());
    }

    #[test]
    fn perf_variables() {
        assert_eq!(parse_env("X", None, 12usize), Ok(12));
        assert_eq!(parse_env("X", Some("16".into()), 12usize), Ok(16));
        assert!(parse_env("X", Some("12 blocks".into()), 12usize).is_err());
        assert!(parse_env("X", Some("".into()), 0.02f64).is_err());
        assert_eq!(parse_env("X", Some("0.03".into()), 0.02f64), Ok(0.03));
    }

    #[test]
    fn panic_objects() {
        let v: serde_json::Value =
            serde_json::from_str(&panic_json(Shape::Verdict, "x \"y\"")).unwrap();
        assert_eq!(
            (v["ok"].as_bool(), v["infra"].as_bool()),
            (Some(false), Some(true))
        );
        assert!(v["detail"].as_str().unwrap().contains("x \"y\""));
        let v: serde_json::Value = serde_json::from_str(&panic_json(Shape::Bench, "z")).unwrap();
        assert_eq!(v["infra"].as_bool(), Some(true));
        assert!(v["error"].as_str().unwrap().contains('z'));
    }
}
