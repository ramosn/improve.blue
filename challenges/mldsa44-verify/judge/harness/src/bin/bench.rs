//! `bench/run`: paired CPU time on the native path ranks, the portable
//! path guards.
//!
//! On the seed's workload (`cases::workload`: 1,024 cases, every key
//! distinct, no input repeated): the reference's answers on both code paths
//! must be right (else an infra failure), then the candidate's (else it is
//! not scored). Then, on one pinned CPU (the highest-numbered this process
//! may use) and nothing else of the judge running, the reference (B) and
//! the candidate (C) are timed in mirrored blocks (BCCB, CBBC, ...), block k
//! at layout phase k mod 4 (`judge::LAYOUT_PHASES`: the scored runners
//! `gcc`, `gcc-16`, `gcc-32`, `gcc-48`), each run a fresh runner process
//! whose supervisor starts fresh sandboxed children (`ckit::guard`,
//! parameters `judge::SCORED`): each child verifies every case once, its
//! time is the CPU time the kernel accounted to it from its `L`, net of the
//! protocol's per-case overhead (calibrated on the `empty` path), and its
//! answers are checked.
//!
//! - `speedup` (= `wall_speedup`): the reference's native-path time over the
//!   candidate's, the geometric mean of `CB_PERF_BLOCKS` blocks' ratios
//!   (at least two blocks per layout phase: fewer are raised to that);
//! - the guard: the same on the portable path, on the portable-only builds
//!   (`gcc-portable`, `judge::PORTABLE_BLOCKS` blocks); `regressed` when the
//!   candidate's portable path is more than 8% slower than the reference's
//!   and that measurement is stable (rejected); `unstable` when the scored
//!   comparison's within-phase cross-block spread is over
//!   `CB_PERF_MAX_DISPERSION`, or the portable one's is and it could change
//!   the guard (an infra failure).
//!
//! Reported, never ranked: µs per verify of each side and path, per-phase
//! ratios, the spreads, Callgrind's mean instructions per verify on the
//! native path (phase 0, the first `judge::CALLGRIND_CASES` cases),
//! `implied_cpu_units`, the CPU model. Prints {"metrics": {...}}.
use ckit::runner::{self, CodePath, Fail};
use ckit::{guard, toolchain};
use harness::cases::{self, MlDsaCase};
use harness::judge::{self, bench_error, json_str};
use std::path::{Path, PathBuf};

/// Callgrind's mean instructions per verify of `exe` on `path`.
fn instr(
    root: &Path,
    exe: &Path,
    path: CodePath,
    cases: &[MlDsaCase],
    names: &[String],
    side: &str,
) -> f64 {
    let bytes = runner::encode(&cases.iter().map(MlDsaCase::input).collect::<Vec<_>>());
    // The reference is counted first: once it gave exactly one total, a
    // candidate's run without one is the candidate's failure.
    let reference_counted = side == "candidate";
    let r = runner::callgrind(
        root,
        exe,
        path,
        &bytes,
        names,
        judge::VALGRIND_LIMIT,
        reference_counted,
    );
    match r {
        Ok(total) => total as f64 / cases.len().max(1) as f64,
        Err(Fail::Candidate(e)) if side == "candidate" => {
            bench_error(false, &format!("callgrind: {e}"))
        }
        Err(e) => bench_error(true, &format!("callgrind ({side}): {}", e.text())),
    }
}

/// The first workload case whose answer is not its expected one.
fn first_wrong(work: &[MlDsaCase], got: &[i64]) -> Option<String> {
    work.iter()
        .zip(got)
        .enumerate()
        .find(|(_, (k, &g))| g != k.expect as i64)
        .map(|(i, (case, got))| {
            format!(
                "workload[{i}] ({}): returned {got}, expected {}",
                case.what, case.expect as i64
            )
        })
}

/// `implied_cpu_units` (SCORING.md, a projection, never ranked): Plutus's
/// Ed25519 intercept scaled by the candidate's CPU time per verify over
/// libsodium's Ed25519 verify, both timed on this machine in this session.
/// Returns the JSON values of ed25519_us_per_verify, implied_cpu_units and
/// implied_cpu_units_note (null where they cannot be measured).
fn implied_cpu_units(root: &Path, candidate_us: f64, cpu: usize) -> (String, String, String) {
    let tool = root.join(judge::ED25519_TIME);
    let note = |s: &str| ("null".to_string(), "null".to_string(), json_str(s));
    if !tool.is_file() {
        return note("judge/bin/ed25519-time is missing (setup.sh builds it against libsodium)");
    }
    let o = match ckit::proc::run(
        &tool.display().to_string(),
        &["21", &cpu.to_string()],
        root,
        &[],
        judge::NATIVE_LIMIT,
    ) {
        Ok(o) if o.ok() => o,
        Ok(o) => return note(&format!("ed25519-time {}: {}", o.how(), o.stderr_tail(300))),
        Err(e) => return note(&e),
    };
    let ns: f64 = match String::from_utf8_lossy(&o.stdout).trim().parse() {
        Ok(v) if v > 0.0 => v,
        _ => return note("ed25519-time printed no time"),
    };
    let ed_us = ns / 1000.0;
    let implied = (judge::ED25519_CPU_UNITS * candidate_us / ed_us).round();
    (
        format!("{ed_us:.3}"),
        format!("{implied:.0}"),
        json_str(
            "a projection, not a cost: 53,384,111 (Plutus's verifyEd25519Signature intercept) x \
             this run's native-path CPU time per verify / libsodium Ed25519 verify's, timed on \
             the same CPU",
        ),
    )
}

/// The CPU every timing run is pinned to: the highest-numbered one this
/// process may run on (`Cpus_allowed_list`; the first is where interrupts
/// and stray work most often land), else 0.
fn timing_cpu() -> usize {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Cpus_allowed_list:"))
                .and_then(|l| last_cpu(l.trim()))
        })
        .unwrap_or(0)
}

/// The highest CPU of a list like `0-3,6`.
fn last_cpu(list: &str) -> Option<usize> {
    list.split(',')
        .map(|r| r.rsplit('-').next()?.trim().parse::<usize>().ok())
        .collect::<Option<Vec<_>>>()?
        .into_iter()
        .max()
}

/// The machine, for the record: x86's model name, else the CPU's
/// implementer and part (aarch64's /proc/cpuinfo has no model name).
fn cpu_model() -> String {
    let info = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let field = |k: &str| {
        info.lines()
            .find(|l| l.starts_with(k))
            .and_then(|l| l.split_once(':'))
            .map(|(_, v)| v.trim().to_string())
    };
    if let Some(m) = field("model name") {
        return m;
    }
    match (field("CPU implementer"), field("CPU part")) {
        (Some(i), Some(p)) => format!("{} implementer {i} part {p}", toolchain::host_arch()),
        _ => toolchain::host_arch().to_string(),
    }
}

/// The scored runners of a build directory, one per layout phase.
fn phase_runners(dir: &Path) -> Vec<PathBuf> {
    judge::LAYOUT_PHASES
        .iter()
        .enumerate()
        .map(|(k, p)| dir.join(toolchain::phase_runner(*p, k == 0)))
        .collect()
}

/// How far the tree's code moved in each phase's runner from phase 0
/// (bytes), as "0,16,32,48"; "?" where nm cannot say.
fn layout_shifts(runners: &[PathBuf], root: &Path) -> String {
    let addrs: Vec<Option<u64>> = runners
        .iter()
        .map(|r| toolchain::tree_code_start(r, root).ok())
        .collect();
    addrs
        .iter()
        .map(|a| match (a, addrs[0]) {
            (Some(a), Some(b)) => (*a as i64 - b as i64).to_string(),
            _ => "?".into(),
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn main() {
    judge::on_panic(judge::Shape::Bench);
    // No process of this user may read this one's memory or environment
    // (CB_SEED).
    ckit::proc::undumpable();
    let root = std::env::current_dir().expect("cwd");
    let seed = judge::seed().unwrap_or_else(|e| bench_error(true, &e));
    let phases = judge::LAYOUT_PHASES.len();
    let blocks_requested: usize = judge::env_or("CB_PERF_BLOCKS", judge::SCORED_BLOCKS)
        .unwrap_or_else(|e| bench_error(true, &e));
    // `unstable` needs a spread within each phase: two blocks per phase at
    // least.
    let blocks = blocks_requested.max(2 * phases);
    let max_dispersion: f64 = judge::env_or("CB_PERF_MAX_DISPERSION", judge::MAX_DISPERSION)
        .unwrap_or_else(|e| bench_error(true, &e));
    if !(max_dispersion.is_finite() && max_dispersion > 0.0) {
        bench_error(
            true,
            &format!("CB_PERF_MAX_DISPERSION must be a positive number, not {max_dispersion}"),
        );
    }
    let reference = phase_runners(&root.join(judge::REFERENCE_BIN));
    let candidate = phase_runners(&root.join(judge::CANDIDATE_BIN));
    let reference_portable = vec![root
        .join(judge::REFERENCE_BIN)
        .join(toolchain::PORTABLE_RUNNER)];
    let candidate_portable = vec![root
        .join(judge::CANDIDATE_BIN)
        .join(toolchain::PORTABLE_RUNNER)];

    let work = cases::workload(seed);
    let n = work.len();
    let expect: Vec<i64> = work.iter().map(|c| c.expect as i64).collect();
    let names: Vec<String> = work
        .iter()
        .enumerate()
        .map(|(i, c)| format!("workload[{i}] ({})", c.what))
        .collect();
    let bytes = runner::encode(&work.iter().map(MlDsaCase::input).collect::<Vec<_>>());
    // The runner of each path: the portable path on the portable-only build.
    let first = |native: &[PathBuf], portable: &[PathBuf], path: CodePath| -> PathBuf {
        match path {
            CodePath::Native => native[0].clone(),
            CodePath::Portable => portable[0].clone(),
        }
    };
    // Right answers first, on both paths. The reference must give every
    // expected answer, or the judge is wrong (infra); a wrong candidate is
    // not scored. (Every timed run's answers are checked again.)
    for path in CodePath::BOTH {
        let exe = first(&reference, &reference_portable, path);
        match runner::check(&exe, path, &bytes, &names, &root, judge::NATIVE_LIMIT) {
            Ok(c) => {
                if let Some(w) = first_wrong(&work, &c.answers) {
                    bench_error(
                        true,
                        &format!("the reference ({path} path) disagrees with the generator: {w}"),
                    );
                }
            }
            Err(e) => bench_error(
                true,
                &format!(
                    "the reference failed on the workload ({path} path): {}",
                    e.text()
                ),
            ),
        }
    }
    // The candidate: every runner a timed run uses (each layout phase's on
    // the native path), so that no timed child differs from a checked one,
    // even in where its code sits.
    for path in CodePath::BOTH {
        let exes = match path {
            CodePath::Native => candidate.clone(),
            CodePath::Portable => candidate_portable.clone(),
        };
        for exe in exes {
            match runner::check(&exe, path, &bytes, &names, &root, judge::NATIVE_LIMIT) {
                Ok(c) => {
                    if let Some(w) = first_wrong(&work, &c.answers) {
                        bench_error(false, &format!("{path} path: {w}"));
                    }
                }
                Err(Fail::Candidate(e)) => {
                    bench_error(false, &format!("workload, {path} path: {e}"))
                }
                Err(Fail::Infra(e)) => bench_error(true, &format!("workload, {path} path: {e}")),
            }
        }
    }
    let entry = match runner::native_entry(&candidate[0], &root, judge::NATIVE_LIMIT) {
        Ok(e) => e,
        Err(Fail::Candidate(e)) => bench_error(false, &e),
        Err(Fail::Infra(e)) => bench_error(true, &e),
    };

    let cg = &work[..judge::CALLGRIND_CASES.min(n)];
    let cg_names = &names[..cg.len()];
    let instr_r = instr(
        &root,
        &reference[0],
        CodePath::Native,
        cg,
        cg_names,
        "reference",
    );
    let instr_c = instr(
        &root,
        &candidate[0],
        CodePath::Native,
        cg,
        cg_names,
        "candidate",
    );

    // Timing: nothing else of the judge runs meanwhile.
    let cpu = timing_cpu();
    // Each comparison calibrates the protocol's per-case cost (two system
    // calls, two context switches) itself, on the same protocol around the
    // reference runner's empty function, before every second block and after
    // the last (`judge::CALIBRATION_GROUPS`), and takes it off both sides.
    let timed = |b: &[PathBuf], c: &[PathBuf], path: CodePath, blocks, formula| match guard::paired(
        b,
        c,
        path,
        &bytes,
        &expect,
        &names,
        blocks,
        formula,
        judge::CALIBRATION_GROUPS,
        cpu,
        &root,
        judge::NATIVE_LIMIT,
    ) {
        Ok(g) => g,
        Err(Fail::Candidate(e)) => bench_error(false, &format!("timed runs, {path} path: {e}")),
        Err(Fail::Infra(e)) => bench_error(true, &format!("timed runs, {path} path: {e}")),
    };
    let scored = timed(
        &reference,
        &candidate,
        CodePath::Native,
        blocks,
        judge::SCORED,
    );
    let portable = timed(
        &reference_portable,
        &candidate_portable,
        CodePath::Portable,
        judge::PORTABLE_BLOCKS,
        judge::PORTABLE,
    );
    let verdict = guard::verdict(&scored, &portable, max_dispersion);
    let us = scored.ns_candidate / 1000.0;
    let (ed_us, implied, implied_note) = implied_cpu_units(&root, us, cpu);
    let tools: Vec<String> = toolchain::versions().iter().map(|v| json_str(v)).collect();
    let phase_speedups = scored
        .phase_ratios
        .iter()
        .map(|r| format!("{r:.4}"))
        .collect::<Vec<_>>()
        .join(",");
    let shifts = layout_shifts(&candidate, &root);
    let native = entry.as_deref().map_or("null".to_string(), json_str);
    // A NaN spread (a phase with one block: impossible with the raise above)
    // prints as null.
    let num = |x: f64| {
        if x.is_finite() {
            format!("{x:.5}")
        } else {
            "null".into()
        }
    };

    println!(
        "{{\"metrics\": {{\"speedup\": {s:.6}, \"wall_speedup\": {s:.6}, \
         \"us_per_verify\": {us:.3}, \"reference_us_per_verify\": {rus:.3}, \
         \"portable_us_per_verify\": {pus:.3}, \"reference_portable_us_per_verify\": {rpus:.3}, \
         \"portable_speedup\": {ps:.6}, \"guard\": \"{verdict}\", \
         \"timer\": \"child CPU time (wait4), net of the protocol's per-case overhead\", \
         \"overhead_us\": {ovh:.4}, \"overhead_se_us\": {ose:.4}, \
         \"portable_overhead_us\": {povh:.4}, \
         \"overhead_groups\": {og}, \"children\": {k}, \
         \"portable_children\": {pk}, \
         \"cross_block\": {cb}, \"cross_block_all\": {cba}, \
         \"rel_mad_candidate\": {rmc:.5}, \"rel_mad_reference\": {rmr:.5}, \
         \"portable_cross_block\": {pcb}, \"child_spread\": {chs:.5}, \
         \"max_wall_cpu\": {mwc:.4}, \"phase_speedups\": \"{phase_speedups}\", \
         \"layout_shifts\": \"{shifts}\", \"blocks\": {blocks}, \
         \"blocks_requested\": {blocks_requested}, \"portable_blocks\": {pb}, \"cpu\": {cpu}, \
         \"instr\": {instr_c:.1}, \"reference_instr\": {instr_r:.1}, \"instr_cases\": {ic}, \
         \"native_entry\": {native}, \
         \"ed25519_us_per_verify\": {ed_us}, \"implied_cpu_units\": {implied}, \
         \"implied_cpu_units_note\": {implied_note}, \"cpu_model\": {model}, \
         \"n\": {n}, \"tools\": [{tools}]}}}}",
        s = scored.speedup,
        rus = scored.ns_reference / 1000.0,
        pus = portable.ns_candidate / 1000.0,
        rpus = portable.ns_reference / 1000.0,
        ps = portable.speedup,
        k = judge::SCORED.children,
        ovh = scored.overhead_ns / 1000.0,
        ose = scored.overhead_se_ns / 1000.0,
        povh = portable.overhead_ns / 1000.0,
        og = scored.overhead_groups,
        pk = judge::PORTABLE.children,
        cb = num(scored.cross_block),
        cba = num(scored.cross_block_all),
        rmc = scored.rel_mad_candidate,
        rmr = scored.rel_mad_reference,
        pcb = num(portable.cross_block),
        chs = scored.child_spread.max(portable.child_spread),
        mwc = scored.max_wall_cpu.max(portable.max_wall_cpu),
        pb = judge::PORTABLE_BLOCKS,
        ic = cg.len(),
        model = json_str(&cpu_model()),
        tools = tools.join(", ")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_lists() {
        assert_eq!(last_cpu("0-3"), Some(3));
        assert_eq!(last_cpu("2,4-7"), Some(7));
        assert_eq!(last_cpu("5"), Some(5));
        assert_eq!(last_cpu("6,0-3"), Some(6));
        assert_eq!(last_cpu(""), None);
    }
}
