//! Paired CPU time: the reference (B) and the candidate (C) timed on one
//! pinned CPU in mirrored blocks of four fresh runs (BCCB or CBBC), each
//! block at one code-layout phase (block k uses phase k mod phases, the same
//! phase on both sides), on one code path. The mirror pattern flips every
//! `phases` blocks as well as every block, so no phase always gets the same
//! order.
//!
//! One run ([`run_value`]): the runner's supervisor forks
//! [`Formula::children`] sandboxed children one after another, each calling
//! every case exactly once, in order; a child's time is its CPU time as the
//! kernel accounts it (`wait4`'s `ru_utime + ru_stime`), which nothing the
//! tree's code does can change. The run's value is the minimum over its
//! children of CPU time / cases (nanoseconds per verify). Every child's
//! answers are compared with the expectations: a wrong answer in a timed run
//! is the candidate's failure (the reference's: the judge's). A block's
//! ratio is median(B runs) / median(C runs); the result
//! ([`Paired::speedup`]) is the geometric mean of the blocks' ratios.
//!
//! Where a run is executed from ([`Copies`]): every timed run of either side
//! executes its own fresh copy of the runner, a new file in a private
//! directory the judge makes for the comparison, holding exactly the bytes of
//! the build output (read once, before the first run). The kernel gives each
//! new file its own page-cache pages, so the physical placement of the code
//! (which physically indexed caches see, and which otherwise stays fixed for
//! as long as the file's pages stay cached, giving one file a lasting offset
//! against its byte-identical twin) is drawn afresh for every run and
//! averages out like any other noise.
//!
//! Spread: `cross_block`, the largest deviation of a block's ratio from the
//! geometric mean of its phase's blocks (layout moves a phase's ratio
//! repeatably by several percent, which is not noise; NaN when a phase has
//! fewer than two blocks, so it can never pass as zero), and rel-MAD of each
//! side's run values (reported).

use crate::runner::{self, CodePath, Fail, Timed};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The private copies a comparison's timed runs execute: a fresh directory
/// (0700, made by the judge under the system temp dir, removed on drop) and
/// in it one new file per run, written by the judge from bytes it read from
/// the build output. Every copy is kept until the comparison ends, so no two
/// runs share a copy's pages. Nothing of the tree decides where or how a copy
/// is made; failing to make one is the judge's failure.
pub struct Copies {
    dir: PathBuf,
    made: u64,
}

impl Copies {
    pub fn new() -> Result<Copies, Fail> {
        let dir = crate::launcher::scratch_dir("pqv-timed")
            .map_err(|e| Fail::Infra(format!("the timed runs' private copies: {e}")))?;
        Ok(Copies { dir, made: 0 })
    }

    /// A new file in the directory holding exactly `bytes`, executable by
    /// this user only, closed before it is returned.
    pub fn make(&mut self, bytes: &[u8]) -> Result<PathBuf, Fail> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let p = self.dir.join(format!("run-{}", self.made));
        self.made += 1;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&p)
            .and_then(|mut f| f.write_all(bytes))
            .map_err(|e| {
                Fail::Infra(format!(
                    "cannot make a private copy of a runner ({}): {e}",
                    p.display()
                ))
            })?;
        Ok(p)
    }
}

impl Drop for Copies {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The bytes of each runner, read once: what every private copy holds.
fn runner_bytes(runners: &[PathBuf]) -> Result<Vec<Vec<u8>>, Fail> {
    runners
        .iter()
        .map(|p| {
            std::fs::read(p)
                .map_err(|e| Fail::Infra(format!("cannot read the runner {}: {e}", p.display())))
        })
        .collect()
}

pub fn median(v: &[f64]) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = s.len();
    if n == 0 {
        f64::NAN
    } else if n % 2 == 1 {
        s[n / 2]
    } else {
        (s[n / 2 - 1] + s[n / 2]) / 2.0
    }
}

/// median(|x − median|) / median.
pub fn rel_mad(v: &[f64]) -> f64 {
    let m = median(v);
    let d: Vec<f64> = v.iter().map(|x| (x - m).abs()).collect();
    median(&d) / m
}

fn geomean(v: &[f64]) -> f64 {
    (v.iter().map(|r| r.ln()).sum::<f64>() / v.len() as f64).exp()
}

/// The candidate more than 8% slower than the reference (candidate time >
/// 1.08 x reference time) is `regressed`: a speedup under 1 / 1.08 (about
/// 0.926).
pub const MAX_SLOWDOWN: f64 = 1.08;

/// How one run is timed.
#[derive(Clone, Copy, Debug)]
pub struct Formula {
    /// Sandboxed children per run; the run's value is their minimum.
    pub children: u32,
}

/// A run's raw value: the minimum over its children of CPU time / `n`
/// (nanoseconds per case), the protocol's per-case cost included.
pub fn run_value(runs: &[Timed], n: usize) -> f64 {
    runs.iter()
        .map(|r| r.cpu_ns as f64 / n as f64)
        .fold(f64::INFINITY, f64::min)
}

/// The protocol's per-case cost, from a comparison's calibration runs (the
/// runner's `empty` path: the same protocol, a judge-owned function that
/// returns at once; one run before every block and one after the last):
/// each run's children taken in consecutive groups of `group` (a timed run's
/// number of children), the [`run_value`] of each group (the estimator of a
/// timed run: the least child), and the median of those values. NaN with no
/// group (which [`net`] refuses).
pub fn overhead(calibration: &[Vec<Timed>], group: usize, n: usize) -> f64 {
    let values: Vec<f64> = calibration
        .iter()
        .flat_map(|run| run.chunks(group.max(1)).map(|g| run_value(g, n)))
        .collect();
    median(&values)
}

/// A raw run value net of the per-case `overhead` (both ns per case); an
/// error (the judge's) unless the overhead is finite, non-negative and
/// smaller than the raw value.
pub fn net(raw: f64, overhead: f64) -> Result<f64, String> {
    if overhead.is_finite() && overhead >= 0.0 && raw.is_finite() && raw > overhead {
        Ok(raw - overhead)
    } else {
        Err(format!(
            "the calibration's per-case overhead ({overhead:.1} ns) is not smaller than a timed \
             run's {raw:.1} ns per case"
        ))
    }
}

/// The first answer of a timed child that is not the expected one.
pub fn first_wrong(runs: &[Timed], expect: &[i64], names: &[String]) -> Option<String> {
    runs.iter().enumerate().find_map(|(k, r)| {
        r.answers
            .iter()
            .zip(expect)
            .enumerate()
            .find(|(_, (g, w))| g != w)
            .map(|(i, (g, w))| {
                let name = names.get(i).map(String::as_str).unwrap_or("?");
                format!(
                    "child {k}, case {i} ({name}): returned {}, expected {w}",
                    runner::answer_text(*g)
                )
            })
    })
}

/// The result of a paired comparison.
#[derive(Debug, Clone)]
pub struct Paired {
    /// Reference time / candidate time: the geometric mean of the blocks'
    /// ratios.
    pub speedup: f64,
    /// Per block, its ratio and its layout phase (index).
    pub blocks: Vec<(f64, usize)>,
    /// Per layout phase, the geometric mean of its blocks' ratios.
    pub phase_ratios: Vec<f64>,
    pub rel_mad_candidate: f64,
    pub rel_mad_reference: f64,
    /// The largest deviation of a block's ratio from its phase's geometric
    /// mean; NaN when a phase has fewer than two blocks.
    pub cross_block: f64,
    /// The largest deviation of a block's ratio from the overall geometric
    /// mean, layout included (reported).
    pub cross_block_all: f64,
    /// Median run value per side, nanoseconds per verify.
    pub ns_candidate: f64,
    pub ns_reference: f64,
    /// Over every run, the median of (slowest child / fastest child − 1):
    /// how much the children of one run differ (reported).
    pub child_spread: f64,
    /// The largest wall time / CPU time of any child (reported: near 1
    /// when nothing preempted the children).
    pub max_wall_cpu: f64,
    /// The per-case overhead taken off every run value ([`overhead`]), ns,
    /// and how many group values it is the median of.
    pub overhead_ns: f64,
    pub overhead_groups: usize,
}

/// One timed run of one side, summarised.
#[derive(Clone, Debug, PartialEq)]
pub struct RunStats {
    /// [`run_value`].
    pub value: f64,
    /// Slowest child / fastest child − 1.
    pub spread: f64,
    /// The largest wall / CPU time of its children.
    pub wall_cpu: f64,
}

impl RunStats {
    /// `value` is [`run_value`] net of `overhead` ([`net`]); the spread and
    /// wall / CPU are of the raw times.
    pub fn of(runs: &[Timed], n: usize, overhead: f64) -> Result<RunStats, String> {
        let cpu: Vec<f64> = runs.iter().map(|r| r.cpu_ns as f64).collect();
        let min = cpu.iter().copied().fold(f64::INFINITY, f64::min);
        let max = cpu.iter().copied().fold(0.0, f64::max);
        Ok(RunStats {
            value: net(run_value(runs, n), overhead)?,
            spread: max / min - 1.0,
            wall_cpu: runs
                .iter()
                .map(|r| r.wall_ns as f64 / r.cpu_ns as f64)
                .fold(0.0, f64::max),
        })
    }
}

/// The pure part of [`paired`]: per block its phase, the B runs, the C
/// runs.
pub fn summarise(blocks: &[(usize, Vec<RunStats>, Vec<RunStats>)], phases: usize) -> Paired {
    let value = |v: &[RunStats]| v.iter().map(|r| r.value).collect::<Vec<_>>();
    let ratios: Vec<(f64, usize)> = blocks
        .iter()
        .map(|(p, b, c)| (median(&value(b)) / median(&value(c)), *p))
        .collect();
    let all: Vec<f64> = ratios.iter().map(|r| r.0).collect();
    let g = geomean(&all);
    let per_phase =
        |p: usize| -> Vec<f64> { ratios.iter().filter(|r| r.1 == p).map(|r| r.0).collect() };
    let phase_ratios: Vec<f64> = (0..phases)
        .map(|p| {
            let v = per_phase(p);
            if v.is_empty() {
                f64::NAN
            } else {
                geomean(&v)
            }
        })
        .collect();
    let cross_block = if (0..phases).any(|p| per_phase(p).len() < 2) {
        f64::NAN
    } else {
        ratios
            .iter()
            .map(|(r, p)| (r / phase_ratios[*p] - 1.0).abs())
            .fold(0.0, f64::max)
    };
    let bs: Vec<f64> = blocks.iter().flat_map(|b| value(&b.1)).collect();
    let cs: Vec<f64> = blocks.iter().flat_map(|b| value(&b.2)).collect();
    let every = || blocks.iter().flat_map(|b| b.1.iter().chain(b.2.iter()));
    Paired {
        speedup: g,
        blocks: ratios.clone(),
        phase_ratios,
        rel_mad_candidate: rel_mad(&cs),
        rel_mad_reference: rel_mad(&bs),
        cross_block,
        cross_block_all: all.iter().map(|r| (r / g - 1.0).abs()).fold(0.0, f64::max),
        ns_candidate: median(&cs),
        ns_reference: median(&bs),
        child_spread: median(&every().map(|r| r.spread).collect::<Vec<_>>()),
        max_wall_cpu: every().map(|r| r.wall_cpu).fold(0.0, f64::max),
        overhead_ns: f64::NAN,
        overhead_groups: 0,
    }
}

/// Whether block `k` of a comparison over `phases` layout phases is
/// mirrored (CBBC) rather than BCCB: it alternates every block and, with
/// an even number of phases (whose blocks would otherwise always get the
/// same order), flips every `phases` blocks, so each phase sees both orders.
pub fn mirrored(k: usize, phases: usize) -> bool {
    let flip = phases.is_multiple_of(2) && (k / phases.max(1)) % 2 == 1;
    (k % 2 == 1) != flip
}

/// Times `reference` against `candidate` on `path` over the encoded cases
/// `bytes`, whose expected answers are `expect` (`names` name them, for
/// messages): `blocks` mirrored blocks, block k at layout phase k mod
/// `reference.len()` (each side's runner per phase, the same phase on both
/// sides), every run pinned to `cpu` and executed from its own fresh private
/// copy of the runner ([`Copies`]). Each run's value is net of the protocol's
/// per-case overhead ([`net`]: an overhead not under a run's raw value is the
/// judge's failure), calibrated within the comparison: a calibration run of
/// `formula.children x calibration_groups` children on the reference's
/// phase-0 runner before every block and after the last ([`overhead`]). A
/// failed run of the candidate, or a wrong answer in it, is the candidate's
/// failure; any failure or wrong answer of a reference run is Infra, as is
/// a failed calibration run and a copy the judge cannot read or make.
#[allow(clippy::too_many_arguments)]
pub fn paired(
    reference: &[PathBuf],
    candidate: &[PathBuf],
    path: CodePath,
    bytes: &[u8],
    expect: &[i64],
    names: &[String],
    blocks: usize,
    formula: Formula,
    calibration_groups: u32,
    cpu: usize,
    dir: &Path,
    limit: Duration,
) -> Result<Paired, Fail> {
    assert_eq!(reference.len(), candidate.len(), "one runner per phase");
    assert_eq!(expect.len(), names.len(), "a name per case");
    let phases = reference.len();
    let n = expect.len();
    let (ref_bytes, cand_bytes) = (runner_bytes(reference)?, runner_bytes(candidate)?);
    let mut copies = Copies::new()?;
    let run = |copies: &mut Copies, runner: &[u8]| -> Result<Vec<Timed>, Fail> {
        let exe = copies.make(runner)?;
        let runs = runner::time(&exe, path, bytes, names, formula.children, cpu, dir, limit)?;
        match first_wrong(&runs, expect, names) {
            Some(w) => Err(Fail::Candidate(format!(
                "a timed run answered wrongly: {w}"
            ))),
            None => Ok(runs),
        }
    };
    let cal_children = formula.children * calibration_groups.max(1);
    let mut cal = Vec::with_capacity(blocks + 1);
    let mut calibrate = |copies: &mut Copies| -> Result<(), Fail> {
        let exe = copies.make(&ref_bytes[0])?;
        cal.push(runner::calibrate(
            &exe,
            bytes,
            names,
            cal_children,
            cpu,
            dir,
            limit,
        )?);
        Ok(())
    };
    let mut raw = Vec::with_capacity(blocks);
    for k in 0..blocks {
        calibrate(&mut copies)?;
        let p = k % phases;
        let order = if mirrored(k, phases) {
            [true, false, false, true] // CBBC
        } else {
            [false, true, true, false] // BCCB
        };
        let (mut b, mut c) = (Vec::new(), Vec::new());
        for cand in order {
            if cand {
                c.push(run(&mut copies, &cand_bytes[p])?);
            } else {
                b.push(run(&mut copies, &ref_bytes[p]).map_err(|e| {
                    Fail::Infra(format!("the reference's timing run: {}", e.text()))
                })?);
            }
        }
        raw.push((p, b, c));
    }
    calibrate(&mut copies)?;
    let groups = cal_children / formula.children.max(1);
    let o = overhead(&cal, formula.children.max(1) as usize, n);
    let stats = |runs: &[Vec<Timed>]| -> Result<Vec<RunStats>, Fail> {
        runs.iter()
            .map(|r| RunStats::of(r, n, o).map_err(Fail::Infra))
            .collect()
    };
    let out = raw
        .iter()
        .map(|(p, b, c)| Ok((*p, stats(b)?, stats(c)?)))
        .collect::<Result<Vec<_>, Fail>>()?;
    let mut s = summarise(&out, phases);
    s.overhead_ns = o;
    s.overhead_groups = cal.len() * groups as usize;
    Ok(s)
}

/// Within its own spread: `p.cross_block` at most `max_dispersion` (not
/// NaN) and a finite speedup.
pub fn stable(p: &Paired, max_dispersion: f64) -> bool {
    p.cross_block <= max_dispersion && p.speedup.is_finite()
}

/// The verdict of the scored comparison and the portable-path guard, in
/// order: `unstable` if the scored comparison is not [`stable`] (too noisy
/// to rank: an infra failure, not a rejection); `regressed` if the
/// candidate's portable path is more than 8% slower than the reference's
/// ([`MAX_SLOWDOWN`]) and the portable comparison is itself stable;
/// `unstable` if the portable comparison is not stable and its speedup is
/// under the bar or within its own spread of it; `pass` otherwise.
pub fn verdict(scored: &Paired, portable: &Paired, max_dispersion: f64) -> &'static str {
    let bar = 1.0 / MAX_SLOWDOWN;
    let portable_stable = stable(portable, max_dispersion);
    if !stable(scored, max_dispersion) {
        "unstable"
    } else if portable.speedup < bar && portable_stable {
        "regressed"
    } else if !portable_stable
        && portable
            .speedup
            .partial_cmp(&(bar * (1.0 + portable.cross_block)))
            != Some(std::cmp::Ordering::Greater)
    {
        "unstable"
    } else {
        "pass"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats() {
        assert_eq!(median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(&[4.0, 1.0, 2.0, 3.0]), 2.5);
        assert!((rel_mad(&[10.0, 11.0, 9.0, 10.0, 30.0]) - 0.1).abs() < 1e-12);
        // The minimum over the children of CPU time / cases.
        let t = |cpu_ns, wall_ns| Timed {
            cpu_ns,
            wall_ns,
            answers: vec![1, 0],
        };
        let runs = vec![t(1000, 1100), t(900, 1800), t(950, 950)];
        assert_eq!(run_value(&runs, 2), 450.0);
        let s = RunStats::of(&runs, 2, 0.0).unwrap();
        assert_eq!(s.value, 450.0);
        assert!((s.spread - (1000.0 / 900.0 - 1.0)).abs() < 1e-12);
        assert_eq!(s.wall_cpu, 2.0);
        let names = vec!["a".to_string(), "b".to_string()];
        assert_eq!(first_wrong(&runs, &[1, 0], &names), None);
        let mut bad = runs.clone();
        bad[2].answers[1] = 1;
        assert_eq!(
            first_wrong(&bad, &[1, 0], &names).unwrap(),
            "child 2, case 1 (b): returned 1, expected 0"
        );
        bad[2].answers[1] = 2;
        assert!(first_wrong(&bad, &[1, 0], &names)
            .unwrap()
            .contains("returned something other than 0 or 1"));
    }

    #[test]
    fn the_protocols_overhead_is_taken_off_both_sides() {
        let t = |cpu_ns| Timed {
            cpu_ns,
            wall_ns: cpu_ns,
            answers: vec![0, 0],
        };
        // Calibration: per group of a timed run's size (here 2 children), the
        // least child per case; the median of the groups.
        let cal = vec![t(12), t(10), t(14)];
        assert_eq!(overhead(std::slice::from_ref(&cal), 3, 2), 5.0);
        // Groups [12, 10], [14] and [8, 30], [6]: values 5, 7, 4, 3; median 4.5.
        let runs = vec![cal.clone(), vec![t(8), t(30), t(6)]];
        assert_eq!(overhead(&runs, 2, 2), 4.5);
        // One run far off moves a median of many groups little: 13 runs of
        // four groups at 5, one at 50.
        let mut many = vec![vec![t(10); 8]; 13];
        many[0] = vec![t(100); 8];
        assert_eq!(overhead(&many, 2, 2), 5.0);
        assert!(
            overhead(&[], 2, 2).is_nan(),
            "no calibration: refused by net"
        );
        let o = 5.0;
        // Net values: raw minus the overhead, the spread of the raw times.
        let b = RunStats::of(&[t(50), t(60)], 2, o).unwrap();
        assert_eq!(b.value, 20.0);
        assert!((b.spread - 0.2).abs() < 1e-12);
        let c = RunStats::of(&[t(30)], 2, o).unwrap();
        assert_eq!(c.value, 10.0);
        // The ratio of net values: (25 - 5) / (15 - 5) = 2, where the raw
        // values would say 25 / 15.
        let p = summarise(&[(0, vec![b.clone()], vec![c.clone()])], 1);
        assert_eq!(p.speedup, 2.0);
        assert_eq!((p.ns_reference, p.ns_candidate), (20.0, 10.0));
        // An overhead not under a raw value is refused (the judge's).
        assert_eq!(net(10.0, 4.0), Ok(6.0));
        assert!(net(5.0, 5.0).is_err());
        assert!(net(4.0, 5.0).is_err());
        assert!(net(10.0, f64::NAN).is_err());
        assert!(net(10.0, -1.0).is_err());
        assert!(RunStats::of(&[t(10)], 2, o).is_err());
        assert_eq!(net(10.0, 0.0), Ok(10.0));
    }

    fn p(speedup: f64, cross_block: f64) -> Paired {
        Paired {
            speedup,
            blocks: vec![],
            phase_ratios: vec![],
            rel_mad_candidate: 0.01,
            rel_mad_reference: 0.01,
            cross_block,
            cross_block_all: cross_block,
            ns_candidate: 1.0,
            ns_reference: 1.0,
            child_spread: 0.0,
            max_wall_cpu: 1.0,
            overhead_ns: 0.0,
            overhead_groups: 0,
        }
    }

    #[test]
    fn regressed_means_the_portable_path_more_than_8_percent_slower() {
        let scored = p(1.5, 0.01);
        assert_eq!(verdict(&scored, &p(1.0 / 1.079, 0.0), 0.02), "pass");
        assert_eq!(verdict(&scored, &p(1.0 / 1.081, 0.0), 0.02), "regressed");
        // The scored comparison's spread comes first...
        assert_eq!(verdict(&p(1.5, 0.03), &p(0.5, 0.0), 0.02), "unstable");
        // ...a fast native path does not excuse a slow portable one.
        assert_eq!(verdict(&p(3.0, 0.0), &p(0.9, 0.0), 0.02), "regressed");
    }

    #[test]
    fn an_unstable_portable_guard_is_never_regressed() {
        let scored = p(1.5, 0.01);
        // Under the bar but noisy: not a rejection.
        assert_eq!(verdict(&scored, &p(0.9, 0.05), 0.02), "unstable");
        assert_eq!(verdict(&scored, &p(0.9, f64::NAN), 0.02), "unstable");
        // Noisy, over the bar but within its spread of it.
        assert_eq!(verdict(&scored, &p(0.95, 0.05), 0.02), "unstable");
        // Noisy, but clear of the bar by more than its spread.
        assert_eq!(verdict(&scored, &p(1.0, 0.05), 0.02), "pass");
    }

    #[test]
    fn a_phase_with_one_block_is_never_stable() {
        // Four blocks, four phases: no within-phase spread to measure.
        let mk = |ph: usize, r: f64| {
            let s = |v| RunStats {
                value: v,
                spread: 0.0,
                wall_cpu: 1.0,
            };
            (ph, vec![s(r), s(r)], vec![s(1.0), s(1.0)])
        };
        let one = summarise(&[mk(0, 1.0), mk(1, 1.0), mk(2, 1.0), mk(3, 1.0)], 4);
        assert!(one.cross_block.is_nan(), "{one:?}");
        assert!(!stable(&one, 0.02));
        assert_eq!(verdict(&one, &p(1.0, 0.0), 0.02), "unstable");
        // A portable guard without a spread is never trusted either way.
        assert_eq!(verdict(&p(1.0, 0.0), &one, 0.02), "unstable");
    }

    #[test]
    fn layout_is_not_noise() {
        // Phase 0 ratio 1.10, phase 1 ratio 1.00, steady: no within-phase
        // spread, though the blocks differ by 10%.
        let s = |v| RunStats {
            value: v,
            spread: 0.0,
            wall_cpu: 1.0,
        };
        let mk = |ph: usize, r: f64| (ph, vec![s(r), s(r)], vec![s(1.0), s(1.0)]);
        let st = summarise(&[mk(0, 1.1), mk(1, 1.0), mk(0, 1.1), mk(1, 1.0)], 2);
        assert!(st.cross_block < 1e-12, "{st:?}");
        assert!(st.cross_block_all > 0.04);
        assert!((st.speedup - (1.1f64).sqrt()).abs() < 1e-12);
        assert!((st.phase_ratios[0] - 1.1).abs() < 1e-12);
        let noisy = summarise(&[mk(0, 1.1), mk(1, 1.0), mk(0, 1.0), mk(1, 1.0)], 2);
        assert!(noisy.cross_block > 0.04);
    }

    #[test]
    fn order_is_not_confounded_with_phase() {
        // Four phases, twelve blocks: every phase sees both orders.
        for ph in 0..4 {
            let orders: Vec<bool> = (0..12)
                .filter(|k| k % 4 == ph)
                .map(|k| mirrored(k, 4))
                .collect();
            assert!(
                orders.contains(&true) && orders.contains(&false),
                "phase {ph}: {orders:?}"
            );
        }
        // One phase (the portable guard): plain alternation.
        assert_eq!(
            (0..4).map(|k| mirrored(k, 1)).collect::<Vec<_>>(),
            [false, true, false, true]
        );
    }

    #[test]
    fn every_timed_run_executes_its_own_private_copy() {
        use std::os::unix::fs::PermissionsExt;
        let mut c = Copies::new().unwrap();
        let dir = c.dir.clone();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let bytes = b"\x7fELF and the rest".to_vec();
        let (a, b) = (c.make(&bytes).unwrap(), c.make(&bytes).unwrap());
        assert_ne!(a, b);
        assert!(a.starts_with(&dir) && b.starts_with(&dir));
        assert_eq!(std::fs::read(&a).unwrap(), bytes);
        assert_eq!(std::fs::read(&b).unwrap(), bytes);
        // Distinct files, not links to one.
        use std::os::unix::fs::MetadataExt;
        assert_ne!(
            std::fs::metadata(&a).unwrap().ino(),
            std::fs::metadata(&b).unwrap().ino()
        );
        assert_eq!(
            std::fs::metadata(&a).unwrap().permissions().mode() & 0o777,
            0o700
        );
        drop(c);
        assert!(!dir.exists(), "removed with the comparison");

        // paired runs the copies, never the build output's path: this runner
        // fails unless it runs from a private copy.
        use crate::runner::tests::fake_script;
        let exe = vec![fake_script(
            "guard-copy",
            "case \"$0\" in */pqv-timed-*/run-*) ;; *) exit 70 ;; esac\n\
             [ \"$1\" = empty ] && { printf 'sandbox\\nrun 2 2 0 0\\n'; exit 0; }\n\
             printf 'sandbox\\nrun 10 11 1 0\\n'\n",
        )];
        let names = vec!["x".to_string(), "y".to_string()];
        let f = Formula { children: 1 };
        let d = std::env::temp_dir();
        let t = Duration::from_secs(20);
        let r = paired(
            &exe,
            &exe,
            CodePath::Native,
            b"",
            &[1, 0],
            &names,
            2,
            f,
            1,
            0,
            &d,
            t,
        );
        assert_eq!(r.unwrap().speedup, 1.0);
        // A runner the judge cannot read: its own failure, on either side.
        let gone = vec![d.join("pqv-no-such-runner")];
        for (b, c) in [(&gone, &exe), (&exe, &gone)] {
            match paired(
                b,
                c,
                CodePath::Native,
                b"",
                &[1, 0],
                &names,
                2,
                f,
                1,
                0,
                &d,
                t,
            ) {
                Err(Fail::Infra(e)) => assert!(e.contains("cannot read the runner"), "{e}"),
                other => panic!("{other:?}"),
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn failed_or_wrong_runs() {
        use crate::runner::tests::fake_script;
        let d = std::env::temp_dir();
        let t = Duration::from_secs(20);
        let f = Formula { children: 2 };
        let x = CodePath::Native;
        let want = [1, 0];
        // A stand-in runner: on the `empty` path, as many children as asked
        // ($3) at `empty` ns each; otherwise `out` and exit `code`.
        let runner = |tag: &str, empty: u32, out: &str, code: i32| {
            vec![fake_script(
                tag,
                &format!(
                    "if [ \"$1\" = empty ]; then printf 'sandbox\\n'; i=0; while [ $i -lt \"$3\" ]; \
                     do echo 'run {empty} {empty} 0 0'; i=$((i+1)); done; exit 0; fi\n\
                     printf '{out}'\necho 'runner: case 0: x' >&2\nexit {code}\n"
                ),
            )]
        };
        let good = runner(
            "guard-good",
            1,
            "sandbox\\nrun 10 11 1 0\\nrun 12 12 1 0\\n",
            0,
        );
        let bad = runner("guard-bad", 1, "sandbox\\n", 4);
        // The second child of each run answers wrongly.
        let wrong = runner(
            "guard-wrong",
            1,
            "sandbox\\nrun 10 11 1 0\\nrun 5 5 1 1\\n",
            0,
        );
        let names = vec!["x".to_string(), "y".to_string()];
        let run = |b: &[PathBuf], c: &[PathBuf], blocks| {
            paired(b, c, x, b"", &want, &names, blocks, f, 3, 0, &d, t)
        };
        assert!(matches!(run(&good, &bad, 1), Err(Fail::Candidate(_))));
        match run(&good, &wrong, 1) {
            Err(Fail::Candidate(e)) => assert!(e.contains("child 1, case 1 (y)"), "{e}"),
            other => panic!("{other:?}"),
        }
        match run(&bad, &good, 1) {
            Err(Fail::Infra(e)) => assert!(e.contains("reference"), "{e}"),
            other => panic!("{other:?}"),
        }
        match run(&wrong, &good, 1) {
            Err(Fail::Infra(e)) => assert!(e.contains("reference"), "{e}"),
            other => panic!("{other:?}"),
        }
        let r = run(&good, &good, 2).unwrap();
        assert_eq!(r.speedup, 1.0);
        assert_eq!(
            r.ns_candidate, 4.5,
            "min(10, 12) / 2 cases, less 1 / 2 cases"
        );
        assert!((r.max_wall_cpu - 1.1).abs() < 1e-12);
        // Three calibration runs (before each of 2 blocks, after the last) of
        // 2 x 3 children: 9 groups.
        assert_eq!((r.overhead_ns, r.overhead_groups), (0.5, 9));
        // With an overhead of 2 ns a case (4 ns per child over 2 cases): 5 - 2.
        let cal4 = runner(
            "guard-cal4",
            4,
            "sandbox\\nrun 10 11 1 0\\nrun 12 12 1 0\\n",
            0,
        );
        let r = paired(&cal4, &good, x, b"", &want, &names, 2, f, 3, 0, &d, t).unwrap();
        assert_eq!((r.ns_reference, r.overhead_ns), (3.0, 2.0));
        // An overhead as large as a run's raw value: the judge's failure.
        let cal10 = runner(
            "guard-cal10",
            10,
            "sandbox\\nrun 10 11 1 0\\nrun 12 12 1 0\\n",
            0,
        );
        match paired(&cal10, &good, x, b"", &want, &names, 2, f, 3, 0, &d, t) {
            Err(Fail::Infra(e)) => assert!(e.contains("calibration"), "{e}"),
            other => panic!("{other:?}"),
        }
        // A calibration run that fails: the judge's, whichever side is bad.
        let nocal = vec![fake_script(
            "guard-nocal",
            "[ \"$1\" = empty ] && exit 4\nexit 0\n",
        )];
        match paired(&nocal, &good, x, b"", &want, &names, 2, f, 3, 0, &d, t) {
            Err(Fail::Infra(e)) => assert!(e.contains("calibration"), "{e}"),
            other => panic!("{other:?}"),
        }
    }
}
