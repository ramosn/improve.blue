//! A report, not a check (ignored by default): over several seeds, for each
//! wrong verifier the FIPS 204 module can model (`fips::Lax`), the cases of
//! one verify run (the verify cases and the differential set) it answers
//! wrongly, so the share of runs that catch it; and how often the rounding
//! boundaries of Decompose and UseHint occur in the run's valid signatures.
//!
//!   cargo test --release --test coverage -- --ignored --nocapture
//!   (PQV_COVERAGE_SEEDS=1-20 to choose the seeds; default 1-8)
use harness::cases::{differential, verify_cases, MlDsaCase};
use harness::mldsa::fips::{self, HintRead, Lax, Stage, GAMMA2, K, N, Q};

/// The wrong verifiers, by name.
fn models() -> Vec<(&'static str, Lax)> {
    let l = Lax::default;
    vec![
        (
            "hint: literal (no checks)",
            Lax {
                hint: HintRead::Literal,
                ..l()
            },
        ),
        (
            "hint: threshold (no count order)",
            Lax {
                hint: HintRead::Threshold,
                ..l()
            },
        ),
        (
            "hint: count clamped to omega",
            Lax {
                hint: HintRead::Clamp,
                ..l()
            },
        ),
        (
            "hint: padding in words",
            Lax {
                hint: HintRead::PaddingWords,
                ..l()
            },
        ),
        (
            "UseHint r0 >= 0",
            Lax {
                use_hint_ge: true,
                ..l()
            },
        ),
        (
            "ExpandA accepts q",
            Lax {
                expand_a_le_q: true,
                ..l()
            },
        ),
        (
            "no norm check",
            Lax {
                no_norm: true,
                ..l()
            },
        ),
        (
            "c~ compared on 1 byte",
            Lax {
                prefix: Some(1),
                ..l()
            },
        ),
        (
            "c~ compared on 2 bytes",
            Lax {
                prefix: Some(2),
                ..l()
            },
        ),
        (
            "c~ compared on 3 bytes",
            Lax {
                prefix: Some(3),
                ..l()
            },
        ),
        (
            "c~ compared on 4 bytes",
            Lax {
                prefix: Some(4),
                ..l()
            },
        ),
    ]
}

/// Whether model `l` can answer case `c` differently from FIPS 204 at all
/// (a cheap filter before the full verify).
fn may_differ(c: &MlDsaCase, l: &Lax) -> bool {
    let y = &c.sig[2336..];
    if l.hint != HintRead::Strict {
        return fips::hint_unpack(y, l.hint) != fips::hint_unpack(y, HintRead::Strict);
    }
    if l.expand_a_le_q {
        return fips::rej_scan(&c.pk[..32]).equal_q > 0;
    }
    true
}

#[derive(Default, Debug, Clone, Copy)]
struct Bounds {
    /// Valid signatures with: a hinted coefficient at r0 = 0; any coefficient
    /// at r0 = +γ2 exactly; at r0 = +γ2 with h = 1; Decompose's wrap (r⁺ − r0
    /// = q − 1) hinted; the wrap's own r0 = −γ2 (r = q − γ2); UseHint's r1
    /// wrap up (h = 1, r1 = 43, r0 > 0) and down (h = 1, r1 = 0, r0 ≤ 0).
    r0_zero_hinted: usize,
    r0_gamma2: usize,
    r0_gamma2_hinted: usize,
    wrap_hinted: usize,
    wrap_r0_min: usize,
    r1_wrap_up: usize,
    r1_wrap_down: usize,
    signatures: usize,
}

fn bounds(c: &MlDsaCase) -> Bounds {
    let mut b = Bounds::default();
    if !c.expect {
        return b;
    }
    let p = fips::pk_expand(&c.pk);
    let z = fips::z_decode(&c.sig[32..32 + fips::Z_LEN]);
    let h = fips::hint_unpack(&c.sig[2336..], HintRead::Strict).unwrap();
    let wa = fips::w_approx(&p, &c.sig[..32], &fips::az_hat(&p, &z));
    let mut f = [false; 7];
    for r in 0..K {
        for i in 0..N {
            let (r1, r0, wrap) = fips::decompose(wa[r][i]);
            let hh = h[r][i];
            f[0] |= hh && r0 == 0;
            f[1] |= r0 == GAMMA2;
            f[2] |= hh && r0 == GAMMA2;
            f[3] |= hh && wrap;
            f[4] |= wa[r][i] == Q - GAMMA2;
            f[5] |= hh && r1 == 43 && r0 > 0;
            f[6] |= hh && r1 == 0 && r0 <= 0;
        }
    }
    b.signatures = 1;
    for (k, v) in f.iter().enumerate() {
        let x = *v as usize;
        match k {
            0 => b.r0_zero_hinted = x,
            1 => b.r0_gamma2 = x,
            2 => b.r0_gamma2_hinted = x,
            3 => b.wrap_hinted = x,
            4 => b.wrap_r0_min = x,
            5 => b.r1_wrap_up = x,
            _ => b.r1_wrap_down = x,
        }
    }
    b
}

fn par<T: Send>(cases: &[MlDsaCase], f: impl Fn(&MlDsaCase) -> T + Sync) -> Vec<T> {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let chunk = cases.len().div_ceil(threads).max(1);
    let f = &f;
    std::thread::scope(|s| {
        let parts: Vec<_> = cases
            .chunks(chunk)
            .map(|p| s.spawn(move || p.iter().map(f).collect::<Vec<_>>()))
            .collect();
        parts.into_iter().flat_map(|h| h.join().unwrap()).collect()
    })
}

#[test]
#[ignore]
fn coverage_report() {
    let (lo, hi) = std::env::var("PQV_COVERAGE_SEEDS")
        .ok()
        .and_then(|s| {
            let (a, b) = s.split_once('-')?;
            Some((a.parse().ok()?, b.parse().ok()?))
        })
        .unwrap_or((1u64, 8u64));
    let models = models();
    let mut caught_runs = vec![0usize; models.len()];
    let mut caught_cases = vec![0usize; models.len()];
    let mut total = Bounds::default();
    let mut runs_with = [0usize; 7];
    for seed in lo..=hi {
        let mut cases = verify_cases(seed);
        cases.extend(differential(seed));
        for (m, (name, l)) in models.iter().enumerate() {
            let wrong: usize = par(&cases, |c| {
                (may_differ(c, l)
                    && (fips::classify_mu(
                        &c.pk,
                        &fips::mu_of(&fips::shake256(&[&c.pk], 64), &[&[0, 0], &c.msg]),
                        &c.sig,
                        *l,
                    ) == Stage::Valid)
                        != c.expect) as usize
            })
            .iter()
            .sum();
            caught_runs[m] += (wrong > 0) as usize;
            caught_cases[m] += wrong;
            println!("seed {seed}: {name}: {wrong} wrong answers");
        }
        let b: Vec<Bounds> = par(&cases, bounds);
        let mut run = Bounds::default();
        for x in &b {
            run.r0_zero_hinted += x.r0_zero_hinted;
            run.r0_gamma2 += x.r0_gamma2;
            run.r0_gamma2_hinted += x.r0_gamma2_hinted;
            run.wrap_hinted += x.wrap_hinted;
            run.wrap_r0_min += x.wrap_r0_min;
            run.r1_wrap_up += x.r1_wrap_up;
            run.r1_wrap_down += x.r1_wrap_down;
            run.signatures += x.signatures;
        }
        println!("seed {seed}: valid signatures with each boundary: {run:?}");
        for (k, v) in [
            run.r0_zero_hinted,
            run.r0_gamma2,
            run.r0_gamma2_hinted,
            run.wrap_hinted,
            run.wrap_r0_min,
            run.r1_wrap_up,
            run.r1_wrap_down,
        ]
        .iter()
        .enumerate()
        {
            runs_with[k] += (*v > 0) as usize;
        }
        total.r0_zero_hinted += run.r0_zero_hinted;
        total.r0_gamma2 += run.r0_gamma2;
        total.r0_gamma2_hinted += run.r0_gamma2_hinted;
        total.wrap_hinted += run.wrap_hinted;
        total.wrap_r0_min += run.wrap_r0_min;
        total.r1_wrap_up += run.r1_wrap_up;
        total.r1_wrap_down += run.r1_wrap_down;
        total.signatures += run.signatures;
    }
    let runs = (hi - lo + 1) as usize;
    println!("\n{runs} runs (seeds {lo}-{hi}); per wrong verifier: runs that catch it, wrong answers per run");
    for (m, (name, _)) in models.iter().enumerate() {
        println!(
            "  {name}: {}/{runs}, {:.1}",
            caught_runs[m],
            caught_cases[m] as f64 / runs as f64
        );
    }
    println!("valid signatures per run with each boundary (mean), runs with at least one:");
    let names = [
        "h = 1 at r0 = 0",
        "r0 = +gamma2",
        "r0 = +gamma2, h = 1",
        "Decompose wrap, h = 1",
        "r = q - gamma2 (r0 = -gamma2 after the wrap)",
        "UseHint r1 43 -> 0",
        "UseHint r1 0 -> 43",
    ];
    let vals = [
        total.r0_zero_hinted,
        total.r0_gamma2,
        total.r0_gamma2_hinted,
        total.wrap_hinted,
        total.wrap_r0_min,
        total.r1_wrap_up,
        total.r1_wrap_down,
    ];
    for k in 0..7 {
        println!(
            "  {}: {:.1} of {:.0}, {}/{runs}",
            names[k],
            vals[k] as f64 / runs as f64,
            total.signatures as f64 / runs as f64,
            runs_with[k]
        );
    }
}
