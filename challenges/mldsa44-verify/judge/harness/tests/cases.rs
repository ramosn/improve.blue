//! The cases: deterministic in the seed, the class counts and order, every
//! message 32 bytes, every expectation agreed by both oracles (the crate and
//! the FIPS 204 module), mutation twins one bit from their parent, workload
//! twins rejected only at the comparison of c̃, the traps accepted by the
//! wrong verifier they trap, the differential set's composition, and every
//! set presented in an order drawn from the seed.
use harness::cases::{
    self, differential, differential_by_class, hint_counts, pk_regions, regions, twin_sources,
    verify_cases, verify_cases_by_class, workload, workload_pairs, MlDsaCase, CLASSES,
    DIFFERENTIAL, DIFF_SIGS, DIFF_SIG_FLIPS, MSG_FLIPS, REGIONS, TWIN_KINDS, WORKLOAD_CASES,
    WORKLOAD_INVALID,
};
use harness::mldsa::fips::{self, HintRead, Lax, Stage};
use harness::mldsa::{
    prehash_sha512_m_prime, verify, verify_ctx, verify_fips, verify_internal, MSG_LEN, OMEGA,
    PK_LEN, SIG_LEN,
};
use std::collections::BTreeMap;
use std::sync::OnceLock;

const SEEDS: [u64; 3] = [1, 2, 0xdead_beef];

fn diff1() -> &'static [MlDsaCase] {
    static D: OnceLock<Vec<MlDsaCase>> = OnceLock::new();
    D.get_or_init(|| differential_by_class(1))
}

/// The classes in order of first appearance, each with its count; panics if
/// a class's cases are not contiguous.
fn class_counts(cases: &[MlDsaCase]) -> Vec<(&'static str, usize)> {
    let mut out: Vec<(&'static str, usize)> = Vec::new();
    for c in cases {
        match out.last_mut() {
            Some((k, n)) if *k == c.class => *n += 1,
            _ => {
                assert!(
                    out.iter().all(|(k, _)| *k != c.class),
                    "{} is split",
                    c.class
                );
                out.push((c.class, 1));
            }
        }
    }
    out
}

fn by_class(cases: &[MlDsaCase]) -> BTreeMap<&'static str, Vec<&MlDsaCase>> {
    let mut m: BTreeMap<&'static str, Vec<&MlDsaCase>> = BTreeMap::new();
    for c in cases {
        m.entry(c.class).or_default().push(c);
    }
    m
}

/// The bits in which a and b differ, as (field, byte, mask); fields must
/// have equal lengths.
fn diff_bits(a: &MlDsaCase, b: &MlDsaCase) -> Vec<(&'static str, usize, u8)> {
    let mut out = Vec::new();
    for (f, x, y) in [
        ("pk", &a.pk, &b.pk),
        ("msg", &a.msg, &b.msg),
        ("sig", &a.sig, &b.sig),
    ] {
        assert_eq!(x.len(), y.len());
        for (i, (p, q)) in x.iter().zip(y.iter()).enumerate() {
            if p != q {
                out.push((f, i, p ^ q));
            }
        }
    }
    out
}

/// The single flipped bit between a parent and its twin: (field, byte).
fn one_bit(parent: &MlDsaCase, twin: &MlDsaCase) -> (&'static str, usize) {
    let d = diff_bits(parent, twin);
    assert!(
        d.len() == 1 && d[0].2.count_ones() == 1,
        "{}: not one bit from its parent: {d:?}",
        twin.what
    );
    (d[0].0, d[0].1)
}

fn assert_lengths(cases: &[MlDsaCase]) {
    for c in cases {
        assert_eq!(
            (c.pk.len(), c.msg.len(), c.sig.len()),
            (PK_LEN, MSG_LEN, SIG_LEN),
            "{} {}",
            c.class,
            c.what
        );
    }
}

/// Both oracles give every case its expectation (the FIPS 204 module on all
/// cores: it is the slow one).
fn assert_oracles(cases: &[MlDsaCase]) {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let chunk = cases.len().div_ceil(threads);
    std::thread::scope(|s| {
        for part in cases.chunks(chunk) {
            s.spawn(move || {
                for c in part {
                    assert_eq!(
                        verify(&c.pk, &c.msg, &c.sig),
                        c.expect,
                        "crate on {} {}",
                        c.class,
                        c.what
                    );
                    assert_eq!(
                        verify_fips(&c.pk, &c.msg, &c.sig),
                        c.expect,
                        "FIPS 204 module on {} {}",
                        c.class,
                        c.what
                    );
                }
            });
        }
    });
}

#[test]
fn verify_cases_are_deterministic_and_counted() {
    for seed in SEEDS {
        let v = verify_cases_by_class(seed);
        assert_eq!(v, verify_cases_by_class(seed), "seed {seed}");
        assert_eq!(class_counts(&v), CLASSES.to_vec(), "seed {seed}");
        assert_lengths(&v);
        assert_oracles(&v);
        let valid = v.iter().filter(|c| c.expect).count();
        assert_eq!(
            valid,
            10 + 16 + 7 + 1 + 2,
            "official, salted, edge, usehint's r0_zero_down and rare_key are the valid ones"
        );
    }
    assert_ne!(
        verify_cases_by_class(1)[20..],
        verify_cases_by_class(2)[20..]
    );
}

/// Each set is presented in an order drawn from the seed: a permutation of
/// the set made class by class, each case keeping its name; no class keeps
/// its block of positions, and the order changes with the seed.
#[test]
fn sets_are_presented_in_an_order_drawn_from_the_seed() {
    let names = |v: &[MlDsaCase]| v.iter().map(MlDsaCase::name).collect::<Vec<_>>();
    for (by_class, presented) in [
        (verify_cases_by_class(1), verify_cases(1)),
        (diff1().to_vec(), differential(1)),
    ] {
        assert_eq!(by_class.len(), presented.len());
        let mut a = names(&by_class);
        let mut b = names(&presented);
        assert_ne!(a, b, "presented in the classes' order");
        let distinct: std::collections::HashSet<&String> = a.iter().collect();
        assert_eq!(distinct.len(), a.len(), "a name is repeated");
        a.sort();
        b.sort();
        assert_eq!(a, b, "not a permutation");
        for c in &presented {
            assert!(by_class.contains(c), "{}", c.name());
        }
        // No class sits in one block: a large one spans most of the set.
        let n = presented.len();
        for (class, k) in class_counts(&by_class).iter().filter(|(_, k)| *k >= 4) {
            let at: Vec<usize> = (0..n).filter(|&i| presented[i].class == *class).collect();
            assert!(at.last().unwrap() - at[0] + 1 > *k, "{class}: {at:?}");
            if *k >= 30 {
                assert!(
                    at[0] < n / 4 && *at.last().unwrap() > 3 * n / 4,
                    "{class}: {at:?}"
                );
            }
        }
        // A differential flip is not next to the signature it was made from.
        if presented.len() > 1000 {
            let next_to_parent = (1..n)
                .filter(|&i| {
                    presented[i].class == "sig_flip"
                        && presented[i - 1].class == "valid"
                        && presented[i - 1].sig.len() == presented[i].sig.len()
                        && presented[i - 1].pk == presented[i].pk
                })
                .count();
            assert!(next_to_parent < 5, "{next_to_parent}");
        }
    }
    let order = |s| names(&verify_cases(s));
    assert_ne!(
        order(1)[..20],
        order(2)[..20],
        "the order depends on the seed"
    );
}

/// The fields and bytes in which a twin differs from its parent.
fn diff_fields(a: &MlDsaCase, b: &MlDsaCase) -> Vec<(&'static str, usize)> {
    diff_bits(a, b)
        .into_iter()
        .map(|(f, at, _)| (f, at))
        .collect()
}

#[test]
fn workload_is_32_byte_twinned_and_never_repeats() {
    for seed in SEEDS {
        let pairs = workload_pairs(seed);
        let w = workload(seed);
        assert_eq!(w, workload(seed));
        assert_eq!(w.len(), WORKLOAD_CASES);
        assert_lengths(&w);
        let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
        for (i, (c, (v, t))) in w.iter().zip(&pairs).enumerate() {
            assert!(v.expect);
            assert_eq!(c.index, i);
            match t {
                Some(t) => {
                    assert!(!t.expect && c.pk == t.pk && c.sig == t.sig && c.msg == t.msg);
                    let kind = *TWIN_KINDS
                        .iter()
                        .find(|k| t.what.starts_with(&format!("{k} ")))
                        .or_else(|| t.what.starts_with('h').then_some(&"h.move"))
                        .unwrap_or_else(|| panic!("{}", t.what));
                    *kinds.entry(kind).or_default() += 1;
                    let d = diff_fields(v, t);
                    if kind == "h.move" {
                        // One index byte of the hint, the counts unchanged.
                        assert!(d.len() == 1 && d[0].0 == "sig", "{}", t.what);
                        assert!(
                            (2336..2336 + hint_counts(&v.sig)[3]).contains(&d[0].1),
                            "{}",
                            t.what
                        );
                    } else {
                        let (field, at) = one_bit(v, t);
                        let want = match kind {
                            "msg" => ("msg", 0..32),
                            "rho" => ("pk", 0..32),
                            "t1" => ("pk", 32..PK_LEN),
                            "ctilde" => ("sig", 0..32),
                            z => {
                                let p = (z.as_bytes()[1] - b'0') as usize;
                                ("sig", 32 + 576 * p..32 + 576 * (p + 1))
                            }
                        };
                        assert!(field == want.0 && want.1.contains(&at), "{}", t.what);
                    }
                }
                None => assert!(
                    c.sig == v.sig && c.pk == v.pk && c.msg == v.msg && c.expect,
                    "case {i}"
                ),
            }
        }
        assert_eq!(kinds.len(), TWIN_KINDS.len(), "seed {seed}: {kinds:?}");
        assert!(kinds.values().all(|&n| n >= 12), "seed {seed}: {kinds:?}");
        assert_eq!(w.iter().filter(|c| !c.expect).count(), WORKLOAD_INVALID);
        // The twins' positions follow no pattern a verify could count on.
        let at: Vec<usize> = (0..w.len()).filter(|&i| !w[i].expect).collect();
        assert!(
            (0..4).all(|r| at.iter().filter(|&&i| i % 4 == r).count() > 32),
            "seed {seed}: {at:?}"
        );
        assert!(at[0] < 64 && *at.last().unwrap() > w.len() - 64, "{at:?}");
        // Every key, message and signature is the workload's only one.
        for (what, f) in [
            (
                "pk",
                (|c: &MlDsaCase| c.pk.clone()) as fn(&MlDsaCase) -> Vec<u8>,
            ),
            ("msg", |c| c.msg.clone()),
            ("sig", |c| c.sig.clone()),
        ] {
            let distinct: std::collections::HashSet<Vec<u8>> = w.iter().map(f).collect();
            assert_eq!(distinct.len(), w.len(), "seed {seed}: a repeated {what}");
        }
    }
    assert_ne!(workload(1), workload(2));
    let twins = |s| workload(s).iter().map(|c| c.expect).collect::<Vec<_>>();
    assert_ne!(
        twins(1),
        twins(2),
        "the twins' positions depend on the seed"
    );
    assert_oracles(&workload(1));
}

/// Review finding 1: every invalid workload case passes every decoding and
/// range check (the hint encoding, the norm of z) and is rejected only at the
/// comparison of c̃, so it costs a full verification; none is rejected by
/// the FIPS 204 module at an earlier step.
#[test]
fn workload_twins_fail_only_at_the_ctilde_comparison() {
    for seed in [1, 2, 3, 12345] {
        let w = workload(seed);
        let stages: Vec<Stage> = std::thread::scope(|s| {
            let parts: Vec<_> = w
                .chunks(128)
                .map(|part| {
                    s.spawn(move || {
                        part.iter()
                            .map(|c| fips::classify(&c.pk, &c.msg, &c.sig))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            parts.into_iter().flat_map(|h| h.join().unwrap()).collect()
        });
        for (c, st) in w.iter().zip(&stages) {
            if c.expect {
                assert_eq!(*st, Stage::Valid, "seed {seed} {}", c.name());
            } else {
                assert!(
                    matches!(st, Stage::Ctilde { .. }),
                    "seed {seed} {}: {st:?}",
                    c.name()
                );
            }
        }
    }
}

#[test]
fn mutation_twins_are_one_bit_from_their_parents() {
    for seed in SEEDS {
        let v = verify_cases_by_class(seed);
        let m = &by_class(&v)["mutation"];
        let src = twin_sources(seed);
        assert_eq!(m.len(), src.len() + MSG_FLIPS.len());
        for (i, (t, p)) in m.iter().zip(&src).enumerate() {
            let (field, at) = one_bit(p, t);
            assert_eq!(field, "sig");
            if i < REGIONS {
                assert!(regions(&p.sig)[i].1.contains(&at), "twin {i} region");
            }
        }
        // The message flips are on salted[0], one in each range of MSG_FLIPS.
        let s0 = by_class(&v)["salted"][0];
        for (t, (_, range)) in m[src.len()..].iter().zip(MSG_FLIPS) {
            let (field, at) = one_bit(s0, t);
            assert_eq!(field, "msg");
            assert!(range.contains(&at), "{}", t.what);
        }
        // The traps change one byte of salted[0]'s key: ρ at 0, 31 and inside,
        // then one byte of each t1 polynomial.
        let traps = &by_class(&v)["trap"];
        let at: Vec<usize> = traps
            .iter()
            .map(|t| {
                let d = diff_bits(s0, t);
                assert!(d.len() == 1 && d[0].0 == "pk", "{}", t.what);
                d[0].1
            })
            .collect();
        assert_eq!((at[0], at[1]), (0, 31));
        assert!((1..31).contains(&at[2]));
        for p in 0..4 {
            assert!(pk_regions()[p + 1].1.contains(&at[3 + p]));
        }
    }
}

fn lax(pk: &[u8], msg: &[u8], sig: &[u8], l: Lax) -> bool {
    fips::verify(pk, msg, &[], sig, l)
}

fn hint_read(h: HintRead) -> Lax {
    Lax {
        hint: h,
        ..Lax::default()
    }
}

fn prefix(k: usize) -> Lax {
    Lax {
        prefix: Some(k),
        ..Lax::default()
    }
}

const GE: Lax = Lax {
    hint: HintRead::Strict,
    no_norm: false,
    prefix: None,
    use_hint_ge: true,
    expand_a_le_q: false,
};

const LE_Q: Lax = Lax {
    hint: HintRead::Strict,
    no_norm: false,
    prefix: None,
    use_hint_ge: false,
    expand_a_le_q: true,
};

/// The wrong hint decoder each hint malformation (named by its kind, the
/// first word of `what` after any `valid[j]`) is a trap for: the decoder that
/// reads it as the original hint.
fn hint_trap_for(c: &MlDsaCase) -> HintRead {
    let kind = c
        .what
        .split(' ')
        .find(|w| !w.starts_with("valid["))
        .unwrap();
    match kind {
        _ if c.class == "hint_clamp" => HintRead::Clamp,
        "count_permuted" => HintRead::Threshold,
        "count_clamped" => HintRead::Clamp,
        _ => HintRead::Literal,
    }
}

/// Each invalid trap is accepted by the wrong verifier it is there to catch,
/// so it is a trap and not just a broken signature; each valid boundary case
/// is rejected by the wrong verifier it is there to catch.
#[test]
fn traps_are_accepted_by_the_verifier_they_trap() {
    let no_norm = Lax {
        no_norm: true,
        ..Lax::default()
    };
    let mu_true = |pk: &[u8], msg: &[u8]| fips::mu_of(&fips::shake256(&[pk], 64), &[&[0, 0], msg]);
    let foreign_ok = |c: &MlDsaCase, what: &str| -> bool {
        let (pk, msg, sig) = (&c.pk[..], &c.msg[..], &c.sig[..]);
        match what {
            "context" => verify_ctx(pk, msg, &[0x01], sig),
            "prehash" => verify_internal(pk, &prehash_sha512_m_prime(msg), sig),
            "internal" => verify_internal(pk, msg, sig),
            "m_prime_00" => verify_internal(pk, &[&[0][..], msg].concat(), sig),
            "m_prime_after" => verify_internal(pk, &[msg, &[0, 0]].concat(), sig),
            "tr_32" => {
                let tr = fips::shake256(&[pk], 64);
                fips::verify_mu(
                    pk,
                    &fips::mu_of(&tr[..32], &[&[0, 0], msg]),
                    sig,
                    Lax::default(),
                )
            }
            "mu_no_tr" => fips::verify_mu(
                pk,
                &fips::shake256(&[&[0, 0], msg], 64),
                sig,
                Lax::default(),
            ),
            "mu_32" => fips::verify_mu(pk, &mu_true(pk, msg)[..32], sig, Lax::default()),
            w => panic!("unknown foreign case {w}"),
        }
    };
    for seed in SEEDS {
        let v = verify_cases_by_class(seed);
        let m = by_class(&v);
        let salted = &m["salted"];
        for c in &m["foreign"] {
            if c.what == "wrong_key" {
                assert!(verify(&salted[1].pk, &c.msg, &c.sig));
            } else {
                assert!(foreign_ok(c, &c.what), "foreign {}", c.what);
            }
        }
        for c in &m["norm"] {
            assert!(lax(&c.pk, &c.msg, &c.sig, no_norm), "norm {}", c.what);
        }
        for c in &m["hint"] {
            let h = hint_trap_for(c);
            assert!(
                lax(&c.pk, &c.msg, &c.sig, hint_read(h)),
                "hint {} {h:?}",
                c.what
            );
        }
        for (k, c) in m["ctilde"].iter().enumerate() {
            assert!(
                lax(&c.pk, &c.msg, &c.sig, prefix(k + 1)),
                "ctilde {}",
                c.what
            );
            assert!(
                !lax(&c.pk, &c.msg, &c.sig, prefix(k + 2)),
                "ctilde {}",
                c.what
            );
        }
        for c in &m["crafted"] {
            let k: usize = c.what[c.what.find("prefix").unwrap() + 6..][..1]
                .parse()
                .unwrap();
            assert!(lax(&c.pk, &c.msg, &c.sig, prefix(k)), "{}", c.what);
            assert!(!lax(&c.pk, &c.msg, &c.sig, prefix(k + 1)), "{}", c.what);
        }
        for c in &m["usehint"] {
            // The r0 >= 0 verifier answers the opposite of FIPS.
            assert_eq!(lax(&c.pk, &c.msg, &c.sig, GE), !c.expect, "{}", c.what);
        }
        for c in &m["rare_key"] {
            assert!(c.expect);
            let scan = fips::rej_scan(&c.pk[..32]);
            if c.what.starts_with("expand_a_sample_q") {
                assert!(scan.equal_q > 0, "{}", c.what);
                assert!(!lax(&c.pk, &c.msg, &c.sig, LE_Q), "{}", c.what);
            } else {
                assert!(scan.max_rejected_in_group4 >= 2, "{}", c.what);
            }
        }
    }
    // The differential's traps likewise (its contexts are drawn, so not those).
    let d = by_class(diff1());
    for c in &d["foreign"] {
        let what = c.what.rsplit(' ').next().unwrap();
        if what != "context" && what != "wrong_key" {
            assert!(foreign_ok(c, what), "differential foreign {}", c.what);
        }
    }
    for c in d["norm"].iter().filter(|c| !c.expect) {
        assert!(lax(&c.pk, &c.msg, &c.sig, no_norm), "{}", c.what);
    }
    for c in &d["ctilde"] {
        assert!(lax(&c.pk, &c.msg, &c.sig, prefix(1)), "{}", c.what);
    }
    // Every hint malformation of the differential is a trap now.
    std::thread::scope(|s| {
        for part in d["hint"].chunks(128).chain(d["hint_clamp"].chunks(128)) {
            s.spawn(move || {
                for c in part {
                    let h = hint_trap_for(c);
                    assert!(lax(&c.pk, &c.msg, &c.sig, hint_read(h)), "{} {h:?}", c.what);
                }
            });
        }
    });
    for c in &d["usehint"] {
        assert_eq!(lax(&c.pk, &c.msg, &c.sig, GE), !c.expect, "{}", c.what);
    }
    for c in &d["rare_key"] {
        if c.what.starts_with("expand_a_sample_q") {
            assert!(!lax(&c.pk, &c.msg, &c.sig, LE_Q), "{}", c.what);
        }
    }
}

/// The wrong hint decoders reject what FIPS 204 rejects where they keep its
/// check, and accept exactly the malformation they are wrong about.
#[test]
fn wrong_hint_decoders_differ_only_where_they_should() {
    let s = &verify_cases_by_class(1);
    let m = by_class(s);
    let base = &m["salted"][0];
    let y = |c: &MlDsaCase| c.sig[2336..].to_vec();
    for h in [
        HintRead::Strict,
        HintRead::Literal,
        HintRead::Threshold,
        HintRead::Clamp,
        HintRead::PaddingWords,
    ] {
        assert_eq!(
            fips::hint_unpack(&y(base), h),
            fips::hint_unpack(&y(base), HintRead::Strict),
            "{h:?} on a valid hint"
        );
    }
    for c in &m["hint"] {
        let kind = c.what.split(' ').next().unwrap();
        let read = |h| fips::hint_unpack(&y(c), h).is_some();
        assert!(!read(HintRead::Strict), "{}", c.what);
        assert_eq!(
            read(HintRead::Threshold),
            kind == "count_permuted",
            "{}",
            c.what
        );
        // count_over_omega's base may have weight ω: its last count ω + 1,
        // clamped to ω, then reads as the original hint, so Clamp may accept
        // it too (and is trapped by it).
        if kind != "count_over_omega" {
            assert_eq!(read(HintRead::Clamp), kind == "count_clamped", "{}", c.what);
        }
    }
    // PaddingWords misses exactly the bytes after y[W] up to the next multiple
    // of 8.
    let w = hint_counts(&base.sig)[3];
    for at in w..OMEGA {
        let mut sig = base.sig.clone();
        sig[2336 + at] = 0x5a;
        let missed = at != w && at < (w + 8) / 8 * 8;
        assert_eq!(
            fips::hint_unpack(&sig[2336..], HintRead::PaddingWords).is_some(),
            missed,
            "W {w}, slot {at}"
        );
    }
}

/// The c̃ grinder's fast c̃′ is the FIPS 204 module's.
#[test]
fn fast_ctilde_prime_is_the_modules() {
    use rand_chacha::ChaCha20Rng;
    use rand_core::{RngCore, SeedableRng};
    let mut rng = ChaCha20Rng::seed_from_u64(5);
    for _ in 0..3 {
        let key = harness::mldsa::Key::generate(&mut rng);
        let mut msg = [0u8; 32];
        rng.fill_bytes(&mut msg);
        let mu = fips::mu_of(&key.fips().tr, &[&[0, 0], &msg]);
        let (_, z, h) = key.fips().honest_candidate(&mu, &[9u8; 32]);
        let p = fips::pk_expand(&key.pk);
        let azh = fips::az_hat(&p, &z);
        let fast = fips::CtPrime::new(&key.pk, &mu, &z, &h);
        for _ in 0..50 {
            let mut ct = [0u8; 32];
            rng.fill_bytes(&mut ct);
            assert_eq!(fast.of(&ct), fips::ct_prime(&p, &mu, &ct, &azh, &h));
        }
    }
}

#[test]
fn differential_is_deterministic() {
    assert_eq!(diff1(), &differential_by_class(1)[..]);
    let other = differential_by_class(2);
    assert_eq!(class_counts(&other), DIFFERENTIAL.to_vec());
    assert_ne!(diff1()[20..], other[20..]);
}

#[test]
fn differential_composition() {
    let d = diff1();
    assert_eq!(class_counts(d), DIFFERENTIAL.to_vec());
    assert!(d.len() >= 10_000);
    assert_lengths(d);
    let m = by_class(d);
    let valid = &m["valid"];
    assert!(valid.iter().all(|c| c.expect));
    // Every valid signature under its own key; the searched classes under 8.
    let keys: std::collections::BTreeSet<&Vec<u8>> = valid.iter().map(|c| &c.pk).collect();
    assert_eq!(keys.len(), DIFF_SIGS);
    let searched: std::collections::BTreeSet<&Vec<u8>> = m["norm"].iter().map(|c| &c.pk).collect();
    assert_eq!(searched.len(), cases::DIFF_KEYS);

    // sig_flip: one bit of valid[j], in region (5j + t) mod 14; every region.
    let mut per_region = [0usize; REGIONS];
    for (k, t) in m["sig_flip"].iter().enumerate() {
        let (j, r) = (k / DIFF_SIG_FLIPS, k % REGIONS);
        let p = valid[j];
        let (field, at) = one_bit(p, t);
        assert_eq!(field, "sig");
        assert!(regions(&p.sig)[r].1.contains(&at), "{}", t.what);
        per_region[r] += 1;
    }
    assert!(per_region
        .iter()
        .all(|&n| n >= DIFF_SIGS * DIFF_SIG_FLIPS / REGIONS));

    // pk_flip: one bit of the key in region j mod 5 (ρ, t1_0..t1_3).
    for (j, t) in m["pk_flip"].iter().enumerate() {
        let (field, at) = one_bit(valid[j], t);
        assert_eq!(field, "pk");
        assert!(pk_regions()[j % 5].1.contains(&at), "{}", t.what);
    }

    // msg_flip: one bit of message byte j mod 32: every byte 32 times.
    for (j, t) in m["msg_flip"].iter().enumerate() {
        assert_eq!(one_bit(valid[j], t), ("msg", j % MSG_LEN));
    }

    // hint: only the hint section of valid[j] changes; all six kinds occur;
    // the drawn tail slots spread over [W, ω).
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let mut tail_mid = 0;
    for (j, t) in m["hint"].iter().enumerate() {
        let d = diff_bits(valid[j], t);
        assert!(!d.is_empty() && d.iter().all(|(f, at, _)| *f == "sig" && *at >= 2336));
        let kind = t.what.split(' ').nth(1).unwrap();
        if kind == "tail_drawn" {
            let w = hint_counts(&valid[j].sig)[3];
            assert!(d.len() == 1 && (2336 + w..2336 + OMEGA).contains(&d[0].1));
            tail_mid += (d[0].1 > 2336 + w && d[0].1 < 2336 + OMEGA - 1) as usize;
        }
        if kind == "count_permuted" {
            let (a, b) = (hint_counts(&valid[j].sig), hint_counts(&t.sig));
            let (mut sa, mut sb) = (a, b);
            sa.sort();
            sb.sort();
            assert!(sa == sb && a != b, "{}", t.what);
        }
        *kinds.entry(kind.into()).or_default() += 1;
    }
    assert_eq!(kinds.len(), 6, "{kinds:?}");
    assert!(kinds.values().all(|&n| n >= 100), "{kinds:?}");
    assert!(tail_mid >= 100, "{tail_mid}");
    for c in &m["hint_clamp"] {
        assert_eq!(
            hint_counts(&c.sig)[2..4]
                .iter()
                .filter(|&&x| x > OMEGA)
                .count(),
            1
        );
    }

    // foreign: 32 of each of the nine kinds.
    let mut f: BTreeMap<&str, usize> = BTreeMap::new();
    for c in &m["foreign"] {
        *f.entry(c.what.rsplit(' ').next().unwrap()).or_default() += 1;
    }
    assert_eq!(f.len(), 9);
    assert!(f.values().all(|&n| n == 32), "{f:?}");

    // norm: ‖z‖∞ in the band each case names; near ones valid, the rest not.
    let zb = fips::GAMMA1 - fips::BETA;
    for c in &m["norm"] {
        let z = fips::z_decode(&c.sig[32..32 + fips::Z_LEN]);
        let zmax = z.iter().flatten().map(|x| x.abs()).max().unwrap();
        let band = match c.what.rsplit(' ').next().unwrap() {
            "near" => zb - 16..=zb - 1,
            "over" => zb..=zb + 15,
            "far" => fips::GAMMA1 - 8..=fips::GAMMA1,
            w => panic!("{w}"),
        };
        assert!(band.contains(&zmax), "{} {zmax}", c.what);
        assert_eq!(c.expect, c.what.ends_with("near"));
    }

    // edge: a hinted coefficient where Decompose wraps, or the boundary named.
    for c in &m["edge"] {
        assert!(edge_is_what_it_says(c), "{}", c.what);
    }
    let invalid = d.iter().filter(|c| !c.expect).count();
    assert_eq!(d.len() - invalid, 10 + DIFF_SIGS + 128 + 72 + 8 + 8);
}

fn edge_is_what_it_says(c: &MlDsaCase) -> bool {
    let what = c.what.rsplit(' ').next().unwrap();
    match what {
        "decompose_wrap" => fips::wrap_hinted_coefs(&c.pk, &c.sig) > 0,
        "r0_gamma2_hinted" => fips::Boundary::R0Gamma2Hinted.met_by_signature(&c.pk, &c.sig),
        "wrap_start" => fips::Boundary::WrapStart.met_by_signature(&c.pk, &c.sig),
        _ => true,
    }
}

#[test]
fn verify_edges_are_what_they_say() {
    for seed in SEEDS {
        let v = verify_cases_by_class(seed);
        let e = &by_class(&v)["edge"];
        assert_eq!(e.len(), 7);
        for c in e {
            assert!(edge_is_what_it_says(c), "seed {seed} {}", c.what);
        }
    }
}

#[test]
fn differential_both_oracles() {
    assert_oracles(diff1());
}
