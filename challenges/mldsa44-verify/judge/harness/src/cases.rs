//! The mldsa44-verify cases: what `verify` checks, what `bench` measures, and
//! the differential set two implementations must agree on.
//!
//! **The contract** ([`CONTRACT`]): `mldsa44_verify(pk[1312], msg[32],
//! sig[2420])` returns 1 for a valid FIPS 204 ML-DSA-44 signature of the
//! 32-byte msg under pk (pure mode, empty context: M′ = 0x00 ‖ 0x00 ‖ msg;
//! pk = ρ ‖ t1; sig = c̃ ‖ z ‖ h) and 0 for anything else: a changed bit
//! anywhere, another key, another message, a signature made in another mode,
//! with a context or over another M′ or μ, a z over the norm bound, a hint
//! encoded other than FIPS 204 allows, a c̃ that only agrees in a prefix. All
//! three lengths are fixed by the interface (the Haskell wrapper checks
//! them), so there is no shape class and no length class: every message is
//! 32 bytes.
//!
//! The generator is plutus-ml-dsa-44's (`mldsa.rs`, `mldsa/fips.rs`, byte
//! copies, plus `sign_mu`, `search_z_band` and the searches of this
//! challenge): every case is a function of the seed (ChaCha20 streams drawn
//! in a fixed order, a search's attempts each on its own stream so that it
//! may run on every core: `fips::first_hit`), and is checked against the
//! RustCrypto `ml-dsa` crate when it is made (a case the crate does not answer
//! as expected panics). At run time the frozen reference C must give every
//! expected answer too: two oracles on every run.
//!
//! **Presentation.** Each set is made class by class ([`verify_cases_by_class`],
//! [`differential_by_class`]), each case numbered within its class (its
//! name, [`MlDsaCase::name`], says which), then presented in an order drawn
//! from the seed ([`present`]): neither a case's position nor its neighbours
//! say anything about its class or its answer. The workload is made in an
//! order drawn from the seed already.
//!
//! **The order of draws** (verify, `ChaCha20Rng::seed_from_u64(seed ^
//! 0x5645_5249_4659)`):
//! 1. `official`, `crafted`: no draws (the fifteen Wycheproof vectors, then
//!    `vectors/crafted.json`);
//! 2. `salted`: four keys (`Key::generate`), then for i in 0..16: the
//!    32-byte message, and for a hedged i (i / 4 odd) its 32-byte rnd;
//! 3. the searches, a 32-byte sub-seed each (each search then draws from its
//!    own `ChaCha20Rng::from_seed(sub-seed)`, so they run in parallel), in
//!    this order: `edge`'s `search_edge` for ZMax, ZMin, HintHeaviest,
//!    HintLightest, DecomposeWrap and `search_boundary` for R0Gamma2Hinted,
//!    WrapStart; `usehint`'s `search_use_hint_zero`, down
//!    then committed up; `rare_key`'s two (`search_rho` for a sample equal to
//!    q, then for two rejections in one group of 4, then the key's message
//!    and rnd); `norm`'s `search_norm` for ExactPos, ExactNeg, FarPos, FarNeg;
//!    `hint`'s `search_count_over_omega_base`; `ctilde`'s
//!    `grind_ctilde_prefix` for 1 byte, then for 2;
//! 4. `foreign`: no draws;
//! 5. `hint`: `tail_mid`'s slot and byte, `count_permuted`'s p,
//!    `count_clamped`'s count (on the `hint_heaviest` edge signature); the
//!    other mauls draw nothing;
//! 6. `mutation`: per twin i: the region (`below(14)`, i ≥ 14 only), the
//!    byte in it, the bit; then for each message flip the byte (when drawn)
//!    and the bit, in [`MSG_FLIPS`]' order;
//! 7. `trap`: the masks of ρ bytes and t1 bytes.
//!
//! The twins of `mutation` alter [`twin_sources`] (the seed's own stream).
//! The differential set's draws are listed at [`differential_by_class`].

use crate::mldsa::fips::{self, Boundary, EdgeKind, NormShape, Stage};
use crate::mldsa::{
    self, crafted, grind_ctilde_prefix, maul_hint, sig_off, vectors, HintMaul, Key, MSG_LEN, OMEGA,
};
use ckit::runner::Input;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use std::ops::Range;

pub const CONTRACT: &str = "mldsa44_verify returns 1 for a valid ML-DSA-44 signature (FIPS 204, \
pure, empty context: M' = 00 00 msg) of the 32-byte msg under the 1,312-byte pk, and 0 for \
anything else";

/// The verify classes, in the order they are made, with their counts.
pub const CLASSES: [(&str, usize); 12] = [
    ("official", 15),
    ("crafted", mldsa::CRAFTED),
    ("salted", 16),
    ("edge", 7),
    ("usehint", 2),
    ("rare_key", 2),
    ("foreign", 9),
    ("norm", 4),
    ("hint", 9),
    ("ctilde", 2),
    ("mutation", TWIN_CASES + MSG_FLIPS.len()),
    ("trap", 7),
];

/// The message bit flips of `mutation`, on `salted[0]`'s message, as (name,
/// bytes the flipped byte is drawn from). μ = H(tr ‖ 00 ‖ 00 ‖ msg) absorbs
/// the message from byte 66, so the Keccak lanes (8 bytes each) it touches
/// hold msg[0..6], [6..14], [14..22], [22..30] and [30..32]: one flip in each
/// lane, the first and last byte at the ends, and one anywhere.
pub const MSG_FLIPS: [(&str, Range<usize>); 6] = [
    ("msg_first", 0..1),
    ("msg_lane9", 6..14),
    ("msg_lane10", 14..22),
    ("msg_lane11", 22..30),
    ("msg_last", 31..32),
    ("msg", 0..32),
];

/// The scored workload: signatures of 32-byte messages (a transaction
/// hash's size), every case under its own key, a quarter of them, at
/// positions drawn from the seed, twins of valid signatures that are not
/// themselves in the workload ([`TWIN_KINDS`]): each twin passes every
/// decoding and range check and fails only at the final comparison of c̃,
/// so every case costs a full verification. No input repeats, so nothing a
/// verify remembers from one call can answer another, and a case's position
/// says nothing about its answer.
pub const WORKLOAD_CASES: usize = 1024;
pub const WORKLOAD_INVALID: usize = WORKLOAD_CASES / 4;
pub const WORKLOAD_VALID: usize = WORKLOAD_CASES - WORKLOAD_INVALID;

/// The workload twins' kinds, drawn uniformly: one bit of the message, of
/// ρ, of t1, of c̃, or of one z polynomial (redrawn until ‖z‖∞ stays under
/// the bound), or one hint index moved within its polynomial to an unused
/// position between its neighbours (the encoding stays well formed). Each
/// twin is classified by the FIPS 204 module ([`fips::classify`]) and
/// redrawn, within its kind, until it decodes, passes the norm check and
/// fails only at the comparison of c̃.
pub const TWIN_KINDS: [&str; 9] = [
    "msg", "rho", "t1", "ctilde", "z0", "z1", "z2", "z3", "h.move",
];

/// The differential classes, in the order they are made, with their counts.
pub const DIFFERENTIAL: [(&str, usize); 14] = [
    ("official", 15),
    ("crafted", mldsa::CRAFTED),
    ("valid", DIFF_SIGS),
    ("sig_flip", DIFF_SIGS * DIFF_SIG_FLIPS),
    ("pk_flip", DIFF_SIGS),
    ("msg_flip", DIFF_SIGS),
    ("hint", DIFF_SIGS),
    ("hint_clamp", DIFF_KEYS * DIFF_CLAMPS),
    ("foreign", DIFF_FOREIGN * FOREIGN_KINDS),
    ("norm", DIFF_NORM * 3),
    ("edge", DIFF_EDGE + 2 * DIFF_BOUNDARY),
    ("ctilde", DIFF_CTILDE),
    ("usehint", DIFF_USEHINT),
    ("rare_key", DIFF_RARE),
];
/// The keys of the differential's searched classes (each valid signature
/// has its own key).
pub const DIFF_KEYS: usize = 8;
pub const DIFF_SIGS: usize = 1024;
pub const DIFF_SIG_FLIPS: usize = 5;
const DIFF_CLAMPS: usize = 4;
const DIFF_FOREIGN: usize = 32;
const FOREIGN_KINDS: usize = 9;
const DIFF_NORM: usize = 128;
const DIFF_EDGE: usize = 64;
const DIFF_BOUNDARY: usize = 4;
const DIFF_CTILDE: usize = 64;
const DIFF_USEHINT: usize = 16;
const DIFF_RARE: usize = 8;

const VERIFY_SALT: u64 = 0x5645_5249_4659; // "VERIFY"
const WORKLOAD_SALT: u64 = 0x0042_454e_4348; // "BENCH"
const DIFFERENTIAL_SALT: u64 = 0x4449_4646_4552; // "DIFFER"
const ORDER_SALT: u64 = 0x004f_5244_4552; // "ORDER"
const TWIN_CASES: usize = 32;
/// The regions of [`regions`].
pub const REGIONS: usize = 14;
/// γ1 − β: the smallest ‖z‖∞ the norm check rejects.
const ZB: i64 = fips::GAMMA1 - fips::BETA;

#[derive(Debug, Clone, PartialEq)]
pub struct MlDsaCase {
    pub class: &'static str,
    pub what: String,
    /// The case's number within its class, in the order the class was made.
    pub index: usize,
    pub pk: Vec<u8>,
    pub msg: Vec<u8>,
    pub sig: Vec<u8>,
    pub expect: bool,
}

impl MlDsaCase {
    /// A case (of the wrong lengths, a bug in the generator: it panics). Every
    /// set is checked against the crate's verifier once made
    /// ([`check_with_crate`]).
    fn new(
        class: &'static str,
        what: impl Into<String>,
        pk: &[u8],
        msg: &[u8],
        sig: &[u8],
        expect: bool,
    ) -> Self {
        let what = what.into();
        assert_eq!(
            (pk.len(), msg.len(), sig.len()),
            (mldsa::PK_LEN, MSG_LEN, mldsa::SIG_LEN),
            "{class} {what}: lengths"
        );
        MlDsaCase {
            class,
            what,
            index: 0,
            pk: pk.to_vec(),
            msg: msg.to_vec(),
            sig: sig.to_vec(),
            expect,
        }
    }

    fn valid(
        class: &'static str,
        what: impl Into<String>,
        pk: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> Self {
        MlDsaCase::new(class, what, pk, msg, sig, true)
    }

    fn invalid(
        class: &'static str,
        what: impl Into<String>,
        pk: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> Self {
        MlDsaCase::new(class, what, pk, msg, sig, false)
    }

    pub fn input(&self) -> Input {
        Input {
            pk: self.pk.clone(),
            msg: self.msg.clone(),
            sig: self.sig.clone(),
        }
    }

    /// `class[index] (what)`: the same whatever position the case is
    /// presented at.
    pub fn name(&self) -> String {
        format!("{}[{}] ({})", self.class, self.index, self.what)
    }
}

/// Every case checked against the crate's verifier, on every core: a case it
/// does not answer as `expect` says is a bug in the generator, and panics.
pub fn check_with_crate(cases: &[MlDsaCase]) {
    par_map(cases, |c| {
        assert_eq!(
            mldsa::verify(&c.pk, &c.msg, &c.sig),
            c.expect,
            "{} {}: the crate disagrees",
            c.class,
            c.what
        )
    });
}

/// Numbers each case within its class, in the order given.
fn number(cases: &mut [MlDsaCase]) {
    let mut seen = std::collections::HashMap::new();
    for c in cases.iter_mut() {
        let k = seen.entry(c.class).or_insert(0usize);
        c.index = *k;
        *k += 1;
    }
}

/// The cases in an order drawn from `seed` (a Fisher-Yates shuffle,
/// `ChaCha20Rng::seed_from_u64(seed ^ 0x4f52444552 ^ salt)`, j = `below(i +
/// 1)` for i from the last down to 1). Their names are kept.
pub fn present(mut cases: Vec<MlDsaCase>, seed: u64, salt: u64) -> Vec<MlDsaCase> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed ^ ORDER_SALT ^ salt);
    for i in (1..cases.len()).rev() {
        let j = below(&mut rng, i + 1);
        cases.swap(i, j);
    }
    cases
}

fn below(rng: &mut ChaCha20Rng, n: usize) -> usize {
    (rng.next_u32() % n as u32) as usize
}

fn bit(rng: &mut ChaCha20Rng) -> u8 {
    1u8 << (rng.next_u32() % 8)
}

fn nonzero(rng: &mut ChaCha20Rng) -> u8 {
    1 + (rng.next_u32() % 255) as u8
}

fn drawn(rng: &mut ChaCha20Rng, len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    rng.fill_bytes(&mut b);
    b
}

fn drawn_array<const L: usize>(rng: &mut ChaCha20Rng) -> [u8; L] {
    let mut b = [0u8; L];
    rng.fill_bytes(&mut b);
    b
}

fn xored(b: &[u8], at: usize, mask: u8) -> Vec<u8> {
    let mut v = b.to_vec();
    v[at] ^= mask;
    v
}

/// `f` on each item, on every core, in order.
fn par_map<T: Sync, U: Send>(items: &[T], f: impl Fn(&T) -> U + Sync) -> Vec<U> {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let chunk = items.len().div_ceil(threads).max(1);
    let f = &f;
    std::thread::scope(|s| {
        let parts: Vec<_> = items
            .chunks(chunk)
            .map(|part| s.spawn(move || part.iter().map(f).collect::<Vec<_>>()))
            .collect();
        parts
            .into_iter()
            .flat_map(|h| h.join().expect("a generator thread panicked"))
            .collect()
    })
}

/// The cumulative hint counts of a signature (its last 4 bytes).
pub fn hint_counts(sig: &[u8]) -> [usize; 4] {
    std::array::from_fn(|i| sig[sig_off::H + OMEGA + i] as usize)
}

/// The 14 regions of a signature, as (name, byte range): `ctilde`;
/// `z0`…`z3`; `h0.idx`…`h3.idx`, the index bytes of each hint polynomial (its
/// count byte if it has none); `h0.cnt`…`h3.cnt`; `h.pad`, the unused index
/// bytes y[W..ω) (the last count byte if the hint has weight ω).
pub fn regions(sig: &[u8]) -> Vec<(String, Range<usize>)> {
    let c = hint_counts(sig);
    let h = sig_off::H;
    let z = |p: usize| sig_off::Z + sig_off::Z_POLY * p;
    let cnt = |p: usize| (format!("h{p}.cnt"), h + OMEGA + p..h + OMEGA + p + 1);
    let mut r = vec![("ctilde".to_string(), sig_off::CTILDE..sig_off::Z)];
    r.extend((0..4).map(|p| (format!("z{p}"), z(p)..z(p + 1))));
    for p in 0..4 {
        let a = if p == 0 { 0 } else { c[p - 1] };
        r.push(if c[p] > a {
            (format!("h{p}.idx"), h + a..h + c[p])
        } else {
            cnt(p)
        });
    }
    r.extend((0..4).map(cnt));
    r.push(if c[3] < OMEGA {
        ("h.pad".to_string(), h + c[3]..h + OMEGA)
    } else {
        cnt(3)
    });
    assert_eq!(r.len(), REGIONS);
    r
}

/// The 5 regions of a public key, as (name, byte range): `rho` (32 B), then
/// `t1_0`…`t1_3` (320 B each).
pub fn pk_regions() -> Vec<(String, Range<usize>)> {
    let mut r = vec![("rho".to_string(), 0..32)];
    r.extend((0..4).map(|p| (format!("t1_{p}"), 32 + 320 * p..32 + 320 * (p + 1))));
    r
}

/// A twin of `w` with one bit flipped in region `r` of [`regions`] (a byte
/// and a bit drawn): malformed encodings included.
fn twin(rng: &mut ChaCha20Rng, class: &'static str, w: &MlDsaCase, r: usize) -> MlDsaCase {
    let regions = regions(&w.sig);
    let (name, range) = &regions[r];
    let at = range.start + below(rng, range.len());
    let mask = bit(rng);
    let what = format!("{name} byte {at} ^ 0x{mask:02x}");
    MlDsaCase::invalid(class, what, &w.pk, &w.msg, &xored(&w.sig, at, mask))
}

/// A workload twin of `w` of kind `TWIN_KINDS[kind]`, redrawn within the kind
/// until the FIPS 204 module rejects it only at the comparison of c̃.
/// (A signature without a hint, which has no index to move, gets a c̃ twin.)
fn wellformed_twin(rng: &mut ChaCha20Rng, w: &MlDsaCase, kind: usize) -> MlDsaCase {
    let name = match TWIN_KINDS[kind] {
        "h.move" if hint_counts(&w.sig)[3] == 0 => "ctilde",
        k => k,
    };
    loop {
        let (mut pk, mut msg, mut sig) = (w.pk.clone(), w.msg.clone(), w.sig.clone());
        let what = match name {
            "msg" | "rho" | "t1" | "ctilde" | "z0" | "z1" | "z2" | "z3" => {
                let (field, range) = match name {
                    "msg" => (&mut msg, 0..MSG_LEN),
                    "rho" => (&mut pk, 0..32),
                    "t1" => (&mut pk, 32..mldsa::PK_LEN),
                    "ctilde" => (&mut sig, sig_off::CTILDE..sig_off::Z),
                    _ => {
                        let p = (name.as_bytes()[1] - b'0') as usize;
                        let z = sig_off::Z + sig_off::Z_POLY * p;
                        (&mut sig, z..z + sig_off::Z_POLY)
                    }
                };
                let at = range.start + below(rng, range.len());
                let mask = bit(rng);
                field[at] ^= mask;
                format!("{name} byte {at} ^ 0x{mask:02x}")
            }
            _ => {
                // One index of a non-empty polynomial moved strictly between
                // its neighbours, to a position not its own.
                let c = hint_counts(&sig);
                let slot = below(rng, c[3]);
                let p = (0..4).find(|&p| slot < c[p]).unwrap();
                let first = if p == 0 { 0 } else { c[p - 1] };
                let y = &mut sig[sig_off::H..];
                let lo = if slot > first {
                    y[slot - 1] as usize + 1
                } else {
                    0
                };
                let hi = if slot + 1 < c[p] {
                    y[slot + 1] as usize
                } else {
                    fips::N
                };
                let old = y[slot] as usize;
                if hi - lo < 2 {
                    continue;
                }
                let mut v = lo + below(rng, hi - lo - 1);
                if v >= old {
                    v += 1;
                }
                y[slot] = v as u8;
                format!("h{p} slot {slot}: index {old} -> {v}")
            }
        };
        if matches!(fips::classify(&pk, &msg, &sig), Stage::Ctilde { .. }) {
            return MlDsaCase::invalid("workload", what, &pk, &msg, &sig);
        }
    }
}

/// The signatures the `mutation` twins alter: `ChaCha20Rng::seed_from_u64(seed)`;
/// one key; for i in 0..32 a 32-byte message and a rnd; hedged.
pub fn twin_sources(seed: u64) -> Vec<MlDsaCase> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let key = Key::generate(&mut rng);
    (0..TWIN_CASES)
        .map(|_| {
            let msg = drawn(&mut rng, MSG_LEN);
            let rnd: [u8; 32] = drawn_array(&mut rng);
            MlDsaCase::valid(
                "twin",
                "hedged",
                &key.pk,
                &msg,
                &key.sign_hedged(&msg, &rnd),
            )
        })
        .collect()
}

/// The `foreign` signatures of `msg` under `key`, in order: `context` (pure,
/// context `ctx`), `prehash` (HashML-DSA, SHA-512), `internal` (M′ = msg),
/// `m_prime_00` (M′ = 00 ‖ msg), `m_prime_after` (M′ = msg ‖ 00 ‖ 00),
/// `tr_32` (μ over the first 32 bytes of tr, as a Dilithium round-3 port
/// might), `mu_no_tr` (μ = H(00 ‖ 00 ‖ msg)), `mu_32` (c̃ hashed over the
/// first 32 bytes of μ). Each is valid for a verifier that builds M′ or μ
/// that way, and invalid under the contract.
fn foreign_sigs(key: &Key, msg: &[u8], ctx: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let tr = &key.fips().tr;
    let mu = fips::mu_of(tr, &[&[0, 0], msg]);
    vec![
        ("context", key.sign_ctx(msg, ctx)),
        ("prehash", key.sign_prehash_sha512(msg)),
        ("internal", key.sign_internal(&[msg])),
        ("m_prime_00", key.sign_internal(&[&[0], msg])),
        ("m_prime_after", key.sign_internal(&[msg, &[0, 0]])),
        (
            "tr_32",
            key.sign_mu(&fips::mu_of(&tr[..32], &[&[0, 0], msg])),
        ),
        (
            "mu_no_tr",
            key.sign_mu(&fips::shake256(&[&[0, 0], msg], 64)),
        ),
        ("mu_32", key.sign_mu(&mu[..32])),
    ]
}

/// The `rare_key` searches: (name, what the key's ExpandA must meet). A
/// sample equal to q (about one key in 2,000: a sampler that accepts `<= q`
/// builds another A) and two rejected samples in one aligned group of 4
/// (about one key in 160: a SIMD sampler that mishandles two rejections in
/// one lane group).
type RarePred = fn(&fips::RejScan) -> bool;
const RARE_KEYS: [(&str, RarePred); 2] = [
    ("expand_a_sample_q", |s| s.equal_q > 0),
    ("expand_a_reject_pair", |s| s.max_rejected_in_group4 >= 2),
];

/// A valid hedged signature of a drawn message under a key whose ExpandA
/// meets `want` (the key, the message and the rnd drawn from `rng`).
fn rare_key_case(
    class: &'static str,
    what: &str,
    want: RarePred,
    rng: &mut ChaCha20Rng,
) -> MlDsaCase {
    let xi = fips::search_rho(rng, want);
    let key = Key::from_seed(xi);
    let msg = drawn(rng, MSG_LEN);
    let rnd: [u8; 32] = drawn_array(rng);
    let scan = fips::rej_scan(&key.fips().rho);
    MlDsaCase::valid(
        class,
        format!(
            "{what} ({} equal to q, {} rejected, at most {} in a group of 4)",
            scan.equal_q, scan.rejected, scan.max_rejected_in_group4
        ),
        &key.pk,
        &msg,
        &key.sign_hedged(&msg, &rnd),
    )
}

/// The `usehint` pair: a valid signature with h = 1 where UseHint meets r0 =
/// 0 (FIPS moves down; a verifier with `r0 >= 0` moves up and rejects it),
/// and the invalid one committed to the move up (that verifier accepts it).
fn usehint_case(class: &'static str, key: &Key, up: bool, rng: &mut ChaCha20Rng) -> MlDsaCase {
    let (msg, sig) = key.fips().search_use_hint_zero(up, rng);
    let what = if up {
        "r0_zero_committed_up"
    } else {
        "r0_zero_down"
    };
    MlDsaCase::new(class, what, &key.pk, &msg, &sig, !up)
}

/// The verify cases, presented in an order drawn from the seed ([`present`]).
pub fn verify_cases(seed: u64) -> Vec<MlDsaCase> {
    present(verify_cases_by_class(seed), seed, VERIFY_SALT)
}

/// The verify cases in the classes' order (module doc), numbered.
pub fn verify_cases_by_class(seed: u64) -> Vec<MlDsaCase> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed ^ VERIFY_SALT);
    let total: usize = CLASSES.iter().map(|(_, n)| n).sum();
    let mut out: Vec<MlDsaCase> = Vec::with_capacity(total);

    // 1. official, crafted
    for v in vectors() {
        out.push(vector_case("official", &v));
    }
    for v in crafted() {
        out.push(vector_case("crafted", &v));
    }

    // 2. salted
    let keys: Vec<Key> = (0..4).map(|_| Key::generate(&mut rng)).collect();
    let key0 = &keys[0];
    let salted_at = out.len();
    for i in 0..16 {
        let msg = drawn(&mut rng, MSG_LEN);
        let key = &keys[i % 4];
        let (sig, mode) = if (i / 4) % 2 == 1 {
            let rnd: [u8; 32] = drawn_array(&mut rng);
            (key.sign_hedged(&msg, &rnd), "hedged")
        } else {
            (key.sign(&msg), "deterministic")
        };
        out.push(MlDsaCase::valid(
            "salted",
            format!("key{} {mode}", i % 4),
            &key.pk,
            &msg,
            &sig,
        ));
    }
    let salted: Vec<MlDsaCase> = out[salted_at..].to_vec();
    let (s0, s1) = (&salted[0], &salted[1]);

    // 3.-9.: the searches, each on its own stream (a sub-seed drawn here, in
    // this order), made in parallel; then the classes in order.
    #[derive(Clone, Copy)]
    enum Job {
        Edge(&'static str, EdgeKind),
        Bound(&'static str, Boundary),
        UseHint(bool),
        Rare(&'static str, RarePred),
        Norm(&'static str, NormShape),
        OverOmega,
        Ctilde(usize),
    }
    let mut jobs = vec![
        Job::Edge("z_max", EdgeKind::ZMax),
        Job::Edge("z_min", EdgeKind::ZMin),
        Job::Edge("hint_heaviest", EdgeKind::HintHeaviest),
        Job::Edge("hint_lightest", EdgeKind::HintLightest),
        Job::Edge("decompose_wrap", EdgeKind::DecomposeWrap),
        Job::Bound("r0_gamma2_hinted", Boundary::R0Gamma2Hinted),
        Job::Bound("wrap_start", Boundary::WrapStart),
        Job::UseHint(false),
        Job::UseHint(true),
    ];
    jobs.extend(RARE_KEYS.map(|(what, want)| Job::Rare(what, want)));
    jobs.extend([
        Job::Norm("exact_pos", NormShape::ExactPos),
        Job::Norm("exact_neg", NormShape::ExactNeg),
        Job::Norm("far_pos", NormShape::FarPos),
        Job::Norm("far_neg", NormShape::FarNeg),
        Job::OverOmega,
        Job::Ctilde(1),
        Job::Ctilde(2),
    ]);
    let jobs: Vec<(Job, [u8; 32])> = jobs
        .into_iter()
        .map(|j| (j, drawn_array(&mut rng)))
        .collect();
    let made = par_map(&jobs, |&(job, sub)| {
        let mut r = ChaCha20Rng::from_seed(sub);
        let pk = &key0.pk;
        match job {
            Job::Edge(what, kind) => {
                let (msg, sig) = key0.fips().search_edge(kind, &mut r);
                MlDsaCase::valid("edge", what, pk, &msg, &sig)
            }
            Job::Bound(what, b) => {
                let (msg, sig) = key0.fips().search_boundary(b, &mut r);
                MlDsaCase::valid("edge", what, pk, &msg, &sig)
            }
            Job::UseHint(up) => usehint_case("usehint", key0, up, &mut r),
            Job::Rare(what, want) => rare_key_case("rare_key", what, want, &mut r),
            Job::Norm(what, shape) => {
                let (msg, sig) = key0.fips().search_norm(shape, &mut r);
                MlDsaCase::invalid("norm", what, pk, &msg, &sig)
            }
            Job::OverOmega => {
                let (msg, sig) = key0.fips().search_count_over_omega_base(&mut r);
                let sig = maul_hint(&sig, HintMaul::CountAboveOmega);
                MlDsaCase::invalid("hint", "count_over_omega", pk, &msg, &sig)
            }
            Job::Ctilde(k) => {
                let (msg, sig, _) = grind_ctilde_prefix(key0, k, &mut r);
                MlDsaCase::invalid("ctilde", format!("prefix{k}"), pk, &msg, &sig)
            }
        }
    });
    let of = |class: &'static str| made.iter().filter(move |c| c.class == class).cloned();

    // 3. edge, 4. usehint, 5. rare_key
    out.extend(of("edge"));
    let heaviest = of("edge")
        .find(|c| c.what == "hint_heaviest")
        .expect("the heaviest hint");
    out.extend(of("usehint"));
    out.extend(of("rare_key"));

    // 6. foreign
    for (what, sig) in foreign_sigs(key0, &s0.msg, &[0x01]) {
        out.push(MlDsaCase::invalid("foreign", what, &s0.pk, &s0.msg, &sig));
    }
    out.push(MlDsaCase::invalid(
        "foreign",
        "wrong_key",
        &s0.pk,
        &s1.msg,
        &s1.sig,
    ));

    // 7. norm
    out.extend(of("norm"));

    // 8. hint
    let (bi, base) = salted
        .iter()
        .enumerate()
        .find(|(_, c)| hint_counts(&c.sig)[3] < OMEGA - 2)
        .expect("a salted signature with a hint weight below omega - 2");
    let w = hint_counts(&base.sig)[3];
    let tail_mid = HintMaul::TailAt {
        at: w + 1 + below(&mut rng, OMEGA - 2 - w),
        value: nonzero(&mut rng),
    };
    let permuted = HintMaul::CountPermuted {
        p: unequal_count(&base.sig, &mut rng).expect("two unequal counts"),
    };
    let clamped = HintMaul::CountClamped {
        value: (OMEGA + 1 + below(&mut rng, 255 - OMEGA)) as u8,
    };
    for (what, kind) in [
        ("unordered_first", HintMaul::UnorderedA),
        ("unordered_last", HintMaul::UnorderedB),
        ("repeat", HintMaul::Repeat),
        ("tail_first", HintMaul::TailA),
        ("tail_last", HintMaul::TailB),
        ("tail_mid", tail_mid),
        ("count_permuted", permuted),
    ] {
        let sig = maul_hint(&base.sig, kind);
        out.push(MlDsaCase::invalid(
            "hint",
            format!("{what} salted[{bi}] {}", maul_detail(kind)),
            &base.pk,
            &base.msg,
            &sig,
        ));
    }
    out.push(MlDsaCase::invalid(
        "hint",
        format!("count_clamped edge hint_heaviest {}", maul_detail(clamped)),
        &heaviest.pk,
        &heaviest.msg,
        &maul_hint(&heaviest.sig, clamped),
    ));
    out.extend(of("hint"));

    // 9. ctilde
    out.extend(of("ctilde"));

    // 10. mutation
    for (i, w) in twin_sources(seed).iter().enumerate() {
        let r = if i < REGIONS {
            i
        } else {
            below(&mut rng, REGIONS)
        };
        out.push(twin(&mut rng, "mutation", w, r));
    }
    for (what, range) in MSG_FLIPS {
        let at = if range.len() == 1 {
            range.start
        } else {
            range.start + below(&mut rng, range.len())
        };
        let mask = bit(&mut rng);
        out.push(MlDsaCase::invalid(
            "mutation",
            format!("{what} byte {at} ^ 0x{mask:02x}"),
            &s0.pk,
            &xored(&s0.msg, at, mask),
            &s0.sig,
        ));
    }

    // 11. trap
    let mut trap = |what: String, at: usize, x: u8| {
        out.push(MlDsaCase::invalid(
            "trap",
            format!("{what} byte {at} ^ 0x{x:02x}"),
            &xored(&s0.pk, at, x),
            &s0.msg,
            &s0.sig,
        ));
    };
    let x = nonzero(&mut rng);
    trap("rho".into(), 0, x);
    let x = nonzero(&mut rng);
    trap("rho".into(), 31, x);
    let at = 1 + below(&mut rng, 30);
    let x = nonzero(&mut rng);
    trap("rho".into(), at, x);
    for p in 0..4 {
        let at = 32 + 320 * p + below(&mut rng, 320);
        let x = nonzero(&mut rng);
        trap(format!("t1_{p}"), at, x);
    }

    assert_eq!(out.len(), total);
    check_with_crate(&out);
    number(&mut out);
    out
}

/// A p in 1..4 with count p−1 ≠ count p, drawn among those (None if all
/// four counts are equal).
fn unequal_count(sig: &[u8], rng: &mut ChaCha20Rng) -> Option<usize> {
    let c = hint_counts(sig);
    let ps: Vec<usize> = (1..4).filter(|&p| c[p - 1] != c[p]).collect();
    (!ps.is_empty()).then(|| ps[below(rng, ps.len())])
}

fn maul_detail(kind: HintMaul) -> String {
    match kind {
        HintMaul::TailAt { at, value } => format!("y[{at}] = 0x{value:02x}"),
        HintMaul::CountPermuted { p } => format!("counts {} and {p} swapped", p - 1),
        HintMaul::CountClamped { value } => format!("count3 = {value}"),
        _ => String::new(),
    }
}

fn vector_case(class: &'static str, v: &mldsa::Vector) -> MlDsaCase {
    MlDsaCase::new(
        class,
        format!("{}: {}", v.name, v.comment),
        &v.pk,
        &v.msg,
        &v.sig,
        v.valid,
    )
}

/// The scored workload, [`WORKLOAD_CASES`] cases (`ChaCha20Rng::seed_from_u64(seed ^
/// 0x42454e4348)` draws one 32-byte sub-seed per case, in order, then the
/// twins' positions: a Fisher-Yates shuffle of the indices, j = `below(i +
/// 1)` for i from the last down to 1, whose first [`WORKLOAD_INVALID`] are
/// the twins. Case i is then made from `ChaCha20Rng::from_seed(sub-seed i)`
/// alone, so the cases are generated in parallel): a fresh key, a 32-byte
/// message and a rnd, signed hedged (valid); at a twin's position, a twin of
/// that signature instead, of kind `TWIN_KINDS[below(9)]`, its change drawn
/// until it fails only at the comparison of c̃ ([`TWIN_KINDS`]).
pub fn workload(seed: u64) -> Vec<MlDsaCase> {
    let mut w: Vec<MlDsaCase> = workload_pairs(seed)
        .into_iter()
        .map(|(v, t)| t.unwrap_or(v))
        .collect();
    for (i, c) in w.iter_mut().enumerate() {
        c.index = i;
    }
    w
}

/// [`workload`] with each case's valid signature: (that signature, its twin
/// when the case is one).
pub fn workload_pairs(seed: u64) -> Vec<(MlDsaCase, Option<MlDsaCase>)> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed ^ WORKLOAD_SALT);
    let seeds: Vec<[u8; 32]> = (0..WORKLOAD_CASES).map(|_| drawn_array(&mut rng)).collect();
    let mut order: Vec<usize> = (0..WORKLOAD_CASES).collect();
    for i in (1..WORKLOAD_CASES).rev() {
        let j = below(&mut rng, i + 1);
        order.swap(i, j);
    }
    let mut is_twin = vec![false; WORKLOAD_CASES];
    for &i in &order[..WORKLOAD_INVALID] {
        is_twin[i] = true;
    }
    let items: Vec<([u8; 32], bool)> = seeds.into_iter().zip(is_twin).collect();
    let pairs = par_map(&items, |&(sub, t)| workload_case(sub, t));
    let all: Vec<MlDsaCase> = pairs
        .iter()
        .flat_map(|(v, t)| std::iter::once(v.clone()).chain(t.clone()))
        .collect();
    check_with_crate(&all);
    pairs
}

fn workload_case(sub: [u8; 32], is_twin: bool) -> (MlDsaCase, Option<MlDsaCase>) {
    let mut rng = ChaCha20Rng::from_seed(sub);
    let key = Key::generate(&mut rng);
    let msg = drawn(&mut rng, MSG_LEN);
    let rnd: [u8; 32] = drawn_array(&mut rng);
    let valid = MlDsaCase::valid(
        "workload",
        "len=32",
        &key.pk,
        &msg,
        &key.sign_hedged(&msg, &rnd),
    );
    let twin = is_twin.then(|| {
        let kind = below(&mut rng, TWIN_KINDS.len());
        wellformed_twin(&mut rng, &valid, kind)
    });
    (valid, twin)
}

/// The hint malformations of the differential's `hint` class, applied to
/// valid signatures in turn: the four of [`HintMaul`] that need no searched
/// base, `tail_drawn` (a non-zero byte, drawn, at an unused slot drawn in
/// [W, ω)) and `count_permuted` (two unequal adjacent count bytes swapped).
/// Each is read as the original hint by a decoder without the check it
/// breaks (`tests/cases.rs`), so each is a trap.
const DIFF_HINTS: [&str; 6] = [
    "unordered_first",
    "unordered_last",
    "repeat",
    "tail_drawn",
    "tail_last",
    "count_permuted",
];

/// Hint malformation `kind` (an index into [`DIFF_HINTS`]) of `sig`, or None
/// when the signature has no room for it. Draws only for `tail_drawn` and
/// `count_permuted`.
fn hint_malformed(sig: &[u8], kind: usize, rng: &mut ChaCha20Rng) -> Option<(Vec<u8>, String)> {
    let c = hint_counts(sig);
    let w = c[3];
    let pw: [usize; 4] = std::array::from_fn(|i| c[i] - if i == 0 { 0 } else { c[i - 1] });
    let maul = |k| Some((maul_hint(sig, k), maul_detail(k)));
    match kind {
        0 | 1 if pw.iter().any(|&n| n >= 2) => maul(if kind == 0 {
            HintMaul::UnorderedA
        } else {
            HintMaul::UnorderedB
        }),
        2 if (1..OMEGA).contains(&w) => maul(HintMaul::Repeat),
        3 if w < OMEGA => {
            let at = w + below(rng, OMEGA - w);
            maul(HintMaul::TailAt {
                at,
                value: nonzero(rng),
            })
        }
        4 if w < OMEGA - 1 => maul(HintMaul::TailB),
        5 => unequal_count(sig, rng).and_then(|p| maul(HintMaul::CountPermuted { p })),
        _ => None,
    }
}

/// The differential set (counts in [`DIFFERENTIAL`]), for a native check
/// that two implementations (or two paths of one) give the same answer on
/// every case, and the expected one, presented in an order drawn from the
/// seed ([`present`]).
pub fn differential(seed: u64) -> Vec<MlDsaCase> {
    present(differential_by_class(seed), seed, DIFFERENTIAL_SALT)
}

/// The differential set in the classes' order, numbered. Draws
/// (`ChaCha20Rng::seed_from_u64(seed ^ 0x444946464552)`), in order, where a
/// "sub-seed" is 32 bytes drawn to seed one item's own stream
/// (`ChaCha20Rng::from_seed`), so that the items are made in parallel:
/// 1. `official`, `crafted`: none (the fifteen vectors, then
///    `vectors/crafted.json`);
/// 2. 8 keys (`Key::generate`), the searched classes' keys;
/// 3. `valid`: for j in 0..1,024 a sub-seed: from it a fresh key (every
///    valid signature has its own), a 32-byte message and, for odd j, a rnd
///    (hedged; deterministic for even j);
/// 4. `sig_flip`: for each valid j, 5 twins, in regions (5j + t) mod 14 for t
///    in 0..5 (every region of [`regions`] about 366 times): the byte, the bit;
/// 5. `pk_flip`: for each valid j, one bit of the key in region j mod 5 of
///    [`pk_regions`] (ρ, t1_0…t1_3): the byte, the bit;
/// 6. `msg_flip`: for each valid j, one bit of message byte j mod 32: the bit;
/// 7. `hint`: for each valid j, malformation j mod 6 of `DIFF_HINTS` (the
///    next one that fits when it does not, cyclically): its draws;
/// 8. `hint_clamp`: for each key a sub-seed: `search_edge(HintHeaviest)` (a
///    hint of weight ω), then 4 counts in 81..=255 for the last count byte
///    (a trap for a decoder that clamps counts to ω);
/// 9. `foreign`: for i in 0..32 a message and a context (1 + `below(8)`
///    bytes), key i mod 8: the 8 signatures of `foreign_sigs`, then
///    `wrong_key` (valid j = i under key i mod 8, not its own);
/// 10. `norm`: for i in 0..128 a sub-seed, key i mod 8, `search_z_band` for
///     ‖z‖∞ in γ1−β−16..=γ1−β−1 (valid), γ1−β..=γ1−β+15 (invalid) and
///     γ1−8..=γ1 (invalid);
/// 11. `edge`: for i in 0..64 a sub-seed, `search_edge(DecomposeWrap)` with
///     key i mod 8; then for i in 0..8 a sub-seed, `search_boundary` with key
///     i mod 8, `R0Gamma2Hinted` for even i, `WrapStart` for odd i;
/// 12. `ctilde`: for i in 0..64 a sub-seed, `grind_ctilde_prefix` for 1 byte,
///     key i mod 8;
/// 13. `usehint`: for i in 0..16 a sub-seed, `search_use_hint_zero` with key
///     i mod 8, down for even i, committed up for odd i;
/// 14. `rare_key`: for i in 0..8 a sub-seed, `rare_key_case` for
///     `RARE_KEYS[i mod 2]`.
pub fn differential_by_class(seed: u64) -> Vec<MlDsaCase> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed ^ DIFFERENTIAL_SALT);
    let total: usize = DIFFERENTIAL.iter().map(|(_, n)| n).sum();
    let mut out: Vec<MlDsaCase> = Vec::with_capacity(total);
    let subs = |rng: &mut ChaCha20Rng, n: usize| -> Vec<(usize, [u8; 32])> {
        (0..n).map(|i| (i, drawn_array(rng))).collect()
    };

    // 1. official, crafted
    for v in vectors() {
        out.push(vector_case("official", &v));
    }
    for v in crafted() {
        out.push(vector_case("crafted", &v));
    }

    // 2. the searched classes' keys
    let keys: Vec<Key> = (0..DIFF_KEYS).map(|_| Key::generate(&mut rng)).collect();

    // 3. valid
    let valid: Vec<MlDsaCase> = par_map(&subs(&mut rng, DIFF_SIGS), |&(j, sub)| {
        let mut r = ChaCha20Rng::from_seed(sub);
        let key = Key::generate(&mut r);
        let msg = drawn(&mut r, MSG_LEN);
        let (sig, mode) = if j % 2 == 1 {
            let rnd: [u8; 32] = drawn_array(&mut r);
            (key.sign_hedged(&msg, &rnd), "hedged")
        } else {
            (key.sign(&msg), "deterministic")
        };
        MlDsaCase::valid("valid", format!("own key, {mode}"), &key.pk, &msg, &sig)
    });
    out.extend(valid.iter().cloned());

    // 4. sig_flip
    for (j, w) in valid.iter().enumerate() {
        for t in 0..DIFF_SIG_FLIPS {
            let mut c = twin(&mut rng, "sig_flip", w, (DIFF_SIG_FLIPS * j + t) % REGIONS);
            c.what = format!("valid[{j}] {}", c.what);
            out.push(c);
        }
    }

    // 5. pk_flip
    let pkr = pk_regions();
    for (j, w) in valid.iter().enumerate() {
        let (name, range) = &pkr[j % pkr.len()];
        let at = range.start + below(&mut rng, range.len());
        let mask = bit(&mut rng);
        out.push(MlDsaCase::invalid(
            "pk_flip",
            format!("valid[{j}] {name} byte {at} ^ 0x{mask:02x}"),
            &xored(&w.pk, at, mask),
            &w.msg,
            &w.sig,
        ));
    }

    // 6. msg_flip
    for (j, w) in valid.iter().enumerate() {
        let at = j % MSG_LEN;
        let mask = bit(&mut rng);
        out.push(MlDsaCase::invalid(
            "msg_flip",
            format!("valid[{j}] msg byte {at} ^ 0x{mask:02x}"),
            &w.pk,
            &xored(&w.msg, at, mask),
            &w.sig,
        ));
    }

    // 7. hint
    let nk = DIFF_HINTS.len();
    for (j, w) in valid.iter().enumerate() {
        let (kind, (sig, detail)) = (0..nk)
            .map(|t| (j + t) % nk)
            .find_map(|k| hint_malformed(&w.sig, k, &mut rng).map(|s| (k, s)))
            .expect("some hint malformation fits every signature");
        out.push(MlDsaCase::invalid(
            "hint",
            format!("valid[{j}] {} {detail}", DIFF_HINTS[kind]),
            &w.pk,
            &w.msg,
            &sig,
        ));
    }

    // 8. hint_clamp
    let clamp_parts = par_map(&subs(&mut rng, DIFF_KEYS), |&(i, sub)| {
        let mut r = ChaCha20Rng::from_seed(sub);
        let key = &keys[i];
        let (msg, sig) = key.fips().search_edge(EdgeKind::HintHeaviest, &mut r);
        (0..DIFF_CLAMPS)
            .map(|_| {
                let kind = HintMaul::CountClamped {
                    value: (OMEGA + 1 + below(&mut r, 255 - OMEGA)) as u8,
                };
                MlDsaCase::invalid(
                    "hint_clamp",
                    format!("key{i} weight omega, {}", maul_detail(kind)),
                    &key.pk,
                    &msg,
                    &maul_hint(&sig, kind),
                )
            })
            .collect::<Vec<_>>()
    });
    out.extend(clamp_parts.into_iter().flatten());

    // 9. foreign
    for i in 0..DIFF_FOREIGN {
        let msg = drawn(&mut rng, MSG_LEN);
        let ctx_len = 1 + below(&mut rng, 8);
        let ctx = drawn(&mut rng, ctx_len);
        let key = &keys[i % DIFF_KEYS];
        for (what, sig) in foreign_sigs(key, &msg, &ctx) {
            out.push(MlDsaCase::invalid(
                "foreign",
                format!("key{} {what}", i % DIFF_KEYS),
                &key.pk,
                &msg,
                &sig,
            ));
        }
        let w = &valid[i];
        let other = &keys[i % DIFF_KEYS];
        out.push(MlDsaCase::invalid(
            "foreign",
            format!("valid[{i}] under key{} wrong_key", i % DIFF_KEYS),
            &other.pk,
            &w.msg,
            &w.sig,
        ));
    }

    // 10. norm
    let norm = par_map(&subs(&mut rng, DIFF_NORM), |&(i, sub)| {
        let mut r = ChaCha20Rng::from_seed(sub);
        let key = &keys[i % DIFF_KEYS];
        [
            ("near", ZB - 16, ZB - 1, true),
            ("over", ZB, ZB + 15, false),
            ("far", fips::GAMMA1 - 8, fips::GAMMA1, false),
        ]
        .map(|(what, lo, hi, z_check)| {
            let (msg, sig) = key.fips().search_z_band(lo, hi, z_check, &mut r);
            MlDsaCase::new(
                "norm",
                format!("key{} {what}", i % DIFF_KEYS),
                &key.pk,
                &msg,
                &sig,
                z_check,
            )
        })
    });
    out.extend(norm.into_iter().flatten());

    // 11. edge
    let edges: Vec<(usize, Option<(&str, Boundary)>)> = (0..DIFF_EDGE)
        .map(|i| (i, None))
        .chain((0..2 * DIFF_BOUNDARY).map(|i| {
            let b = if i % 2 == 0 {
                ("r0_gamma2_hinted", Boundary::R0Gamma2Hinted)
            } else {
                ("wrap_start", Boundary::WrapStart)
            };
            (i, Some(b))
        }))
        .collect();
    let edge_items: Vec<_> = edges
        .into_iter()
        .map(|(i, b)| (i, b, drawn_array::<32>(&mut rng)))
        .collect();
    out.extend(par_map(&edge_items, |&(i, b, sub)| {
        let mut r = ChaCha20Rng::from_seed(sub);
        let key = &keys[i % DIFF_KEYS];
        let (what, (msg, sig)) = match b {
            None => (
                "decompose_wrap",
                key.fips().search_edge(EdgeKind::DecomposeWrap, &mut r),
            ),
            Some((what, b)) => (what, key.fips().search_boundary(b, &mut r)),
        };
        MlDsaCase::valid(
            "edge",
            format!("key{} {what}", i % DIFF_KEYS),
            &key.pk,
            &msg,
            &sig,
        )
    }));

    // 12. ctilde
    out.extend(par_map(&subs(&mut rng, DIFF_CTILDE), |&(i, sub)| {
        let mut r = ChaCha20Rng::from_seed(sub);
        let key = &keys[i % DIFF_KEYS];
        let (msg, sig, _) = grind_ctilde_prefix(key, 1, &mut r);
        MlDsaCase::invalid(
            "ctilde",
            format!("key{} prefix1", i % DIFF_KEYS),
            &key.pk,
            &msg,
            &sig,
        )
    }));

    // 13. usehint
    out.extend(par_map(&subs(&mut rng, DIFF_USEHINT), |&(i, sub)| {
        let mut r = ChaCha20Rng::from_seed(sub);
        let mut c = usehint_case("usehint", &keys[i % DIFF_KEYS], i % 2 == 1, &mut r);
        c.what = format!("key{} {}", i % DIFF_KEYS, c.what);
        c
    }));

    // 14. rare_key
    out.extend(par_map(&subs(&mut rng, DIFF_RARE), |&(i, sub)| {
        let mut r = ChaCha20Rng::from_seed(sub);
        let (what, want) = RARE_KEYS[i % RARE_KEYS.len()];
        rare_key_case("rare_key", what, want, &mut r)
    }));

    assert_eq!(out.len(), total);
    check_with_crate(&out);
    number(&mut out);
    out
}
