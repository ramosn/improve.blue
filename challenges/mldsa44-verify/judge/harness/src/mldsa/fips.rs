//! A small ML-DSA-44 implementation written from FIPS 204 (final, August 2024), used for what the
//! RustCrypto `ml-dsa` 0.1.2 crate does not expose: a signer whose acceptance test can be replaced
//! (norm / edge searches), the candidate's internals (z, h, w'approx), verifiers with one check
//! relaxed (lax hint decoding, no norm check, prefix-only c~ compare) and the c~ prefix grinder.
//! Its honest keygen and signing are byte-identical to the crate's (`tests/mldsa_gen.rs`).
#![allow(non_snake_case)]
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake256};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

pub const Q: i64 = 8_380_417;
pub const N: usize = 256;
pub const K: usize = 4;
pub const L: usize = 4;
pub const ETA: i64 = 2;
pub const TAU: usize = 39;
pub const GAMMA1: i64 = 1 << 17;
pub const GAMMA2: i64 = (Q - 1) / 88;
pub const BETA: i64 = 78;
pub const OMEGA: usize = 80;
pub const D: u32 = 13;
pub const CT_LEN: usize = 32;
pub const PK_LEN: usize = 32 + 320 * K;
pub const Z_LEN: usize = 576 * L;
pub const SIG_LEN: usize = CT_LEN + Z_LEN + OMEGA + K;

pub type Poly = [i64; N];
pub type Vecp<const M: usize> = [Poly; M];

fn md(a: i64, m: i64) -> i64 {
    a.rem_euclid(m)
}
/// r mod± m: the representative in (-m/2, m/2] (m even) or [-(m-1)/2, (m-1)/2] (m odd).
fn mpm(r: i64, m: i64) -> i64 {
    let x = md(r, m);
    if x > m / 2 {
        x - m
    } else {
        x
    }
}

pub fn shake256(parts: &[&[u8]], out: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut v = vec![0u8; out];
    h.finalize_xof().read(&mut v);
    v
}

// ---------------------------------------------------------------- NTT (Alg 41, 42)
fn brv8(k: usize) -> usize {
    (k as u8).reverse_bits() as usize
}
fn pow_mod(mut b: i64, mut e: u64) -> i64 {
    let mut r = 1i64;
    b = md(b, Q);
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % Q;
        }
        b = b * b % Q;
        e >>= 1;
    }
    r
}
fn zetas() -> &'static [i64; 256] {
    use std::sync::OnceLock;
    static Z: OnceLock<[i64; 256]> = OnceLock::new();
    Z.get_or_init(|| {
        let mut z = [0i64; 256];
        for (k, zk) in z.iter_mut().enumerate() {
            *zk = pow_mod(1753, brv8(k) as u64);
        }
        z
    })
}
pub fn ntt(w: &Poly) -> Poly {
    let z = zetas();
    let mut a = *w;
    for x in a.iter_mut() {
        *x = md(*x, Q);
    }
    let (mut m, mut len) = (0usize, 128usize);
    while len >= 1 {
        let mut start = 0;
        while start < 256 {
            m += 1;
            let zz = z[m];
            for j in start..start + len {
                // all values stay in [0, q): one product reduction, conditional add/subtract for the rest
                let t = zz * a[j + len] % Q;
                let (x, y) = (a[j] - t, a[j] + t);
                a[j + len] = if x < 0 { x + Q } else { x };
                a[j] = if y >= Q { y - Q } else { y };
            }
            start += 2 * len;
        }
        len /= 2;
    }
    a
}
pub fn intt(w: &Poly) -> Poly {
    let z = zetas();
    let mut a = *w;
    let (mut m, mut len) = (256usize, 1usize);
    while len < 256 {
        let mut start = 0;
        while start < 256 {
            m -= 1;
            let zz = Q - z[m];
            for j in start..start + len {
                let t = a[j];
                let (x, y) = (t + a[j + len], t - a[j + len]);
                a[j] = if x >= Q { x - Q } else { x };
                a[j + len] = zz * (if y < 0 { y + Q } else { y }) % Q;
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for x in a.iter_mut() {
        *x = *x * 8_347_681 % Q;
    }
    a
}
fn pmul(a: &Poly, b: &Poly) -> Poly {
    let mut r = [0i64; N];
    for i in 0..N {
        r[i] = a[i] * b[i] % Q;
    }
    r
}
fn padd(a: &Poly, b: &Poly) -> Poly {
    let mut r = [0i64; N];
    for i in 0..N {
        r[i] = md(a[i] + b[i], Q);
    }
    r
}
fn psub(a: &Poly, b: &Poly) -> Poly {
    let mut r = [0i64; N];
    for i in 0..N {
        r[i] = md(a[i] - b[i], Q);
    }
    r
}

// ---------------------------------------------------------------- sampling (Alg 29-34)
pub fn sample_in_ball(ct: &[u8]) -> Poly {
    let mut h = Shake256::default();
    h.update(ct);
    let mut rd = h.finalize_xof();
    let mut s = [0u8; 8];
    rd.read(&mut s);
    let signs = u64::from_le_bytes(s);
    let mut c = [0i64; N];
    for (k, i) in (N - TAU..N).enumerate() {
        let mut j = [0u8; 1];
        rd.read(&mut j);
        while j[0] as usize > i {
            rd.read(&mut j);
        }
        let j = j[0] as usize;
        c[i] = c[j];
        c[j] = if (signs >> k) & 1 == 1 { Q - 1 } else { 1 };
    }
    c
}
/// Alg 30 RejNTTPoly; `le_q`: a sample equal to q accepted too (a wrong `<=`), as 0.
fn rej_ntt_poly(seed: &[u8], le_q: bool) -> Poly {
    let mut h = Shake128::default();
    h.update(seed);
    let mut rd = h.finalize_xof();
    let mut a = [0i64; N];
    let mut j = 0;
    let mut b = [0u8; 3];
    while j < N {
        rd.read(&mut b);
        let z = b[0] as i64 | (b[1] as i64) << 8 | ((b[2] & 127) as i64) << 16;
        if z < Q || (le_q && z == Q) {
            a[j] = z % Q;
            j += 1;
        }
    }
    a
}

/// What ExpandA's rejection sampling meets on ρ, over the samples a correct RejNTTPoly reads (each of
/// the 16 streams until its 256th accepted sample): how many samples equal q exactly (a sampler that
/// accepts `<= q` differs exactly when this is non-zero), how many are rejected (≥ q), and the most
/// rejections in one aligned group of 4 consecutive samples of a stream (4-, 8- and 16-sample SIMD
/// lanes all start at a multiple of 4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RejScan {
    pub equal_q: usize,
    pub rejected: usize,
    pub max_rejected_in_group4: usize,
}

pub fn rej_scan(rho: &[u8]) -> RejScan {
    let mut out = RejScan::default();
    for r in 0..K {
        for s in 0..L {
            let mut h = Shake128::default();
            h.update(rho);
            h.update(&[s as u8, r as u8]);
            let mut rd = h.finalize_xof();
            let (mut j, mut k, mut group) = (0usize, 0usize, 0usize);
            let mut b = [0u8; 3];
            while j < N {
                rd.read(&mut b);
                let z = b[0] as i64 | (b[1] as i64) << 8 | ((b[2] & 127) as i64) << 16;
                if k % 4 == 0 {
                    group = 0;
                }
                if z < Q {
                    j += 1;
                } else {
                    out.rejected += 1;
                    out.equal_q += (z == Q) as usize;
                    group += 1;
                    out.max_rejected_in_group4 = out.max_rejected_in_group4.max(group);
                }
                k += 1;
            }
        }
    }
    out
}
fn rej_bounded_poly(seed: &[u8]) -> Poly {
    let mut h = Shake256::default();
    h.update(seed);
    let mut rd = h.finalize_xof();
    let mut a = [0i64; N];
    let mut j = 0;
    let f = |b: u8| -> Option<i64> {
        if b < 15 {
            Some(2 - (b % 5) as i64)
        } else {
            None
        }
    };
    while j < N {
        let mut z = [0u8; 1];
        rd.read(&mut z);
        for half in [z[0] & 15, z[0] >> 4] {
            if j < N {
                if let Some(v) = f(half) {
                    a[j] = md(v, Q);
                    j += 1;
                }
            }
        }
    }
    a
}
pub fn expand_a(rho: &[u8]) -> [[Poly; L]; K] {
    expand_a_with(rho, false)
}
/// Alg 32 ExpandA, `le_q` as [`rej_ntt_poly`]'s.
pub fn expand_a_with(rho: &[u8], le_q: bool) -> [[Poly; L]; K] {
    let mut a = [[[0i64; N]; L]; K];
    for (r, row) in a.iter_mut().enumerate() {
        for (s, cell) in row.iter_mut().enumerate() {
            let mut seed = rho.to_vec();
            seed.push(s as u8);
            seed.push(r as u8);
            *cell = rej_ntt_poly(&seed, le_q);
        }
    }
    a
}
fn expand_s(rhop: &[u8]) -> (Vecp<L>, Vecp<K>) {
    let mut s1 = [[0i64; N]; L];
    let mut s2 = [[0i64; N]; K];
    for r in 0..L + K {
        let mut seed = rhop.to_vec();
        seed.extend_from_slice(&(r as u16).to_le_bytes());
        let p = rej_bounded_poly(&seed);
        if r < L {
            s1[r] = p
        } else {
            s2[r - L] = p
        }
    }
    (s1, s2)
}
fn expand_mask(rhopp: &[u8], kappa: usize) -> Vecp<L> {
    let mut y = [[0i64; N]; L];
    for (r, yr) in y.iter_mut().enumerate() {
        let mut seed = rhopp.to_vec();
        seed.extend_from_slice(&((kappa + r) as u16).to_le_bytes());
        let v = shake256(&[&seed], 576);
        let w = simple_unpack(&v, 18);
        for i in 0..N {
            yr[i] = md(GAMMA1 - w[i], Q);
        }
    }
    y
}

// ---------------------------------------------------------------- rounding (Alg 35-40)
fn power2round(r: i64) -> (i64, i64) {
    let rp = md(r, Q);
    let r0 = mpm(rp, 1 << D);
    ((rp - r0) >> D, r0)
}
pub fn decompose(r: i64) -> (i64, i64, bool) {
    let rp = md(r, Q);
    let r0 = mpm(rp, 2 * GAMMA2);
    if rp - r0 == Q - 1 {
        (0, r0 - 1, true)
    } else {
        ((rp - r0) / (2 * GAMMA2), r0, false)
    }
}
fn high_bits(r: i64) -> i64 {
    decompose(r).0
}
fn low_bits(r: i64) -> i64 {
    decompose(r).1
}
fn make_hint(z: i64, r: i64) -> bool {
    high_bits(r) != high_bits(r + z)
}
pub fn use_hint(h: bool, r: i64) -> i64 {
    use_hint_with(h, r, false)
}
/// Alg 40 UseHint; `ge`: the wrong rule `r0 >= 0` for `r0 > 0` (moves up at r0 = 0).
pub fn use_hint_with(h: bool, r: i64, ge: bool) -> i64 {
    let (r1, r0, _) = decompose(r);
    if h && (r0 > 0 || (ge && r0 == 0)) {
        (r1 + 1) % 44
    } else if h {
        md(r1 - 1, 44)
    } else {
        r1
    }
}
fn inf_norm(v: &[Poly]) -> i64 {
    v.iter()
        .flat_map(|p| p.iter())
        .map(|&x| mpm(x, Q).abs())
        .max()
        .unwrap()
}

// ---------------------------------------------------------------- encodings (Alg 16-28)
fn simple_pack(w: &[i64], bits: usize, out: &mut Vec<u8>) {
    let mut acc: u64 = 0;
    let mut n = 0;
    for &x in w {
        acc |= (x as u64) << n;
        n += bits;
        while n >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            n -= 8;
        }
    }
    assert_eq!(n, 0);
}
fn simple_unpack(v: &[u8], bits: usize) -> Vec<i64> {
    let mut out = Vec::with_capacity(v.len() * 8 / bits);
    let (mut acc, mut n): (u64, usize) = (0, 0);
    for &b in v {
        acc |= (b as u64) << n;
        n += 8;
        while n >= bits {
            out.push((acc & ((1 << bits) - 1)) as i64);
            acc >>= bits;
            n -= bits;
        }
    }
    out
}
pub fn pk_encode(rho: &[u8], t1: &Vecp<K>) -> Vec<u8> {
    let mut v = rho.to_vec();
    for p in t1 {
        simple_pack(p, 10, &mut v);
    }
    v
}
pub fn pk_decode(pk: &[u8]) -> (Vec<u8>, Vecp<K>) {
    let mut t1 = [[0i64; N]; K];
    for i in 0..K {
        let w = simple_unpack(&pk[32 + 320 * i..32 + 320 * (i + 1)], 10);
        t1[i].copy_from_slice(&w);
    }
    (pk[..32].to_vec(), t1)
}
/// z in centred form (any integers in [-(γ1-1), γ1]).
pub fn z_encode(z: &[[i64; N]; L]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in z {
        let w: Vec<i64> = p
            .iter()
            .map(|&x| {
                assert!(x > -GAMMA1 && x <= GAMMA1, "z not encodable");
                GAMMA1 - x
            })
            .collect();
        simple_pack(&w, 18, &mut v);
    }
    v
}
pub fn z_decode(b: &[u8]) -> [[i64; N]; L] {
    let mut z = [[0i64; N]; L];
    for i in 0..L {
        let w = simple_unpack(&b[576 * i..576 * (i + 1)], 18);
        for j in 0..N {
            z[i][j] = GAMMA1 - w[j];
        }
    }
    z
}
pub type Hint = [[bool; N]; K];
pub fn hint_pack(h: &Hint) -> Vec<u8> {
    let mut y = vec![0u8; OMEGA + K];
    let mut idx = 0;
    for i in 0..K {
        for (j, &bit) in h[i].iter().enumerate() {
            if bit {
                y[idx] = j as u8;
                idx += 1;
            }
        }
        y[OMEGA + i] = idx as u8;
    }
    y
}
/// How a verifier decodes the hint (Alg 21 HintBitUnpack, or a wrong decoder a trap is made for).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HintRead {
    /// FIPS 204 Alg 21.
    #[default]
    Strict,
    /// Alg 21's loop with its three ⊥ checks removed (count order / count > ω, index order within a
    /// polynomial, non-zero tail). Indices are read from y itself, so a count above ω reads into the count
    /// bytes, as a literal transcription would.
    Literal,
    /// A vectorised decoder: index slot j belongs to polynomial #{i : c_i ≤ j}; it checks max c_i ≤ ω,
    /// strict order within each polynomial and a zero tail from max c_i, but not that the counts
    /// increase, so it reads counts with the same multiset alike (review finding 5a).
    Threshold,
    /// Alg 21 with a count above ω clamped to ω instead of refused (a loop bounded by ω).
    Clamp,
    /// Alg 21 whose tail check reads only y[W] and the whole 8-byte words from the first multiple of 8
    /// above W (a SIMD tail check that skips the partial word), so non-zero bytes at y[W+1..⌈W+1⌉₈)
    /// pass.
    PaddingWords,
}

/// Alg 21 HintBitUnpack, or the wrong decoder `how` names. Returns None for ⊥ (or, `Literal`, reading
/// past y).
pub fn hint_unpack(y: &[u8], how: HintRead) -> Option<Hint> {
    let mut h = [[false; N]; K];
    if how == HintRead::Threshold {
        let c: [usize; K] = std::array::from_fn(|i| y[OMEGA + i] as usize);
        let top = *c.iter().max().unwrap();
        if top > OMEGA {
            return None;
        }
        let mut prev: Option<(usize, u8)> = None;
        for (j, &v) in y[..top].iter().enumerate() {
            let p = c.iter().filter(|&&ci| ci <= j).count();
            if p >= K {
                return None;
            }
            if matches!(prev, Some((q, w)) if q == p && w >= v) {
                return None;
            }
            h[p][v as usize] = true;
            prev = Some((p, v));
        }
        return y[top..OMEGA].iter().all(|&b| b == 0).then_some(h);
    }
    let strict = how != HintRead::Literal;
    let mut index = 0usize;
    for i in 0..K {
        let mut c = y[OMEGA + i] as usize;
        if how == HintRead::Clamp {
            c = c.min(OMEGA);
        }
        if strict && (c < index || c > OMEGA) {
            return None;
        }
        let first = index;
        while index < c {
            if index >= y.len() {
                return None;
            }
            if strict && index > first && y[index - 1] >= y[index] {
                return None;
            }
            h[i][y[index] as usize] = true;
            index += 1;
        }
    }
    let tail_ok =
        |j: usize| how != HintRead::PaddingWords || j == index || j >= (index + 8) / 8 * 8;
    if strict {
        for (j, &b) in y.iter().enumerate().take(OMEGA).skip(index) {
            if b != 0 && tail_ok(j) {
                return None;
            }
        }
    }
    Some(h)
}
pub fn w1_encode(w1: &Vecp<K>) -> Vec<u8> {
    let mut v = Vec::new();
    for p in w1 {
        simple_pack(p, 6, &mut v);
    }
    v
}

// ---------------------------------------------------------------- keys
pub struct Sk {
    pub rho: Vec<u8>,
    pub key: Vec<u8>,
    pub tr: Vec<u8>,
    pub a_hat: [[Poly; L]; K],
    pub s1_hat: Vecp<L>,
    pub s2_hat: Vecp<K>,
    pub t0_hat: Vecp<K>,
    pub pk: Vec<u8>,
}
/// Alg 6 ML-DSA.KeyGen_internal.
pub fn keygen(xi: &[u8; 32]) -> Sk {
    let e = shake256(&[xi, &[K as u8, L as u8]], 128);
    let (rho, rhop, key) = (&e[..32], &e[32..96], &e[96..128]);
    let a_hat = expand_a(rho);
    let (s1, s2) = expand_s(rhop);
    let s1_hat = s1.map(|p| ntt(&p));
    let mut t1 = [[0i64; N]; K];
    let mut t0 = [[0i64; N]; K];
    for r in 0..K {
        let mut acc = [0i64; N];
        for s in 0..L {
            acc = padd(&acc, &pmul(&a_hat[r][s], &s1_hat[s]));
        }
        let t = padd(&intt(&acc), &s2[r]);
        for i in 0..N {
            let (a, b) = power2round(t[i]);
            t1[r][i] = a;
            t0[r][i] = md(b, Q);
        }
    }
    let pk = pk_encode(rho, &t1);
    let tr = shake256(&[&pk], 64);
    Sk {
        rho: rho.to_vec(),
        key: key.to_vec(),
        tr,
        a_hat,
        s1_hat,
        s2_hat: s2.map(|p| ntt(&p)),
        t0_hat: t0.map(|p| ntt(&p)),
        pk,
    }
}

/// One candidate of the signing loop that passed every check the caller asked for.
pub struct Cand {
    pub ct: Vec<u8>,
    pub z: [[i64; N]; L], // centred
    pub h: Hint,
    pub w_approx: Vecp<K>, // w - cs2 + ct0 (mod q) = what Verify recomputes as w'approx
    pub kappa: usize,
}
impl Cand {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.ct.clone();
        v.extend(z_encode(&self.z));
        v.extend(hint_pack(&self.h));
        v
    }
    pub fn hint_weight(&self) -> usize {
        self.h.iter().flatten().filter(|&&b| b).count()
    }
}

pub fn mu_of(tr: &[u8], mp: &[&[u8]]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = vec![tr];
    parts.extend_from_slice(mp);
    shake256(&parts, 64)
}

/// Alg 7 ML-DSA.Sign_internal, with the ‖z‖∞ < γ1−β test made optional (`z_check`) and with a visitor that
/// sees every candidate passing the remaining checks; it returns true to stop (so it must be given: an honest
/// signer is `|_| true`). Returns the number of loop iterations used, or None if κ ran out.
pub fn sign_loop(
    sk: &Sk,
    mu: &[u8],
    rnd: &[u8; 32],
    z_check: bool,
    visit: &mut dyn FnMut(&Cand) -> bool,
) -> Option<usize> {
    let rhopp = shake256(&[&sk.key, rnd, mu], 64);
    let mut kappa = 0usize;
    let mut iters = 0;
    while kappa + L <= 1 << 16 {
        iters += 1;
        let y = expand_mask(&rhopp, kappa);
        kappa += L;
        let y_hat = y.map(|p| ntt(&p));
        let mut w = [[0i64; N]; K];
        for (wr, a_row) in w.iter_mut().zip(sk.a_hat.iter()) {
            let mut acc = [0i64; N];
            for (a, yh) in a_row.iter().zip(y_hat.iter()) {
                acc = padd(&acc, &pmul(a, yh));
            }
            *wr = intt(&acc);
        }
        let w1 = w.map(|p| p.map(high_bits));
        let ct = shake256(&[mu, &w1_encode(&w1)], CT_LEN);
        let c_hat = ntt(&sample_in_ball(&ct));
        let cs1 = sk.s1_hat.map(|p| intt(&pmul(&c_hat, &p)));
        let cs2 = sk.s2_hat.map(|p| intt(&pmul(&c_hat, &p)));
        let mut z = [[0i64; N]; L];
        for r in 0..L {
            for i in 0..N {
                z[r][i] = mpm(y[r][i] + cs1[r][i], Q);
            }
        }
        let wcs2: Vecp<K> = std::array::from_fn(|r| psub(&w[r], &cs2[r]));
        let r0n = wcs2
            .iter()
            .flat_map(|p| p.iter())
            .map(|&x| low_bits(x).abs())
            .max()
            .unwrap();
        let zn = inf_norm(&z);
        if (z_check && zn >= GAMMA1 - BETA) || r0n >= GAMMA2 - BETA {
            continue;
        }
        // z must stay encodable (BitPack range (-γ1, γ1]) even when the norm check is skipped.
        if z.iter().flatten().any(|&x| x <= -GAMMA1 || x > GAMMA1) {
            continue;
        }
        let ct0 = sk.t0_hat.map(|p| intt(&pmul(&c_hat, &p)));
        let mut h = [[false; N]; K];
        let mut w_approx = [[0i64; N]; K];
        let mut wt = 0;
        for r in 0..K {
            for i in 0..N {
                let a = md(wcs2[r][i] + ct0[r][i], Q);
                w_approx[r][i] = a;
                h[r][i] = make_hint(md(-ct0[r][i], Q), a);
                wt += h[r][i] as usize;
            }
        }
        if inf_norm(&ct0) >= GAMMA2 || wt > OMEGA {
            continue;
        }
        let c = Cand {
            ct,
            z,
            h,
            w_approx,
            kappa: kappa - L,
        };
        if visit(&c) {
            return Some(iters);
        }
    }
    None
}

pub fn sign_internal(sk: &Sk, mp: &[&[u8]], rnd: &[u8; 32]) -> Vec<u8> {
    sign_mu(sk, &mu_of(&sk.tr, mp), rnd)
}

/// Alg 7 from a given μ (any length; the honest one is 64 bytes, H(tr ‖ M′)).
pub fn sign_mu(sk: &Sk, mu: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
    let mut out = None;
    sign_loop(sk, mu, rnd, true, &mut |c| {
        out = Some(c.encode());
        true
    })
    .expect("kappa exhausted");
    out.unwrap()
}

// ---------------------------------------------------------------- verify (Alg 8)
/// A verifier with one rule changed, for checking that a trap is accepted by the wrong verifier it is
/// there to catch (the default is FIPS 204).
#[derive(Clone, Copy, Default, Debug)]
pub struct Lax {
    pub hint: HintRead,
    pub no_norm: bool,
    /// Compare only the first n bytes of c̃.
    pub prefix: Option<usize>,
    /// UseHint with `r0 >= 0` for `r0 > 0`.
    pub use_hint_ge: bool,
    /// RejNTTPoly accepting a sample equal to q.
    pub expand_a_le_q: bool,
}
pub struct Pk {
    pub a_hat: [[Poly; L]; K],
    pub t1d_hat: Vecp<K>,
    pub tr: Vec<u8>,
}
pub fn pk_expand(pk: &[u8]) -> Pk {
    pk_expand_with(pk, false)
}
pub fn pk_expand_with(pk: &[u8], le_q: bool) -> Pk {
    let (rho, t1) = pk_decode(pk);
    Pk {
        a_hat: expand_a_with(&rho, le_q),
        t1d_hat: t1.map(|p| ntt(&p.map(|x| x << D))),
        tr: shake256(&[pk], 64),
    }
}
/// Az in the NTT domain (reused by the c~ grinder).
pub fn az_hat(p: &Pk, z: &[[i64; N]; L]) -> Vecp<K> {
    let z_hat = z.map(|q| ntt(&q.map(|x| md(x, Q))));
    std::array::from_fn(|r| {
        let mut acc = [0i64; N];
        for (a, zh) in p.a_hat[r].iter().zip(z_hat.iter()) {
            acc = padd(&acc, &pmul(a, zh));
        }
        acc
    })
}
/// w'approx = Az − c·t1·2^d (coefficient domain) for c̃ and Az^.
pub fn w_approx(p: &Pk, ct: &[u8], azh: &Vecp<K>) -> Vecp<K> {
    let c_hat = ntt(&sample_in_ball(ct));
    std::array::from_fn(|r| intt(&psub(&azh[r], &pmul(&c_hat, &p.t1d_hat[r]))))
}
/// c~' for (c~, Az^, h) under μ: the hash a verifier compares against c~.
pub fn ct_prime(p: &Pk, mu: &[u8], ct: &[u8], azh: &Vecp<K>, h: &Hint) -> Vec<u8> {
    ct_prime_with(p, mu, ct, azh, h, false)
}
/// [`ct_prime`] with UseHint's rule as [`use_hint_with`]'s `ge`.
pub fn ct_prime_with(p: &Pk, mu: &[u8], ct: &[u8], azh: &Vecp<K>, h: &Hint, ge: bool) -> Vec<u8> {
    let wa = w_approx(p, ct, azh);
    let w1: Vecp<K> =
        std::array::from_fn(|r| std::array::from_fn(|i| use_hint_with(h[r][i], wa[r][i], ge)));
    shake256(&[mu, &w1_encode(&w1)], CT_LEN)
}
/// [`ct_prime`] for a fixed (pk, μ, z, h) and many c̃, faster: Az once in the coefficient domain, then
/// per c̃ the product c·t1·2^d by c's 39 non-zero coefficients (negacyclic shifts) instead of NTTs. The
/// same function as [`ct_prime`] (`tests/cases.rs` checks).
pub struct CtPrime {
    az: [[i32; N]; K],
    t1d: [[i32; N]; K],
    h: Hint,
    mu: Vec<u8>,
}
impl CtPrime {
    pub fn new(pk: &[u8], mu: &[u8], z: &[[i64; N]; L], h: &Hint) -> CtPrime {
        let p = pk_expand(pk);
        let azh = az_hat(&p, z);
        let (_, t1) = pk_decode(pk);
        CtPrime {
            az: azh.map(|a| intt(&a).map(|x| x as i32)),
            t1d: t1.map(|p| p.map(|x| (x << D) as i32)),
            h: *h,
            mu: mu.to_vec(),
        }
    }
    pub fn of(&self, ct: &[u8]) -> Vec<u8> {
        let c = sample_in_ball(ct);
        let w1: Vecp<K> = std::array::from_fn(|r| {
            // Σ c_j x^j · t1·2^d, |coefficients| < 39·2^23 < 2^31.
            let mut acc = [0i32; N];
            let t = &self.t1d[r];
            for (j, &cj) in c.iter().enumerate() {
                if cj == 0 {
                    continue;
                }
                // coefficient i + j gets c_j·t_i, negated when it wraps past x^256.
                let (lo, hi) = acc.split_at_mut(j);
                if cj == 1 {
                    hi.iter_mut().zip(&t[..N - j]).for_each(|(a, &x)| *a += x);
                    lo.iter_mut().zip(&t[N - j..]).for_each(|(a, &x)| *a -= x);
                } else {
                    hi.iter_mut().zip(&t[..N - j]).for_each(|(a, &x)| *a -= x);
                    lo.iter_mut().zip(&t[N - j..]).for_each(|(a, &x)| *a += x);
                }
            }
            std::array::from_fn(|i| {
                let x = (self.az[r][i] - acc[i]) as i64;
                use_hint(self.h[r][i], x.rem_euclid(Q))
            })
        });
        shake256(&[&self.mu, &w1_encode(&w1)], CT_LEN)
    }
}
pub fn verify_internal(pk: &[u8], mp: &[&[u8]], sig: &[u8], lax: Lax) -> bool {
    pk.len() == PK_LEN && verify_mu(pk, &mu_of(&shake256(&[pk], 64), mp), sig, lax)
}
/// Where Alg 8 rejects a signature, in its order: the hint encoding (sigDecode), the norm of z, the
/// comparison of c̃ (with how many leading bytes c̃ and c̃′ share), or not at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Hint,
    Norm,
    Ctilde { common_prefix: usize },
    Valid,
}
/// [`Stage`] of (pk, μ, sig) under `lax`.
pub fn classify_mu(pk: &[u8], mu: &[u8], sig: &[u8], lax: Lax) -> Stage {
    assert!(pk.len() == PK_LEN && sig.len() == SIG_LEN);
    let ct = &sig[..CT_LEN];
    let z = z_decode(&sig[CT_LEN..CT_LEN + Z_LEN]);
    let Some(h) = hint_unpack(&sig[CT_LEN + Z_LEN..], lax.hint) else {
        return Stage::Hint;
    };
    let zn = z.iter().flatten().map(|x| x.abs()).max().unwrap();
    if !lax.no_norm && zn >= GAMMA1 - BETA {
        return Stage::Norm;
    }
    let p = pk_expand_with(pk, lax.expand_a_le_q);
    let ctp = ct_prime_with(&p, mu, ct, &az_hat(&p, &z), &h, lax.use_hint_ge);
    let n = lax.prefix.unwrap_or(CT_LEN);
    let common = ct.iter().zip(&ctp).take_while(|(a, b)| a == b).count();
    if common >= n {
        Stage::Valid
    } else {
        Stage::Ctilde {
            common_prefix: common,
        }
    }
}
/// [`Stage`] of a pure-mode, empty-context (pk, msg, sig), FIPS 204.
pub fn classify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Stage {
    let mu = mu_of(&shake256(&[pk], 64), &[&[0, 0], msg]);
    classify_mu(pk, &mu, sig, Lax::default())
}
/// Alg 8 from a given μ (any length; the honest one is 64 bytes, H(tr ‖ M′)).
pub fn verify_mu(pk: &[u8], mu: &[u8], sig: &[u8], lax: Lax) -> bool {
    pk.len() == PK_LEN && sig.len() == SIG_LEN && classify_mu(pk, mu, sig, lax) == Stage::Valid
}
/// Alg 3 ML-DSA.Verify, pure mode.
pub fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8], lax: Lax) -> bool {
    ctx.len() <= 255 && verify_internal(pk, &[&[0, ctx.len() as u8], ctx, msg], sig, lax)
}

// ---------------------------------------------------------------- patched signers
/// ‖z‖∞ of the smallest signature the norm check rejects, γ1−β.
const ZB: i64 = GAMMA1 - BETA;

fn rnd32(rng: &mut ChaCha20Rng) -> [u8; 32] {
    let mut r = [0u8; 32];
    rng.fill_bytes(&mut r);
    r
}
fn mu_pure(sk: &Sk, msg: &[u8]) -> Vec<u8> {
    mu_of(&sk.tr, &[&[0, 0], msg])
}
/// How many hinted coefficients of `sig` sit where Decompose wraps (r⁺ − r0 = q − 1), computed on the
/// w'approx a verifier recomputes. 0 for a signature that does not decode.
pub fn wrap_hinted_coefs(pk: &[u8], sig: &[u8]) -> usize {
    if pk.len() != PK_LEN || sig.len() != SIG_LEN {
        return 0;
    }
    let Some(h) = hint_unpack(&sig[CT_LEN + Z_LEN..], HintRead::Strict) else {
        return 0;
    };
    let p = pk_expand(pk);
    let z = z_decode(&sig[CT_LEN..CT_LEN + Z_LEN]);
    let azh = az_hat(&p, &z);
    let c_hat = ntt(&sample_in_ball(&sig[..CT_LEN]));
    let mut n = 0;
    for r in 0..K {
        let wa = intt(&psub(&azh[r], &pmul(&c_hat, &p.t1d_hat[r])));
        for i in 0..N {
            n += (h[r][i] && decompose(wa[i]).2) as usize;
        }
    }
    n
}

/// The shapes `Sk::search_edge` finds: valid signatures at the limits of what the verifier accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeKind {
    /// A z coefficient equal to +(γ1−β−1) = 130,993, the largest the norm check accepts.
    ZMax,
    /// A z coefficient equal to −(γ1−β−1).
    ZMin,
    /// A hint of exactly ω = 80 ones.
    HintHeaviest,
    /// The lightest hint of the first 256 candidates.
    HintLightest,
    /// A hinted coefficient at which Decompose wraps (r⁺ − r0 = q − 1).
    DecomposeWrap,
}

/// Rounding boundaries of the verifier's w'approx that honest signatures meet only now and then, for
/// `Sk::search_boundary`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boundary {
    /// A hinted coefficient whose low part is exactly +γ2, the top of Decompose's (−γ2, γ2] (UseHint
    /// moves up; a verifier that rounds the tie the other way gets another r1). About 1 honest
    /// signature in 400.
    R0Gamma2Hinted,
    /// A coefficient equal to q − γ2, the first value where Decompose wraps (r1 = 0, r0 = −γ2): a
    /// verifier whose wrap test is off by one there gets r1 = 44. About 1 honest signature in 3,000.
    WrapStart,
}
impl Boundary {
    fn met_by(self, wa: &Vecp<K>, h: &Hint) -> bool {
        (0..K).any(|r| {
            (0..N).any(|i| match self {
                Boundary::R0Gamma2Hinted => h[r][i] && decompose(wa[r][i]).1 == GAMMA2,
                Boundary::WrapStart => wa[r][i] == Q - GAMMA2,
            })
        })
    }
    /// Whether the signature's w'approx (as a verifier recomputes it) meets the boundary. False for a
    /// signature whose hint does not decode.
    pub fn met_by_signature(self, pk: &[u8], sig: &[u8]) -> bool {
        let Some(h) = hint_unpack(&sig[CT_LEN + Z_LEN..], HintRead::Strict) else {
            return false;
        };
        let p = pk_expand(pk);
        let z = z_decode(&sig[CT_LEN..CT_LEN + Z_LEN]);
        self.met_by(&w_approx(&p, &sig[..CT_LEN], &az_hat(&p, &z)), &h)
    }
}

/// What `Sk::search_pinned` pins at one coefficient of w'approx.
#[derive(Clone, Copy, Debug)]
enum Pin {
    /// w'approx = r1·2γ2 (r0 = 0), r1 in 1..=42, h = 1; committed w1 r1 − 1 (FIPS's answer: valid) or,
    /// `up`, r1 + 1 (what a verifier with `r0 >= 0` computes: invalid).
    UseHintZero { up: bool },
    /// w'approx = (2r1 + 1)·γ2 (r0 = +γ2, the top of the interval), r1 in 0..=42, h = 1; committed
    /// w1 r1 + 1. Valid.
    R0Gamma2Hinted,
    /// w'approx = q − γ2 (Decompose's wrap: r1 = 0, r0 = −γ2), h = 0; committed w1 0. Valid.
    WrapStart,
}
impl Pin {
    /// For a coefficient of w, the nearest target value of w'approx this pin can use there, the hint
    /// bit and the committed w1; None where the pin cannot use the coefficient.
    fn pick(self, w: i64) -> Option<(i64, bool, i64)> {
        match self {
            Pin::UseHintZero { up } => {
                let r1 = high_bits(w);
                (1..=42)
                    .contains(&r1)
                    .then(|| (r1 * 2 * GAMMA2, true, if up { r1 + 1 } else { r1 - 1 }))
            }
            Pin::R0Gamma2Hinted => {
                let j = w / (2 * GAMMA2);
                (j <= 42).then(|| ((2 * j + 1) * GAMMA2, true, j + 1))
            }
            Pin::WrapStart => Some((Q - GAMMA2, false, 0)),
        }
    }
}

/// The shapes `Sk::search_norm` finds: signatures whose z the norm check rejects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NormShape {
    /// ‖z‖∞ exactly γ1−β, from a positive coefficient.
    ExactPos,
    /// ‖z‖∞ exactly γ1−β, from a negative coefficient.
    ExactNeg,
    /// Some coefficient within 8 of +γ1.
    FarPos,
    /// Some coefficient within 8 of −γ1.
    FarNeg,
}

/// The candidates ahead of the lightest-hint pick: the minimum over this many.
const LIGHT_WINDOW: usize = 256;

impl Sk {
    /// The signing loop of Alg 7 over `msg` (pure mode, empty context) with only the ‖z‖∞ < γ1−β
    /// rejection removed, until a candidate has ‖z‖∞ ≥ γ1−β (so a verifier must reject it). z stays in
    /// BitPack's range, and the r0, ct0 and ω checks are kept. Fresh hedging randomness from `rng`.
    pub fn sign_no_norm_check(&self, msg: &[u8], rng: &mut ChaCha20Rng) -> Vec<u8> {
        let mu = mu_pure(self, msg);
        loop {
            let mut out = None;
            let it = sign_loop(self, &mu, &rnd32(rng), false, &mut |c: &Cand| {
                let hit = c.z.iter().flatten().any(|x| x.abs() >= ZB);
                if hit {
                    out = Some(c.encode());
                }
                hit
            });
            if it.is_some() {
                return out.unwrap();
            }
        }
    }

    /// Like `sign_no_norm_check`, for one of the four shapes. Draws the 32-byte message first. Returns (msg, sig).
    pub fn search_norm(&self, shape: NormShape, rng: &mut ChaCha20Rng) -> (Vec<u8>, Vec<u8>) {
        let mut msg = vec![0u8; 32];
        rng.fill_bytes(&mut msg);
        let mu = mu_pure(self, &msg);
        let pred = |x: i64| match shape {
            NormShape::ExactPos => x == ZB,
            NormShape::ExactNeg => x == -ZB,
            NormShape::FarPos => x >= GAMMA1 - 8,
            NormShape::FarNeg => x <= -(GAMMA1 - 8),
        };
        let exact = matches!(shape, NormShape::ExactPos | NormShape::ExactNeg);
        loop {
            let mut out = None;
            sign_loop(self, &mu, &rnd32(rng), false, &mut |c: &Cand| {
                let zmax = c.z.iter().flatten().map(|x| x.abs()).max().unwrap();
                let hit = c.z.iter().flatten().any(|&x| pred(x)) && (!exact || zmax == ZB);
                if hit {
                    out = Some(c.encode());
                }
                hit
            });
            if let Some(s) = out {
                return (msg, s);
            }
        }
    }

    /// Candidates of the signing loop over one fresh 32-byte message (drawn first; new hedging randomness
    /// whenever the loop runs out) until one has ‖z‖∞ in `lo..=hi`. `z_check` keeps the ‖z‖∞ < γ1−β
    /// rejection (so `hi` must be below γ1−β and the signature is valid); without it the band may sit at or
    /// over γ1−β (a signature only the norm check rejects). The r0, ct0 and ω checks are always kept, and z
    /// stays in BitPack's range. Bands 16 wide next to γ1−β hit about one candidate in eight. Returns (msg, sig).
    pub fn search_z_band(
        &self,
        lo: i64,
        hi: i64,
        z_check: bool,
        rng: &mut ChaCha20Rng,
    ) -> (Vec<u8>, Vec<u8>) {
        assert!(lo <= hi && hi <= GAMMA1 && (!z_check || hi < ZB));
        let mut msg = vec![0u8; 32];
        rng.fill_bytes(&mut msg);
        let mu = mu_pure(self, &msg);
        loop {
            let mut out = None;
            sign_loop(self, &mu, &rnd32(rng), z_check, &mut |c: &Cand| {
                let zmax = c.z.iter().flatten().map(|x| x.abs()).max().unwrap();
                let hit = (lo..=hi).contains(&zmax);
                if hit {
                    out = Some(c.encode());
                }
                hit
            });
            if let Some(s) = out {
                return (msg, s);
            }
        }
    }

    /// Honest signing candidates over one fresh 32-byte message (new hedging randomness whenever the
    /// loop runs out, κ continuing within one), until one has the shape `kind`. Returns (msg, sig), a
    /// signature every verifier accepts. Frequencies per signature: ZMax about 0.4%, ZMin about 0.4%,
    /// DecomposeWrap about 50%, HintHeaviest about 0.3-0.5% (key dependent); HintLightest is the lightest
    /// of the first 256 candidates.
    pub fn search_edge(&self, kind: EdgeKind, rng: &mut ChaCha20Rng) -> (Vec<u8>, Vec<u8>) {
        let mut msg = vec![0u8; 32];
        rng.fill_bytes(&mut msg);
        let mu = mu_pure(self, &msg);
        let mut seen = 0usize;
        let mut light: Option<(usize, Vec<u8>)> = None;
        loop {
            let mut found = None;
            sign_loop(self, &mu, &rnd32(rng), true, &mut |c: &Cand| {
                seen += 1;
                let hit = match kind {
                    EdgeKind::ZMax => c.z.iter().flatten().any(|&x| x == ZB - 1),
                    EdgeKind::ZMin => c.z.iter().flatten().any(|&x| x == -(ZB - 1)),
                    EdgeKind::HintHeaviest => c.hint_weight() == OMEGA,
                    EdgeKind::HintLightest => {
                        let w = c.hint_weight();
                        if light.as_ref().is_none_or(|(lw, _)| w < *lw) {
                            light = Some((w, c.encode()));
                        }
                        seen >= LIGHT_WINDOW
                    }
                    EdgeKind::DecomposeWrap => {
                        (0..K).any(|r| (0..N).any(|i| c.h[r][i] && decompose(c.w_approx[r][i]).2))
                    }
                };
                if hit {
                    found = Some(c.encode());
                }
                hit
            });
            if kind == EdgeKind::HintLightest && seen >= LIGHT_WINDOW {
                return (msg, light.unwrap().1);
            }
            if let Some(s) = found {
                return (msg, s);
            }
        }
    }

    /// Honest candidates over one fresh message until one is a base for `HintMaul::CountAboveOmega`:
    /// a hint whose lax decoding survives the last count being ω+1 (polynomial 3 already holds index 0 or the
    /// hint has weight ω, and holds index count₀). About 0.4% of signatures. Returns (msg, sig).
    pub fn search_count_over_omega_base(&self, rng: &mut ChaCha20Rng) -> (Vec<u8>, Vec<u8>) {
        let mut msg = vec![0u8; 32];
        rng.fill_bytes(&mut msg);
        let mu = mu_pure(self, &msg);
        loop {
            let mut found = None;
            sign_loop(self, &mu, &rnd32(rng), true, &mut |c: &Cand| {
                let pw: Vec<usize> =
                    c.h.iter()
                        .map(|p| p.iter().filter(|&&b| b).count())
                        .collect();
                let hit = (c.hint_weight() == OMEGA || c.h[3][0]) && c.h[3][pw[0]];
                if hit {
                    found = Some(c.encode());
                }
                hit
            });
            if let Some(s) = found {
                return (msg, s);
            }
        }
    }

    /// The coefficient-domain t0 − s2 (so that w'approx = w + c·(t0 − s2)).
    fn t0_minus_s2(&self) -> Vecp<K> {
        std::array::from_fn(|r| psub(&intt(&self.t0_hat[r]), &intt(&self.s2_hat[r])))
    }

    /// A signature with a hint bit set where UseHint meets r0 = 0 exactly (review finding 6): `up` false
    /// gives a valid one a verifier with `r0 >= 0` rejects, `up` true an invalid one it accepts. See
    /// `search_pinned`. Returns (msg, sig).
    pub fn search_use_hint_zero(&self, up: bool, rng: &mut ChaCha20Rng) -> (Vec<u8>, Vec<u8>) {
        self.search_pinned(Pin::UseHintZero { up }, rng)
    }

    /// A valid signature whose w'approx meets `boundary` at one coefficient. See `search_pinned`.
    pub fn search_boundary(&self, boundary: Boundary, rng: &mut ChaCha20Rng) -> (Vec<u8>, Vec<u8>) {
        self.search_pinned(
            match boundary {
                Boundary::R0Gamma2Hinted => Pin::R0Gamma2Hinted,
                Boundary::WrapStart => Pin::WrapStart,
            },
            rng,
        )
    }

    /// A signature whose w'approx = w + c·(t0 − s2) is pinned to an exact value at one coefficient, with
    /// a hint bit and a committed w1 there of `pin`'s choosing (no honest signer makes these: they need
    /// ‖c·t0‖ near 0 or a w1 the signer's w does not round to). The signer does what an honest one does
    /// except that, at the coefficient whose w is nearest `pin`'s target (`Pin::pick`), it commits `pin`'s
    /// w1 into c̃, and draws messages until w'approx there is exactly the target; it then sets `pin`'s
    /// hint bit there and keeps the signature if every other coefficient's honest hint recovers its w1
    /// and ‖z‖∞ < γ1 − β (a y with any coefficient within 64 of a bound is redrawn first, so nearly
    /// every hit is kept). About 1 in 80,000 messages hits; the messages are drawn on all cores with
    /// `first_hit`, so the result does not depend on their number (tens of ms). Returns (msg, sig).
    fn search_pinned(&self, pin: Pin, rng: &mut ChaCha20Rng) -> (Vec<u8>, Vec<u8>) {
        let e_poly = self.t0_minus_s2();
        let s1: Vecp<L> = self.s1_hat.map(|p| intt(&p));
        let s2: Vecp<K> = self.s2_hat.map(|p| intt(&p));
        let t0: Vecp<K> = self.t0_hat.map(|p| intt(&p));
        loop {
            let y_seed = rnd32(rng);
            let sub = rnd32(rng);
            let y = expand_mask(&shake256(&[&self.key, &y_seed], 64), 0);
            let y_hat = y.map(|p| ntt(&p));
            let w: Vecp<K> = std::array::from_fn(|r| {
                let mut acc = [0i64; N];
                for (a, yh) in self.a_hat[r].iter().zip(y_hat.iter()) {
                    acc = padd(&acc, &pmul(a, yh));
                }
                intt(&acc)
            });
            let w1 = w.map(|p| p.map(high_bits));
            // Keep only a y for which (nearly) every c gives a z under the bound and leaves w − cs2 in w's
            // interval (‖cs1‖∞, ‖cs2‖∞ ≤ 2τ; 64 is about 7 sd): else nearly every hit would be thrown away.
            const MARGIN: i64 = 64;
            if y.iter().flatten().any(|&x| mpm(x, Q).abs() >= ZB - MARGIN)
                || w.iter()
                    .flatten()
                    .any(|&x| low_bits(x).abs() >= GAMMA2 - MARGIN)
            {
                continue;
            }
            let ((tr_, ti), (target, h_target, commit)) = (0..K)
                .flat_map(|r| (0..N).map(move |i| (r, i)))
                .filter_map(|(r, i)| pin.pick(w[r][i]).map(|p| ((r, i), p)))
                .min_by_key(|&((r, i), (target, _, _))| (w[r][i] - target).abs())
                .unwrap();
            let mut w1s = w1;
            w1s[tr_][ti] = commit;
            let w1_enc = w1_encode(&w1s);
            let max_attempts = 1u64 << 22;
            let hit = first_hit(max_attempts, |k| {
                let mut arng = attempt_rng(&sub, k);
                let mut msg = vec![0u8; 32];
                arng.fill_bytes(&mut msg);
                let mu = mu_pure(self, &msg);
                let ct = shake256(&[&mu, &w1_enc], CT_LEN);
                let c = sample_in_ball(&ct);
                // (c·(t0 − s2))[tr_][ti], negacyclic, over c's 39 non-zero coefficients.
                let mut e = 0i64;
                for (j, &cj) in c.iter().enumerate() {
                    if cj == 0 {
                        continue;
                    }
                    let sgn = if cj == 1 { 1 } else { -1 };
                    let (idx, wrap) = if j <= ti {
                        (ti - j, 1)
                    } else {
                        (ti + N - j, -1)
                    };
                    e += sgn * wrap * e_poly[tr_][idx];
                }
                if md(w[tr_][ti] + e, Q) != target {
                    return None;
                }
                // The whole signature, kept only if everything else is as an honest one's.
                let c_hat = ntt(&c);
                let mut z = [[0i64; N]; L];
                for r in 0..L {
                    let cs1 = intt(&pmul(&c_hat, &ntt(&s1[r])));
                    for i in 0..N {
                        z[r][i] = mpm(y[r][i] + cs1[i], Q);
                    }
                }
                if inf_norm(&z) >= ZB {
                    return None;
                }
                let mut h = [[false; N]; K];
                for r in 0..K {
                    let cs2 = intt(&pmul(&c_hat, &ntt(&s2[r])));
                    let ct0 = intt(&pmul(&c_hat, &ntt(&t0[r])));
                    for i in 0..N {
                        let wa = md(w[r][i] - cs2[i] + ct0[i], Q);
                        let pinned = (r, i) == (tr_, ti);
                        h[r][i] = if pinned {
                            h_target
                        } else {
                            make_hint(md(-ct0[i], Q), wa)
                        };
                        if pinned {
                            // FIPS's UseHint at the pinned value gives the committed w1 (for
                            // UseHintZero{up: false} r1 − 1: r0 = 0 is not > 0), except for
                            // UseHintZero{up: true}, which commits what `r0 >= 0` computes.
                            debug_assert_eq!(wa, target);
                            debug_assert!(
                                matches!(pin, Pin::UseHintZero { up: true })
                                    || use_hint(h_target, wa) == commit
                            );
                        } else if use_hint(h[r][i], wa) != w1[r][i] {
                            return None;
                        }
                    }
                }
                if h.iter().flatten().filter(|&&b| b).count() > OMEGA {
                    return None;
                }
                let mut sig = ct;
                sig.extend(z_encode(&z));
                sig.extend(hint_pack(&h));
                Some((msg, sig))
            });
            if let Some((_, (msg, sig))) = hit {
                return (msg, sig);
            }
        }
    }

    /// The first honest signing candidate for `mu` (hedged with `rnd`): its z and h, as any signature's.
    pub fn honest_candidate(&self, mu: &[u8], rnd: &[u8; 32]) -> (Vec<u8>, [[i64; N]; L], Hint) {
        let mut out = None;
        sign_loop(self, mu, rnd, true, &mut |c| {
            out = Some((c.ct.clone(), c.z, c.h));
            true
        })
        .expect("kappa exhausted");
        out.unwrap()
    }
}

/// The ρ of the key ML-DSA-44 KeyGen makes from ξ.
pub fn rho_of(xi: &[u8; 32]) -> Vec<u8> {
    shake256(&[xi, &[K as u8, L as u8]], 32)
}

/// A ChaCha20 stream for attempt `k` of a search seeded with `sub`: attempts are independent, so a
/// search can run them on many threads and still be a function of its seed ([`first_hit`]).
pub fn attempt_rng(sub: &[u8; 32], k: u64) -> ChaCha20Rng {
    let mut r = ChaCha20Rng::from_seed(*sub);
    r.set_stream(k);
    r
}

/// The least k < `limit` for which `f(k)` is Some, with its value, tried on every core; None if there is
/// none. Deterministic: whatever the number of threads, the result is the first hit in k's order.
pub fn first_hit<T: Send>(limit: u64, f: impl Fn(u64) -> Option<T> + Sync) -> Option<(u64, T)> {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    first_hit_on(threads, limit, f)
}

/// [`first_hit`] on `threads` threads (the same result).
pub fn first_hit_on<T: Send>(
    threads: usize,
    limit: u64,
    f: impl Fn(u64) -> Option<T> + Sync,
) -> Option<(u64, T)> {
    let threads = threads.max(1) as u64;
    let best = AtomicU64::new(u64::MAX);
    let found: Mutex<Option<(u64, T)>> = Mutex::new(None);
    std::thread::scope(|s| {
        for t in 0..threads {
            let (f, best, found) = (&f, &best, &found);
            s.spawn(move || {
                let mut k = t;
                while k < limit && k < best.load(Ordering::Relaxed) {
                    if let Some(v) = f(k) {
                        let mut g = found.lock().unwrap();
                        if g.as_ref().is_none_or(|(j, _)| k < *j) {
                            *g = Some((k, v));
                            best.fetch_min(k, Ordering::Relaxed);
                        }
                        break;
                    }
                    k += threads;
                }
            });
        }
    });
    found.into_inner().unwrap()
}

/// A key whose ExpandA meets `want` ([`rej_scan`]): ξ drawn per attempt until it does. Returns ξ.
pub fn search_rho(rng: &mut ChaCha20Rng, want: impl Fn(&RejScan) -> bool + Sync) -> [u8; 32] {
    loop {
        let sub = rnd32(rng);
        if let Some((_, xi)) = first_hit(1 << 20, |k| {
            let xi = rnd32(&mut attempt_rng(&sub, k));
            want(&rej_scan(&rho_of(&xi))).then_some(xi)
        }) {
            return xi;
        }
    }
}
