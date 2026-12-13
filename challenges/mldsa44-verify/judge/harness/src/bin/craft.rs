//! Makes the fixed vectors of `vectors/crafted.json`, the cases too slow to
//! make per seed:
//!
//!   craft ctilde-prefix <bytes> <seed> [threads]
//!
//! prints one vector (a JSON object on one line): a signature under the key
//! `Key::generate(ChaCha20Rng::seed_from_u64(seed ^ 0x4352414654))` ("CRAFT")
//! whose c̃ agrees with the c̃′ a verifier recomputes in exactly the first
//! <bytes> bytes (`mldsa::grind_ctilde_prefix`, the same rng continuing),
//! shaped as an honest signature (its z and h are an honest signing
//! candidate's). A verifier that compares only that many bytes of c̃ accepts
//! it. 2^(8·bytes) tries of about 18 µs: 3 bytes about 5 CPU-minutes, 4
//! bytes about 21 CPU-hours. The result does not depend on the number of
//! threads (default: every core).
use harness::mldsa::{fips, grind_ctilde_prefix_on, Key, MAX_PREFIX_GRIND};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

const CRAFT_SALT: u64 = 0x43_5241_4654; // "CRAFT"

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (bytes, seed, threads) = match args.as_slice() {
        [k, b, s, rest @ ..] if k == "ctilde-prefix" && rest.len() <= 1 => (
            b.parse::<usize>().unwrap_or_else(|_| usage()),
            s.parse::<u64>().unwrap_or_else(|_| usage()),
            rest.first().map_or_else(
                || std::thread::available_parallelism().map_or(4, |n| n.get()),
                |t| t.parse().unwrap_or_else(|_| usage()),
            ),
        ),
        _ => usage(),
    };
    if !(1..=MAX_PREFIX_GRIND).contains(&bytes) {
        usage();
    }
    let mut rng = ChaCha20Rng::seed_from_u64(seed ^ CRAFT_SALT);
    let key = Key::generate(&mut rng);
    let t = std::time::Instant::now();
    let (msg, sig, k) = grind_ctilde_prefix_on(threads, &key, bytes, &mut rng);
    let stage = fips::classify(&key.pk, &msg, &sig);
    assert_eq!(
        stage,
        fips::Stage::Ctilde {
            common_prefix: bytes
        }
    );
    eprintln!(
        "craft: {bytes}-byte prefix at attempt {k} in {:.1} s",
        t.elapsed().as_secs_f64()
    );
    let v = serde_json::json!({
        "name": format!("crafted.ctilde_prefix{bytes}"),
        "comment": format!(
            "c~ and the c~' a verifier recomputes agree in exactly the first {bytes} bytes \
             (z and h of an honest signing candidate): a verifier that compares only the first \
             {bytes} bytes or fewer of c~ accepts it"
        ),
        "made_by": format!("judge/harness/src/bin/craft.rs: craft ctilde-prefix {bytes} {seed} (attempt {k})"),
        "pk": hex::encode(key.pk),
        "msg": hex::encode(&msg),
        "sig": hex::encode(&sig),
        "valid": false,
    });
    println!("{v}");
}

fn usage() -> ! {
    eprintln!("usage: craft ctilde-prefix <bytes 1-{MAX_PREFIX_GRIND}> <seed> [threads]");
    std::process::exit(2);
}
