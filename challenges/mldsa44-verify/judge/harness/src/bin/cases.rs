//! Prints cases as JSON lines, for the cross-checks and for a person:
//!
//!   cases verify <seed>         the verify cases, in the order verify presents them
//!   cases workload <seed>       the 1,024 scored cases
//!   cases differential <seed>   the differential cases, in the order verify presents them
//!   cases --raw verify <seed>   the runner's binary encoding instead (`ckit::runner::encode`)
//!
//! A line: {"class", "index" (the case's number within its class), "what",
//! "pk", "msg", "sig" (hex), "expect": 0 or 1}.
use harness::cases::{self, MlDsaCase};
use std::io::Write;

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let raw = args.first().is_some_and(|a| a == "--raw");
    if raw {
        args.remove(0);
    }
    let (which, seed) = match args.as_slice() {
        [w, s] => (w.as_str(), s.parse::<u64>().unwrap_or_else(|_| usage())),
        _ => usage(),
    };
    let list: Vec<MlDsaCase> = match which {
        "verify" => cases::verify_cases(seed),
        "workload" => cases::workload(seed),
        "differential" => cases::differential(seed),
        _ => usage(),
    };
    let mut out = std::io::stdout().lock();
    if raw {
        let inputs: Vec<_> = list.iter().map(MlDsaCase::input).collect();
        out.write_all(&ckit::runner::encode(&inputs)).unwrap();
        return;
    }
    for c in &list {
        let v = serde_json::json!({
            "class": c.class,
            "index": c.index,
            "what": c.what,
            "pk": hex::encode(&c.pk),
            "msg": hex::encode(&c.msg),
            "sig": hex::encode(&c.sig),
            "expect": c.expect as u8,
        });
        writeln!(out, "{v}").unwrap();
    }
}

fn usage() -> ! {
    eprintln!("usage: cases [--raw] verify|workload|differential <seed>");
    std::process::exit(2);
}
