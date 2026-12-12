//! `build.sh`: the only step that compiles submission bytes.
//!
//!   cbuild               candidate/src -> .bin/{gcc,clang,asan,ct,gcc-16,gcc-32,gcc-48,
//!                        gcc-portable,gcc-aarch64} (gcc-aarch64 on an x86_64 judge only)
//!   cbuild <src> <out>   another tree (setup.sh builds the reference)
//!
//! Run from the challenge directory. The source policy first (nothing is
//! compiled if it fails), then the cross-compiles of the architecture
//! directories, then each runner: the preprocessed scan, the compile, the
//! object and machine-code checks, the link (ckit::toolchain; the scored
//! runner once per layout phase). Prints one line of JSON,
//! {"ok": true, "declassify": [...], "native": "<symbol>" | null} (the
//! constant-time build's PQV_DECLASSIFY sites, file:line, through any macro;
//! the host's native entry) or {"ok": false, "detail": "..."},
//! and exits 0 or 1. A panic (a judge bug) prints
//! {"ok": false, "infra": true, "detail": "..."} and exits 2; cb 0.6.3 reads
//! only the build's exit status, so it still counts that build as failed.
use ckit::{policy, toolchain};
use harness::judge::{self, json_str};
use std::path::PathBuf;

fn main() {
    judge::on_panic(judge::Shape::Verdict);
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (src, out) = match args.as_slice() {
        [] => (
            PathBuf::from(judge::CANDIDATE_SRC),
            PathBuf::from(judge::CANDIDATE_BIN),
        ),
        [s, o] => (PathBuf::from(s), PathBuf::from(o)),
        _ => {
            eprintln!("usage: cbuild [<src> <out>]");
            std::process::exit(2);
        }
    };
    let root = std::env::current_dir().expect("cwd");
    let src = root.join(src);
    let out = root.join(out);
    let fail = |problems: Vec<String>| -> ! {
        let detail = problems.join("\n");
        eprintln!("{detail}");
        println!("{{\"ok\": false, \"detail\": {}}}", json_str(&detail));
        std::process::exit(1);
    };
    let report = policy::scan_tree(&src).unwrap_or_else(|p| fail(p));
    let (include, runner_c) = judge::kit(&root);
    let kit = toolchain::Kit {
        symbol: judge::SYMBOL,
        include: &include,
        runner_c: &runner_c,
        stack_limit: judge::STACK_LIMIT,
        layout_phases: &judge::LAYOUT_PHASES,
    };
    if let Err(e) = std::fs::create_dir_all(&out) {
        fail(vec![format!("{}: {e}", out.display())]);
    }
    let tmp = judge::scratch("build");
    let r = toolchain::build_runners(&kit, &src, &tmp, &out, &report);
    let _ = std::fs::remove_dir_all(&tmp);
    let built = r.unwrap_or_else(|p| fail(p));
    let d: Vec<String> = built.declassify.iter().map(|s| json_str(s)).collect();
    let native = built.native.as_deref().map_or("null".to_string(), json_str);
    println!(
        "{{\"ok\": true, \"declassify\": [{}], \"native\": {native}}}",
        d.join(", ")
    );
}
