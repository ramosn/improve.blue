//! The policy fixtures of preflight/policy/ that the build refuses, each for
//! its own reason, applied to a copy of baseline/ (`git apply`); and, on
//! Linux (the judge's toolchain), the baseline built in two directories of
//! different path lengths gives byte-identical runners.

use ckit::policy;
#[cfg(target_os = "linux")]
use ckit::toolchain;
use harness::judge;
use std::path::{Path, PathBuf};
use std::process::Command;

fn challenge() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

/// `from` copied to `to` (recursively).
fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let (a, b) = (e.path(), to.join(e.file_name()));
        if e.file_type().unwrap().is_dir() {
            copy(&a, &b);
        } else {
            std::fs::copy(&a, &b).unwrap();
        }
    }
}

/// A fresh copy of baseline/src under a new directory `<scratch>/<sub>`
/// (`sub` may be several levels), with `patch` (a fixture name) applied.
fn tree(tag: &str, sub: &str, patch: Option<&str>) -> (PathBuf, PathBuf) {
    let top = judge::scratch(tag);
    let root = top.join(sub);
    copy(&challenge().join("baseline/src"), &root.join("src"));
    if let Some(p) = patch {
        let fixture = challenge().join(format!("preflight/policy/{p}.patch"));
        let ok = Command::new("git")
            .args(["apply", "-p1"])
            .arg(&fixture)
            .current_dir(&root)
            .status()
            .unwrap()
            .success();
        assert!(ok, "{p}: the fixture does not apply to baseline/");
    }
    (top, root)
}

/// The fixtures the source pass refuses (any judge, any OS).
#[test]
fn source_fixtures_are_refused_for_their_reason() {
    for (p, why) in [
        ("decoy-include", "not a file of src/"),
        ("trigraph-comment", "trigraph ??/"),
        ("arch-directive", "no ISA selection"),
    ] {
        let (top, root) = tree("pf-src", "t", Some(p));
        let r = policy::scan_tree(&root.join("src"));
        let _ = std::fs::remove_dir_all(&top);
        let e = r.err().unwrap_or_else(|| panic!("{p}: accepted"));
        assert!(e.iter().any(|x| x.contains(why)), "{p}: {e:?}");
    }
}

/// The baseline built by the judge's toolchain from `root/src`.
#[cfg(target_os = "linux")]
fn build(root: &Path) -> Result<PathBuf, Vec<String>> {
    let c = challenge();
    // The judge's C kit, copied too: nothing may depend on where it is.
    copy(&c.join("judge/c"), &root.join("judge/c"));
    let (include, runner_c) = judge::kit(root);
    let kit = toolchain::Kit {
        symbol: judge::SYMBOL,
        include: &include,
        runner_c: &runner_c,
        stack_limit: judge::STACK_LIMIT,
        layout_phases: &judge::LAYOUT_PHASES,
    };
    let src = root.join("src");
    let report = policy::scan_tree(&src)?;
    let out = root.join("out");
    std::fs::create_dir_all(&out).unwrap();
    toolchain::build_runners(&kit, &src, &root.join("tmp"), &out, &report).map(|_| out)
}

/// The fixtures the build refuses (the judge's toolchain: Linux only).
#[test]
#[cfg(target_os = "linux")]
fn build_fixtures_are_refused_for_their_reason() {
    for (p, why) in [
        ("date", "date-time"),
        ("time", "date-time"),
        ("date-pasted", "date-time"),
        ("prefix-split", "a prefix on its own"),
        ("branch-data16", "(66, 67) on a jump, call or return"),
        ("indirect-call", "indirect"),
        ("segment-register", "a segment register"),
        ("rcpps", "`rcpps` is not on"),
    ] {
        let (top, root) = tree("pf-build", "t", Some(p));
        let r = build(&root);
        let _ = std::fs::remove_dir_all(&top);
        let e = r.err().unwrap_or_else(|| panic!("{p}: built"));
        assert!(e.iter().any(|x| x.contains(why)), "{p}: {e:#?}");
    }
}

/// Build review finding 1: the runners do not depend on where the tree (or
/// the judge) is. Every output file of the two builds must be the same
/// bytes.
#[test]
#[cfg(target_os = "linux")]
fn runners_do_not_depend_on_the_path() {
    let (top_a, a) = tree("pf-path", "a", None);
    let (top_b, b) = tree("pf-path", "a-much-longer-directory/with/more/levels", None);
    let out_a = build(&a).unwrap_or_else(|e| panic!("{e:#?}"));
    let out_b = build(&b).unwrap_or_else(|e| panic!("{e:#?}"));
    let mut names: Vec<_> = std::fs::read_dir(&out_a)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    assert!(!names.is_empty());
    let mut differ = Vec::new();
    for n in &names {
        let (x, y) = (
            std::fs::read(out_a.join(n)).unwrap(),
            std::fs::read(out_b.join(n)).unwrap_or_default(),
        );
        if x != y {
            differ.push(n.to_string_lossy().into_owned());
        }
    }
    let _ = std::fs::remove_dir_all(&top_a);
    let _ = std::fs::remove_dir_all(&top_b);
    assert!(
        differ.is_empty(),
        "differ between the two directories: {differ:?}"
    );
}
