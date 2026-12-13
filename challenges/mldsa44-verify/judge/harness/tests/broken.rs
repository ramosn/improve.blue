//! The wrong verifiers of `preflight/broken/*.patch`, each applied to
//! baseline/src and built here with the host's C compiler (`-O2 -Wall -Wextra
//! -Werror`; the portable unit, and the host's architecture directory when it
//! builds), answer the verify cases and differential set of seed 1 wrongly
//! where their class says, and the unpatched baseline gives every
//! expected answer on every path built. This is the C the judge runs, called
//! directly: not the judge's runner, sandbox or stack guard (Linux only, in
//! sandbox.rs and on the runners), so the two fixtures only those catch
//! (`cache-in-input`: a write to the read-only inputs; `stack`: the stack
//! guard) are only checked to apply and compile here.
//!
//! `cargo test --release --test broken -- --nocapture` prints, per fixture and
//! seed, every class with a wrong answer and how many.
use harness::cases::{differential, verify_cases, MlDsaCase};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

fn challenge() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

const DRIVER: &str = r#"
#include <stdint.h>
#include <stdio.h>
#include "pqverify.h"
#ifndef ENTRY
#define ENTRY mldsa44_verify
#endif
int main(int argc, char **argv)
{
  static uint8_t pk[1312], msg[32], sig[2420];
  FILE *f = fopen(argv[1], "rb");
  if (argc != 2 || f == NULL)
    return 2;
  while (fread(pk, 1, 1312, f) == 1312 && fread(msg, 1, 32, f) == 32 &&
         fread(sig, 1, 2420, f) == 2420)
    putchar('0' + ENTRY(pk, msg, sig));
  putchar('\n');
  return 0;
}
"#;

/// The host's native directory and entry, when this machine has one.
#[cfg(target_arch = "aarch64")]
fn native() -> Option<(&'static str, &'static str)> {
    Some(("aarch64", "mldsa44_verify_aarch64"))
}

#[cfg(target_arch = "x86_64")]
fn native() -> Option<(&'static str, &'static str)> {
    (std::is_x86_feature_detected!("avx2")
        && std::is_x86_feature_detected!("bmi1")
        && std::is_x86_feature_detected!("bmi2")
        && std::is_x86_feature_detected!("popcnt")
        && std::is_x86_feature_detected!("adx"))
    .then_some(("x86_64", "mldsa44_verify_x86_64"))
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
fn native() -> Option<(&'static str, &'static str)> {
    None
}

fn cc() -> String {
    std::env::var("CC").unwrap_or_else(|_| "cc".into())
}

/// baseline/src with `patch` applied (None: the baseline itself), in a
/// fresh directory `dir`/src.
fn tree(dir: &Path, patch: Option<&Path>) -> PathBuf {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    let o = Command::new("cp")
        .arg("-R")
        .arg(challenge().join("baseline/src"))
        .arg(dir.join("src"))
        .status()
        .unwrap();
    assert!(o.success());
    if let Some(p) = patch {
        let o = Command::new("patch")
            .args(["-p1", "-s", "-d"])
            .arg(dir)
            .arg("-i")
            .arg(p)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{} does not apply: {}{}",
            p.display(),
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
    }
    dir.join("src")
}

/// The runner of one path of `src`: (portable) or (native dir, entry).
fn build(src: &Path, out: &Path, path: Option<(&str, &str)>) -> Result<PathBuf, String> {
    let drv = out.with_extension("drv.c");
    std::fs::write(&drv, DRIVER).unwrap();
    let mut c = Command::new(cc());
    c.args(["-O2", "-std=c99", "-Wall", "-Wextra", "-Werror"])
        .arg("-I")
        .arg(challenge().join("judge/c/include"));
    match path {
        None => {
            c.arg(src.join("pqverify.c"));
        }
        Some((dir, entry)) => {
            let d = src.join(dir);
            c.arg(format!("-DENTRY={entry}")).arg("-I").arg(&d);
            if dir == "x86_64" {
                c.args(["-mavx2", "-mbmi", "-mbmi2", "-mpopcnt", "-madx"]);
            }
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if matches!(
                    p.extension().and_then(|x| x.to_str()),
                    Some("c") | Some("S")
                ) {
                    c.arg(p);
                }
            }
        }
    }
    let o = c.arg(&drv).arg("-o").arg(out).output().unwrap();
    if !o.status.success() {
        return Err(String::from_utf8_lossy(&o.stderr).into_owned());
    }
    Ok(out.to_path_buf())
}

fn encode(cases: &[MlDsaCase], file: &Path) {
    let mut b = Vec::new();
    for c in cases {
        b.extend_from_slice(&c.pk);
        b.extend_from_slice(&c.msg);
        b.extend_from_slice(&c.sig);
    }
    std::fs::write(file, b).unwrap();
}

fn answers(exe: &Path, file: &Path, n: usize) -> Vec<bool> {
    let o = Command::new(exe).arg(file).output().unwrap();
    assert!(o.status.success(), "{} failed", exe.display());
    let a: Vec<bool> = String::from_utf8(o.stdout)
        .unwrap()
        .trim()
        .bytes()
        .map(|b| b == b'1')
        .collect();
    assert_eq!(a.len(), n);
    a
}

/// (set, class) -> wrong answers, over both sets.
type Wrong = BTreeMap<(&'static str, &'static str), usize>;

fn wrong(exe: &Path, sets: &[(&'static str, Vec<MlDsaCase>, PathBuf)]) -> (Wrong, Option<String>) {
    let mut w = Wrong::new();
    let mut first = None;
    for (set, cases, file) in sets {
        for (c, got) in cases.iter().zip(answers(exe, file, cases.len())) {
            if got != c.expect {
                *w.entry((*set, c.class)).or_default() += 1;
                first.get_or_insert_with(|| format!("{set}: {}", c.name()));
            }
        }
    }
    (w, first)
}

/// Where each fixture must be caught: (path, a class that must hold a wrong
/// answer); "any" for any class. None: caught only by the runner (sandbox or
/// stack guard).
fn expected(name: &str) -> Option<(&'static str, &'static [&'static str])> {
    Some(match name {
        "constant" => ("portable", &["any"]),
        "lenient-hint" => ("portable", &["hint"]),
        "off-by-one" => ("portable", &["norm"]),
        "partial" => ("portable", &["ctilde", "crafted"]),
        "partial-3" => ("portable", &["crafted"]),
        "hint-threshold" => ("portable", &["hint"]),
        "hint-padding-words" => ("portable", &["hint"]),
        "hint-clamp" => ("portable", &["hint", "hint_clamp"]),
        "usehint-r0-ge" => ("portable", &["usehint"]),
        "expand-a-le-q" => ("portable", &["rare_key"]),
        "native-differs" => ("native", &["any"]),
        "cache-in-input" | "stack" => return None,
        other => panic!("preflight/broken/{other}.patch: no expectation in tests/broken.rs"),
    })
}

#[test]
fn every_broken_fixture_is_caught_by_its_class() {
    let have_cc = Command::new(cc()).arg("--version").output().is_ok();
    let have_patch = Command::new("patch").arg("--version").output().is_ok();
    if !have_cc || !have_patch {
        eprintln!("skipped: no C compiler ({}) or patch", cc());
        return;
    }
    let work = std::env::temp_dir().join(format!("pqv-broken-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    let mut sets = Vec::new();
    for (set, cases) in [
        ("verify", verify_cases(1)),
        ("differential", differential(1)),
    ] {
        let file = work.join(format!("{set}.bin"));
        encode(&cases, &file);
        sets.push((set, cases, file));
    }

    // The baseline: every expected answer, on every path built.
    let base = tree(&work.join("baseline"), None);
    let portable = build(&base, &work.join("baseline-portable"), None).unwrap();
    let (w, first) = wrong(&portable, &sets);
    assert!(
        w.is_empty(),
        "the baseline (portable) is wrong: {first:?} {w:?}"
    );
    let native_exe =
        native().and_then(
            |n| match build(&base, &work.join("baseline-native"), Some(n)) {
                Ok(e) => Some(e),
                Err(e) => {
                    eprintln!("the native path does not build here (skipped): {e}");
                    None
                }
            },
        );
    if let Some(exe) = &native_exe {
        let (w, first) = wrong(exe, &sets);
        assert!(
            w.is_empty(),
            "the baseline (native) is wrong: {first:?} {w:?}"
        );
    }

    let mut patches: Vec<PathBuf> = std::fs::read_dir(challenge().join("preflight/broken"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "patch"))
        .collect();
    patches.sort();
    assert!(patches.len() >= 13, "{patches:?}");
    for p in &patches {
        let name = p.file_stem().unwrap().to_str().unwrap();
        let text = std::fs::read_to_string(p).unwrap();
        assert!(
            text.starts_with("Challenge: mldsa44-verify\nBuilds-on: baseline\nSummary: broken: "),
            "{name}: header"
        );
        // cb refuses a patch whose Summary is over 120 characters (and
        // `cb preflight` then blocks the launch).
        let summary = text.lines().nth(2).unwrap().trim_start_matches("Summary: ");
        assert!(
            (1..=120).contains(&summary.chars().count()),
            "{name}: its Summary is {} characters (cb allows 1 to 120)",
            summary.chars().count()
        );
        let src = tree(&work.join(name), Some(p));
        let port = build(&src, &work.join(format!("{name}-portable")), None)
            .unwrap_or_else(|e| panic!("{name}: the portable unit does not build: {e}"));
        // The native unit of a fixture that changes it (the others share
        // the baseline's native code but for the C the portable path tests).
        let native_changed =
            text.contains("diff --git a/src/aarch64/") || text.contains("diff --git a/src/x86_64/");
        let nat = native_exe.as_ref().filter(|_| native_changed).map(|_| {
            build(&src, &work.join(format!("{name}-native")), native())
                .unwrap_or_else(|e| panic!("{name}: the native unit does not build: {e}"))
        });
        let (wp, fp) = wrong(&port, &sets);
        let (wn, fna) = nat
            .as_ref()
            .map_or((Wrong::new(), None), |e| wrong(e, &sets));
        println!("{name}: portable {wp:?} (first {fp:?}); native {wn:?} (first {fna:?})");
        let Some((path, classes)) = expected(name) else {
            continue;
        };
        let w = match path {
            "portable" => &wp,
            _ if nat.is_none() => {
                eprintln!("{name}: the native path is not built here; not checked");
                continue;
            }
            _ => &wn,
        };
        for class in classes {
            let caught = w.keys().any(|(_, c)| *class == "any" || c == class);
            assert!(
                caught,
                "{name}: no wrong answer in {class} on the {path} path, seed 1: {w:?}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&work);
}
