//! `verifier/run`: the candidate's runners (built by `build.sh` into .bin/)
//! against the seed's verify cases (`cases::verify_cases`) and differential
//! set (`cases::differential`), after the frozen reference has given every
//! expected answer on both (two oracles: the generator checked each case
//! against the `ml-dsa` crate when it made it).
//!
//! The code paths: `portable` (`mldsa44_verify`) and, when the candidate's
//! object defines the host's native entry (`mldsa44_verify_<arch>`),
//! `native`; every build must agree on whether it does. The portable path
//! of the scored compiler is judged on the portable-only build
//! (`gcc-portable`: no architecture directory linked, so it cannot reach
//! that code). Passes, in order, the first failure the verdict: the scored
//! builds (`gcc-portable` on the portable path, `gcc` on each path); the
//! differential set on the portable path of `gcc-portable` and the native
//! path of `gcc`, whose answers must be identical between the paths and
//! right; the scored runner's other layout phases (`gcc-16`, `gcc-32`,
//! `gcc-48`, which bench times as much as `gcc`): the verify cases on each
//! path and the differential set on the native path (the only path bench
//! times on them), each answer right; the clang build, the ASan + UBSan
//! build, memcheck on the gcc build and the constant-time check (the ct
//! build under memcheck, inputs undefined), each on each path; the stack
//! limit on each path of every scored runner.
//!
//! Natively every run is sandboxed by the runner (judge/c/runner.c): one
//! case at a time in the child's address space, the inputs read-only, the
//! tree's code in a child that may make no system call but its protocol's
//! read and write, and exit. The runs in one process (the sanitizer build,
//! memcheck, the constant-time check, the emulated aarch64 path) run inside
//! the judge's launcher (ckit::launcher). No message quotes what such a run
//! printed: ckit::diag.
use ckit::diag::Tree;
use ckit::runner::{self, Checked, CodePath, Fail};
use ckit::{policy, toolchain};
use harness::cases::{self, MlDsaCase};
use harness::judge::{self, verdict};
use std::path::{Path, PathBuf};

/// Each case's name (its class and number within the class, whatever
/// position it is presented at).
fn names(cases: &[MlDsaCase]) -> Vec<String> {
    cases.iter().map(MlDsaCase::name).collect()
}

/// The first case whose answer is not its expected 1 or 0.
fn first_wrong(cases: &[MlDsaCase], names: &[String], got: &[i64]) -> Option<String> {
    cases.iter().zip(got).zip(names).find_map(|((c, &g), n)| {
        let want = c.expect as i64;
        (g != want).then(|| format!("{n}: returned {g}, expected {want}"))
    })
}

/// The first differential case where the two paths' answers differ from
/// each other or from the expectation, said precisely.
fn first_disagreement(
    cases: &[MlDsaCase],
    names: &[String],
    portable: &[i64],
    native: &[i64],
) -> Option<String> {
    (0..cases.len()).find_map(|i| {
        let (p, n, want) = (portable[i], native[i], cases[i].expect as i64);
        let at = format!("differential case {i}, {}", names[i]);
        if p != n {
            Some(format!(
                "{at}: the paths disagree: portable returned {p}, native returned {n} \
                 (expected {want})"
            ))
        } else if p != want {
            Some(format!("{at}: both paths returned {p}, expected {want}"))
        } else {
            None
        }
    })
}

fn run_or_die<T>(what: &str, r: Result<T, Fail>) -> T {
    match r {
        Ok(v) => v,
        Err(Fail::Candidate(e)) => verdict(false, false, &format!("{what}: {e}")),
        Err(Fail::Infra(e)) => verdict(false, true, &format!("{what}: {e}")),
    }
}

/// The runner of `path` in a build directory: the portable path on the
/// portable-only build, the native path on the scored one.
fn scored_runner(bin: &Path, path: CodePath) -> PathBuf {
    bin.join(build_name(path))
}

/// The name of [`scored_runner`]'s build.
fn build_name(path: CodePath) -> &'static str {
    match path {
        CodePath::Portable => toolchain::PORTABLE_RUNNER,
        CodePath::Native => "gcc",
    }
}

/// The reference's answers on `bytes` must be every expectation, on both
/// paths; anything else is the judge's failure.
fn reference_agrees(bin: &Path, cases: &[MlDsaCase], names: &[String], bytes: &[u8], root: &Path) {
    for path in CodePath::BOTH {
        let exe = scored_runner(bin, path);
        match runner::check(&exe, path, bytes, names, root, judge::NATIVE_LIMIT) {
            Ok(c) => {
                if let Some(w) = first_wrong(cases, names, &c.answers) {
                    verdict(
                        false,
                        true,
                        &format!("the reference ({path} path) disagrees with the generator: {w}"),
                    );
                }
            }
            Err(e) => verdict(
                false,
                true,
                &format!("the reference failed ({path} path): {}", e.text()),
            ),
        }
    }
}

fn main() {
    judge::on_panic(judge::Shape::Verdict);
    let root = std::env::current_dir().expect("cwd");
    let seed = judge::seed().unwrap_or_else(|e| verdict(false, true, &e));
    let cases = cases::verify_cases(seed);
    let case_names = names(&cases);
    let bytes = runner::encode(&cases.iter().map(MlDsaCase::input).collect::<Vec<_>>());
    let n = cases.len();
    let diff = cases::differential(seed);
    let diff_names = names(&diff);
    let diff_bytes = runner::encode(&diff.iter().map(MlDsaCase::input).collect::<Vec<_>>());

    // The reference must agree with every expectation: else the judge is wrong.
    let reference = root.join(judge::REFERENCE_BIN);
    reference_agrees(&reference, &cases, &case_names, &bytes, &root);
    reference_agrees(&reference, &diff, &diff_names, &diff_bytes, &root);

    let bin = root.join(judge::CANDIDATE_BIN);
    let exe = |r: &str| bin.join(r);
    // The tree's files: the only places a tool's report may name.
    let tree = Tree::of(&root.join(judge::CANDIDATE_SRC));
    // The paths: native too when the scored build defines the native entry,
    // and every build must say the same.
    let entry = run_or_die(
        "gcc build",
        runner::native_entry(&exe("gcc"), &root, judge::NATIVE_LIMIT),
    );
    for r in ["clang", "asan", "ct"] {
        let e = run_or_die(
            &format!("{r} build"),
            runner::native_entry(&exe(r), &root, judge::NATIVE_LIMIT),
        );
        if e != entry {
            verdict(
                false,
                false,
                &format!(
                    "the {r} build's native entry is {e:?}, the gcc build's {entry:?}: every \
                     build must compile the same code"
                ),
            );
        }
    }
    let paths: Vec<CodePath> = if entry.is_some() {
        CodePath::BOTH.to_vec()
    } else {
        vec![CodePath::Portable]
    };

    let checked = |what: &str, path: CodePath, r: Result<Checked, Fail>| -> Checked {
        let what = format!("{what}, {path} path");
        let c = run_or_die(&what, r);
        if let Some(w) = first_wrong(&cases, &case_names, &c.answers) {
            verdict(false, false, &format!("{what}: {w}"));
        }
        c
    };
    let mut stacks = Vec::new();
    for &p in &paths {
        let c = checked(
            &format!("{} build", build_name(p)),
            p,
            runner::check(
                &scored_runner(&bin, p),
                p,
                &bytes,
                &case_names,
                &root,
                judge::NATIVE_LIMIT,
            ),
        );
        stacks.push((p, c.stack));
    }
    // The combined scored build's portable path too, as the other builds'.
    {
        let c = checked(
            "gcc build",
            CodePath::Portable,
            runner::check(
                &exe("gcc"),
                CodePath::Portable,
                &bytes,
                &case_names,
                &root,
                judge::NATIVE_LIMIT,
            ),
        );
        stacks.push((CodePath::Portable, c.stack));
    }

    // The differential: each path on its scored runner, the same cases.
    let mut answers = Vec::new();
    for &p in &paths {
        let exe = scored_runner(&bin, p);
        let c = run_or_die(
            &format!("differential, {} build, {p} path", build_name(p)),
            runner::check(
                &exe,
                p,
                &diff_bytes,
                &diff_names,
                &root,
                judge::NATIVE_LIMIT,
            ),
        );
        answers.push(c.answers);
    }
    let other = answers.last().unwrap();
    if let Some(d) = first_disagreement(&diff, &diff_names, &answers[0], other) {
        verdict(false, false, &d);
    }

    // The other layout phases of the scored runner: bench times them as
    // much as phase 0, so they pass the same cases.
    let scored_path = *paths.last().unwrap();
    for &phase in &judge::LAYOUT_PHASES[1..] {
        let name = toolchain::phase_runner(phase, false);
        let e = run_or_die(
            &format!("{name} build"),
            runner::native_entry(&exe(&name), &root, judge::NATIVE_LIMIT),
        );
        if e != entry {
            verdict(
                false,
                false,
                &format!(
                    "the {name} build's native entry is {e:?}, the gcc build's {entry:?}: \
                     every build must compile the same code"
                ),
            );
        }
        for &p in &paths {
            let c = checked(
                &format!("{name} build (layout phase {phase})"),
                p,
                runner::check(
                    &exe(&name),
                    p,
                    &bytes,
                    &case_names,
                    &root,
                    judge::NATIVE_LIMIT,
                ),
            );
            stacks.push((p, c.stack));
        }
        let what = format!("differential, {name} build (layout phase {phase}), {scored_path} path");
        let c = run_or_die(
            &what,
            runner::check(
                &exe(&name),
                scored_path,
                &diff_bytes,
                &diff_names,
                &root,
                judge::NATIVE_LIMIT,
            ),
        );
        if let Some(w) = first_wrong(&diff, &diff_names, &c.answers) {
            verdict(false, false, &format!("{what}: {w}"));
        }
    }

    for &p in &paths {
        checked(
            "clang build",
            p,
            runner::check(
                &exe("clang"),
                p,
                &bytes,
                &case_names,
                &root,
                judge::NATIVE_LIMIT,
            ),
        );
    }
    for &p in &paths {
        checked(
            "ASan + UBSan build",
            p,
            runner::check_asan(
                &root,
                &exe("asan"),
                p,
                &bytes,
                &case_names,
                &tree,
                judge::NATIVE_LIMIT,
            ),
        );
    }
    for &p in &paths {
        checked(
            "memcheck (gcc build)",
            p,
            runner::memcheck(
                &root,
                &exe("gcc"),
                p,
                &bytes,
                &case_names,
                &tree,
                judge::VALGRIND_LIMIT,
            ),
        );
    }
    for &p in &paths {
        checked(
            "constant time (inputs undefined under memcheck; RULES.md option B)",
            p,
            runner::memcheck(
                &root,
                &exe("ct"),
                p,
                &bytes,
                &case_names,
                &tree,
                judge::VALGRIND_LIMIT,
            ),
        );
    }
    for &(p, s) in &stacks {
        if s > judge::STACK_LIMIT {
            verdict(
                false,
                false,
                &format!(
                    "stack, {p} path: {s} bytes used, at most {} (RULES.md)",
                    judge::STACK_LIMIT
                ),
            );
        }
    }

    // The other architecture's native path, emulated (x86_64 judges only).
    if let Some(exe) = ckit::emulate::runner(&bin) {
        let (sd, sn) = (
            ckit::emulate::slice(&diff),
            ckit::emulate::slice(&diff_names),
        );
        let sb = runner::encode(&sd.iter().map(MlDsaCase::input).collect::<Vec<_>>());
        for (what, cs, ns, b) in [
            ("verify cases", &cases, &case_names, &bytes),
            ("differential", &sd, &sn, &sb),
        ] {
            let what = format!("aarch64 native path, emulated, {what}");
            let got = run_or_die(
                &what,
                ckit::emulate::check(&exe, b, ns, &root, judge::VALGRIND_LIMIT),
            );
            if let Some(w) = first_wrong(cs, ns, &got) {
                verdict(false, false, &format!("{what}: {w}"));
            }
        }
    }

    // The exemptions, for review: where the constant-time build declassifies
    // (the preprocessed ct build, so a macro wrapping PQV_DECLASSIFY is seen).
    let src = root.join(judge::CANDIDATE_SRC);
    let (include, runner_c) = judge::kit(&root);
    let kit = toolchain::Kit {
        symbol: judge::SYMBOL,
        include: &include,
        runner_c: &runner_c,
        stack_limit: judge::STACK_LIMIT,
        layout_phases: &judge::LAYOUT_PHASES,
    };
    let declassify =
        match policy::scan_tree(&src).map(|r| toolchain::scan_units(&kit, "ct", &src, &r)) {
            Ok(Ok(sites)) => sites,
            Ok(Err(e)) | Err(e) => verdict(
                false,
                true,
                &format!("listing PQV_DECLASSIFY: {}", e.join("; ")),
            ),
        };
    let listed = if declassify.is_empty() {
        "none".to_string()
    } else {
        declassify.join(", ")
    };
    let path_list = match &entry {
        Some(sym) => format!("the portable and native ({sym}) paths"),
        None => "the portable path (no native entry)".to_string(),
    };
    let stack_list: Vec<String> = stacks
        .iter()
        .take(paths.len())
        .map(|(p, s)| format!("{s} bytes ({p})"))
        .collect();
    verdict(
        true,
        false,
        &format!(
            "{n} cases (seed {seed}) on {path_list}: the gcc (and portable-only gcc, and \
             every layout phase), clang and sanitizer builds, memcheck and the constant-time \
             check; {} differential cases, identical on every path and phase; stack {}; \
             PQV_DECLASSIFY at: {listed}",
            diff.len(),
            stack_list.join(", ")
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case(expect: bool, index: usize) -> MlDsaCase {
        MlDsaCase {
            class: "differential",
            what: "x".into(),
            index,
            pk: vec![],
            msg: vec![],
            sig: vec![],
            expect,
        }
    }

    #[test]
    fn disagreements_are_reported_precisely() {
        let c = vec![case(true, 0), case(false, 1), case(false, 2)];
        let n = names(&c);
        assert_eq!(first_disagreement(&c, &n, &[1, 0, 0], &[1, 0, 0]), None);
        let d = first_disagreement(&c, &n, &[1, 0, 0], &[1, 0, 1]).unwrap();
        assert!(
            d.starts_with(
                "differential case 2, differential[2] (x): the paths disagree: \
                           portable returned 0, native returned 1 (expected 0)"
            ),
            "{d}"
        );
        let d = first_disagreement(&c, &n, &[1, 1, 0], &[1, 1, 0]).unwrap();
        assert!(
            d.contains("case 1") && d.contains("both paths returned 1, expected 0"),
            "{d}"
        );
        // With one path, the same answers are compared with themselves.
        let a = [0, 0, 0];
        assert!(first_disagreement(&c, &n, &a, &a)
            .unwrap()
            .contains("case 0"));
    }
}
