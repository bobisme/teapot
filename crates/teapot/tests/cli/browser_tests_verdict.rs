//! bn-2g45: the count and the verdict of `just browser-tests`.
//!
//! The first nightly run failed with every test passing: the script counted
//! results by matching nextest's text, and on a CI runner that text carries
//! colour codes (`ESC[32;1m PASS ESC[0m ...`), so it counted 0 passed and called
//! it a drifted name rule. The script now reads nextest's XML test report
//! (`scripts/browser-tests-verdict.sh`), which has no colour whatever the
//! terminal. These tests feed the verdict script committed XML test reports (the
//! shape of the runner's real run: 14 tests, 14 passed) and the exit status and
//! "cannot run here" lines `scripts/browser-tests.sh` passes it. No browser.

use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/cli/browser_tests_verdict_fixtures")
        .join(name)
}

struct Verdict {
    code: i32,
    out: String,
    err: String,
}

/// Run the verdict script on a report, nextest's exit status and the tests it
/// left out. `allow` is `BROWSER_TESTS_ALLOW_UNSUPPORTED`; the colour variables are
/// set to what a CI runner sets, to show they change nothing.
fn verdict(junit: &str, nextest_exit: i32, cannot: &[&str], allow: bool) -> Verdict {
    let mut cmd = Command::new("bash");
    cmd.arg(root().join("scripts/browser-tests-verdict.sh"))
        .arg(fixture(junit))
        .arg(nextest_exit.to_string())
        .args(cannot)
        .env("CARGO_TERM_COLOR", "always")
        .env("CLICOLOR_FORCE", "1")
        .env_remove("NO_COLOR")
        .env_remove("BROWSER_TESTS_ALLOW_UNSUPPORTED");
    if allow {
        cmd.env("BROWSER_TESTS_ALLOW_UNSUPPORTED", "1");
    }
    let o = cmd.output().expect("run the verdict script");
    Verdict {
        code: o.status.code().expect("exit code"),
        out: String::from_utf8_lossy(&o.stdout).into_owned(),
        err: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

const PLAYPEN: &str = "real_chromium_under_playpen: no playpen";

#[test]
fn fourteen_passed_is_ok_and_counted() {
    // The runner's run: 14 passed, and the playpen test left out of the run.
    let v = verdict("fourteen_passed.xml", 0, &[PLAYPEN], true);
    assert_eq!(v.code, 0, "{}{}", v.out, v.err);
    assert!(
        v.out
            .contains("14 ran, 14 passed, 0 failed, 0 skipped; 1 cannot run here"),
        "{}",
        v.out
    );
    assert!(
        v.out
            .contains("PASS [  18.846s] browser::real_chromium_loads_a_page_with_its_sandbox_on"),
        "{}",
        v.out
    );
    assert!(
        v.out
            .contains("cannot run here: real_chromium_under_playpen"),
        "{}",
        v.out
    );
    assert!(v.err.is_empty(), "{}", v.err);
}

#[test]
fn fourteen_passed_with_nothing_left_out_is_ok() {
    let v = verdict("fourteen_passed.xml", 0, &[], false);
    assert_eq!(v.code, 0, "{}{}", v.out, v.err);
    assert!(v.out.contains("14 passed"), "{}", v.out);
    assert!(v.out.contains("browser-tests: ok"), "{}", v.out);
}

#[test]
fn one_failed_test_fails_the_run() {
    // Even if nextest's own status were lost, the report's failure counts.
    for status in [100, 0] {
        let v = verdict("one_failed.xml", status, &[], true);
        assert_eq!(v.code, 1, "{}{}", v.out, v.err);
        assert!(v.out.contains("13 passed, 1 failed"), "{}", v.out);
        assert!(v.out.contains("FAIL ["), "{}", v.out);
        assert!(v.err.contains("a test failed"), "{}", v.err);
    }
}

#[test]
fn zero_matched_is_the_drift_message() {
    let v = verdict("zero_matched.xml", 0, &[], true);
    assert_eq!(v.code, 1, "{}{}", v.out, v.err);
    assert!(
        v.err.contains(
            "no test matched *real_chromium_*; the rule and the tests have drifted apart"
        ),
        "{}",
        v.err
    );
}

#[test]
fn a_test_that_cannot_run_here_fails_unless_allowed() {
    let denied = verdict("one_passed.xml", 0, &[PLAYPEN], false);
    assert_eq!(denied.code, 1, "{}{}", denied.out, denied.err);
    assert!(
        denied.err.contains("1 test(s) cannot run here"),
        "{}",
        denied.err
    );

    let allowed = verdict("one_passed.xml", 0, &[PLAYPEN], true);
    assert_eq!(allowed.code, 0, "{}{}", allowed.out, allowed.err);
    assert!(
        allowed
            .out
            .contains("1 test(s) cannot run here (BROWSER_TESTS_ALLOW_UNSUPPORTED=1)"),
        "{}",
        allowed.out
    );
}

#[test]
fn nextest_failing_with_a_clean_report_fails() {
    // A build error or a killed run: status non-zero, no failed test in the report.
    let v = verdict("one_passed.xml", 101, &[], true);
    assert_eq!(v.code, 1, "{}{}", v.out, v.err);
}

#[test]
fn a_missing_report_fails_and_says_so() {
    let v = verdict("no-such-report.xml", 0, &[], true);
    assert_eq!(v.code, 1, "{}{}", v.out, v.err);
    assert!(v.err.contains("no JUnit report"), "{}", v.err);
}
