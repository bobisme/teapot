//! bn-1ct1r: a test that needs a facility the host lacks skips locally and
//! fails where every test is required. The role below needs the IPv6
//! loopback; the tests run it with the facility hidden
//! (`TEAPOT_TEST_HIDE_FACILITY`), under each setting, and read its exit
//! status, its stderr and the skip log.

use std::path::Path;
use std::process::Output;

use teapot_test_support::facility::{
    ALLOW_ENV, BROWSER_TESTS_ENV, Facility, HIDE_ENV, LOG_ENV, REQUIRE_ENV, SKIP_LINE, has,
    needs_for_qualification, probe,
};
use teapot_test_support::{exit_with_parent, role_command};

const ROLE: &str = "role_needs_ipv6";
const SUITE_ROLE: &str = "role_qualifies_ipv6";
/// The switch of the role's made-up qualification suite.
const SUITE_ENV: &str = "TEAPOT_TEST_SUITE_REQUIRE_ALL";
/// Printed by the role when it went past the check.
const RAN: &str = "the role ran past the facility check";

#[test]
#[ignore = "a role of the facility tests, run by them"]
fn role_needs_ipv6() {
    exit_with_parent();
    if !has(Facility::Ipv6Loopback) {
        return;
    }
    println!("{RAN}");
}

#[test]
#[ignore = "a role of the facility tests, run by them"]
fn role_qualifies_ipv6() {
    exit_with_parent();
    let found = probe(Facility::Ipv6Loopback);
    if needs_for_qualification(SUITE_ENV, Facility::Ipv6Loopback, found).is_none() {
        return;
    }
    println!("{RAN}");
}

/// Runs the role with `vars` set and the settings of this run cleared, the
/// skip log at `log`.
fn run(vars: &[(&str, &str)], log: &Path) -> Output {
    run_role(ROLE, vars, log)
}

fn run_role(role: &str, vars: &[(&str, &str)], log: &Path) -> Output {
    let mut command = role_command(role);
    command.args(["--ignored", "--nocapture"]);
    for var in [
        REQUIRE_ENV,
        BROWSER_TESTS_ENV,
        ALLOW_ENV,
        HIDE_ENV,
        SUITE_ENV,
    ] {
        command.env_remove(var);
    }
    command.env(LOG_ENV, log).envs(vars.iter().copied());
    command.output().expect("the role runs")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn a_hidden_facility_skips_locally_with_one_line_and_one_log_entry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let log = dir.path().join("skips.log");
    let out = run(&[(HIDE_ENV, "ipv6")], &log);
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert!(!stdout.contains(RAN), "{stdout}");
    let lines: Vec<&str> = stderr
        .lines()
        .filter(|l| l.starts_with(SKIP_LINE))
        .collect();
    assert_eq!(
        lines,
        [format!(
            "{SKIP_LINE} {ROLE}: needs ipv6: hidden by {HIDE_ENV}"
        )],
        "{stderr}"
    );
    let logged = std::fs::read_to_string(&log).expect("the skip log");
    assert_eq!(logged, format!("ipv6\t{ROLE}\thidden by {HIDE_ENV}\n"));
}

#[test]
fn a_hidden_facility_fails_when_every_test_is_required() {
    for required in [(REQUIRE_ENV, "1"), (BROWSER_TESTS_ENV, "1")] {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("skips.log");
        let out = run(&[(HIDE_ENV, "ipv6"), required], &log);
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        assert!(!out.status.success(), "{required:?}: {stdout}\n{stderr}");
        assert!(!stdout.contains(RAN), "{stdout}");
        assert!(
            stderr.contains(&format!(
                "{ROLE} needs ipv6, which is missing here: hidden by"
            )),
            "{required:?}: {stderr}"
        );
        assert!(!log.exists(), "a failure is not a skip");
    }
}

#[test]
fn a_facility_allowed_to_be_missing_skips_even_when_required() {
    let dir = tempfile::tempdir().expect("tempdir");
    let log = dir.path().join("skips.log");
    let out = run(
        &[
            (HIDE_ENV, "ipv6"),
            (REQUIRE_ENV, "1"),
            (ALLOW_ENV, "sshd, ipv6"),
        ],
        &log,
    );
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert!(
        stderr.contains(&format!("{SKIP_LINE} {ROLE}: needs ipv6")),
        "{stderr}"
    );
    assert!(log.exists());
}

/// Review th-2a5mjo: a qualification suite's client fails under its own
/// switch alone, and under REQUIRE or `just browser-tests` even when the
/// allow list names it; an ordinary local run still skips it.
#[test]
fn a_qualification_client_fails_under_its_switch_and_ignores_the_allow_list() {
    let failing: [&[(&str, &str)]; 4] = [
        &[(SUITE_ENV, "1")],
        &[(SUITE_ENV, "yes"), (ALLOW_ENV, "ipv6")],
        &[(REQUIRE_ENV, "1"), (ALLOW_ENV, "ipv6")],
        &[(BROWSER_TESTS_ENV, "1"), (ALLOW_ENV, "ipv6")],
    ];
    for vars in failing {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("skips.log");
        let mut all = vec![(HIDE_ENV, "ipv6")];
        all.extend_from_slice(vars);
        let out = run_role(SUITE_ROLE, &all, &log);
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        assert!(!out.status.success(), "{vars:?}: {stdout}\n{stderr}");
        assert!(
            stderr.contains("A qualification suite requires every client"),
            "{vars:?}: {stderr}"
        );
        assert!(!log.exists(), "{vars:?}: a failure is not a skip");
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let log = dir.path().join("skips.log");
    let out = run_role(SUITE_ROLE, &[(HIDE_ENV, "ipv6")], &log);
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert!(
        stderr.contains(&format!("{SKIP_LINE} {SUITE_ROLE}: needs ipv6")),
        "{stderr}"
    );
}

/// An ordinary facility named in the allow list fails under `just
/// browser-tests` anyway: there every skip fails.
#[test]
fn the_allow_list_does_not_apply_under_browser_tests() {
    let dir = tempfile::tempdir().expect("tempdir");
    let log = dir.path().join("skips.log");
    let out = run(
        &[
            (HIDE_ENV, "ipv6"),
            (BROWSER_TESTS_ENV, "1"),
            (ALLOW_ENV, "ipv6"),
        ],
        &log,
    );
    assert!(!out.status.success(), "{}", text(&out.stderr));
}

/// Without the hide the role runs on: the check passes a facility that is
/// here, required or not, and logs nothing. (A host without an IPv6
/// loopback skips this test itself.)
#[test]
fn a_facility_that_is_here_runs_the_test() {
    if !has(Facility::Ipv6Loopback) {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let log = dir.path().join("skips.log");
    for vars in [&[][..], &[(REQUIRE_ENV, "1")][..]] {
        let out = run(vars, &log);
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        assert!(out.status.success(), "{vars:?}: {stdout}\n{stderr}");
        assert!(stdout.contains(RAN), "{vars:?}: {stdout}");
        assert!(!stderr.contains(SKIP_LINE), "{stderr}");
    }
    assert!(!log.exists());
}

/// Every facility has its own name, so the allow list and the log say which.
#[test]
fn facility_names_are_distinct() {
    let mut names: Vec<&str> = Facility::ALL.iter().map(|f| f.name()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), Facility::ALL.len());
}
