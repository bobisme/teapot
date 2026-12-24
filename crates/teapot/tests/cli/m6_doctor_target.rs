//! bn-yzb1: Scoped, bounded target diagnostics against loopback fixtures.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};
use crate::interop::{World, json_lines};
use crate::m5_surface::Case;
use crate::m6_surface::{Surface, guide_commands, run_line};

pub const SURFACE: Surface = Surface {
    bone: "bn-yzb1",
    commands: &["doctor"],
    real_output: installation_doctor,
    printed_templates: &[(
        "teapot browser {}",
        "crates/teapot/tests/cli/m6_doctor_target.rs",
    )],
    printed_as_is: &[("teapot guide bot-protection", 0)],
    ..Surface::EMPTY
};

fn installation_doctor(case: &mut Case<'_>) {
    case(&["doctor"], &[0, 3]);
}

fn stamp(at: OffsetDateTime) -> String {
    at.replace_nanosecond(0)
        .expect("nanoseconds")
        .format(&Rfc3339)
        .expect("timestamp")
}

fn write_pass(world: &World, port: u16) -> std::path::PathBuf {
    let now = OffsetDateTime::now_utc();
    let text = format!(
        "format = 1\nid = \"teapot-m6-doctor-target\"\nname = \"teapot m6 doctor target tests\"\n\n\
         [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-yzb1\"\n\
         operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
         [[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{port}]\n\n\
         [ceilings]\nrequests = 32\n",
        stamp(now - time::Duration::hours(1)),
        stamp(now + time::Duration::days(1)),
    );
    let path = world.root().join("doctor.pass.toml");
    fs::write(&path, text).expect("pass");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("pass mode");
    path
}

#[cfg(feature = "impersonate")]
fn configure_hosts(world: &World, hosts: &str) {
    world.config(&format!("[proxy]\nport = 0\n[hosts]\n{hosts}"));
}

fn success(output: &std::process::Output) -> Value {
    assert_eq!(code(output), 0, "{}\n{}", stdout(output), stderr(output));
    json_lines(&stdout(output)).pop().expect("JSON envelope")
}

fn target_row(value: &Value) -> &Value {
    value["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|row| row["id"] == "target")
        .expect("target row")
}

fn backend<'a>(row: &'a Value, name: &str) -> &'a Value {
    row["target"]["backends"]
        .as_array()
        .expect("backend rows")
        .iter()
        .find(|backend| backend["backend"] == name)
        .expect("named backend")
}

fn advice_kinds(row: &Value) -> Vec<&str> {
    row["advice"].as_array().map_or_default(|rows| {
        rows.iter()
            .map(|advice| advice["type"].as_str().expect("advice type"))
            .collect()
    })
}

/// Starts the engine with `PATH` only the world's empty `bin`. `doctor
/// --target` runs the installation checks after the target, and the
/// browser-sandbox check launches any Chromium on `PATH` (a hosted CI runner
/// has Google Chrome) for up to 30 s: that time would be counted against the
/// target's deadline (bn-1968).
fn start_engine(world: &World, extra: &[&str]) -> Value {
    let bin = world.root().join("bin");
    world.start_engine(&[("PATH", &bin)], extra)
}

/// The detail of the check `id` in a doctor result.
fn check_detail<'a>(value: &'a Value, id: &str) -> &'a str {
    value["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|row| row["id"] == id)
        .and_then(|row| row["detail"].as_str())
        .unwrap_or_else(|| panic!("no {id} check: {value:#}"))
}

fn doctor(world: &World, url: &str, extra: &[&str]) -> std::process::Output {
    let mut args = vec!["doctor", "--target", url, "--json"];
    args.extend_from_slice(extra);
    world.run(&args)
}

/// A doctor run that its target's deadline ended.
struct PastDeadline {
    testbed: Testbed,
    value: Value,
    deadline: Duration,
    took: Duration,
}

/// Runs doctor against `path` on `host`, which never ends its answer to the
/// `requests`th request, so the run lasts as long as its deadline. That is
/// 1 s. A longer one is tried only when the set-up was not reached: the
/// machine was too slow for that many requests to get to the target in time.
/// Nothing is asserted of such a run but its exit code, so no assertion is
/// tried again.
fn past_deadline(host: &str, path: &str, extra: &[&str], requests: u64) -> PastDeadline {
    let mut secs = 1;
    loop {
        let world = World::new();
        world.config(&format!(
            "[proxy]\nport = 0\nupstream-response-timeout-secs = {secs}\n[hosts]\n\"localhost\" = \"127.0.0.1\"\n",
        ));
        let testbed = Testbed::start().expect("testbed");
        let port = testbed.https_addr().port();
        let pass = write_pass(&world, port);
        start_engine(
            &world,
            &["--pass", pass.to_str().expect("pass path"), "--insecure"],
        );
        assert_eq!(code(&world.run(&["scope", "add", host])), 0);
        let began = Instant::now();
        let output = doctor(&world, &format!("https://{host}:{port}{path}"), extra);
        let took = began.elapsed();
        world.stop_engine();
        assert_eq!(code(&output), 3, "{}\n{}", stdout(&output), stderr(&output));
        let reached = testbed.recorder().request_count();
        if reached >= requests || secs == 30 {
            return PastDeadline {
                testbed,
                value: json_lines(&stdout(&output)).pop().expect("result envelope"),
                deadline: Duration::from_secs(secs),
                took,
            };
        }
        eprintln!("set-up not reached: {reached} of {requests} requests within {secs} s");
        secs = if secs == 1 { 8 } else { 30 };
    }
}

fn requests_spent(world: &World) -> u64 {
    let shown = success(&world.run(&["pass", "show", "--json"]));
    shown["pass"]["ceilings"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["counter"] == "requests"))
        .and_then(|row| row["spent"].as_u64())
        .unwrap_or_else(|| panic!("no request ceiling: {shown:#}"))
}

fn response_bytes(testbed: &Testbed) -> u64 {
    testbed
        .recorder()
        .connections()
        .iter()
        .map(|connection| connection.bytes_out)
        .sum()
}

fn fixture_url(testbed: &Testbed, path: &str) -> String {
    format!("https://127.0.0.1:{}{path}", testbed.https_addr().port())
}

#[cfg(feature = "impersonate")]
fn fixture_hostname_url(testbed: &Testbed, path: &str) -> String {
    format!("https://localhost:{}{path}", testbed.https_addr().port())
}

#[test]
fn scope_refusal_and_dry_run_are_zero_traffic() {
    let world = World::new();
    let testbed = Testbed::start().expect("testbed");
    let pass = write_pass(&world, testbed.https_addr().port());
    start_engine(
        &world,
        &["--pass", pass.to_str().expect("pass path"), "--insecure"],
    );
    let url = fixture_url(&testbed, "/app/challenge/fingerprint");

    let refused = doctor(&world, &url, &[]);
    assert_eq!(code(&refused), 4, "{}", stderr(&refused));
    let error = json_lines(&stderr(&refused)).pop().expect("error envelope");
    assert_eq!(error["error"]["reason"], "out-of-scope");
    assert!(
        error["error"]["fix"]
            .as_str()
            .expect("scope fix")
            .contains("teapot scope add 127.0.0.1")
    );
    assert_eq!(testbed.recorder().request_count(), 0);

    let scoped = world.run(&["scope", "add", "127.0.0.1"]);
    assert_eq!(code(&scoped), 0, "{}", stderr(&scoped));
    let spent_before = requests_spent(&world);
    let dry = success(&doctor(&world, &url, &["--fingerprint-trial", "--dry-run"]));
    let row = target_row(&dry);
    assert_eq!(row["target"]["dry_run"], true);
    assert_eq!(row["target"]["requests"], 1);
    let impersonate = backend(row, "impersonate");
    assert_eq!(impersonate["request_planned"], false);
    assert_eq!(
        advice_kinds(impersonate),
        if cfg!(feature = "impersonate") {
            vec!["loopback-hostname-needed"]
        } else {
            vec!["backend-unavailable"]
        }
    );
    assert!(
        row["detail"]
            .as_str()
            .expect("detail")
            .contains("nothing was sent or spent")
    );
    assert_eq!(testbed.recorder().request_count(), 0);
    assert_eq!(requests_spent(&world), spent_before, "dry run spent a unit");

    world.stop_engine();
}

#[cfg(feature = "impersonate")]
#[test]
fn non_loopback_and_mixed_answers_are_refused_before_any_request() {
    for (name, addresses) in [
        ("outside.test", "\"192.0.2.1\""),
        ("mixed.test", "[\"127.0.0.1\", \"192.0.2.1\"]"),
    ] {
        let world = World::new();
        configure_hosts(&world, &format!("\"{name}\" = {addresses}\n"));
        let testbed = Testbed::start().expect("testbed");
        let pass = write_pass(&world, testbed.https_addr().port());
        start_engine(
            &world,
            &["--pass", pass.to_str().expect("pass path"), "--insecure"],
        );
        assert_eq!(code(&world.run(&["scope", "add", name])), 0);
        let url = format!(
            "https://{name}:{}/app/challenge/fingerprint",
            testbed.https_addr().port()
        );
        let refused = doctor(&world, &url, &["--fingerprint-trial"]);
        assert_eq!(code(&refused), 4, "{}", stderr(&refused));
        let error = json_lines(&stderr(&refused)).pop().expect("error envelope");
        assert_eq!(error["error"]["reason"], "fingerprint-trial-not-loopback");
        assert_eq!(
            testbed.recorder().request_count(),
            0,
            "failed containment sent to {name}"
        );
        world.stop_engine();
    }
}

#[test]
fn native_preflight_classifies_fingerprint_challenge_and_advises() {
    let world = World::new();
    let testbed = Testbed::start().expect("testbed");
    let pass = write_pass(&world, testbed.https_addr().port());
    start_engine(
        &world,
        &["--pass", pass.to_str().expect("pass path"), "--insecure"],
    );
    let scoped = world.run(&["scope", "add", "127.0.0.1"]);
    assert_eq!(code(&scoped), 0, "{}", stderr(&scoped));
    let url = fixture_url(&testbed, "/app/challenge/fingerprint");
    let result = success(&doctor(&world, &url, &[]));
    let row = target_row(&result);
    assert_eq!(row["target"]["requests"], 1);
    let native = backend(row, "native");
    assert_eq!(native["challenged"], true);
    assert_eq!(native["vendor"], "akamai");
    assert_eq!(
        advice_kinds(native),
        vec!["impersonate-needed", "owner-allowlist"]
    );
    assert_eq!(testbed.recorder().request_count(), 1);
    world.stop_engine();
    let conn = teapot_store::open::open_read(&world.dir()).expect("store");
    let audits = teapot_store::audit::recent(&conn, 100).expect("audit rows");
    let row = audits
        .iter()
        .find(|row| row.command == "doctor")
        .expect("live doctor target is audited");
    let args: Value = serde_json::from_str(&row.args).expect("audit args");
    assert_eq!(args["target"], url);
    assert_eq!(row.exit_code, 0);
}

#[cfg(feature = "impersonate")]
#[test]
fn literal_ip_trial_is_truthfully_native_only() {
    let world = World::new();
    let testbed = Testbed::start().expect("testbed");
    let pass = write_pass(&world, testbed.https_addr().port());
    start_engine(
        &world,
        &["--pass", pass.to_str().expect("pass path"), "--insecure"],
    );
    assert_eq!(code(&world.run(&["scope", "add", "127.0.0.1"])), 0);
    let result = success(&doctor(
        &world,
        &fixture_url(&testbed, "/app/challenge/fingerprint"),
        &["--fingerprint-trial"],
    ));
    let row = target_row(&result);
    assert_eq!(row["target"]["requests"], 1);
    assert_eq!(backend(row, "native")["challenged"], true);
    let impersonate = backend(row, "impersonate");
    assert_eq!(impersonate["available"], true);
    assert_eq!(impersonate["request_planned"], false);
    assert!(impersonate["challenged"].is_null());
    assert_eq!(advice_kinds(impersonate), vec!["loopback-hostname-needed"]);
    assert_eq!(testbed.recorder().request_count(), 1);
    world.stop_engine();
}

#[cfg(not(feature = "impersonate"))]
#[test]
fn loopback_trial_reports_unavailable_backend_without_sending_it() {
    let world = World::new();
    let testbed = Testbed::start().expect("testbed");
    let pass = write_pass(&world, testbed.https_addr().port());
    start_engine(
        &world,
        &["--pass", pass.to_str().expect("pass path"), "--insecure"],
    );
    assert_eq!(code(&world.run(&["scope", "add", "127.0.0.1"])), 0);
    let result = success(&doctor(
        &world,
        &fixture_url(&testbed, "/app/challenge/fingerprint"),
        &["--fingerprint-trial"],
    ));
    let row = target_row(&result);
    assert_eq!(row["target"]["requests"], 1);
    let impersonate = backend(row, "impersonate");
    assert_eq!(impersonate["available"], false);
    assert_eq!(impersonate["request_planned"], false);
    assert_eq!(advice_kinds(impersonate), vec!["backend-unavailable"]);
    assert_eq!(testbed.recorder().request_count(), 1);
    world.stop_engine();
}

#[cfg(feature = "impersonate")]
#[test]
fn loopback_trial_covers_fingerprint_clearance_and_rechallenge_cases() {
    let world = World::new();
    configure_hosts(&world, "\"localhost\" = \"127.0.0.1\"\n");
    let testbed = Testbed::start().expect("testbed");
    let pass = write_pass(&world, testbed.https_addr().port());
    start_engine(
        &world,
        &["--pass", pass.to_str().expect("pass path"), "--insecure"],
    );
    assert_eq!(code(&world.run(&["scope", "add", "localhost"])), 0);

    let fingerprint = success(&doctor(
        &world,
        &fixture_hostname_url(&testbed, "/app/challenge/fingerprint"),
        &["--fingerprint-trial"],
    ));
    let row = target_row(&fingerprint);
    assert_eq!(row["target"]["requests"], 2);
    assert_eq!(backend(row, "native")["vendor"], "akamai");
    assert_eq!(backend(row, "impersonate")["challenged"], true, "{row:#}");
    assert_eq!(backend(row, "impersonate")["vendor"], "akamai");
    assert_eq!(
        advice_kinds(backend(row, "impersonate")),
        vec!["clearance-needed", "owner-allowlist"]
    );

    for (path, vendor) in [
        ("/app/challenge/clearance", "cloudflare"),
        // Without a clearance the rechallenge fixture first presents its
        // Cloudflare-shaped clearance interstitial. Doctor never solves it,
        // so it truthfully stops at that first response.
        ("/app/challenge/rechallenge", "cloudflare"),
    ] {
        let result = success(&doctor(
            &world,
            &fixture_hostname_url(&testbed, path),
            &["--fingerprint-trial"],
        ));
        let row = target_row(&result);
        for name in ["native", "impersonate"] {
            let backend = backend(row, name);
            assert_eq!(backend["challenged"], true, "{path} {name}");
            assert_eq!(backend["vendor"], vendor, "{path} {name}");
        }
        let impersonate = backend(row, "impersonate");
        assert_eq!(
            advice_kinds(impersonate),
            vec!["clearance-needed", "owner-allowlist"]
        );
        assert!(
            impersonate["advice"][0]["command"]
                .as_str()
                .expect("browser command")
                .starts_with("teapot browser http")
        );
    }
    assert_eq!(testbed.recorder().request_count(), 6);
    world.stop_engine();
}

#[cfg(feature = "impersonate")]
#[test]
fn hostname_trial_dry_run_counts_two_and_resolves_or_sends_nothing() {
    let world = World::new();
    configure_hosts(&world, "\"localhost\" = \"127.0.0.1\"\n");
    let testbed = Testbed::start().expect("testbed");
    let pass = write_pass(&world, testbed.https_addr().port());
    start_engine(
        &world,
        &["--pass", pass.to_str().expect("pass path"), "--insecure"],
    );
    assert_eq!(code(&world.run(&["scope", "add", "localhost"])), 0);
    let result = success(&doctor(
        &world,
        &fixture_hostname_url(&testbed, "/app/challenge/fingerprint"),
        &["--fingerprint-trial", "--dry-run"],
    ));
    let row = target_row(&result);
    assert_eq!(row["target"]["requests"], 2);
    for name in ["native", "impersonate"] {
        assert_eq!(backend(row, name)["request_planned"], true);
        assert!(backend(row, name)["challenged"].is_null());
    }
    assert_eq!(testbed.recorder().request_count(), 0);
    world.stop_engine();
}

#[test]
fn target_diagnostic_never_follows_or_retries_a_redirect() {
    let world = World::new();
    let testbed = Testbed::start().expect("testbed");
    let pass = write_pass(&world, testbed.https_addr().port());
    start_engine(
        &world,
        &["--pass", pass.to_str().expect("pass path"), "--insecure"],
    );
    assert_eq!(code(&world.run(&["scope", "add", "127.0.0.1"])), 0);
    let result = success(&doctor(
        &world,
        &fixture_url(&testbed, "/app/vuln/redirect/go?url=%2Fapp%2Fvuln%2Findex"),
        &[],
    ));
    let row = target_row(&result);
    assert_eq!(row["target"]["requests"], 1);
    assert_eq!(backend(row, "native")["challenged"], false);
    assert_eq!(testbed.recorder().request_count(), 1);
    world.stop_engine();
}

#[test]
fn upstream_proxy_mode_refuses_fingerprint_trial_before_any_request() {
    let world = World::new();
    let testbed = Testbed::start().expect("testbed");
    let pass = write_pass(&world, testbed.https_addr().port());
    let mode = format!("upstream:http://127.0.0.1:{}", testbed.https_addr().port());
    start_engine(
        &world,
        &[
            "--pass",
            pass.to_str().expect("pass path"),
            "--insecure",
            "--mode",
            &mode,
        ],
    );
    assert_eq!(code(&world.run(&["scope", "add", "127.0.0.1"])), 0);
    let output = doctor(
        &world,
        &fixture_url(&testbed, "/hello"),
        &["--fingerprint-trial"],
    );
    assert_eq!(code(&output), 4, "{}", stderr(&output));
    let error = json_lines(&stderr(&output)).pop().expect("error envelope");
    assert_eq!(error["error"]["reason"], "fingerprint-trial-not-loopback");
    assert_eq!(testbed.recorder().request_count(), 0);
    assert_eq!(testbed.recorder().connection_count(), 0);
    world.stop_engine();
}

#[test]
fn absolute_deadline_stops_a_slow_drip_after_one_request() {
    // The drip is over 90 bytes, 800 ms apart: more than 70 s.
    let run = past_deadline("127.0.0.1", "/slow?chunk=1&delay_ms=800", &[], 1);
    assert!(
        run.took < run.deadline + Duration::from_secs(35),
        "the deadline did not end the drip: {:?}",
        run.took
    );
    let (testbed, value) = (&run.testbed, &run.value);
    // The time above is the target's alone: no browser was launched.
    assert_eq!(
        check_detail(value, "browser-sandbox"),
        "not checked: no browser found"
    );
    let native = backend(target_row(value), "native");
    assert!(
        native["error"]
            .as_str()
            .is_some_and(|e| e.contains("deadline"))
    );
    assert_eq!(testbed.recorder().request_count(), 1);
    assert!(
        response_bytes(testbed) < 16 * 1024,
        "slow peer kept streaming: {} TLS/wire bytes",
        response_bytes(testbed)
    );
}

#[test]
fn hard_body_ceiling_closes_an_endless_response_after_one_request() {
    let world = World::new();
    let testbed = Testbed::start().expect("testbed");
    let pass = write_pass(&world, testbed.https_addr().port());
    start_engine(
        &world,
        &["--pass", pass.to_str().expect("pass path"), "--insecure"],
    );
    assert_eq!(code(&world.run(&["scope", "add", "127.0.0.1"])), 0);
    let output = doctor(
        &world,
        &fixture_url(&testbed, "/endless?block=4096&delay_ms=1"),
        &[],
    );
    assert_eq!(code(&output), 3, "{}\n{}", stdout(&output), stderr(&output));
    let value = json_lines(&stdout(&output)).pop().expect("result envelope");
    let native = backend(target_row(&value), "native");
    assert!(
        native["error"]
            .as_str()
            .is_some_and(|e| e.contains("65536"))
    );
    assert_eq!(native["request_sent"], true);
    assert_eq!(testbed.recorder().request_count(), 1);
    assert!(
        response_bytes(&testbed) < 256 * 1024,
        "body ceiling did not close promptly"
    );
    world.stop_engine();
}

/// The target answers the native request at once and never the impersonate
/// one, so only that one can reach the deadline they share.
#[cfg(feature = "impersonate")]
#[test]
fn second_backend_timeout_keeps_native_evidence_and_retry_warning() {
    let run = past_deadline(
        "localhost",
        "/stall?first=1&ms=3600000",
        &["--fingerprint-trial"],
        2,
    );
    let row = target_row(&run.value);
    assert_eq!(run.testbed.recorder().request_count(), 2, "{row:#}");
    let native = backend(row, "native");
    assert_eq!(native["request_sent"], true, "{native:#}");
    assert!(native["error"].is_null(), "{native:#}");
    let impersonate = backend(row, "impersonate");
    assert!(impersonate["request_sent"].is_null(), "{impersonate:#}");
    assert!(
        impersonate["error"]
            .as_str()
            .is_some_and(|e| e.contains("deadline")),
        "{impersonate:#}"
    );
    assert_eq!(advice_kinds(impersonate), vec!["inspect-flow-before-retry"]);
    assert_eq!(row["target"]["requests"], 1);
}

#[cfg(feature = "impersonate")]
#[test]
fn first_backend_pre_head_failure_keeps_written_and_not_attempted_rows() {
    let run = past_deadline(
        "localhost",
        "/stall?phase=head",
        &["--fingerprint-trial"],
        1,
    );
    let row = target_row(&run.value);
    let rows = row["target"]["backends"].as_array().expect("backend rows");
    assert_eq!(rows.len(), 2, "{row:#}");
    let native = backend(row, "native");
    assert_eq!(native["request_sent"], true, "{native:#}");
    assert!(
        native["error"]
            .as_str()
            .is_some_and(|error| error.contains("deadline"))
    );
    let impersonate = backend(row, "impersonate");
    assert_eq!(impersonate["request_sent"], false);
    assert!(
        impersonate["error"]
            .as_str()
            .is_some_and(|error| error.contains("not attempted"))
    );
    assert_eq!(row["target"]["requests"], 1);
    assert_eq!(run.testbed.recorder().request_count(), 1);
}

#[test]
fn bot_protection_guide_explains_the_containment_boundary() {
    let world = World::new();
    let output = world.run(&["guide", "bot-protection"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let text = stdout(&output);
    for required in [
        "sends or spends nothing",
        "complete resolver answer is loopback",
        "refuses upstream-proxy mode",
        "absolute deadline",
        "teapot browser",
        "owner must allowlist",
    ] {
        assert!(text.contains(required), "missing {required}: {text}");
    }
}

#[test]
fn bot_protection_guide_native_preflight_runs_in_order() {
    let world = World::new();
    let testbed = Testbed::start().expect("testbed");
    let pass = write_pass(&world, testbed.https_addr().port());
    start_engine(
        &world,
        &["--pass", pass.to_str().expect("pass path"), "--insecure"],
    );
    let url = fixture_url(&testbed, "/hello");
    let run = |args: &[&str]| world.run(args);
    let lines = guide_commands("bot-protection");

    // Adding scope is conditional. The published preview first points
    // at the unscoped target, then succeeds after adding the specific host.
    assert_eq!(
        lines[0],
        "teapot doctor --target https://app.example.test/ --dry-run --json"
    );
    assert_eq!(lines[1], "teapot scope add app.example.test");
    assert_eq!(
        lines[2],
        "teapot doctor --target https://app.example.test/ --json"
    );
    let preview = lines[0].replace("https://app.example.test/", &url);
    run_line(run, &preview, 4);
    run_line(run, &lines[1].replace("app.example.test", "127.0.0.1"), 0);
    let dry = run_line(run, &preview, 0);
    assert_eq!(target_row(&success(&dry))["target"]["dry_run"], true);
    assert_eq!(testbed.recorder().request_count(), 0);
    run_line(run, &lines[2].replace("https://app.example.test/", &url), 0);
    assert_eq!(testbed.recorder().request_count(), 1);
    let flows = run_line(run, &lines[4], 0);
    assert!(stdout(&flows).contains("/hello"));
    world.stop_engine();
}
