//! bn-228o: every job says what its host's backend refused, and one record
//! says it: the crawl, the scan, the fuzz run and the race, while the engine
//! runs and from the stored row after it.
//!
//! A refusing backend needs no `impersonate` feature: the project sets
//! impersonate for the host, and teapot sends through an upstream proxy, which
//! that backend never does (`every_job_*`), or the host is an address, which
//! it cannot name (`a_scan_*`). No request reaches the testbed or the proxy.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use teapot_api::registry::{
    Advice, ClientKind, CollectItems, CommandError, Confirmation, ErrorClass,
};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_engine::engine::Started;
use teapot_testbed::server::Testbed;

use crate::passive_checks::{Running, get, layout};

const HOST: &str = "localhost";
const ADDRESS: &str = "127.0.0.1";
const UNSET: &str = "teapot upstream backend unset localhost";

fn call(
    started: &Started,
    command: &str,
    args: &Value,
) -> Result<(Value, Vec<Advice>), CommandError> {
    let mut conn = Connection::connect(
        &started.control_socket,
        &Hello::new(ClientKind::Cli, None),
        &ClientConfig::default(),
    )
    .expect("control socket");
    conn.call(
        command,
        args,
        Confirmation::Yes,
        &mut CollectItems::default(),
    )
    .map(|reply| (reply.value, reply.advice))
}

/// `"HOST" = "VALUE"` for each host, as `config.toml` has it.
fn lines<'a>(hosts: impl IntoIterator<Item = &'a &'a str>, value: &str) -> String {
    let lines: Vec<String> = hosts
        .into_iter()
        .map(|host| format!("\"{host}\" = \"{value}\""))
        .collect();
    lines.join("\n") + "\n"
}

/// A project with one native flow of `/hello?q=tea` for each of `hosts`, its
/// engine stopped, and its `config.toml` as text (it holds the scope). A name
/// under `example.test` is pinned to the testbed's address.
fn captured(root: &Path, testbed: &Testbed, hosts: &[&str]) -> (PathBuf, String) {
    let pins = lines(
        hosts.iter().filter(|h| h.ends_with(".example.test")),
        ADDRESS,
    );
    let project = layout(root, &format!("\n[hosts]\n{pins}"), &[]);
    let engine = Running::start(root, &project);
    for host in hosts {
        engine.ok("scope.add", &json!({"target": host}));
        let authority = format!("{host}:{}", testbed.http_addr().port());
        assert_eq!(
            get(engine.started.listener, &authority, "/hello?q=tea"),
            200
        );
    }
    engine.settle(hosts.len() as u64);
    engine.stop();
    let base = std::fs::read_to_string(project.join(".teapot/config.toml")).expect("config");
    (project, base)
}

/// An upstream proxy, which the impersonate backend never sends through.
/// Nothing listens there: a refusal comes before any connect.
const PROXIED: &str = "mode = \"upstream:http://127.0.0.1:9\"\n";

/// Writes `config.toml`: `base` with impersonate for `hosts`, and `proxy`
/// added to its `[proxy]` section.
fn configure((project, base): (&Path, &str), hosts: &[&str], proxy: &str) {
    let backends = lines(hosts, "impersonate");
    std::fs::write(
        project.join(".teapot/config.toml"),
        base.replacen("workers = 2\n", &format!("workers = 2\n{proxy}"), 1)
            + "\n[upstream.backend]\n"
            + &backends,
    )
    .expect("config");
}

/// The one refusal advice of `advice`.
fn told(advice: &[Advice]) -> &Advice {
    let told: Vec<&Advice> = advice
        .iter()
        .filter(|a| a.kind == "backend-refused")
        .collect();
    assert_eq!(told.len(), 1, "one refusal advice: {advice:?}");
    told[0]
}

/// A job's record names the host, the request and the way out, and its advice
/// says the same.
fn assert_recorded(what: &str, report: &Value, advice: &[Advice], url: &str) {
    let record = report["backend_refused"].as_array().expect("a record");
    assert_eq!(record.len(), 1, "{what}: {record:?}");
    let group = &record[0];
    assert_eq!(group["host"], HOST, "{what}: {group:#}");
    assert_eq!(group["fix"], UNSET, "{what}: {group:#}");
    assert_eq!(group["requests"][0]["method"], "GET", "{what}: {group:#}");
    assert_eq!(group["requests"][0]["url"], url, "{what}: {group:#}");
    let told = told(advice);
    assert_eq!(told.command.as_deref(), Some(UNSET), "{what}: {told:?}");
    for said in [group["message"].as_str().expect("a message"), url] {
        assert!(told.message.contains(said), "{what}: {said:?} in {told:?}");
    }
}

/// bn-34b72: a crawl that read no page is not a finished one (exit 3).
fn assert_crawl_incomplete(advice: &[Advice]) {
    let gate = "incomplete: crawl 1 is incomplete (backend-refused); no page was read";
    assert!(
        advice
            .iter()
            .any(|a| a.kind == "gate-failed" && a.message.starts_with(gate)),
        "{advice:?}"
    );
}

#[test]
fn every_job_shows_what_its_backend_refused_and_the_way_out() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let testbed = Testbed::start().expect("testbed");
    let origin = format!("http://{HOST}:{}", testbed.http_addr().port());
    let flow_url = format!("{origin}/hello?q=tea");
    let (project, base) = captured(root, &testbed, &[HOST]);
    configure((&project, &base), &[HOST], PROXIED);
    let before = testbed.recorder().request_count();
    let engine = Running::start(root, &project);
    let run = |command: &str, args: Value| call(&engine.started, command, &args);

    let seed = format!("{origin}/");
    let (crawl, advice) = run(
        "crawl.start",
        json!({"url": seed, "mode": "http", "wait": true}),
    )
    .expect("a crawl that was refused ends");
    assert_recorded("crawl", &crawl, &advice, &seed);
    assert_eq!(
        (&crawl["state"], &crawl["pages"]),
        (&json!("completed"), &json!(0))
    );
    assert_crawl_incomplete(&advice);

    // Not "nothing found": the scan is incomplete, says why and names the host.
    let (scan, advice) = run(
        "scan.start",
        json!({"target": "1", "checks": "xss.reflected", "wait": true}),
    )
    .expect("a scan that was refused ends");
    assert_recorded("scan", &scan, &advice, &flow_url);
    assert_eq!(scan["incomplete"], "backend-refused", "{scan:#}");
    assert_eq!(scan["complete"], false, "{scan:#}");
    assert_eq!(scan["endpoints"][0]["state"], "refused", "{scan:#}");
    assert_eq!(scan["progress"]["endpoints_refused"], 1, "{scan:#}");
    assert!(
        advice.iter().any(|a| a.kind == "gate-failed"
            && a.message
                .contains("0 of 1 endpoint(s) tested, 0 request(s) sent")
            && a.message
                .contains("so 1 endpoint(s) were not tested (1 of 1 check runs")
            && a.message.contains("cannot send through a proxy")
            && a.message.contains("not tested at all: localhost;")),
        "{advice:?}"
    );

    // Nothing at all was sent: a refusal (exit 4), with and without baseline.
    let fuzz = json!({"target": "1", "at": ["query:q"], "payloads": ["range:1-3"], "wait": true});
    let mut unmeasured = fuzz.clone();
    unmeasured["baseline"] = json!(0);
    for args in [unmeasured, fuzz] {
        let error = run("fuzz.start", args).expect_err("a refused run fails");
        assert_eq!(error.class(), ErrorClass::Refused, "{error:?}");
        assert_eq!(error.reason(), "send-refused", "{error:?}");
        assert_eq!(
            told(error.advice()).command.as_deref(),
            Some(UNSET),
            "{error:?}"
        );
    }
    let (fuzz, advice) = run("fuzz.status", json!({})).expect("fuzz status");
    assert_recorded("fuzz", &fuzz, &advice, &flow_url);

    let error = run("flows.race", json!({"flow": "1", "times": 3})).expect_err("no race");
    let race = told(error.advice());
    assert_eq!(race.command.as_deref(), Some(UNSET), "{error:?}");
    assert!(
        race.message.starts_with("3 request(s) to localhost"),
        "{race:?}"
    );
    assert!(race.message.contains(&flow_url), "{race:?}");

    assert_eq!(
        testbed.recorder().request_count(),
        before,
        "nothing went out"
    );
    engine.stop();

    // The next engine reads the rows: the record is whole, and the way out is
    // the one of now, so there is none once the host is native again.
    for (hosts, fix) in [(&[HOST][..], json!(UNSET)), (&[], Value::Null)] {
        configure((&project, &base), hosts, PROXIED);
        let engine = Running::start(root, &project);
        for (command, url) in [
            ("crawl.status", &seed),
            ("scan.status", &flow_url),
            ("fuzz.status", &flow_url),
        ] {
            let (report, advice) =
                call(&engine.started, command, &json!({})).expect("a stored job reads");
            let group = &report["backend_refused"][0];
            assert_eq!(group["fix"], fix, "{command}: {group:#}");
            assert_eq!(group["requests"][0]["url"], **url, "{command}: {group:#}");
            assert_eq!(
                told(&advice).command.as_deref(),
                fix.as_str(),
                "{command}: {advice:?}"
            );
            let message = group["message"].as_str().expect("a message");
            assert_eq!(
                message.ends_with("Since then the host went back to native"),
                hosts.is_empty(),
                "{command}: {message}"
            );
        }
        engine.stop();
    }
}

/// One refused endpoint of two leaves the scan incomplete. The address is an
/// entry an older teapot stored: it loads, and the refusal says why it cannot
/// work.
#[test]
fn a_scan_with_one_refused_endpoint_is_incomplete_and_names_only_that_host() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let testbed = Testbed::start().expect("testbed");
    let (project, base) = captured(root, &testbed, &[HOST, ADDRESS]);
    configure((&project, &base), &[ADDRESS], "");
    let engine = Running::start(root, &project);
    let (scan, advice) = call(
        &engine.started,
        "scan.start",
        &json!({"checks": "xss.reflected", "wait": true}),
    )
    .expect("the scan ends");
    assert_eq!(scan["incomplete"], "backend-refused", "{scan:#}");
    let endpoints = scan["endpoints"].as_array().expect("endpoints");
    let state = |host: &str| {
        endpoints
            .iter()
            .find(|e| e["origin"].as_str().is_some_and(|o| o.contains(host)))
            .map(|e| e["state"].clone())
    };
    assert_eq!(state(HOST), Some(json!("done")), "{endpoints:?}");
    assert_eq!(state(ADDRESS), Some(json!("refused")), "{endpoints:?}");
    let gate = advice
        .iter()
        .find(|a| a.kind == "gate-failed")
        .expect("the gate says it");
    assert!(
        gate.message.contains("not tested at all: 127.0.0.1;"),
        "{gate:?}"
    );
    let told = told(&advice);
    assert_eq!(
        told.command.as_deref(),
        Some("teapot upstream backend unset 127.0.0.1")
    );
    if cfg!(not(feature = "impersonate")) {
        let why =
            "this teapot does not have the impersonate backend, so 1 endpoint(s) were not tested";
        assert!(gate.message.contains(why), "{gate:?}");
        for said in [
            "this teapot does not have the impersonate backend that 127.0.0.1 is set to",
            "the target is not at fault",
        ] {
            assert!(told.message.contains(said), "{told:?}");
        }
    }
    engine.stop();
}

/// bn-2dm1e: the job's record keeps 16 hosts, and the gate does not take its
/// names from there: it counts every refused host.
#[test]
fn a_scan_of_many_refused_hosts_names_some_and_counts_the_rest() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let testbed = Testbed::start().expect("testbed");
    let hosts: Vec<String> = (0..18).map(|n| format!("h{n:02}.example.test")).collect();
    let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
    let (project, base) = captured(root, &testbed, &hosts);
    configure((&project, &base), &["*.example.test"], PROXIED);
    let engine = Running::start(root, &project);
    let (scan, advice) = call(
        &engine.started,
        "scan.start",
        &json!({"checks": "xss.reflected", "wait": true}),
    )
    .expect("the scan ends");
    assert_eq!(scan["progress"]["endpoints_refused"], 18, "{scan:#}");
    assert_eq!(scan["refused_hosts"], json!(hosts), "{scan:#}");
    let record = scan["backend_refused"].as_array().expect("a record");
    assert_eq!(record.len(), 16, "{record:?}");
    let gate = advice
        .iter()
        .find(|a| a.kind == "gate-failed")
        .expect("the gate says it");
    let named = format!("not tested at all: {} and 8 more;", hosts[..10].join(", "));
    assert!(gate.message.contains(&named), "{named:?} in {gate:?}");
    assert_eq!(gate.message.matches("so 18 endpoint(s)").count(), 1);
    // One entry holds them all, so its command is given once. (Endpoints run
    // side by side: any host may be the first.)
    let told = told(&advice);
    assert_eq!(
        told.command.as_deref(),
        Some("teapot upstream backend unset '*.example.test'")
    );
    assert!(
        told.message
            .contains("The same holds for 15 request(s) to h"),
        "{told:?}"
    );
    engine.stop();
}

/// Sends more than the lab's body limit has room for, at a point whose probes
/// all pass.
#[cfg(feature = "impersonate")]
const LONG: &str = r#"local t = require("teapot")
t.check.active{
  id = "lab.long", title = "Sends a long value", severity = "info", payloads = 1,
  points = { "body" },
  run = function(ctx) ctx:send(ctx.point:with(string.rep("x", 900))) end,
}
"#;

/// bn-2dm1e: what the impersonate backend refuses of an endpoint shows, down to
/// one point or one request of a check. It refuses the `<` of the second probe
/// in a query and sends it in a form body.
#[cfg(feature = "impersonate")]
#[test]
fn an_endpoint_the_backend_refused_in_part_is_partial_and_its_host_is_not_named() {
    const NAME: &str = "app.example.test";
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let testbed = Testbed::start().expect("testbed");
    let (project, base) = captured(root, &testbed, &[NAME, ADDRESS]);
    std::fs::write(root.join("config/teapot/scripts/long.lua"), LONG).expect("script");
    let engine = Running::start(root, &project);
    let authority = format!("{NAME}:{}", testbed.http_addr().port());
    // One point that passes; the same with a point in the query beside it.
    let json = format!("{{\"q\":\"1\"{}}}", " ".repeat(200));
    for (path, kind, body) in [
        ("/echo/raw", "json", json.as_str()),
        ("/echo?p=1", "x-www-form-urlencoded", "q=1"),
    ] {
        post(&engine.started, &authority, path, kind, body);
    }
    engine.settle(4);
    engine.stop();
    configure(
        (&project, &base),
        &[NAME, ADDRESS],
        "buffer-limit-bytes = 1024\n",
    );
    let engine = Running::start(root, &project);
    let scan = |args: Value| call(&engine.started, "scan.start", &args).expect("the scan ends");

    let (all, advice) = scan(json!({"checks": "xss.reflected", "methods": "all", "wait": true}));
    let state = |template: &str, host: &str| {
        all["endpoints"]
            .as_array()
            .expect("endpoints")
            .iter()
            .find(|e| {
                e["template"] == template && e["origin"].as_str().is_some_and(|o| o.contains(host))
            })
            .map(|e| e["state"].clone())
    };
    assert_eq!(state("/echo/raw", NAME), Some(json!("done")), "{all:#}");
    assert_eq!(state("/echo", NAME), Some(json!("partial")), "{all:#}");
    assert_eq!(state("/hello", NAME), Some(json!("partial")), "{all:#}");
    assert_eq!(state("/hello", ADDRESS), Some(json!("refused")), "{all:#}");
    let progress = &all["progress"];
    assert_eq!(progress["endpoints_refused"], 1, "{progress:#}");
    assert_eq!(progress["endpoints_partly_refused"], 2, "{progress:#}");
    assert_eq!(all["incomplete"], "backend-refused", "{all:#}");
    assert_eq!(all["refused_hosts"], json!([ADDRESS]), "{all:#}");
    let record = all["backend_refused"].to_string();
    assert!(record.contains(NAME), "the job's record has both: {record}");
    let gate = advice
        .iter()
        .find(|a| a.kind == "gate-failed")
        .expect("the gate says it");
    for said in [
        "the impersonate backend cannot send `\"`, `<` or `>` in a URL, so 2 point(s) of 2 endpoint(s) were not fully tested (1 of 5 check runs lost or cut short: xss.reflected);",
        "(it needs a host name, and the host is an IP address), so 1 endpoint(s) were not tested (1 of 5 check runs",
        "not tested at all: 127.0.0.1;",
    ] {
        assert!(gate.message.contains(said), "{said:?} in {gate:?}");
    }
    let told: Vec<&Advice> = advice
        .iter()
        .filter(|a| a.kind == "backend-refused" && a.message.contains(NAME))
        .collect();
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(
        told[0]
            .message
            .contains("it cannot send `\"`, `<` or `>` in a URL"),
        "{told:?}"
    );

    // Every probe passed and the check ran, but its request was refused.
    let only = format!("http://{authority}/echo/raw");
    let (long, _) =
        scan(json!({"target": only, "checks": "lab.long", "methods": "all", "wait": true}));
    assert_eq!(long["progress"]["work_ran"], 1, "{long:#}");
    assert_eq!(long["probe"]["incomplete"], 0, "{long:#}");
    assert_eq!(long["endpoints"][0]["state"], "partial", "{long:#}");
    let row = &long["not_tested"][0];
    assert_eq!(row["checks"], json!(["lab.long"]), "{row:#}");
    assert_eq!((&row["points"], &row["endpoints"]), (&json!(1), &json!(1)));
    let reason = row["reason"].as_str().expect("a reason");
    assert!(reason.contains("body is larger than"), "{reason}");
    assert_eq!(long["incomplete"], "backend-refused", "{long:#}");
    engine.stop();
}

/// bn-34b72: `xss.reflected` leaves its payloads out where the backend refused
/// the probe that shows which characters come back. Its run sent nothing and
/// refused nothing, and is no evaluation: a baseline must not call the finding
/// gone.
#[cfg(feature = "impersonate")]
#[test]
fn a_check_that_left_its_payloads_out_is_not_an_evaluation() {
    use teapot_store::run_baselines::{Outcome, outcomes};
    const NAME: &str = "app.example.test";
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let testbed = Testbed::start().expect("testbed");
    let (project, base) = captured(root, &testbed, &[NAME]);
    let page = "/app/vuln/xss/html?q=tea";
    let authority = format!("{NAME}:{}", testbed.http_addr().port());
    let mut runs = Vec::new();
    for hosts in [&[][..], &[NAME]] {
        configure((&project, &base), hosts, "");
        let engine = Running::start(root, &project);
        if hosts.is_empty() {
            assert_eq!(get(engine.started.listener, &authority, page), 200);
            engine.settle(2);
        }
        let args = json!({"target": format!("http://{authority}/app/vuln/xss/html"),
                          "checks": "xss.reflected", "wait": true});
        let (scan, _) = call(&engine.started, "scan.start", &args).expect("the scan ends");
        let conn = teapot_store::open::open_read(&teapot_store::project::ProjectDir::new(&project))
            .expect("reader");
        let limits = teapot_core::run_baseline::Limits::DEFAULT;
        let rows = outcomes(&conn, scan["job"].as_u64().expect("a job"), &limits).expect("rows");
        let ran = rows
            .iter()
            .filter(|row| !matches!(row.outcome, Outcome::Decided(_)));
        let ran: Vec<Outcome> = ran.map(|row| row.outcome.clone()).collect();
        runs.push((scan["findings"]["reported"].clone(), ran));
        engine.stop();
    }
    assert_eq!(runs[0].0, 1, "native finds it: {runs:?}");
    assert!(runs[0].1.iter().all(|o| *o == Outcome::Clean), "{runs:?}");
    assert_eq!(runs[1], (json!(0), vec![Outcome::Unfinished]), "{runs:?}");
}

/// One POST through the proxy, answered with 200.
#[cfg(feature = "impersonate")]
fn post(started: &Started, authority: &str, path: &str, kind: &str, body: &str) {
    use std::io::{Read as _, Write as _};
    let stream = std::net::TcpStream::connect(started.listener).expect("connect");
    let mut stream =
        teapot_test_support::sock::bounded_within(stream, crate::passive_checks::GUARD);
    write!(
        stream,
        "POST http://{authority}{path} HTTP/1.1\r\nhost: {authority}\r\ncontent-type: application/{kind}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("write");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).expect("read");
    assert!(answer.starts_with(b"HTTP/1.1 200"), "{answer:?}");
}
