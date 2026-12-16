//! CLI tests of `scan start --macro NAME --step N` (bn-3w0b, M5): the built
//! binary, a real engine on loopback, the testbed in this process and a
//! token origin of this test on `World::a` (`macros_run::World`: a private
//! HOME and XDG directories, a pass for the loopback ports of the test).
//!
//! Every count is taken at the peer (the testbed's recorder, the token
//! origin's own log) and compared with the scan's report. The token origin
//! answers one request per connection; it issues `t-1`, `t-2`, ... and
//! takes only the newest, so a stale value is a `409`. Waits follow the
//! job's end (`--wait`); the origin's thread blocks on `accept`, with the
//! read guard of `macros_run`.

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::Value;
use teapot_testbed::endpoints::app::state;

use crate::macros_run::{ACT_DROP_GET, CHECKOUT, GUARD, World, find};
use teapot_test_support::sock::bounded_within;

/// The lab checks: `lab.zero` sends `0` at `qty` (the token origin answers
/// it `400`), `lab.nine` sends `9` and reports a finding with a condition,
/// `lab.qty` sends `2` at the checkout basket's `qty`.
const CHECKS: &str = r#"local t = require("teapot")
t.check.active{
  id = "lab.zero", title = "Sends a zero", severity = "info", payloads = 1,
  points = { "query" },
  run = function(ctx)
    if ctx.point.name ~= "qty" then return {} end
    ctx:send(ctx.point:with("0"))
    return {}
  end,
}
t.check.active{
  id = "lab.nine", title = "Reports nine", severity = "medium", payloads = 1,
  points = { "query" },
  run = function(ctx)
    if ctx.point.name ~= "qty" then return {} end
    local r = ctx:send(ctx.point:with("9"))
    ctx:report{ confidence = "firm", evidence = { r },
                detail = { verify = "status:" .. r.status } }
    return {}
  end,
}
t.check.active{
  id = "lab.nine-body", title = "Reports nine body", severity = "medium", payloads = 1,
  points = { "query" },
  run = function(ctx)
    if ctx.point.name ~= "qty" then return {} end
    local r = ctx:send(ctx.point:with("9"))
    ctx:report{ confidence = "firm", evidence = { r }, detail = { verify = 'res.body:"nine"' } }
    return {}
  end,
}
t.check.active{
  id = "lab.append", title = "Appends after the value", severity = "info", payloads = 1,
  points = { "query" },
  run = function(ctx)
    if ctx.point.name ~= "qty" or not ctx.macro then return {} end
    ctx:send(ctx.point:with("Z", { append = true }))
    return {}
  end,
}
t.check.active{
  id = "lab.qty", title = "Basket quantity", severity = "info", payloads = 1,
  points = { "body" },
  run = function(ctx)
    if not string.find(ctx.point.name, "qty", 1, true) then return {} end
    ctx:send(ctx.point:with("2"))
    return {}
  end,
}
t.check.active{
  id = "lab.qty-finding", title = "Basket finding", severity = "info", payloads = 1,
  points = { "body" },
  run = function(ctx)
    if not string.find(ctx.point.name, "qty", 1, true) then return {} end
    local r = ctx:send(ctx.point:with("2"))
    ctx:report{ confidence = "firm", evidence = { r },
                detail = { verify = "status:" .. r.status } }
    return {}
  end,
}
"#;

/// Step 1 reads a token, step 2 (the one scanned) carries it in a header
/// that no insertion point covers.
const TOKEN: &str = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://ORIGIN_A/token"

[[steps.extract]]
name = "tok"
from = "json_pointer"
expr = "/token"

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://ORIGIN_A/item?qty=1"
headers = [["X-Token", "{{tok}}"]]
"#;

/// bn-wgw2: the second virtual host of the token origin, and a credential
/// the macro's step 2 carries (it must never reach that host).
const TENANT: &str = "tenant.example.test";
const CREDENTIAL: &str = "cred-4f8a1c";

/// What the token origin saw and how it answers.
#[derive(Default)]
struct Origin {
    /// `METHOD target` of every request, in order.
    seen: Vec<String>,
    /// The token taken now (`None`: none, or it expired).
    valid: Option<String>,
    /// Tokens issued.
    issued: u64,
    /// `/item` requests so far.
    items: u64,
    /// The token expires as the `/item` request of this number arrives.
    expire_at: Option<u64>,
    single_use: bool,
    single_use_after: Option<u64>,
    stale_status: Option<u16>,
    logout_at: Option<u64>,
    valid_without_qty: u64,
    distinct_empty_body: bool,
    /// The `X-Token` of every `/item` request, in order.
    tokens: Vec<String>,
    /// bn-wgw2: the tokens issued from this number on are `..`: bound to a
    /// path segment, a value that moves the route (`/item/..`).
    dots_from: Option<u64>,
    /// bn-wgw2: the `Host` of every request, in order (the origin is one
    /// socket; the virtual host is only this header).
    hosts: Vec<String>,
    /// bn-wgw2: the `Host` of every request that carried the credential.
    credential_hosts: Vec<String>,
}

impl Origin {
    fn count(&self, prefix: &str) -> usize {
        self.seen.iter().filter(|s| s.starts_with(prefix)).count()
    }
}

fn answer(status: u16, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// One request's answer (module docs).
fn respond(origin: &mut Origin, head: &str) -> String {
    let line = head.lines().next().unwrap_or_default().to_owned();
    let target = line.split(' ').nth(1).unwrap_or_default().to_owned();
    origin
        .seen
        .push(line.split(' ').take(2).collect::<Vec<_>>().join(" "));
    let host = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("host").then(|| v.trim().to_owned())
        })
        .unwrap_or_default();
    if head.contains(CREDENTIAL) {
        origin.credential_hosts.push(host.clone());
    }
    origin.hosts.push(host);
    if target == "/token" {
        origin.issued += 1;
        let token = if origin.dots_from.is_some_and(|n| origin.issued >= n) {
            "..".to_owned()
        } else {
            format!("t-{}", origin.issued)
        };
        origin.valid = Some(token.clone());
        return answer(
            200,
            &format!("{{\"token\":\"{token}\",\"host\":\"{TENANT}\"}}"),
        );
    }
    origin.items += 1;
    if origin.expire_at == Some(origin.items) {
        origin.valid = None;
    }
    let presented = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("x-token")
                .then(|| v.trim().to_owned())
        })
        .or_else(|| {
            target
                .strip_prefix("/item/")
                .map(|rest| rest.split('?').next().unwrap_or_default().to_owned())
        })
        .unwrap_or_default();
    origin.tokens.push(presented.clone());
    if origin.logout_at == Some(origin.items) {
        return answer(401, "{\"error\":\"logged out\"}");
    }
    if origin.valid.as_deref() != Some(presented.as_str()) {
        return answer(origin.stale_status.unwrap_or(409), "{\"error\":\"stale\"}");
    }
    if origin.single_use || origin.single_use_after.is_some_and(|n| origin.issued >= n) {
        origin.valid = None;
    }
    let qty = target
        .split_once("qty=")
        .map_or_else(String::new, |(_, q)| {
            q.split('&').next().unwrap_or_default().to_owned()
        });
    if qty.is_empty() {
        origin.valid_without_qty += 1;
        if origin.distinct_empty_body {
            return answer(200, "{\"without_qty\":true}");
        }
    }
    match qty.as_str() {
        "0" => answer(400, "{\"error\":\"bad qty\"}"),
        "9" => answer(200, "{\"ok\":\"nine\"}"),
        _ => answer(200, "{\"ok\":true}"),
    }
}

/// Serves the token origin on `listener` until the process ends.
fn token_origin(listener: &TcpListener, expire_at: Option<u64>) -> Arc<Mutex<Origin>> {
    token_origin_mode(listener, expire_at, false)
}

fn token_origin_mode(
    listener: &TcpListener,
    expire_at: Option<u64>,
    single_use: bool,
) -> Arc<Mutex<Origin>> {
    token_origin_with(
        listener,
        Origin {
            expire_at,
            single_use,
            ..Origin::default()
        },
    )
}

fn token_origin_with(listener: &TcpListener, config: Origin) -> Arc<Mutex<Origin>> {
    let origin = Arc::new(Mutex::new(config));
    let listener = listener.try_clone().expect("clone");
    let shared = Arc::clone(&origin);
    std::thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            let mut stream = bounded_within(stream, GUARD);
            let mut got = Vec::new();
            let mut buf = [0_u8; 4096];
            while !String::from_utf8_lossy(&got).contains("\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            if got.is_empty() {
                continue;
            }
            let head = String::from_utf8_lossy(&got).into_owned();
            let reply = respond(
                &mut shared.lock().unwrap_or_else(PoisonError::into_inner),
                &head,
            );
            let _ = stream.write_all(reply.as_bytes());
        }
    });
    origin
}

#[test]
fn reproduction_candidates_use_a_new_single_use_token() {
    let world = token_world();
    let origin = token_origin_mode(&world.a, None, true);
    let (exit, value) = scan_token(
        &world,
        &["--checks", "lab.nine", "--macro-each", "request", "--wait"],
    );
    assert_eq!(exit, 0, "{value:#}");
    let scan = &value["scan"];
    assert_eq!(count(&scan["findings"], "new"), 1, "{scan:#}");
    assert_eq!(count(&scan["reproductions"], "minimised"), 1, "{scan:#}");
    let o = seen(&origin);
    assert_eq!(o.count("GET /token"), o.count("GET /item"), "{:?}", o.seen);
    assert_eq!(count(scan, "sent"), o.seen.len() as u64, "{scan:#}");
    assert_eq!(
        count(macro_of(&value), "earlier_sent"),
        o.count("GET /token") as u64,
        "{scan:#}"
    );
}

fn request_shape(shown: &Value) -> (String, Vec<String>) {
    let head = shown["flow"]["request_head"]
        .as_str()
        .expect("request head");
    let mut lines = head.lines();
    let target = lines
        .next()
        .and_then(|line| line.split_ascii_whitespace().nth(1))
        .expect("request target")
        .to_owned();
    let mut headers: Vec<String> = lines
        .filter_map(|line| {
            line.split_once(':')
                .map(|(name, _)| name.to_ascii_lowercase())
        })
        .collect();
    headers.sort();
    (target, headers)
}

fn finding_reproduction(world: &World) -> Value {
    let (exit, repro) = world.json(&["findings", "repro", "1"]);
    assert_eq!(exit, 0, "{repro:#}");
    let flow = repro["repro"]["flow"].as_u64().expect("reproduction flow");
    world.flow(flow)
}

#[test]
fn single_use_macro_minimises_to_the_plain_flow_shape() {
    let plain = World::with_scripts(&["http://ORIGIN_A"], &[("lab", CHECKS)]);
    let plain_origin = token_origin(&plain.a, None);
    let base = format!("http://{}", plain.authority_a());
    let (exit, issued) = plain.json(&[
        "requests",
        "send",
        "GET",
        &format!("{base}/token"),
        "--session",
        "none",
    ]);
    assert_eq!(exit, 0, "{issued:#}");
    let (exit, captured) = plain.json(&[
        "requests",
        "send",
        "GET",
        &format!("{base}/item?qty=1&noise=discard"),
        "--header",
        "X-Token: t-1",
        "--header",
        "X-Noise: discard",
        "--session",
        "none",
    ]);
    assert_eq!(exit, 0, "{captured:#}");
    let flow = captured["sent"]["flow"]
        .as_u64()
        .expect("captured flow")
        .to_string();
    let (exit, plain_scan) = plain.checked(&[
        "scan",
        "start",
        &flow,
        "--checks",
        "lab.nine-body",
        "--points",
        "query",
        "--session",
        "none",
        "--wait",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{plain_scan:#}");
    assert_eq!(
        count(&plain_scan["scan"]["reproductions"], "minimised"),
        1,
        "{plain_scan:#}"
    );
    let plain_shape = request_shape(&finding_reproduction(&plain));
    assert_eq!(plain_shape.0, "/item?qty=9", "{plain_scan:#}");

    let mac = token_world();
    mac.macro_file(
        "tok",
        &TOKEN
            .replace("item?qty=1", "item?qty=1&noise=discard")
            .replace(
                "headers = [[\"X-Token\", \"{{tok}}\"]]",
                "headers = [[\"X-Token\", \"{{tok}}\"], [\"X-Noise\", \"discard\"]]",
            ),
    );
    let macro_origin = token_origin_mode(&mac.a, None, true);
    let (exit, macro_scan) = scan_token(
        &mac,
        &[
            "--checks",
            "lab.nine-body",
            "--macro-each",
            "request",
            "--wait",
        ],
    );
    assert_eq!(exit, 0, "{macro_scan:#}");
    assert_eq!(
        count(&macro_scan["scan"]["reproductions"], "minimised"),
        1,
        "{macro_scan:#}"
    );
    let macro_shape = request_shape(&finding_reproduction(&mac));
    assert_eq!(
        macro_shape, plain_shape,
        "plain: {plain_scan:#}\nmacro: {macro_scan:#}"
    );
    let peer = seen(&macro_origin);
    assert_eq!(
        peer.count("GET /token"),
        peer.count("GET /item"),
        "{:?}",
        peer.seen
    );
    assert_eq!(
        count(&macro_scan["scan"], "sent"),
        peer.seen.len() as u64,
        "{macro_scan:#}"
    );
    assert_eq!(seen(&plain_origin).valid.as_deref(), Some("t-1"));
}

#[test]
fn reproduction_retries_expired_values_in_once_mode() {
    let world = token_world();
    let origin = token_origin_mode(&world.a, None, true);
    let (exit, value) = scan_token(&world, &["--checks", "lab.nine", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let scan = &value["scan"];
    assert_eq!(count(&scan["reproductions"], "minimised"), 1, "{scan:#}");
    assert!(count(macro_of(&value), "expired") > 0, "{scan:#}");
    assert!(
        count(&scan["reproductions"], "sent") <= count(&scan["reproductions"], "limit"),
        "{scan:#}"
    );
    assert_eq!(
        count(scan, "sent"),
        seen(&origin).seen.len() as u64,
        "{scan:#}"
    );
}

#[test]
fn reproduction_detects_expiry_when_both_answers_are_200() {
    let world = token_world();
    let origin = token_origin_with(
        &world.a,
        Origin {
            single_use_after: Some(2),
            stale_status: Some(200),
            ..Origin::default()
        },
    );
    let (exit, value) = scan_token(&world, &["--checks", "lab.nine-body", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let scan = &value["scan"];
    assert_eq!(count(&scan["findings"], "new"), 1, "{scan:#}");
    assert_eq!(count(&scan["reproductions"], "minimised"), 1, "{scan:#}");
    assert!(count(macro_of(&value), "expired") > 0, "{scan:#}");
    assert_eq!(
        count(scan, "sent"),
        seen(&origin).seen.len() as u64,
        "{scan:#}"
    );
}

#[test]
fn a_status_only_rule_does_not_keep_a_stale_200_response() {
    let world = token_world();
    let _origin = token_origin_with(
        &world.a,
        Origin {
            single_use_after: Some(2),
            stale_status: Some(200),
            ..Origin::default()
        },
    );
    let (exit, value) = scan_token(&world, &["--checks", "lab.nine", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(
        value["scan"]["reproductions"]
            .to_string()
            .contains("macro-unconfirmed"),
        "{value:#}"
    );
    let (exit, repro) = world.json(&["findings", "repro", "1"]);
    assert_eq!(exit, 0, "{repro:#}");
    let id = repro["repro"]["flow"].as_u64().expect("flow");
    let shown = world.flow(id);
    assert!(
        !shown["flow"]["response_body"].to_string().contains("stale"),
        "{shown:#}"
    );
}

#[test]
fn status_only_retry_bounds_a_legitimate_different_200_body() {
    let world = token_world();
    let mac = TOKEN
        .replace("item?qty=1", "item/{{tok}}?qty=1")
        .replace("headers = [[\"X-Token\", \"{{tok}}\"]]", "");
    world.macro_file("tok", &mac);
    let origin = token_origin_with(
        &world.a,
        Origin {
            single_use_after: Some(2),
            stale_status: Some(200),
            distinct_empty_body: true,
            ..Origin::default()
        },
    );
    let (exit, value) = scan_token(&world, &["--checks", "lab.nine", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(
        seen(&origin).valid_without_qty > 0,
        "the changed 200 response was valid"
    );
    let (repro_exit, repro) = world.json(&["findings", "repro", "1"]);
    assert_eq!(repro_exit, 0, "{repro:#}");
    let flow = repro["repro"]["flow"].as_u64().expect("flow");
    let shown = world.flow(flow);
    assert_eq!(
        count(&value["scan"]["reproductions"], "partial"),
        1,
        "{value:#}"
    );
    assert!(
        shown["flow"]["url"]
            .as_str()
            .is_some_and(|url| url.contains("qty=9")),
        "{shown:#}"
    );
}

/// bn-2k90 (review th-zea803): a query name made of a reference changes
/// the request's structure, so the step is refused when it is rendered,
/// before reproduction could see a changed item: the scan stops with the
/// item request never sent.
#[test]
fn reproduction_refuses_changed_item_identity() {
    let world = token_world();
    world.macro_file(
        "tok",
        &TOKEN.replace("item?qty=1", "item?qty=1&{{tok}}=noise"),
    );
    let origin = token_origin(&world.a, None);
    let (exit, value) = scan_token(
        &world,
        &["--checks", "lab.nine", "--macro-each", "request", "--wait"],
    );
    assert_ne!(exit, 0, "{value:#}");
    // bn-2k90 (review th-2318ys): a reference that names a query field
    // is refused before the scan starts, whatever its value.
    let message = value["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("change its structure"), "{value:#}");
    assert_eq!(seen(&origin).items, 0, "{value:#}");
}

#[test]
fn reproduction_cap_counts_nested_csrf_source_fetches() {
    let world = World::with_scripts_and_config(
        &["http://ORIGIN_A"],
        &[("lab", CHECKS)],
        &[("scan.repro-max", "2")],
    );
    let origin = token_origin(&world.a, None);
    let base = format!("http://{}", world.authority_a());
    let (exit, token) = world.json(&[
        "requests",
        "send",
        "GET",
        &format!("{base}/token"),
        "--session",
        "none",
    ]);
    assert_eq!(exit, 0, "{token:#}");
    let (exit, captured) = world.json(&[
        "requests",
        "send",
        "GET",
        &format!("{base}/item?qty=1&csrf_token=stale"),
        "--header",
        "X-Token: t-1",
        "--header",
        &format!("Referer: {base}/token"),
        "--session",
        "none",
    ]);
    assert_eq!(exit, 0, "{captured:#}");
    let flow = captured["sent"]["flow"].as_u64().expect("flow").to_string();
    let before = seen(&origin).seen.len();
    let (exit, value) = world.checked(&[
        "scan",
        "start",
        &flow,
        "--checks",
        "lab.nine",
        "--points",
        "query",
        "--session",
        "alice",
        "--wait",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let scan = &value["scan"];
    assert_eq!(count(&scan["reproductions"], "sent"), 2, "{scan:#}");
    assert!(
        scan["reproductions"]["full_by_reason"]
            .to_string()
            .contains("stage-budget"),
        "{scan:#}"
    );
    let o = seen(&origin);
    assert_eq!(
        count(scan, "sent"),
        (o.seen.len() - before) as u64,
        "{scan:#}"
    );
    assert_eq!(
        &o.seen[o.seen.len() - 2..],
        ["GET /token", "GET /item?qty=9&csrf_token=stale"],
        "{:?}",
        o.seen
    );
    drop(o);
}

#[test]
fn reproduction_cap_counts_login_and_refuses_the_retry() {
    let world = World::with_scripts_and_config(
        &["http://ORIGIN_A"],
        &[("lab", CHECKS)],
        &[("scan.repro-max", "2")],
    );
    world.macro_file(
        "login-test",
        r#"format = 1
[[steps]]
state_changing = false
[steps.request]
method = "GET"
url = "http://ORIGIN_A/token"
"#,
    );
    let (exit, set) = world.json(&[
        "sessions",
        "set",
        "alice",
        "--login",
        "login-test",
        "--logged-out",
        "status:401",
    ]);
    assert_eq!(exit, 0, "{set:#}");
    let origin = token_origin_with(
        &world.a,
        Origin {
            logout_at: Some(9),
            ..Origin::default()
        },
    );
    let base = format!("http://{}", world.authority_a());
    let (exit, token) = world.json(&[
        "requests",
        "send",
        "GET",
        &format!("{base}/token"),
        "--session",
        "none",
    ]);
    assert_eq!(exit, 0, "{token:#}");
    let (exit, captured) = world.json(&[
        "requests",
        "send",
        "GET",
        &format!("{base}/item?qty=1"),
        "--header",
        "X-Token: t-1",
        "--session",
        "none",
    ]);
    assert_eq!(exit, 0, "{captured:#}");
    let flow = captured["sent"]["flow"].as_u64().expect("flow").to_string();
    let before = seen(&origin).seen.len();
    let (exit, value) = world.checked(&[
        "scan",
        "start",
        &flow,
        "--checks",
        "lab.nine",
        "--points",
        "query",
        "--session",
        "alice",
        "--wait",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let scan = &value["scan"];
    assert_eq!(count(&scan["reproductions"], "sent"), 2, "{scan:#}");
    assert!(
        scan["reproductions"]["full_by_reason"]
            .to_string()
            .contains("stage-budget"),
        "{scan:#}"
    );
    let o = seen(&origin);
    assert_eq!(
        count(scan, "sent"),
        (o.seen.len() - before) as u64,
        "{scan:#}"
    );
    assert_eq!(
        &o.seen[o.seen.len() - 2..],
        ["GET /item?qty=9", "GET /token"],
        "{:?}",
        o.seen
    );
    drop(o);
}

#[test]
fn reproduction_stops_at_its_budget_before_refreshing_a_candidate() {
    let world = World::with_scripts_and_config(
        &["http://ORIGIN_A"],
        &[("lab", CHECKS)],
        &[("scan.repro-max", "3")],
    );
    world.macro_file("tok", TOKEN);
    let origin = token_origin_mode(&world.a, None, true);
    let (exit, value) = scan_token(
        &world,
        &["--checks", "lab.nine", "--macro-each", "request", "--wait"],
    );
    assert_eq!(exit, 0, "{value:#}");
    let scan = &value["scan"];
    let repro = &scan["reproductions"];
    assert_eq!(count(repro, "sent"), 2, "{repro:#}");
    assert!(
        repro["full_by_reason"].to_string().contains("stage-budget"),
        "{repro:#}"
    );
    let o = seen(&origin);
    assert_eq!(count(scan, "sent"), o.seen.len() as u64, "{scan:#}");
}

fn seen(origin: &Arc<Mutex<Origin>>) -> std::sync::MutexGuard<'_, Origin> {
    origin.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A world whose alice signs in to the token origin, with the token macro
/// and the lab checks.
fn token_world() -> World {
    let world = World::with_scripts(&["http://ORIGIN_A"], &[("lab", CHECKS)]);
    world.macro_file("tok", TOKEN);
    world
}

/// `scan start --macro tok --step 2 --session alice --wait --yes <extra>`,
/// checked against the published schema: the exit and the report.
fn scan_token(world: &World, extra: &[&str]) -> (i32, Value) {
    let mut args = vec![
        "scan",
        "start",
        "--macro",
        "tok",
        "--step",
        "2",
        "--points",
        "query",
        "--session",
        "alice",
        "--yes",
    ];
    args.extend_from_slice(extra);
    world.checked(&args)
}

fn macro_of(report: &Value) -> &Value {
    &report["scan"]["macro"]
}

fn count(value: &Value, key: &str) -> u64 {
    value[key]
        .as_u64()
        .unwrap_or_else(|| panic!("{key} in {value:#}"))
}

/// Criterion 2, first half: a payload that changes the answer's class
/// while the token is valid gets exactly one control (step 2 unmodified),
/// which matches: no earlier step runs again.
#[test]
fn a_payload_that_changes_the_class_gets_one_control_and_no_rerun() {
    let world = token_world();
    let origin = token_origin(&world.a, None);
    let (exit, value) = scan_token(&world, &["--checks", "lab.zero", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let o = seen(&origin);
    // One token; 3 baseline samples, 3 probes, the payload and its control.
    assert_eq!(o.count("GET /token"), 1, "{:?}", o.seen);
    assert_eq!(o.count("GET /item"), 8, "{:?}", o.seen);
    let m = macro_of(&value);
    assert_eq!(count(m, "runs"), 1, "{m:#}");
    assert_eq!(count(m, "earlier_sent"), 1, "{m:#}");
    assert_eq!(count(m, "controls"), 1, "{m:#}");
    assert_eq!(count(m, "matched"), 1, "{m:#}");
    assert_eq!(count(m, "expired"), 0, "{m:#}");
    // Every request carried the one token.
    assert!(o.tokens.iter().all(|t| t == "t-1"), "{:?}", o.tokens);
    // The peer and the report agree.
    let scan = &value["scan"];
    assert_eq!(count(scan, "sent"), o.seen.len() as u64, "{scan:#}");
    assert_eq!(count(scan, "units"), o.seen.len() as u64, "{scan:#}");
    assert_eq!(scan["state"], "completed", "{scan:#}");
}

/// Criterion 2, second half: an expired token: the payload's answer
/// differs, the control differs too, the earlier step runs again and the
/// payload is sent once more with the new token.
#[test]
fn an_expired_token_gets_a_control_one_rerun_and_one_retry() {
    let world = token_world();
    // The 7th `/item` request is the payload's: the token expires there.
    let origin = token_origin(&world.a, Some(7));
    let (exit, value) = scan_token(&world, &["--checks", "lab.zero", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let o = seen(&origin);
    assert_eq!(o.count("GET /token"), 2, "{:?}", o.seen);
    // 3 baseline, 3 probes, the payload (409), the control (409), the retry.
    assert_eq!(o.count("GET /item"), 9, "{:?}", o.seen);
    assert_eq!(&o.tokens[6..], ["t-1", "t-1", "t-2"], "{:?}", o.tokens);
    assert!(o.seen[9].starts_with("GET /token"), "{:?}", o.seen);
    assert!(
        o.seen[10].contains("qty=0"),
        "the retry is the payload: {:?}",
        o.seen
    );
    let m = macro_of(&value);
    assert_eq!(count(m, "runs"), 2, "{m:#}");
    assert_eq!(count(m, "controls"), 1, "{m:#}");
    assert_eq!(count(m, "matched"), 0, "{m:#}");
    assert_eq!(count(m, "expired"), 1, "{m:#}");
    let scan = &value["scan"];
    assert_eq!(count(scan, "sent"), o.seen.len() as u64, "{scan:#}");
    assert_eq!(count(scan, "units"), o.seen.len() as u64, "{scan:#}");
}

/// bn-1899: an expiry retry is built from a fresh run of the macro, and the
/// payload goes into it only at the point proved the planned one
/// (`same_point`, the same check as the first send). The token is the
/// path's second segment: a segment a macro value is bound to may change
/// (a route the render already refuses to change shape), so the retry with
/// the new token is sent, the payload at `qty`. A refused retry (another
/// endpoint or field) is the unit tests' `fresh_point` cases.
#[test]
fn an_expiry_retry_writes_at_the_proved_point_of_the_new_build() {
    let world = token_world();
    let mac = TOKEN
        .replace("item?qty=1", "item/{{tok}}?qty=1")
        .replace("headers = [[\"X-Token\", \"{{tok}}\"]]", "");
    world.macro_file("tok", &mac);
    let origin = token_origin(&world.a, Some(7));
    let (exit, value) = scan_token(&world, &["--checks", "lab.zero", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let o = seen(&origin);
    assert_eq!(o.count("GET /token"), 2, "{:?}", o.seen);
    // 3 baseline, 3 probes, the payload (409), the control (409), the retry.
    assert_eq!(o.count("GET /item"), 9, "{:?}", o.seen);
    assert_eq!(
        o.seen.last().map(String::as_str),
        Some("GET /item/t-2?qty=0"),
        "{:?}",
        o.seen
    );
    drop(o);
    assert_eq!(count(macro_of(&value), "expired"), 1, "{value:#}");
}

/// The token macro with the token as the path's second segment.
fn token_in_path(world: &World) {
    let mac = TOKEN
        .replace("item?qty=1", "item/{{tok}}?qty=1")
        .replace("headers = [[\"X-Token\", \"{{tok}}\"]]", "");
    world.macro_file("tok", &mac);
}

/// What the scan reported as not run, by reason.
fn skipped(value: &Value, reason: &str) -> u64 {
    value["scan"]["progress"]["work_skipped"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["reason"] == reason))
        .and_then(|row| row["count"].as_u64())
        .unwrap_or(0)
}

/// bn-wgw2: a baseline sample has no point to prove, so only the endpoint
/// check guards it. The first token is `..`: bound to the path's second
/// segment it moves the route (`/item/..?qty=1` is `/?qty=1`), which the
/// route allows a bound segment never to do. Nothing is sent to it: the
/// peer sees the token request and no `/item` request at all, and the
/// checks are skipped as `endpoint-changed` (not as `blocked`).
#[test]
fn a_baseline_is_not_sent_to_another_endpoint() {
    let world = token_world();
    token_in_path(&world);
    let origin = token_origin_with(
        &world.a,
        Origin {
            dots_from: Some(1),
            ..Origin::default()
        },
    );
    let (exit, value) = scan_token(&world, &["--checks", "lab.zero", "--wait"]);
    let o = seen(&origin);
    assert_eq!(o.count("GET /token"), 1, "{:?}", o.seen);
    assert_eq!(
        o.seen
            .iter()
            .filter(|s| !s.starts_with("GET /token"))
            .count(),
        0,
        "nothing went to the moved route: {:?}",
        o.seen
    );
    drop(o);
    assert_eq!(skipped(&value, "endpoint-changed"), 1, "{exit} {value:#}");
    assert_eq!(skipped(&value, "blocked"), 0, "{exit} {value:#}");
    assert_eq!(count(&value["scan"], "sent"), 1, "{value:#}");
}

/// bn-wgw2: the baseline's own control and retry. The token expires at the
/// second baseline sample; the control (the same build) differs too, so the
/// earlier steps run again, and the new token is `..`. The sample is not
/// sent again to the moved route: the peer saw the two samples and the
/// control, all at `/item/t-1`, and the second token request.
#[test]
fn a_baseline_retry_is_not_sent_to_another_endpoint() {
    let world = token_world();
    token_in_path(&world);
    let origin = token_origin_with(
        &world.a,
        Origin {
            expire_at: Some(2),
            dots_from: Some(2),
            ..Origin::default()
        },
    );
    let (exit, value) = scan_token(&world, &["--checks", "lab.zero", "--wait"]);
    let o = seen(&origin);
    assert_eq!(o.count("GET /token"), 2, "{:?}", o.seen);
    assert_eq!(
        o.seen,
        [
            "GET /token",
            "GET /item/t-1?qty=1",
            "GET /item/t-1?qty=1",
            "GET /item/t-1?qty=1",
            "GET /token",
        ],
        "nothing went to the moved route"
    );
    drop(o);
    assert_eq!(skipped(&value, "endpoint-changed"), 1, "{exit} {value:#}");
    assert_eq!(skipped(&value, "blocked"), 0, "{exit} {value:#}");
}

/// bn-wgw2: the reproduction at scan end builds the endpoint again; a
/// build that goes to another endpoint (the second token is `..`) keeps the
/// finding's full request, `endpoint-changed`, and sends nothing to it. The
/// scan's own requests were fine (the first token was).
#[test]
fn a_reproduction_is_not_sent_to_another_endpoint() {
    let world = token_world();
    token_in_path(&world);
    let origin = token_origin_with(
        &world.a,
        Origin {
            dots_from: Some(2),
            ..Origin::default()
        },
    );
    let (exit, value) = scan_token(&world, &["--checks", "lab.nine", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let o = seen(&origin);
    assert_eq!(o.count("GET /token"), 2, "{:?}", o.seen);
    assert!(
        o.seen.iter().all(|s| !s.contains("/item/..")),
        "nothing went to the moved route: {:?}",
        o.seen
    );
    drop(o);
    let scan = &value["scan"];
    assert_eq!(count(&scan["findings"], "new"), 1, "{scan:#}");
    let repro = &scan["reproductions"];
    assert_eq!(count(repro, "minimised"), 0, "{repro:#}");
    assert_eq!(count(repro, "full"), 1, "{repro:#}");
    assert_eq!(
        repro["full_by_reason"][0]["reason"], "endpoint-changed",
        "{repro:#}"
    );
}

/// The token macro whose step 2 names its virtual host: step 1 also
/// extracts `vhost` (`tenant.example.test`), and step 2 carries a credential.
fn vhost_macro(step_two: &str) -> String {
    format!(
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://ORIGIN_A/token"

[[steps.extract]]
name = "tok"
from = "json_pointer"
expr = "/token"

[[steps.extract]]
name = "vhost"
from = "json_pointer"
expr = "/host"

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://ORIGIN_A/item?qty=1"
{step_two}
"#
    )
}

/// bn-wgw2: scope allows the names the macro's `Host` can take: the
/// placeholder the plan is built with, and the second virtual host. The pass
/// is of the physical origin (the destination), as the Host is not dialled.
fn allow_vhosts(world: &World) {
    for name in ["x", TENANT] {
        let (exit, value) = world.json(&["scope", "add", name]);
        assert_eq!(exit, 0, "{value:#}");
    }
}

/// bn-wgw2: a macro whose step 2 gets its `Host` from a response value
/// (here, as a header, and as a `header:Host` substitution) reaches another
/// virtual host of the same origin: the destination, method and path are
/// the planned ones. The wire authority is part of the endpoint: nothing
/// goes to the second host, and the credential never reaches the peer.
#[test]
fn a_host_taken_from_a_value_is_another_endpoint() {
    let forms = [
        format!("headers = [[\"Host\", \"{{{{vhost}}}}\"], [\"X-Cred\", \"{CREDENTIAL}\"]]"),
        format!(
            "headers = [[\"X-Cred\", \"{CREDENTIAL}\"]]\n\n[[steps.substitute]]\nat = \"header:Host\"\nvalue = \"{{{{vhost}}}}\""
        ),
    ];
    for step_two in forms {
        let world = token_world();
        world.macro_file("tok", &vhost_macro(&step_two));
        allow_vhosts(&world);
        let origin = token_origin(&world.a, None);
        let (exit, value) = scan_token(&world, &["--checks", "lab.zero", "--wait"]);
        let o = seen(&origin);
        assert_eq!(o.count("GET /token"), 1, "{step_two}: {:?}", o.seen);
        assert_eq!(
            o.seen
                .iter()
                .filter(|s| !s.starts_with("GET /token"))
                .count(),
            0,
            "{step_two}: nothing went to step 2: {:?}",
            o.seen
        );
        assert!(
            o.hosts.iter().all(|h| h != TENANT),
            "{step_two}: {:?}",
            o.hosts
        );
        assert!(o.credential_hosts.is_empty(), "{:?}", o.credential_hosts);
        drop(o);
        assert!(
            skipped(&value, "endpoint-changed") >= 1,
            "{step_two}: {exit} {value:#}"
        );
        assert_eq!(skipped(&value, "blocked"), 0, "{exit} {value:#}");
    }
}

/// bn-wgw2: the same virtual host written out in the macro is the planned
/// endpoint (the peer sees the requests, with that `Host`), so the guard is
/// not a refusal of every `Host` header: it refuses a change.
#[test]
fn a_literal_host_is_the_planned_endpoint() {
    let world = token_world();
    let step_two = format!("headers = [[\"Host\", \"{TENANT}\"], [\"X-Cred\", \"{CREDENTIAL}\"]]");
    world.macro_file("tok", &vhost_macro(&step_two));
    allow_vhosts(&world);
    let origin = token_origin(&world.a, None);
    let (exit, value) = scan_token(&world, &["--checks", "lab.zero", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let o = seen(&origin);
    assert!(o.count("GET /item") >= 3, "{:?}", o.seen);
    assert!(
        o.seen
            .iter()
            .zip(&o.hosts)
            .filter(|(s, _)| s.starts_with("GET /item"))
            .all(|(_, h)| h == TENANT),
        "{:?}",
        o.hosts
    );
    drop(o);
    assert_eq!(skipped(&value, "endpoint-changed"), 0, "{value:#}");
}

/// bn-wgw2 (review th-3utbid): a step whose literal URL carries URL text in
/// its query is an origin-form request: its authority is its `Host`, not
/// the embedded URL's host. The scan runs normally (nothing is refused as
/// `endpoint-changed`), every request carries the origin's own `Host`, and
/// nothing is sent to the embedded host.
#[test]
fn a_url_in_the_query_of_a_step_is_not_another_endpoint() {
    let world = token_world();
    let mac = TOKEN.replace("item?qty=1", "item?qty=1&u=https://other.test/x");
    world.macro_file("tok", &mac);
    let origin = token_origin(&world.a, None);
    let (exit, value) = scan_token(&world, &["--checks", "lab.zero", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let o = seen(&origin);
    assert!(o.count("GET /item") >= 4, "{:?}", o.seen);
    assert!(o.hosts.iter().all(|h| h != "other.test"), "{:?}", o.hosts);
    drop(o);
    assert_eq!(skipped(&value, "endpoint-changed"), 0, "{value:#}");
    assert_eq!(scan_state(&value), "completed", "{value:#}");
}

fn scan_state(value: &Value) -> &str {
    value["scan"]["state"].as_str().unwrap_or_default()
}

/// bn-1899: an append edit on a macro step's endpoint is written into the
/// fresh build at the proved point (bn-10kc had refused it, `macro-target`):
/// the peer sees the baseline, the probes and the payload, the captured
/// value then the tail, with the current token.
#[test]
fn an_append_edit_on_a_macro_step_is_sent_at_the_proved_point() {
    let world = token_world();
    let origin = token_origin(&world.a, None);
    let (exit, value) = scan_token(&world, &["--checks", "lab.append", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let (requests, tokens) = {
        let o = seen(&origin);
        (o.seen.clone(), o.tokens.clone())
    };
    // 3 baseline samples, 3 probes and the payload.
    let items = requests
        .iter()
        .filter(|s| s.starts_with("GET /item"))
        .count();
    assert_eq!(items, 7, "{requests:?}");
    let payloads = requests.iter().filter(|s| *s == "GET /item?qty=1Z").count();
    assert_eq!(payloads, 1, "{requests:?}");
    assert!(tokens.iter().all(|t| t == "t-1"), "{tokens:?}");
}

/// bn-10kc, bn-1899: active-sqli on a macro step sends `1''` and `1'`
/// (appended writes since bn-1899; the same bytes on the wire).
#[test]
fn sql_checks_on_a_macro_step_write_whole_values() {
    let world = token_world();
    let origin = token_origin(&world.a, None);
    let (exit, value) = scan_token(
        &world,
        &["--checks", "sqli.error", "--profile", "thorough", "--wait"],
    );
    assert_eq!(exit, 0, "{value:#}");
    let requests = seen(&origin).seen.clone();
    for probe in ["GET /item?qty=1''", "GET /item?qty=1'"] {
        assert!(requests.iter().any(|s| s == probe), "{probe}: {requests:?}");
    }
}

/// Criterion 4: `--max-requests` covers the earlier steps too: the peer
/// read exactly the limit, which is what the report sent and spent.
#[test]
fn max_requests_counts_the_earlier_steps_and_is_exact_at_the_peer() {
    let world = token_world();
    let origin = token_origin(&world.a, None);
    let (exit, value) = scan_token(
        &world,
        &["--checks", "lab.zero", "--max-requests", "5", "--wait"],
    );
    // Incomplete: the budget ended it (exit 3 with --wait).
    assert_eq!(exit, 3, "{value:#}");
    let (total, tokens) = {
        let o = seen(&origin);
        (o.seen.len(), o.count("GET /token"))
    };
    let scan = &value["scan"];
    assert_eq!(total, 5, "the peer read the limit");
    assert_eq!(tokens, 1, "the earlier step once");
    assert_eq!(count(scan, "sent"), 5, "{scan:#}");
    assert_eq!(count(scan, "units"), 5, "{scan:#}");
    assert_eq!(count(macro_of(&value), "earlier_sent"), 1, "{value:#}");
    assert_ne!(scan["state"], "completed", "{scan:#}");
}

/// Criterion 3: the dry run counts the earlier steps (once: N-1 and the
/// allowance; request: times every request) and sends nothing.
#[test]
fn the_dry_run_counts_the_earlier_steps_and_request_mode_multiplies() {
    let world = token_world();
    let origin = token_origin(&world.a, None);
    let (exit, once) = scan_token(&world, &["--checks", "lab.zero", "--dry-run"]);
    assert_eq!(exit, 0, "{once:#}");
    let (exit, each) = scan_token(
        &world,
        &[
            "--checks",
            "lab.zero",
            "--dry-run",
            "--macro-each",
            "request",
        ],
    );
    assert_eq!(exit, 0, "{each:#}");
    assert_eq!(seen(&origin).seen.len(), 0, "a dry run sends nothing");
    let stage = |v: &Value| v["scan"]["plan"]["stages"]["macro_steps"].clone();
    let total = |v: &Value| v["scan"]["plan"]["requests"].clone();
    // Step 2's own requests (without the earlier steps).
    let (o_stage, o_total) = (stage(&once), total(&once));
    let step_exact = count(&o_total, "exact_if_silent") - count(&o_stage, "exact_if_silent");
    let step_most = count(&o_total, "at_most") - count(&o_stage, "at_most");
    assert_eq!(step_exact, 7, "3 baseline, 3 probes, 1 payload: {once:#}");
    assert_eq!(count(&o_stage, "exact_if_silent"), 1, "{once:#}");
    // The allowance: a control, the earlier step and a retry per request.
    assert_eq!(count(&o_stage, "at_most"), 1 + step_most * 3, "{once:#}");
    let e_stage = stage(&each);
    assert_eq!(count(&e_stage, "exact_if_silent"), step_exact, "{each:#}");
    assert_eq!(count(&e_stage, "at_most"), step_most, "{each:#}");
    assert_eq!(
        count(&total(&each), "exact_if_silent"),
        step_exact * 2,
        "{each:#}"
    );
    for v in [&once, &each] {
        let advice = v["advice"].to_string();
        assert!(advice.contains("macro-steps"), "{v:#}");
    }
    assert_eq!(macro_of(&each)["each"], "request", "{each:#}");
    // A scan without --macro has no such stage.
    assert!(
        !world
            .run(&["scan", "start", "--dry-run", "--json"])
            .stdout
            .windows(11)
            .any(|w| w == b"macro_steps"),
        "a scan of history has no macro stage"
    );
}

/// Criterion 7: a reproduction at scan end runs the earlier step again and
/// carries the fresh token with the finding's value.
#[test]
fn a_reproduction_carries_fresh_values() {
    let world = token_world();
    let origin = token_origin(&world.a, None);
    let (exit, value) = scan_token(&world, &["--checks", "lab.nine", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let o = seen(&origin);
    let scan = &value["scan"];
    assert_eq!(count(&scan["findings"], "new"), 1, "{scan:#}");
    // The scan's run, then the reproduction's.
    assert_eq!(o.count("GET /token"), 2, "{:?}", o.seen);
    assert_eq!(count(macro_of(&value), "runs"), 2, "{value:#}");
    let repro = &scan["reproductions"];
    assert_eq!(count(repro, "minimised"), 1, "{repro:#}");
    // The reproduction's requests carried the new token and the value.
    let after = o
        .seen
        .iter()
        .position(|s| s == "GET /token")
        .expect("token");
    let second = o
        .seen
        .iter()
        .enumerate()
        .filter(|(_, s)| s.starts_with("GET /token"))
        .nth(1)
        .map(|(i, _)| i)
        .expect("a second token");
    assert!(second > after);
    let first_repro = &o.seen[second + 1];
    assert!(first_repro.contains("qty=9"), "{:?}", o.seen);
    let item_index = o.seen[..=second + 1]
        .iter()
        .filter(|s| s.starts_with("GET /item"))
        .count()
        - 1;
    assert_eq!(o.tokens[item_index], "t-2", "{:?}", o.tokens);
    assert_eq!(count(scan, "sent"), o.seen.len() as u64, "{scan:#}");
}

/// Criterion 1: the testbed checkout's basket step, scanned with
/// `--macro-each request` (its token is single-use): no request with a
/// real token was stale, and the earlier steps ran once per request.
#[test]
fn the_checkout_basket_step_is_scanned_with_a_fresh_token_every_request() {
    let world = World::with_scripts(&[], &[("lab", CHECKS)]);
    world.macro_file("checkout", CHECKOUT);
    let count_of = |prefix: &str| {
        world
            .testbed()
            .recorder()
            .connections()
            .iter()
            .flat_map(|c| c.targets.clone())
            .filter(|t| t.starts_with(prefix))
            .count() as u64
    };
    let before = world.testbed().recorder().request_count();
    let (exit, value) = world.checked(&[
        "scan",
        "start",
        "--macro",
        "checkout",
        "--step",
        "4",
        "--macro-each",
        "request",
        "--methods",
        "all",
        "--checks",
        "lab.qty",
        "--points",
        "body",
        "--session",
        "alice",
        "--wait",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let scan = &value["scan"];
    assert_eq!(scan["state"], "completed", "{scan:#}");
    let m = macro_of(&value);
    let runs = count(m, "runs");
    let baskets = count_of("POST /app/api/basket");
    // Every request to step 4 had its own run of steps 1 to 3.
    assert!(baskets >= 7, "baseline and probes at least: {baskets}");
    assert_eq!(runs, baskets, "{m:#}");
    assert_eq!(count_of("GET /app/login"), runs);
    assert_eq!(count_of("POST /app/login"), runs);
    assert_eq!(count_of("GET /app/checkout"), runs);
    assert_eq!(
        count(m, "controls"),
        0,
        "request mode sends no control: {m:#}"
    );
    let peer = world.testbed().recorder().request_count() - before;
    assert_eq!(count(scan, "sent"), peer, "{scan:#}");
    // No answer to a request with a real checkout token was stale (a
    // probe replaces the token whole, so `chk-` in a body is a real one).
    let (exit, stale) = world.json(&[
        "flows",
        "list",
        "path:/app/api/basket status:409 req.body:chk-",
    ]);
    assert_eq!(exit, 0, "{stale:#}");
    let rows = find(&stale, "flows").and_then(Value::as_array).cloned();
    assert_eq!(rows.map(|r| r.len()), Some(0), "{stale:#}");
    // ... and the filter finds the requests that carried a real token.
    let (exit, fresh) = world.json(&["flows", "list", "path:/app/api/basket req.body:chk-"]);
    assert_eq!(exit, 0, "{fresh:#}");
    let carried = find(&fresh, "flows")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    assert!(carried >= 3, "the baseline samples at least: {fresh:#}");
    eprintln!("checkout: runs {runs}, basket requests {baskets}, sent {peer}");
}

#[test]
fn checkout_finding_reproduction_refreshes_every_candidate() {
    let world = World::with_scripts(&[], &[("lab", CHECKS)]);
    world.macro_file("checkout", CHECKOUT);
    let before = world.testbed().recorder().request_count();
    let (exit, value) = world.checked(&[
        "scan",
        "start",
        "--macro",
        "checkout",
        "--step",
        "4",
        "--macro-each",
        "request",
        "--methods",
        "all",
        "--checks",
        "lab.qty-finding",
        "--points",
        "body",
        "--session",
        "alice",
        "--wait",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let scan = &value["scan"];
    assert_eq!(count(&scan["findings"], "new"), 1, "{scan:#}");
    assert_eq!(count(&scan["reproductions"], "minimised"), 1, "{scan:#}");
    let runs = count(macro_of(&value), "runs");
    let baskets = world
        .testbed()
        .recorder()
        .connections()
        .iter()
        .flat_map(|c| c.targets.clone())
        .filter(|t| t.starts_with("POST /app/api/basket"))
        .count() as u64;
    assert_eq!(runs, baskets, "{scan:#}");
    assert_eq!(
        count(scan, "sent"),
        world.testbed().recorder().request_count() - before,
        "{scan:#}"
    );
    assert!(
        count(&scan["reproductions"], "sent") <= count(&scan["reproductions"], "limit"),
        "{scan:#}"
    );
}

/// Criterion 5: an earlier step that changes state is refused without
/// `--methods all`, before anything is sent.
#[test]
fn a_state_changing_earlier_step_is_refused_before_any_send() {
    let world = World::with_scripts(&[], &[("lab", CHECKS)]);
    world.macro_file("checkout", CHECKOUT);
    let before = world.testbed().recorder().request_count();
    let (exit, value) = world.checked(&[
        "scan",
        "start",
        "--macro",
        "checkout",
        "--step",
        "4",
        "--checks",
        "lab.qty",
        "--session",
        "alice",
        "--yes",
    ]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(
        value["error"]["reason"], "macro-state-changing",
        "{value:#}"
    );
    let fix = value["error"]["fix"].as_str().unwrap_or_default();
    assert!(fix.contains("--methods all"), "{value:#}");
    assert_eq!(world.testbed().recorder().request_count(), before);
}

/// Criterion 6: an unknown outcome in an earlier step stops the scan with
/// `earlier-step-failed`; the step acted once and nothing is retried.
#[test]
fn an_unknown_outcome_in_an_earlier_step_stops_the_scan() {
    let _act = ACT_DROP_GET.lock().unwrap_or_else(PoisonError::into_inner);
    let world = World::with_scripts(&[], &[("lab", CHECKS)]);
    world.macro_file(
        "drop",
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/app/api/act-drop"

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/hello?qty=1"
"#,
    );
    let acted = state::counter("act_drop_get");
    let hello = |w: &World| {
        w.testbed()
            .recorder()
            .connections()
            .iter()
            .flat_map(|c| c.targets.clone())
            .filter(|t| t.starts_with("GET /hello"))
            .count()
    };
    let (exit, value) = world.checked(&[
        "scan",
        "start",
        "--macro",
        "drop",
        "--step",
        "2",
        "--checks",
        "lab.zero",
        "--session",
        "alice",
        "--wait",
        "--yes",
    ]);
    assert_eq!(exit, 3, "incomplete: {value:#}");
    let scan = &value["scan"];
    assert_eq!(scan["state"], "failed", "{scan:#}");
    assert_eq!(scan["reason"], "earlier-step-failed", "{scan:#}");
    assert_eq!(state::counter("act_drop_get"), acted + 1, "acted once");
    assert_eq!(hello(&world), 0, "step 2 was never sent");
    assert_eq!(count(macro_of(&value), "earlier_sent"), 1, "{value:#}");
    assert_eq!(count(scan, "sent"), 1, "{scan:#}");
}

/// The bounds: what goes with --macro, refused before anything is read.
#[test]
fn macro_refuses_a_target_passive_sessions_and_a_lone_step() {
    let world = token_world();
    let origin = token_origin(&world.a, None);
    for extra in [
        vec!["--macro", "tok", "--step", "2", "in:scope"],
        vec!["--macro", "tok", "--step", "2", "--passive"],
        vec!["--macro", "tok", "--step", "2", "--sessions", "alice,bob"],
        vec!["--macro", "tok"],
        vec!["--step", "2"],
        vec!["--macro-each", "request"],
    ] {
        let mut args = vec!["scan", "start", "--yes"];
        args.extend(extra.iter().copied());
        let (exit, value) = world.checked(&args);
        assert_eq!(exit, 1, "{extra:?}: {value:#}");
        assert_eq!(
            value["error"]["reason"], "bad-macro",
            "{extra:?}: {value:#}"
        );
    }
    let (exit, value) = world.checked(&[
        "scan",
        "start",
        "--macro",
        "tok",
        "--step",
        "2",
        "--macro-each",
        "always",
        "--yes",
    ]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "bad-step", "{value:#}");
    assert_eq!(seen(&origin).seen.len(), 0, "nothing was sent");
}

#[test]
fn waited_macro_scan_disconnect_cancels_its_lua_compute_child() {
    let world = World::with_scripts(
        &[],
        &[
            ("lab", CHECKS),
            (
                "stall-compute",
                r#"local t = require("teapot")
t.command("macro.stall", { mutates = false, level = 1 }, function()
  while true do t.flows.list("path:/compute-never-finishes") end
end)
"#,
            ),
        ],
    );
    world.macro_file(
        "compute-stall",
        r#"format = 1
[[steps]]
state_changing = false
[steps.compute]
command = "macro.stall"
sets = ["token"]
[steps.request]
method = "GET"
url = "http://TB/hello?token={{token}}"

[[steps]]
state_changing = false
[steps.request]
method = "GET"
url = "http://TB/hello?qty=1"
"#,
    );
    let (_, status) = world.json(&["proxy", "status"]);
    let socket = PathBuf::from(
        status["proxy"]["engine"]["control_socket"]
            .as_str()
            .expect("socket"),
    );
    let (control, caller) = crate::scan::waiting_caller(
        &socket,
        "scan.start",
        serde_json::json!({
            "macro": "compute-stall", "step": 2, "points": "query",
            "checks": "lab.zero", "session": "alice", "wait": true
        }),
    );
    let list = || world.json(&["jobs", "list", "--kind", "scan"]).1;
    let id = crate::scan::wait_for_job(list, "scan", "running");
    crate::scan::wait_for_compute_child(id, "scan", |args| world.json(args));
    control.shutdown(std::net::Shutdown::Both).expect("hang up");
    caller.join().expect("caller");
    crate::scan::assert_compute_child_stopped_with_parent(&world.project(), id, "scan", |args| {
        world.json(args)
    });
    assert_eq!(
        world.testbed().recorder().request_count(),
        0,
        "compute sent no request"
    );
}
