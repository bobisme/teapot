//! bn-16iwi: a command that sends from a stored flow sends nothing when the
//! flow's request has a body the store does not hold: one that is still
//! arriving, or one its head announces and that was lost when the flow broke
//! off. An HTTP/2 flow recorded before bn-3k31k that broke off without
//! saying whether it had a body still goes.
//!
//! The commands are those of `replay_source_clearance`, whose guard test
//! asks for a case of every sender from a stored flow.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_core::flow::{BodyGap, Flow, FlowHttpVersion, FlowId, FlowState, Provenance};
use teapot_store::project::ProjectDir;
use teapot_store::query::FlowReader;

use teapot_test_support::sock::bounded;

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::write_flows;
use crate::macros_run::World;
use crate::replay_source_clearance::{CASES, CHECK, captured, flow_of, heads_since};

/// A command on one flow is refused with the reason; a scan and a
/// comparison leave the flow out of what they send.
fn refuses_itself(name: &str) -> bool {
    !matches!(name, "scan.start" | "authz.compare")
}

fn world() -> World {
    World::with_scripts(&[], &[("bn2phr-source", CHECK)])
}

/// Runs `args` on `flow`, which must not be sent; the refusal says `why`.
fn refused(world: &World, name: &str, args: &[&str], flow: &str, why: &str) {
    let select = format!("url:\"case={name}\"");
    let args: Vec<&str> = args
        .iter()
        .map(|a| match *a {
            "FLOW" => flow,
            a if a.starts_with("tag:") => &select,
            a => a,
        })
        .collect();
    let (exit, value) = world.json(&args);
    if refuses_itself(name) {
        assert_eq!(exit, 4, "{name}: {value:#}");
        assert_eq!(value["error"]["reason"], "body-incomplete", "{name}");
        let message = value["error"]["message"].as_str().expect("a message");
        assert!(message.contains(why), "{name}: {message}");
        assert!(message.contains("nothing was sent"), "{name}: {message}");
    }
}

/// The flows as the project lists them.
fn listed(world: &World) -> Vec<Value> {
    let (exit, value) = world.json(&["flows", "list", "--limit", "200"]);
    assert_eq!(exit, 0, "{value:#}");
    value["flows"].as_array().expect("flows").clone()
}

/// Writes `flows` while the engine is stopped, then starts it again.
fn restart(world: &World, flows: &[Flow]) {
    let out = world.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    write_flows(&world.project(), flows);
    let pass = world.pass_path();
    let (exit, started) = world.json(&[
        "proxy",
        "start",
        "--detach",
        "--listen",
        "127.0.0.1:0",
        "--pass",
        &pass.to_string_lossy(),
    ]);
    assert_eq!(exit, 0, "{started:#}");
}

/// A `GET` with a length, so that no command refuses it for its method; its
/// flow broke off, or is complete and lacks the body as an import may.
#[test]
fn a_request_without_its_announced_body_is_never_sent() {
    for state in [FlowState::Interrupted, FlowState::Complete] {
        announced_and_not_stored(state);
    }
}

fn announced_and_not_stored(state: FlowState) {
    let world = world();
    let why = if state == FlowState::Interrupted {
        "announces a body that is not stored (the flow broke off"
    } else {
        "announces a body that is not stored, so"
    };
    let mut names: Vec<&str> = CASES.iter().map(|(name, _, _)| *name).collect();
    names.push("macros.create");
    let flows: Vec<Flow> = names
        .iter()
        .map(|name| {
            let mut f = captured(&world, name);
            f.state = state;
            f.provenance = Provenance::Originated;
            f.request
                .headers
                .push(b"content-length".to_vec(), b"5".to_vec());
            f.request_sent = None;
            f
        })
        .collect();
    restart(&world, &flows);
    let from = world.testbed().recorder().connection_count();
    for (name, args, _) in CASES {
        let flow = flow_of(&world, name);
        refused(&world, name, args, &flow, why);
    }
    // The exact bytes as stored too, and a macro that would send it.
    let flow = flow_of(&world, "flows.replay");
    let as_sent = ["flows", "replay", "FLOW", "--as-sent"];
    if state == FlowState::Interrupted {
        refused(&world, "flows.replay", &as_sent, &flow, why);
    } else {
        // These have no exact head, as an import has none.
        let (exit, value) = world.json(&["flows", "replay", &flow, "--as-sent"]);
        assert_eq!(exit, 1, "{value:#}");
        assert_eq!(value["error"]["reason"], "raw-not-exact", "{value:#}");
    }
    let step = flow_of(&world, "macros.create");
    let (exit, value) = world.json(&["macros", "create", "bn16iwi", "--from", &step]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "body-cut", "{value:#}");
    assert_eq!(heads_since(&world, from), Vec::<String>::new());

    // With a body of the person's own there is nothing to refuse.
    let (exit, value) = world.json(&["flows", "replay", &flow, "--body", "hello"]);
    assert_eq!(exit, 0, "{value:#}");
    let heads = heads_since(&world, from);
    assert_eq!(heads.len(), 1, "{heads:?}");
    let template = world.root().join("template.txt");
    let host = world.testbed().http_addr();
    let text = format!("GET /hello?q=\u{a7}x\u{a7} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    std::fs::write(&template, text).expect("template");
    let fuzzed = flow_of(&world, "fuzz.start");
    let (exit, value) = world.json(&[
        "fuzz",
        "start",
        &fuzzed,
        "--raw-file",
        &template.to_string_lossy(),
        "--payloads",
        "range:1-2",
        "--wait",
        "--yes",
    ]);
    assert!([0, 3].contains(&exit), "{value:#}");
    assert!(heads_since(&world, from).len() > 1, "{value:#}");
}

/// The engine must run while the request is open (a start marks what it
/// finds open as broken off), so these come through the proxy: the head and
/// two of five bytes, to an origin that never answers, and the connection
/// stays.
#[test]
fn a_request_still_arriving_is_never_sent_as_if_it_had_ended() {
    let world = world();
    let (_, status) = world.json(&["proxy", "status"]);
    let proxy = proxy_of(&status);
    let addr = world.authority_a();
    let mut clients = Vec::new();
    for (name, _, _) in CASES {
        let mut head = format!("GET http://{addr}/hello?case={name}&page=base HTTP/1.1\r\n");
        let mut request = captured(&world, name).request;
        request.headers.remove_all(b"host");
        write!(head, "Host: {addr}\r\n").expect("text");
        for h in &request.headers {
            let (field, value) = (
                String::from_utf8_lossy(h.name()),
                String::from_utf8_lossy(h.value()),
            );
            write!(head, "{field}: {value}\r\n").expect("text");
        }
        head.push_str("content-length: 5\r\n\r\nab");
        let mut client = TcpStream::connect(&proxy).expect("the proxy");
        client.write_all(head.as_bytes()).expect("head");
        clients.push(client);
    }
    let ids = open_flows(&world);
    for (name, args, _) in CASES {
        refused(&world, name, args, &ids[*name].to_string(), "had not ended");
    }
    let flow = ids["flows.replay"].to_string();
    let as_sent = ["flows", "replay", "FLOW", "--as-sent"];
    refused(&world, "flows.replay", &as_sent, &flow, "had not ended");
    // No command recorded a send, and the origin has no connection but the
    // proxy's.
    world.a.set_nonblocking(true).expect("nonblocking");
    let connections = std::iter::from_fn(|| world.a.accept().ok()).count();
    assert!(connections <= CASES.len(), "{connections}");
    let flows = listed(&world);
    assert_eq!(flows.len(), CASES.len(), "{flows:#?}");
    drop(clients);
}

fn proxy_of(status: &Value) -> String {
    fn find(value: &Value) -> Option<String> {
        match value {
            Value::Object(map) => map
                .get("listener")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| map.values().find_map(find)),
            Value::Array(list) => list.iter().find_map(find),
            _ => None,
        }
    }
    find(status).unwrap_or_else(|| panic!("no listener: {status:#}"))
}

/// The id of each case's flow, once all are stored.
fn open_flows(world: &World) -> BTreeMap<String, u64> {
    // A hang guard, not a performance bound.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let ids: BTreeMap<String, u64> = listed(world)
            .iter()
            .filter_map(|f| {
                let text = f.to_string();
                let (name, _, _) = CASES
                    .iter()
                    .find(|(name, _, _)| text.contains(&format!("case={name}&")))?;
                Some(((*name).to_owned(), f["id"].as_u64()?))
            })
            .collect();
        if ids.len() == CASES.len() {
            return ids;
        }
        assert!(Instant::now() < deadline, "stored: {ids:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// An HTTP/2 `GET` of an older store that broke off: its record has no end
/// of the request, and nothing in it announces a body.
#[test]
fn an_old_http2_request_that_broke_off_still_goes_and_says_so() {
    let world = world();
    let flows: Vec<Flow> = CASES
        .iter()
        .map(|(name, _, _)| {
            let mut f = captured(&world, name);
            f.state = FlowState::Interrupted;
            f.http_version = Some(FlowHttpVersion::Http2);
            f.request_sent = None;
            f
        })
        .collect();
    restart(&world, &flows);
    // A scan leaves out a flow whose body it cannot tell, and a comparison
    // of many flows has no note of one.
    for (name, args, exits) in CASES.iter().filter(|(name, _, _)| refuses_itself(name)) {
        let flow = flow_of(&world, name);
        let args: Vec<&str> = args
            .iter()
            .map(|a| if *a == "FLOW" { &flow } else { *a })
            .collect();
        let from = world.testbed().recorder().connection_count();
        let (exit, value) = world.json(&args);
        if *name == "flows.race" {
            // Its HTTP/2 race needs TLS, which the testbed's plain port has
            // not: a later check than the body's.
            let reason = &value["error"]["reason"];
            assert_eq!(reason, "race-unsupported-transport", "{value:#}");
            continue;
        }
        assert!(exits.contains(&exit), "{name}: exit {exit}: {value:#}");
        assert!(!heads_since(&world, from).is_empty(), "{name}: {value:#}");
        assert!(
            value.to_string().contains("sent without one"),
            "{name}: {value:#}"
        );
    }
}

/// The name, method and headers of a HAR entry's request, the rest of it,
/// and whether it is sent.
type Case<'a> = (&'a str, &'a str, Vec<(&'a str, &'a str)>, &'a Value, bool);

/// A HAR entry's request, by what its path names.
fn entry(origin: &str, name: &str, method: &str, headers: &[(&str, &str)], more: &Value) -> Value {
    let headers: Vec<Value> = headers
        .iter()
        .map(|(name, value)| json!({"name": name, "value": value}))
        .collect();
    let mut request = json!({
        "method": method, "url": format!("{origin}/hello?har={name}&"),
        "httpVersion": "HTTP/1.1", "headers": headers,
    });
    for (key, value) in more.as_object().expect("an object") {
        request[key] = value.clone();
    }
    json!({
        "startedDateTime": "2026-12-01T10:00:00Z", "request": request,
        "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                     "headers": [], "bodySize": 2, "content": {"size": 2, "text": "ok"}},
    })
}

/// th-azo36g, th-3spgm5: an imported entry is a complete flow whatever it
/// lacks. One whose head announces a body the file does not carry is not
/// sent; one that says there was none is.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one import of every case, and what each command says of it"
)]
fn an_imported_request_without_its_announced_body_is_never_sent() {
    const CL: &str = "Content-Length";
    let world = world();
    let origin = world.tb_origin();
    let none = json!({});
    let unknown = json!({"bodySize": -1});
    let empty = json!({"bodySize": 0, "postData": {"mimeType": "text/plain", "text": ""}});
    // (name, method, headers, the rest of the request, whether it goes)
    let zero = json!({"bodySize": 0});
    let no_data = json!({"postData": {}});
    let cases: Vec<Case<'_>> = vec![
        ("length", "POST", vec![(CL, "5")], &none, false),
        ("size-unknown", "POST", vec![(CL, "5")], &unknown, false),
        ("size-zero", "POST", vec![(CL, "5")], &zero, false),
        ("no-data", "POST", vec![(CL, "5")], &no_data, false),
        ("empty-text", "POST", vec![(CL, "5")], &empty, false),
        (
            "chunked",
            "POST",
            vec![("Transfer-Encoding", "chunked")],
            &unknown,
            false,
        ),
        (
            "zero-five",
            "POST",
            vec![(CL, "0"), (CL, "5")],
            &unknown,
            false,
        ),
        (
            "five-zero",
            "POST",
            vec![(CL, "5"), (CL, "0")],
            &unknown,
            false,
        ),
        ("list", "POST", vec![(CL, "0, 5")], &unknown, false),
        (
            "spaces",
            "POST",
            vec![(CL, " 0 "), (CL, "5")],
            &unknown,
            false,
        ),
        (
            "zero-five-text",
            "POST",
            vec![(CL, "0"), (CL, "5")],
            &empty,
            false,
        ),
        ("get", "GET", vec![(CL, "5")], &unknown, false),
        ("head", "HEAD", vec![(CL, "5")], &unknown, false),
        ("plain-post", "POST", vec![], &unknown, true),
        ("zero", "POST", vec![(CL, "0")], &unknown, true),
        ("zeros", "POST", vec![(CL, "0"), (CL, "0")], &unknown, true),
        // An empty chunked body the file carries is a body, and stored.
        (
            "chunked-empty",
            "POST",
            vec![("Transfer-Encoding", "chunked")],
            &empty,
            true,
        ),
    ];
    let entries: Vec<Value> = cases
        .iter()
        .map(|(name, method, headers, more, _)| entry(&origin, name, method, headers, more))
        .collect();
    let file = world.root().join("missing.har");
    let har = json!({"log": {"version": "1.2", "creator": {"name": "t", "version": "1"},
                             "entries": entries}});
    std::fs::write(&file, har.to_string()).expect("har");
    let (exit, value) = world.json(&["flows", "import", &file.to_string_lossy()]);
    assert_eq!(exit, 0, "{value:#}");
    let flows = listed(&world);
    let id = |name: &str| {
        flows
            .iter()
            .find(|f| f.to_string().contains(&format!("har={name}&")))
            .and_then(|f| f["id"].as_u64())
            .unwrap_or_else(|| panic!("{name}: {flows:#?}"))
            .to_string()
    };
    let from = world.testbed().recorder().connection_count();
    for (name, _, _, _, goes) in &cases {
        let flow = id(name);
        let (exit, value) = if *goes {
            world.json(&["flows", "replay", &flow, "--dry-run"])
        } else {
            world.json(&["flows", "replay", &flow])
        };
        let (_, shown) = world.json(&["flows", "show", &flow]);
        let capture = &shown["flow"]["request_body_info"]["capture"];
        if *goes {
            assert_eq!(exit, 0, "{name}: {value:#}");
            assert_ne!(capture, "missing", "{name}: {shown:#}");
        } else {
            assert_eq!(exit, 4, "{name}: {value:#}");
            assert_eq!(value["error"]["reason"], "body-incomplete", "{name}");
            let message = value["error"]["message"].as_str().expect("a message");
            assert!(!message.contains("broke off"), "{name}: {message}");
            assert!(!["none", "complete"].contains(&capture.as_str().expect("capture")));
        }
    }
    let length = id("length");
    let (_, shown) = world.json(&["flows", "show", &length]);
    let info = &shown["flow"]["request_body_info"];
    assert_eq!(info["capture"], "missing", "{shown:#}");
    assert!(
        info["omitted"].to_string().contains("not stored"),
        "{info:#}"
    );
    let (exit, value) = world.json(&["macros", "create", "bn16iwi", "--from", &length]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "body-cut", "{value:#}");
    assert_eq!(heads_since(&world, from), Vec::<String>::new());
    // The person says what the body was, none included.
    for body in ["hello", ""] {
        let (exit, value) = world.json(&["flows", "replay", &length, "--body", body]);
        assert_eq!(exit, 0, "{body:?}: {value:#}");
    }
    assert_eq!(heads_since(&world, from).len(), 2);
}

/// A client that asks first and is refused never sends its body: the body is
/// recorded as broken off, and the request is not sent as one without it.
#[test]
fn a_body_the_client_never_sent_after_expect_is_not_taken_for_none() {
    let world = world();
    let (_, status) = world.json(&["proxy", "status"]);
    let addr = world.authority_a();
    let mut client = TcpStream::connect(proxy_of(&status)).expect("the proxy");
    write!(
        client,
        "POST http://{addr}/up HTTP/1.1\r\nHost: {addr}\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"
    )
    .expect("head");
    let (origin, _) = world.a.accept().expect("the proxy's connection");
    let mut origin = bounded(origin);
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        origin.read_exact(&mut byte).expect("the head");
        head.push(byte[0]);
    }
    origin
        .write_all(b"HTTP/1.1 417 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .expect("answer");
    drop(origin);
    let mut answer = Vec::new();
    let mut client = bounded(client);
    while !answer.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).expect("the answer");
        answer.push(byte[0]);
    }
    drop(client);
    // A hang guard, not a performance bound.
    let deadline = Instant::now() + Duration::from_secs(60);
    let id = loop {
        let (_, value) = world.json(&["flows", "list", "status:417 not state:live"]);
        if let Some(id) = value["flows"][0]["id"].as_u64() {
            break id.to_string();
        }
        assert!(Instant::now() < deadline, "{value:#}");
        std::thread::sleep(Duration::from_millis(20));
    };
    let (exit, value) = world.json(&["flows", "replay", &id]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "body-incomplete", "{value:#}");
}

/// Two heads teapot holds whole that announce a body none of which was
/// there: a raw send repeats its exact bytes with `--as-sent`, and is no
/// request without a body otherwise; the same for a `CONNECT`.
#[test]
fn exact_bytes_without_the_announced_body_can_be_repeated_as_sent() {
    let world = world();
    let flows: Vec<Flow> = [("raw", "GET"), ("connect", "CONNECT")]
        .into_iter()
        .map(|(name, method)| {
            let mut f = captured(&world, name);
            f.provenance = Provenance::Originated;
            let host = world.testbed().http_addr();
            let line = f.request.line.as_mut().expect("line");
            line.method = method.into();
            let target = String::from_utf8_lossy(line.target.as_bytes()).into_owned();
            let head =
                format!("{method} {target} HTTP/1.1\r\nhost: {host}\r\ncontent-length: 5\r\n\r\n");
            f.request.headers = [
                ("host", host.to_string()),
                ("content-length", "5".to_owned()),
            ]
            .iter()
            .map(|(n, v)| (*n, v.as_bytes()))
            .collect();
            f.request.raw_head = head.into_bytes().into();
            f.request_sent = None;
            f
        })
        .collect();
    restart(&world, &flows);
    for name in ["raw", "connect"] {
        let flow = flow_of(&world, name);
        let (exit, value) = world.json(&["flows", "replay", &flow, "--dry-run"]);
        assert_eq!(exit, 4, "{name}: {value:#}");
        assert_eq!(value["error"]["reason"], "body-incomplete", "{name}");
        let (exit, value) = world.json(&["flows", "replay", &flow, "--as-sent", "--dry-run"]);
        assert_eq!(exit, 0, "{name}: {value:#}");
    }
}

/// bn-92d4e (review cr-1dvpeu, th-ujgr83): a chunked request whose end is
/// recorded and whose body's record was lost: the end says that the message
/// ended, not that it was empty. No replay sends it, and `--as-sent` only one
/// of a complete flow.
#[test]
fn a_recorded_end_does_not_make_a_lost_chunked_body_an_empty_one() {
    let world = world();
    let flows: Vec<Flow> = [FlowState::Interrupted, FlowState::Complete]
        .into_iter()
        .map(|state| {
            let mut f = captured(&world, state.as_str());
            f.state = state;
            f.provenance = Provenance::Originated;
            let host = world.testbed().http_addr().to_string();
            let line = f.request.line.as_mut().expect("line");
            line.method = "POST".into();
            let target = String::from_utf8_lossy(line.target.as_bytes()).into_owned();
            f.request.headers = [("host", host.as_str()), ("transfer-encoding", "chunked")]
                .iter()
                .map(|(n, v)| (*n, v.as_bytes()))
                .collect();
            f.request.raw_head = format!(
                "POST {target} HTTP/1.1\r\nhost: {host}\r\ntransfer-encoding: chunked\r\n\r\n"
            )
            .into_bytes()
            .into();
            f.request.body = None;
            f.request.timing.body_done = Some(f.request.timing.start);
            f.request_sent = None;
            f
        })
        .collect();
    restart(&world, &flows);
    let from = world.testbed().recorder().connection_count();
    for state in [FlowState::Interrupted, FlowState::Complete] {
        let flow = flow_of(&world, state.as_str());
        let stored = stored(&world, flow.parse().expect("id"));
        assert!(stored.request.timing.body_done.is_some(), "its end is kept");
        assert_eq!(stored.request.body, None);
        let (exit, value) = world.json(&["flows", "replay", &flow, "--dry-run"]);
        assert_eq!(exit, 4, "{state}: {value:#}");
        assert_eq!(value["error"]["reason"], "body-incomplete", "{state}");
    }
    let flow = flow_of(&world, FlowState::Interrupted.as_str());
    let (exit, value) = world.json(&["flows", "replay", &flow, "--as-sent", "--dry-run"]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "body-incomplete", "{value:#}");
    assert_eq!(heads_since(&world, from), Vec::<String>::new());
}

/// bn-92d4e: a request teapot built went without a body when none was given,
/// also where the person's own field says `chunked`: that is recorded, so it
/// is not `missing` and can be sent again.
#[test]
fn a_built_request_with_a_chunked_field_and_no_body_is_empty() {
    let world = world();
    let url = format!("{}/hello", world.tb_origin());
    let field = "Transfer-Encoding: chunked";
    let (exit, sent) = world.json(&["requests", "send", "POST", &url, "--header", field]);
    assert_eq!(exit, 0, "{sent:#}");
    let id = sent["sent"]["flow"].as_u64().expect("a flow");
    let gaps = gaps(&world, id);
    assert!(gaps.iter().all(|(_, gap)| gap.is_none()), "{gaps:?}");
    let (exit, value) = world.json(&["flows", "replay", &id.to_string(), "--dry-run"]);
    assert_eq!(exit, 0, "{value:#}");
}

fn stored(world: &World, id: u64) -> Flow {
    FlowReader::open(&ProjectDir::new(world.project()))
        .expect("reader")
        .get(FlowId(id))
        .expect("read")
        .expect("flow")
}

/// The gaps of every message of flow `id`, received and sent.
fn gaps(world: &World, id: u64) -> Vec<(&'static str, Option<BodyGap>)> {
    let flow = stored(world, id);
    let mut out = vec![("request", flow.request_gap(&flow.request))];
    out.extend(
        flow.request_sent
            .iter()
            .map(|r| ("request sent", flow.request_gap(r))),
    );
    out.extend(
        flow.response
            .iter()
            .map(|_| ("response", flow.response_gap())),
    );
    out.extend(
        flow.response_sent
            .iter()
            .map(|_| ("response sent", flow.response_sent_gap())),
    );
    out
}

/// bn-92d4e: a chunked message that ended empty has an empty body, on both
/// sides of the relay, whole and streamed: it is not `missing`, and its
/// request is sent again.
#[test]
fn an_empty_chunked_message_is_empty_and_not_missing() {
    let world = world();
    let (_, status) = world.json(&["proxy", "status"]);
    let proxy = proxy_of(&status);
    let addr = world.authority_a();
    for (n, (kind, line)) in [("text/plain", "302 Found"), ("text/event-stream", "200 OK")]
        .into_iter()
        .enumerate()
    {
        let mut client = TcpStream::connect(&proxy).expect("the proxy");
        write!(
            client,
            "POST http://{addr}/empty{n} HTTP/1.1\r\nHost: {addr}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        )
        .expect("request");
        let (origin, _) = world.a.accept().expect("the proxy's connection");
        let mut origin = bounded(origin);
        read_until(&mut origin, b"0\r\n\r\n");
        write!(
            origin,
            "HTTP/1.1 {line}\r\nLocation: /next\r\nContent-Type: {kind}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"
        )
        .expect("answer");
        drop(origin);
        read_until(&mut bounded(client), b"\r\n\r\n");
        let filter = format!("path:/empty{n} not state:live");
        // A hang guard, not a performance bound.
        let deadline = Instant::now() + Duration::from_secs(60);
        let id = loop {
            let (_, value) = world.json(&["flows", "list", &filter]);
            if let Some(id) = value["flows"][0]["id"].as_u64() {
                break id;
            }
            assert!(Instant::now() < deadline, "{value:#}");
            std::thread::sleep(Duration::from_millis(20));
        };
        let gaps = gaps(&world, id);
        assert!(gaps.len() >= 3, "{kind}: {gaps:?}");
        assert!(
            gaps.iter().all(|(_, gap)| gap.is_none()),
            "{kind}: {gaps:?}"
        );
        let id = id.to_string();
        let (exit, har) = world.json(&["flows", "export", &id, "--as", "har"]);
        assert_eq!(exit, 0, "{har:#}");
        assert!(!har.to_string().contains("BodyCapture"), "{har:#}");
        let (exit, value) = world.json(&["flows", "replay", &id, "--dry-run"]);
        assert_eq!(exit, 0, "{kind}: {value:#}");
    }
}

/// bn-347dj: the trailers of a request reach the origin through the proxy and
/// again with `flows replay`, whose dry run shows the bytes it sends.
#[test]
fn request_trailers_reach_the_origin_through_the_proxy_and_in_a_replay() {
    let world = world();
    let (_, status) = world.json(&["proxy", "status"]);
    let addr = world.authority_a();
    let end = "\r\n\r\n3\r\nabc\r\n0\r\nX-Sum: 1\r\n\r\n";
    let origin = world.a.try_clone().expect("origin");
    let served = std::thread::spawn(move || {
        for _ in 0..2 {
            let (stream, _) = origin.accept().expect("a connection");
            let mut stream = bounded(stream);
            read_until(&mut stream, end.as_bytes());
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .expect("answer");
        }
    });
    let mut client = TcpStream::connect(proxy_of(&status)).expect("the proxy");
    write!(
        client,
        "POST http://{addr}/sum HTTP/1.1\r\nHost: {addr}\r\nTransfer-Encoding: chunked{end}"
    )
    .expect("request");
    read_until(&mut bounded(client), b"\r\n\r\n");
    // A hang guard, not a performance bound.
    let deadline = Instant::now() + Duration::from_secs(60);
    let id = loop {
        let (_, value) = world.json(&["flows", "list", "path:/sum not state:live"]);
        if let Some(id) = value["flows"][0]["id"].as_u64() {
            break id.to_string();
        }
        assert!(Instant::now() < deadline, "{value:#}");
        std::thread::sleep(Duration::from_millis(20));
    };
    let (exit, dry) = world.json(&["flows", "replay", &id, "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    assert!(dry.to_string().contains("X-Sum: 1"), "{dry:#}");
    let (exit, value) = world.json(&["flows", "replay", &id]);
    assert_eq!(exit, 0, "{value:#}");
    served.join().expect("the origin read both whole");
}

/// bn-347dj (review cr-1ag8l5, th-1cth1f): a trailer with a clearance's old
/// cookie, and one with the name of a header a session sends, go out in no
/// replay, and `flows diff` does not show the cookie.
#[test]
fn a_credential_in_a_stored_trailer_is_never_sent_again() {
    let world = world();
    let cases = [
        ("cookie", "Cookie", "cf_clearance=old-clearance-value"),
        ("agent", "User-Agent", "cleared"),
        ("tenant", "X-Tenant", "of-alice"),
    ];
    let flows: Vec<Flow> = cases
        .iter()
        .map(|(name, field, value)| {
            let mut f = captured(&world, name);
            f.request.headers.remove_all(b"cookie");
            f.request.headers.remove_all(b"user-agent");
            f.provenance = if *name == "tenant" {
                Provenance::Originated
            } else {
                Provenance::Clearance
            };
            f.request.body = Some(teapot_core::flow::Body::complete_bytes(b"abc".to_vec()));
            f.request.trailers = Some(std::iter::once((*field, value.as_bytes())).collect());
            f.request_sent = None;
            f
        })
        .collect();
    restart(&world, &flows);
    let origin = world.tb_origin();
    let (exit, made) = world.json(&[
        "sessions",
        "create",
        "tess",
        "--origin",
        &origin,
        "--header",
        "X-Tenant: of-alice",
    ]);
    assert_eq!(exit, 0, "{made:#}");
    let from = world.testbed().recorder().connection_count();
    for (name, _, _) in cases {
        let flow = flow_of(&world, name);
        for session in ["anon", "tess"] {
            let (exit, value) = world.json(&["flows", "replay", &flow, "--session", session]);
            assert_eq!(exit, 1, "{name} {session}: {value:#}");
            assert_eq!(value["error"]["reason"], "request-unsendable", "{value:#}");
        }
    }
    assert_eq!(heads_since(&world, from), Vec::<String>::new());
    let (a, b) = (flow_of(&world, "cookie"), flow_of(&world, "tenant"));
    let (exit, diff) = world.json(&["flows", "diff", &a, &b]);
    assert_eq!(exit, 0, "{diff:#}");
    assert!(
        !diff.to_string().contains("old-clearance-value"),
        "{diff:#}"
    );
}

fn read_until(from: &mut impl std::io::Read, end: &[u8]) {
    let mut got = Vec::new();
    let mut byte = [0_u8; 1];
    while !got.ends_with(end) {
        from.read_exact(&mut byte).expect("a message");
        got.push(byte[0]);
    }
}

/// bn-92d4e: an import's end is the importer's own. An answer the file gives
/// the size 0 ended empty; one with a length, or no size, is `missing`. A raw
/// request with an empty chunked body is stored as it was sent.
#[test]
fn an_imported_or_raw_chunked_message_is_missing_only_when_nothing_says_it_was_empty() {
    let world = world();
    let origin = world.tb_origin();
    let chunked = json!([{"name": "Transfer-Encoding", "value": "chunked"}]);
    let length = json!([{"name": "Content-Length", "value": "5"}]);
    let entries: Vec<Value> = [
        ("a", &chunked, json!({"size": 0, "mimeType": ""})),
        ("b", &chunked, json!({"mimeType": ""})),
        ("c", &length, json!({"size": 0, "mimeType": ""})),
    ]
    .into_iter()
    .map(|(name, headers, content)| {
        let mut e = entry(&origin, name, "GET", &[], &json!({}));
        e["response"]["status"] = json!(302);
        e["response"]["headers"] = headers.clone();
        e["response"]["bodySize"] = json!(-1);
        e["response"]["content"] = content;
        e
    })
    .collect();
    let file = world.root().join("chunked.har");
    let har = json!({"log": {"version": "1.2", "creator": {"name": "t", "version": "1"},
                             "entries": entries}});
    std::fs::write(&file, har.to_string()).expect("har");
    let (exit, value) = world.json(&["flows", "import", &file.to_string_lossy()]);
    assert_eq!(exit, 0, "{value:#}");
    let missing = Some(BodyGap::NotStored);
    for (name, expected) in [("a", None), ("b", missing), ("c", missing)] {
        let flows = listed(&world);
        let id = (flows.iter())
            .find(|f| f.to_string().contains(&format!("har={name}&")))
            .and_then(|f| f["id"].as_u64())
            .expect("imported");
        let response = gaps(&world, id).into_iter().find(|(m, _)| *m == "response");
        assert_eq!(response, Some(("response", expected)), "{name}");
    }

    let raw = world.root().join("raw.http");
    let host = world.testbed().http_addr();
    let text = format!(
        "GET /hello HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    );
    std::fs::write(&raw, text).expect("raw");
    let url = format!("{origin}/hello");
    let path = raw.to_string_lossy();
    let (exit, sent) = world.json(&["requests", "send", &url, "--raw-file", &path]);
    assert_eq!(exit, 0, "{sent:#}");
    let id = sent["sent"]["flow"].as_u64().expect("a flow");
    let gaps = gaps(&world, id);
    assert!(gaps.iter().all(|(_, gap)| gap.is_none()), "{gaps:?}");
}
