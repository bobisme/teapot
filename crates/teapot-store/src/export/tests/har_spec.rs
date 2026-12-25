//! A structural check against the HAR 1.2 specification: the required fields,
//! their types and the rules the spec states (non-negative phases, `text` or
//! `params`, sizes). Not a substitute for a real consumer, but it fails on
//! every mistake a consumer would reject.

use serde_json::Value;

use super::super::{Bodies, ExportItem, ExportOptions, Format, RawPart, render};
use super::fixtures::{cases, response};

fn string(v: &Value, what: &str) {
    assert!(v.is_string(), "{what} must be a string, got {v}");
}

fn number(v: &Value, what: &str) -> f64 {
    v.as_f64()
        .unwrap_or_else(|| panic!("{what} must be a number, got {v}"))
}

fn name_value_list(v: &Value, what: &str) {
    let list = v
        .as_array()
        .unwrap_or_else(|| panic!("{what} must be an array"));
    for item in list {
        string(&item["name"], &format!("{what}.name"));
        string(&item["value"], &format!("{what}.value"));
    }
}

/// Panics when `har` is not a valid HAR 1.2 document.
pub fn validate(har: &Value) {
    let log = &har["log"];
    assert_eq!(log["version"], "1.2");
    string(&log["creator"]["name"], "creator.name");
    string(&log["creator"]["version"], "creator.version");
    let entries = log["entries"].as_array().expect("entries");
    for entry in entries {
        let started = entry["startedDateTime"].as_str().expect("startedDateTime");
        time::OffsetDateTime::parse(started, &time::format_description::well_known::Rfc3339)
            .expect("startedDateTime is ISO 8601");
        let total = number(&entry["time"], "time");
        assert!(total >= 0.0);
        let req = &entry["request"];
        string(&req["method"], "request.method");
        string(&req["url"], "request.url");
        string(&req["httpVersion"], "request.httpVersion");
        name_value_list(&req["cookies"], "request.cookies");
        name_value_list(&req["headers"], "request.headers");
        name_value_list(&req["queryString"], "request.queryString");
        assert!(number(&req["headersSize"], "request.headersSize") >= -1.0);
        assert!(number(&req["bodySize"], "request.bodySize") >= -1.0);
        if let Some(post) = req.get("postData") {
            string(&post["mimeType"], "postData.mimeType");
            let has_text = post.get("text").is_some();
            let has_params = post.get("params").is_some();
            assert!(
                has_text ^ has_params,
                "postData has text or params, not both: {post}"
            );
            if has_params {
                name_value_list(&post["params"], "postData.params");
            }
        }
        let resp = &entry["response"];
        assert!(resp["status"].is_u64(), "response.status is an integer");
        string(&resp["statusText"], "response.statusText");
        string(&resp["httpVersion"], "response.httpVersion");
        name_value_list(&resp["cookies"], "response.cookies");
        name_value_list(&resp["headers"], "response.headers");
        let content = &resp["content"];
        // -1 as for `bodySize`: not known.
        assert!(number(&content["size"], "content.size") >= -1.0);
        string(&content["mimeType"], "content.mimeType");
        if let Some(text) = content.get("text") {
            string(text, "content.text");
        }
        if let Some(enc) = content.get("encoding") {
            assert_eq!(enc, "base64");
        }
        string(&resp["redirectURL"], "response.redirectURL");
        assert!(number(&resp["headersSize"], "response.headersSize") >= -1.0);
        assert!(number(&resp["bodySize"], "response.bodySize") >= -1.0);
        assert!(entry["cache"].is_object());
        let timings = &entry["timings"];
        let phases: f64 = ["send", "wait", "receive"]
            .iter()
            .map(|k| {
                let v = number(&timings[*k], k);
                assert!(v >= 0.0, "{k} is non-negative");
                v
            })
            .sum();
        for k in ["blocked", "dns", "connect", "ssl"] {
            assert!(number(&timings[k], k) >= -1.0);
        }
        assert!(
            (phases - total).abs() < 1e-9,
            "time is the sum of the phases"
        );
    }
}

#[test]
fn every_case_is_valid_har_1_2_redacted_and_complete() {
    for (name, flow) in cases() {
        let bodies = Bodies::default();
        let items = [ExportItem {
            flow: &flow,
            bodies: &bodies,
        }];
        for no_redact in [false, true] {
            let mut options = ExportOptions::for_format(Format::Har);
            if no_redact {
                options = options.no_redact();
            }
            let out = render(Format::Har, &items, &options).expect(name);
            let value: Value = serde_json::from_slice(&out.bytes).expect("JSON");
            validate(&value);
        }
    }
}

#[test]
fn many_flows_make_one_document_in_order() {
    let all = cases();
    let bodies = Bodies::default();
    let items: Vec<_> = all
        .iter()
        .map(|(_, f)| ExportItem {
            flow: f,
            bodies: &bodies,
        })
        .collect();
    let out = render(Format::Har, &items, &ExportOptions::for_format(Format::Har)).expect("har");
    let value: Value = serde_json::from_slice(&out.bytes).expect("JSON");
    validate(&value);
    let ids: Vec<u64> = value["log"]["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|e| e["_teapot"]["flow"].as_u64().expect("id"))
        .collect();
    assert_eq!(ids, (1..=7).collect::<Vec<_>>());
}

#[test]
fn sizes_timings_and_bodies_come_from_the_flow() {
    let all = cases();
    let (_, flow) = &all[1]; // post_form
    let bodies = Bodies::default();
    let items = [ExportItem {
        flow,
        bodies: &bodies,
    }];
    let out = render(
        Format::Har,
        &items,
        &ExportOptions::for_format(Format::Har).no_redact(),
    )
    .expect("har");
    let v: Value = serde_json::from_slice(&out.bytes).expect("JSON");
    let e = &v["log"]["entries"][0];
    assert_eq!(e["request"]["method"], "POST");
    assert_eq!(e["request"]["url"], "http://app.test:8080/login");
    assert_eq!(e["request"]["bodySize"], 45);
    assert_eq!(e["request"]["postData"]["params"][1]["name"], "password");
    assert_eq!(e["request"]["postData"]["params"][1]["value"], "hunter2");
    assert_eq!(e["request"]["postData"]["params"][0]["value"], "bob@x.test");
    assert_eq!(e["response"]["status"], 302);
    assert_eq!(e["response"]["redirectURL"], "/home?token=abc123def456");
    assert_eq!(e["timings"]["send"], 2.0);
    assert_eq!(e["timings"]["wait"], 30.0);
    assert_eq!(e["timings"]["receive"], 8.0);
    assert_eq!(e["time"], 40.0);
    assert_eq!(e["startedDateTime"], "2026-11-19T10:00:00Z");
    assert_eq!(e["serverIPAddress"], "192.0.2.10");
}

#[test]
fn binary_bodies_are_base64_and_text_bodies_are_text() {
    let all = cases();
    let (_, flow) = &all[3]; // binary
    let bodies = Bodies::default();
    let items = [ExportItem {
        flow,
        bodies: &bodies,
    }];
    // Redacted, a body with a NUL is masked whole (bn-26rd, th-3jn7y9); the
    // encoding is asserted on the complete export.
    let mut options = ExportOptions::for_format(Format::Har);
    options.redactor = None;
    let out = render(Format::Har, &items, &options).expect("har");
    let v: Value = serde_json::from_slice(&out.bytes).expect("JSON");
    let e = &v["log"]["entries"][0];
    assert_eq!(e["response"]["content"]["encoding"], "base64");
    assert_eq!(e["response"]["content"]["text"], "iVBORw0KGgoAAA==");
    assert_eq!(e["request"]["postData"]["_encoding"], "base64");
    let text = all[2].1.clone();
    let items = [ExportItem {
        flow: &text,
        bodies: &bodies,
    }];
    let out = render(
        Format::Har,
        &items,
        &ExportOptions::for_format(Format::Har).no_redact(),
    )
    .expect("har");
    let v: Value = serde_json::from_slice(&out.bytes).expect("JSON");
    assert!(
        v["log"]["entries"][0]["response"]["content"]
            .get("encoding")
            .is_none()
    );
    assert_eq!(
        v["log"]["entries"][0]["response"]["content"]["text"],
        r#"{"id":"o-9"}"#
    );
}

#[test]
fn a_flow_without_a_response_is_a_failed_request_not_an_invalid_entry() {
    let all = cases();
    let (_, flow) = &all[6]; // malformed, no response
    let bodies = Bodies::default();
    let items = [ExportItem {
        flow,
        bodies: &bodies,
    }];
    let out = render(Format::Har, &items, &ExportOptions::for_format(Format::Har)).expect("har");
    let v: Value = serde_json::from_slice(&out.bytes).expect("JSON");
    validate(&v);
    let e = &v["log"]["entries"][0];
    assert_eq!(e["response"]["status"], 0);
    assert_eq!(e["_teapot"]["responseRepresentation"], "unknown");
    assert_eq!(e["_teapot"]["error"], "invalid request target");
    assert_eq!(e["_teapot"]["state"], "malformed");
}

fn assert_rebuilt_response_har(entry: &Value) {
    assert_eq!(entry["_teapot"]["responseRepresentation"], "parsed_rebuilt");
    assert_eq!(entry["response"]["statusText"], "");
    let response_names: Vec<&str> = entry["response"]["headers"]
        .as_array()
        .expect("response headers")
        .iter()
        .filter_map(|header| header["name"].as_str())
        .collect();
    assert_eq!(response_names, ["x-first", "x-second", "content-length"]);
    assert!(
        entry["_teapot"]["notes"]
            .as_array()
            .expect("notes")
            .iter()
            .filter_map(Value::as_str)
            .any(|note| note.contains("physical origin response is unavailable"))
    );
}

fn assert_rebuilt_request_har(entry: &Value) {
    assert_eq!(entry["_teapot"]["requestRepresentation"], "logical_checked");
    let names: Vec<&str> = entry["request"]["headers"]
        .as_array()
        .expect("headers")
        .iter()
        .filter_map(|header| header["name"].as_str())
        .collect();
    assert!(
        !names
            .iter()
            .any(|name| name.eq_ignore_ascii_case("connection"))
    );
    assert!(
        !names
            .iter()
            .any(|name| name.eq_ignore_ascii_case("x-private"))
    );
    assert!(names.iter().any(|name| name.eq_ignore_ascii_case("x-kept")));
    assert!(
        entry["_teapot"]["notes"]
            .as_array()
            .expect("notes")
            .iter()
            .filter_map(Value::as_str)
            .any(|note| note.contains("physical upstream representation is unavailable"))
    );
}

fn assert_raw_response_provenance(
    flow: &teapot_core::flow::Flow,
    native: &teapot_core::flow::Flow,
    bodies: &Bodies,
) {
    let items = [ExportItem { flow, bodies }];
    let mut options = ExportOptions::for_format(Format::Raw);
    options.raw_part = RawPart::Response;
    let response_raw =
        render(Format::Raw, &items, &options).expect_err("physical origin response is unavailable");
    assert!(
        response_raw
            .to_string()
            .contains("physical origin response"),
        "{response_raw}"
    );

    let native_items = [ExportItem {
        flow: native,
        bodies,
    }];
    let native_raw = render(Format::Raw, &native_items, &options)
        .expect("native physical response remains exportable");
    assert!(
        native_raw
            .bytes
            .starts_with(b"HTTP/1.1 200 Origin Odd Reason\r\nX-Second: two\r\n")
    );
    assert!(
        native_raw
            .bytes
            .windows(b"Connection: X-Origin-Only".len())
            .any(|window| window == b"Connection: X-Origin-Only")
    );

    let mut unclassified = native.clone();
    unclassified.connection.upstream_backend = None;
    unclassified.connection.upstream_response_representation =
        teapot_core::flow::ResponseRepresentation::Unknown;
    let unclassified_items = [ExportItem {
        flow: &unclassified,
        bodies,
    }];
    let unknown_raw = render(Format::Raw, &unclassified_items, &options)
        .expect_err("an old unclassified response is not physical evidence");
    assert!(
        unknown_raw.to_string().contains("physical origin response"),
        "{unknown_raw}"
    );
}

#[test]
fn rebuilt_connection_filtered_request_is_exported_as_logical_and_raw_refuses_it() {
    let mut flow = cases().remove(0).1;
    let body = br#"{"items":[1,2],"api_key":"key-777-888"}"#;
    flow.response = Some(response(
        200,
        "Origin Odd Reason",
        &[
            (b"X-Second", b"two"),
            (b"Connection", b"X-Origin-Only"),
            (b"X-Origin-Only", b"secret-hop-field"),
            (b"x-first", b"one"),
            (b"cOnTeNt-LeNgTh", b"auto"),
        ],
        Some(body),
    ));
    let native = flow.clone();
    flow.request.headers.push(b"connection", b"x-private");
    flow.request.headers.push(b"x-private", b"client-only");
    let mut checked = flow.request.clone();
    checked.headers.remove_all(b"connection");
    checked.headers.remove_all(b"x-private");
    checked.headers.push(b"x-kept", b"logical");
    checked.raw_head = teapot_core::flow::WireBytes::default();
    flow.request_sent = Some(checked);
    flow.connection.upstream_request_rebuilt = true;
    flow.connection.upstream_backend = Some(teapot_core::flow::UpstreamBackend::Impersonate);
    flow.connection.upstream_response_representation =
        teapot_core::flow::ResponseRepresentation::ParsedRebuilt;
    // Wreq has already discarded the distinctive origin reason, header
    // spelling/order, framing spelling and Connection-nominated field by this
    // seam. The synthesized head is self-consistent and useful, but it is not
    // physical origin evidence.
    flow.response = Some(response(
        200,
        "",
        &[
            (b"x-first", b"one"),
            (b"x-second", b"two"),
            (b"content-length", b"auto"),
        ],
        Some(body),
    ));
    let bodies = Bodies::default();
    let items = [ExportItem {
        flow: &flow,
        bodies: &bodies,
    }];

    let har = render(
        Format::Har,
        &items,
        &ExportOptions::for_format(Format::Har).no_redact(),
    )
    .expect("logical HAR");
    let value: Value = serde_json::from_slice(&har.bytes).expect("HAR JSON");
    let entry = &value["log"]["entries"][0];
    assert_rebuilt_request_har(entry);
    assert_rebuilt_response_har(entry);

    let curl = render(
        Format::Curl,
        &items,
        &ExportOptions::for_format(Format::Curl).no_redact(),
    )
    .expect("logical curl");
    let curl = String::from_utf8(curl.bytes).expect("curl text");
    assert!(curl.contains("logical checked request"), "{curl}");
    assert!(
        curl.contains("X-Kept: logical") || curl.contains("x-kept: logical"),
        "{curl}"
    );
    assert!(!curl.contains("client-only"), "{curl}");

    let raw = render(Format::Raw, &items, &ExportOptions::for_format(Format::Raw))
        .expect_err("physical request bytes are unavailable");
    assert!(
        raw.to_string().contains("physical upstream request"),
        "{raw}"
    );

    assert_raw_response_provenance(&flow, &native, &bodies);

    flow.request_sent = None;
    let fallback_items = [ExportItem {
        flow: &flow,
        bodies: &bodies,
    }];
    let fallback = render(
        Format::Har,
        &fallback_items,
        &ExportOptions::for_format(Format::Har).no_redact(),
    )
    .expect("client fallback HAR");
    let fallback: Value = serde_json::from_slice(&fallback.bytes).expect("fallback HAR JSON");
    let entry = &fallback["log"]["entries"][0];
    assert_eq!(entry["_teapot"]["requestRepresentation"], "client_received");
    assert!(
        entry["_teapot"]["notes"]
            .as_array()
            .expect("fallback notes")
            .iter()
            .filter_map(Value::as_str)
            .any(|note| note.contains("fell back to the client-received request"))
    );
}

/// bn-92d4e: a body that is not there is not one of 0 bytes, for a reader
/// that knows nothing of teapot either.
#[test]
fn a_body_that_is_not_there_has_no_size_and_says_why() {
    use teapot_core::flow::FlowState;
    let export = |flow: &teapot_core::flow::Flow| {
        let bodies = Bodies::default();
        let items = [ExportItem {
            flow,
            bodies: &bodies,
        }];
        let options = ExportOptions::for_format(Format::Har);
        let har = render(Format::Har, &items, &options).expect("har");
        let har: Value = serde_json::from_slice(&har.bytes).expect("json");
        validate(&har);
        har["log"]["entries"][0].clone()
    };
    let (_, whole) = cases().swap_remove(0);
    for (state, capture, said) in [
        (FlowState::Live, "partial", "had not ended"),
        (FlowState::Interrupted, "interrupted", "broke off"),
        (FlowState::Complete, "missing", "not stored"),
    ] {
        let mut flow = whole.clone();
        flow.state = state;
        flow.request.body = None;
        flow.request.headers.push("Content-Length", "5");
        flow.request.timing.body_done = None;
        flow.request_sent = None;
        flow.response_sent = None;
        let answer = flow.response.as_mut().expect("response");
        answer.body = None;
        answer.headers.push("Content-Length", "5");
        answer.timing.body_done = None;
        let entry = export(&flow);
        assert_eq!(entry["request"]["bodySize"], -1, "{state}");
        let response = &entry["response"];
        assert_eq!(response["bodySize"], -1, "{state}");
        assert_eq!(response["content"]["size"], -1, "{state}");
        let comment = response["content"]["comment"].as_str().expect("a comment");
        assert!(comment.contains(said), "{comment}");
        for field in ["requestBodyCapture", "responseBodyCapture"] {
            assert_eq!(entry["_teapot"][field], capture, "{state}");
        }
        assert!(entry["_teapot"]["notes"].to_string().contains(said));
    }
    // A message that ended without a body has one of 0 bytes, and no field.
    let mut flow = whole.clone();
    flow.request.body = None;
    flow.request_sent = None;
    let mut none = response(204, "No Content", &[], None);
    none.timing = whole.response.as_ref().expect("response").timing.clone();
    flow.response = Some(none);
    let entry = export(&flow);
    assert_eq!(entry["response"]["bodySize"], 0);
    assert_eq!(entry["response"]["content"]["size"], 0);
    assert!(entry["_teapot"].get("responseBodyCapture").is_none());
    // An answer still to come.
    flow.state = FlowState::Live;
    flow.response = None;
    let entry = export(&flow);
    assert!(
        entry["_teapot"]["notes"]
            .to_string()
            .contains("its response may still come")
    );
}
