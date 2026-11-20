//! A structural check against the HAR 1.2 specification: the required fields,
//! their types and the rules the spec states (non-negative phases, `text` or
//! `params`, sizes). Not a substitute for a real consumer, but it fails on
//! every mistake a consumer would reject.

use serde_json::Value;

use super::super::{Bodies, ExportItem, ExportOptions, Format, render};
use super::fixtures::cases;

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
        assert!(number(&content["size"], "content.size") >= 0.0);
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
    let out = render(Format::Har, &items, &ExportOptions::for_format(Format::Har)).expect("har");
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
    assert_eq!(e["_teapot"]["error"], "invalid request target");
    assert_eq!(e["_teapot"]["state"], "malformed");
}
