//! The identity of a found name (module doc, "The identity").

use teapot_core::flow::{
    Destination, Headers, HttpVersion, Request, RequestLine, Scheme, Timing, WireBytes,
};
use teapot_core::shape::{self, Input};

use super::*;

fn target(method: &str, line: &str, headers: &[(&str, &str)], body: Option<&[u8]>) -> Target {
    let mut h = Headers::new();
    for (n, v) in headers {
        h.push(*n, *v);
    }
    let mut request = Request {
        line: Some(RequestLine {
            method: method.into(),
            target: line.into(),
            version: HttpVersion::Http11,
        }),
        headers: h,
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: vec![],
        timing: Timing::starting(OffsetDateTime::from_unix_timestamp(0).expect("a time")),
    };
    request.body = body.map(|b| teapot_core::flow::Body::complete_bytes(b.to_vec()));
    Target {
        flow: FlowId(7),
        request,
        body: body.map(<[u8]>::to_vec),
        destination: Destination {
            scheme: Scheme::Https,
            host: "app.example.test".to_owned(),
            port: 443,
        },
        listed: format!("{method} {line}"),
    }
}

/// The key of the request as the follower reads it, for comparison.
fn key_of(t: &Target, target_line: &str) -> String {
    let mut request = t.request.clone();
    request.line.as_mut().expect("line").target = target_line.into();
    let input = Input::from_request(&t.destination, &request, t.body.as_deref().unwrap_or(&[]))
        .expect("input");
    shape::analyze(&input).shape.key().as_str().to_owned()
}

#[test]
fn a_found_query_name_has_the_key_traffic_that_carries_it_gets() {
    let t = target("GET", "/app/report?period=daily", &[], None);
    let id = identity(&t, Slot::Query, "debug", "tpmark", &[]).expect("identity");
    // The same endpoint as the site map would fold a flow that carried it.
    assert_eq!(id.key, key_of(&t, "/app/report?period=daily&debug=1"));
    // Not the reference's key: the name is in the key.
    assert_ne!(id.key, key_of(&t, "/app/report?period=daily"));
    assert_eq!(id.location, Location::Query);
    assert_eq!(id.inventory_name, "debug");
    assert_eq!(id.point.as_str(), "p1:query:debug");
    assert_eq!(
        (id.method.as_str(), id.host.as_str(), id.port),
        ("GET", "app.example.test", 443)
    );
    assert_eq!(id.template, "/app/report");
}

#[test]
fn a_header_or_cookie_name_leaves_the_endpoint_key_alone() {
    let t = target("GET", "/app/report", &[], None);
    let reference = key_of(&t, "/app/report");
    // A cookie is a parameter of the inventory; so is a header it lists.
    for (slot, name, point) in [
        (Slot::Header, "X-Api-Key", "p1:header:x-api-key"),
        (Slot::Cookie, "debug", "p1:cookie:debug"),
    ] {
        let id = identity(&t, slot, name, "tpmark", &[]).expect("identity");
        assert_eq!(
            id.key, reference,
            "{name}: names of this location are not in the key"
        );
        assert_eq!(id.point.as_str(), point);
    }
}

/// A header the inventory does not list is not part of the shape: it has an
/// identity on a complete analysis, the endpoint's key and its own point.
#[test]
fn a_header_the_inventory_does_not_list_is_told_by_its_point() {
    let t = target("GET", "/app/report", &[], None);
    let id = identity(&t, Slot::Header, "X-Debug", "tpmark", &[]).expect("identity");
    assert_eq!(id.key, key_of(&t, "/app/report"));
    assert_eq!(id.point.as_str(), "p1:header:x-debug");
    assert_eq!(id.inventory_name, "x-debug");
    let other = identity(&t, Slot::Header, "X-Trace", "tpmark", &[]).expect("identity");
    assert_eq!(other.key, id.key);
    assert_ne!(other.point, id.point);
}

/// The query of a reference with 128 names and one more (the reviewer's
/// reproducer, cr-aytu4n th-1dnb3e): the shape keeps 128 key names and says
/// it cut the rest, so the key is the same whatever the extra name is.
fn crowded(extra: &str) -> Target {
    let names: Vec<String> = (0..shape::MAX_KEY_NAMES)
        .map(|i| format!("a{i:03}=1"))
        .collect();
    target(
        "GET",
        &format!("/p?{}&{extra}=1", names.join("&")),
        &[],
        None,
    )
}

#[test]
fn a_cut_analysis_is_no_identity_so_two_inputs_never_merge() {
    let left = crowded("zleft");
    let right = crowded("zright");
    // The premise: the analysis cuts, and both keys are the same.
    let cut = |t: &Target| {
        let wire = t.body.as_deref().unwrap_or(&[]);
        let input = Input::from_request(&t.destination, &t.request, wire).expect("input");
        shape::analyze(&input)
    };
    assert!(cut(&left).truncated && cut(&right).truncated);
    assert_eq!(cut(&left).shape.key(), cut(&right).shape.key());
    // So neither input is an identity for the added name.
    for t in [&left, &right] {
        assert_eq!(identity(t, Slot::Query, "debug", "tpmark", &[]), None);
        // A header outside the shape needs a whole analysis too.
        assert_eq!(identity(t, Slot::Header, "X-Debug", "tpmark", &[]), None);
    }
}

#[test]
fn a_body_over_the_shape_limit_is_no_identity() {
    let big = "x".repeat(shape::MAX_BODY + 1);
    let json = target(
        "POST",
        "/app/save",
        &[("Content-Type", "application/json")],
        Some(format!(r#"{{"a":"{big}"}}"#).as_bytes()),
    );
    assert_eq!(identity(&json, Slot::Json, "debug", "tpmark", &[]), None);
    let form = target(
        "POST",
        "/app/save",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        Some(format!("a={big}").as_bytes()),
    );
    assert_eq!(identity(&form, Slot::Form, "debug", "tpmark", &[]), None);
}

#[test]
fn a_json_member_is_a_path_and_a_form_field_a_name() {
    let json = target(
        "POST",
        "/app/save",
        &[("Content-Type", "application/json")],
        Some(br#"{"a":1}"#),
    );
    let id = identity(&json, Slot::Json, "debug", "tpmark", &[]).expect("identity");
    assert_eq!(id.location, Location::Json);
    assert_eq!(id.inventory_name, "$.debug");
    assert_eq!(id.point.as_str(), "p1:json:$.debug");
    let form = target(
        "POST",
        "/app/save",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        Some(b"a=1"),
    );
    let id = identity(&form, Slot::Form, "debug", "tpmark", &[]).expect("identity");
    assert_eq!(id.location, Location::Form);
    assert_eq!(id.inventory_name, "debug");
    assert_eq!(id.point.as_str(), "p1:form:debug");
}

#[test]
fn the_same_name_in_two_places_is_two_points() {
    let t = target("GET", "/app/report", &[], None);
    let query = identity(&t, Slot::Query, "debug", "m", &[]).expect("query");
    let cookie = identity(&t, Slot::Cookie, "debug", "m", &[]).expect("cookie");
    assert_ne!(query.point, cookie.point);
    assert_ne!(query.key, cookie.key);
}

#[test]
fn a_request_that_cannot_be_read_as_a_shape_has_no_identity() {
    let mut t = target("GET", "/app/report", &[], None);
    t.request.line = None;
    assert_eq!(identity(&t, Slot::Query, "debug", "m", &[]), None);
}

/// bn-gcg6: a name discovered before is not in the key, wherever it is, so
/// the same name has one identity from a reference with it and one without.
#[test]
fn a_reference_that_carries_a_discovered_name_gives_the_same_identity() {
    let known: Vec<(String, String)> = [("query", "trace"), ("form", "trace"), ("json", "trace")]
        .map(|(l, n)| (l.to_owned(), n.to_owned()))
        .into();
    let form = [("Content-Type", "application/x-www-form-urlencoded")];
    let json = [("Content-Type", "application/json")];
    let cases = [
        (
            Slot::Query,
            target("GET", "/r?period=daily", &[], None),
            target("GET", "/r?trace=1&period=daily", &[], None),
        ),
        (
            Slot::Form,
            target("POST", "/r", &form, Some(b"a=1")),
            target("POST", "/r", &form, Some(b"a=1&trace=x")),
        ),
        (
            Slot::Json,
            target("POST", "/r", &json, Some(br#"{"a":1}"#)),
            target("POST", "/r", &json, Some(br#"{"trace":true,"a":1}"#)),
        ),
    ];
    for (slot, without, with) in &cases {
        let id = |t: &Target, known: &[(String, String)]| {
            identity(t, *slot, "debug", "tpmark", known).expect("identity")
        };
        assert_eq!(id(with, &known), id(without, &known), "{slot:?}");
        assert_eq!(id(without, &known), id(without, &[]), "{slot:?}");
        assert_ne!(
            id(with, &[]),
            id(without, &[]),
            "{slot:?}: the names are in the key"
        );
        // A name nobody discovered stays in it.
        assert_ne!(
            id(with, &[("query".to_owned(), "other".to_owned())]),
            id(without, &[]),
            "{slot:?}"
        );
    }
    // Leaving a name out does not make a cut analysis whole.
    let t = crowded("trace");
    assert_eq!(identity(&t, Slot::Query, "debug", "tpmark", &known), None);
}
