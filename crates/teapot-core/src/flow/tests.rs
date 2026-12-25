//! Whole-flow tests: the JSON shape agents see, and the published schema.

use std::net::SocketAddr;

use time::macros::datetime;

use super::*;

fn sample_flow() -> Flow {
    let at = datetime!(2026-11-19 10:00:00 UTC);
    let request = Request {
        line: Some(RequestLine {
            method: "POST".into(),
            target: "/v1/orders".into(),
            version: HttpVersion::Http11,
        }),
        headers: [("Host", &b"api.example.com"[..]), ("X-Bin", b"\xff")]
            .into_iter()
            .collect(),
        body: Some(Body::complete_bytes(b"{}".to_vec())),
        trailers: None,
        raw_head: WireBytes::from(
            &b"POST /v1/orders HTTP/1.1\r\nHost: api.example.com\r\nX-Bin: \xff\r\n\r\n"[..],
        ),
        anomalies: vec![],
        timing: Timing::starting(at),
    };
    let response = Response {
        line: Some(StatusLine {
            version: HttpVersion::Http11,
            status: 500,
            reason: "Internal Server Error".into(),
        }),
        headers: std::iter::once(("Content-Length", "0")).collect(),
        body: None,
        trailers: None,
        raw_head: "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".into(),
        anomalies: vec![Anomaly::new(AnomalyKind::BareLf).at(3)],
        timing: Timing {
            start: at,
            headers_done: Some(at),
            body_done: Some(at),
        },
    };
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(431),
        state: FlowState::Complete,
        origin: Origin::Replay,
        parent: Some(FlowId(412)),
        provenance: Provenance::Originated,
        destination: Some(Destination {
            scheme: Scheme::Https,
            host: "api.example.com".to_owned(),
            port: 443,
        }),
        connection: ConnectionFacts {
            server_addr: "192.0.2.10:443".parse::<SocketAddr>().ok(),
            ..ConnectionFacts::default()
        },
        request: request.clone(),
        request_sent: Some(request),
        response: Some(response),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

#[test]
fn m6_flow_metadata_uses_stable_names_and_reads_old_records() {
    let mut flow = sample_flow();
    let old = serde_json::to_value(&flow).expect("old shape");
    let loaded: Flow = serde_json::from_value(old).expect("legacy flow");
    assert_eq!(loaded, flow);

    flow.http_version = Some(FlowHttpVersion::Http2);
    flow.h2_stream = Some(3);
    flow.connection.upstream_backend = Some(UpstreamBackend::Native);
    flow.connection.upstream_response_representation = ResponseRepresentation::PhysicalUpstream;
    flow.websocket = Some(vec![WsMessage {
        compression: None,
        wire_len: None,
        seq: 0,
        direction: WsDirection::ClientToServer,
        opcode: WsOpcode::Text,
        payload: Body::complete_bytes(b"sent".to_vec()),
        provenance: WsProvenance::Edited,
        received_payload: Some(Body::complete_bytes(b"received".to_vec())),
        at: datetime!(2026-11-19 10:00:00 UTC),
    }]);
    let value = serde_json::to_value(&flow).expect("encode");
    assert_eq!(value["http_version"], "HTTP/2");
    assert_eq!(value["request"]["line"]["version"], "HTTP/1.1");
    assert_eq!(value["h2_stream"], 3);
    assert_eq!(value["connection"]["upstream_backend"], "native");
    assert_eq!(
        value["connection"]["upstream_response_representation"],
        "physical_upstream"
    );
    assert_eq!(value["websocket"][0]["provenance"], "edited");
    assert_eq!(
        value["websocket"][0]["received_payload"]["content"]["bytes"],
        "received"
    );
    assert_eq!(serde_json::from_value::<Flow>(value).expect("decode"), flow);

    let mut old_impersonate = serde_json::to_value(sample_flow()).expect("old flow");
    old_impersonate["connection"]["upstream_backend"] = "impersonate".into();
    let old_impersonate: Flow = serde_json::from_value(old_impersonate).expect("old flow decode");
    assert_eq!(
        old_impersonate.connection.response_representation(),
        ResponseRepresentation::ParsedRebuilt
    );
    let mut old_native = serde_json::to_value(sample_flow()).expect("old native flow");
    old_native["connection"]["upstream_backend"] = "native".into();
    let old_native: Flow = serde_json::from_value(old_native).expect("old native flow decode");
    assert_eq!(
        old_native.connection.response_representation(),
        ResponseRepresentation::PhysicalUpstream
    );
    let old_unknown: Flow =
        serde_json::from_value(serde_json::to_value(sample_flow()).expect("old unclassified flow"))
            .expect("old unclassified flow decode");
    assert_eq!(
        old_unknown.connection.response_representation(),
        ResponseRepresentation::Unknown
    );

    assert_eq!(RaceProtocol::default().as_str(), "http1-last-byte");
    assert_eq!(
        "http2-single-packet".parse(),
        Ok(RaceProtocol::Http2SinglePacket)
    );
}

/// The shape reviewed against plan 7.3: an object keyed by field, `id` and
/// `parent` as plain numbers, names as snake-case strings, headers as ordered
/// pairs, non-UTF-8 bytes as tagged base64, absent things as null.
#[test]
fn flow_json_shape() {
    let value = serde_json::to_value(sample_flow()).unwrap_or_default();
    let request = serde_json::json!({
        "line": {"method": "POST", "target": "/v1/orders", "version": "HTTP/1.1"},
        "headers": [["Host", "api.example.com"], ["X-Bin", {"base64": "/w=="}]],
        "body": {
            "content": {"bytes": "{}"},
            "captured_len": 2,
            "observed_len": 2,
            "completeness": "complete",
            "delivery": {"mode": "buffered"},
        },
        "trailers": null,
        "raw_head": {"base64": "UE9TVCAvdjEvb3JkZXJzIEhUVFAvMS4xDQpIb3N0OiBhcGkuZXhhbXBsZS5jb20NClgtQmluOiD/DQoNCg=="},
        "anomalies": [],
        "timing": {"start": "2026-11-19T10:00:00Z", "headers_done": null, "body_done": null},
    });
    let expected = serde_json::json!({
        "id": 431,
        "state": "complete",
        "origin": "replay",
        "parent": 412,
        "provenance": "originated",
        "destination": {"scheme": "https", "host": "api.example.com", "port": 443},
        "connection": {
            "id": null,
            "client_addr": null,
            "listener_addr": null,
            "connect_authority": null,
            "client_tls": null,
            "server_addr": "192.0.2.10:443",
            "server_tls": null,
        },
        "request": request,
        "request_sent": request,
        "response": {
            "line": {"version": "HTTP/1.1", "status": 500, "reason": "Internal Server Error"},
            "headers": [["Content-Length", "0"]],
            "body": null,
            "trailers": null,
            "raw_head": "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n",
            "anomalies": [{"kind": "bare_lf", "offset": 3, "header": null}],
            "timing": {
                "start": "2026-11-19T10:00:00Z",
                "headers_done": "2026-11-19T10:00:00Z",
                "body_done": "2026-11-19T10:00:00Z",
            },
        },
        "response_sent": null,
        "tunnel": null,
        "websocket": null,
        "error": null,
        "annotations": {"tags": [], "note": null, "session": null, "noise": "none"},
    });
    assert_eq!(value, expected);
}

#[test]
fn flow_json_round_trips() {
    let flow = sample_flow();
    let json = serde_json::to_string(&flow).unwrap_or_default();
    assert_eq!(serde_json::from_str::<Flow>(&json).ok(), Some(flow));
}

#[test]
fn anomalies_are_listed_in_message_order() {
    let flow = sample_flow();
    let kinds: Vec<AnomalyKind> = flow.anomalies().map(|a| a.kind).collect();
    assert_eq!(kinds, vec![AnomalyKind::BareLf]);
}

/// The schema `teapot schema` will publish: generated without error, with the
/// lossless bytes form and the name lists in it.
#[test]
fn flow_schema_describes_the_json() {
    let schema = schemars::schema_for!(Flow);
    let text = serde_json::to_string(&schema).unwrap_or_default();
    for needle in [
        "\"WireBytes\"",
        "\"base64\"",
        "\"import\"",
        "\"malformed\"",
        "\"bare_lf\"",
        "date-time",
        "^[0-9a-f]{64}$",
    ] {
        assert!(text.contains(needle), "schema lacks {needle}");
    }
}

/// bn-3a33: `Origin::ACTIVE` and `Origin::is_active` name the same origins:
/// teapot's own payload traffic, never the application's.
#[test]
fn active_origins_are_teapots_payload_traffic() {
    for origin in Origin::ALL {
        assert_eq!(
            origin.is_active(),
            Origin::ACTIVE.contains(origin),
            "{origin:?}"
        );
    }
    let names: Vec<&str> = Origin::ACTIVE.iter().map(|o| o.as_str()).collect();
    assert_eq!(
        names,
        [
            "scan",
            "fuzz",
            "race",
            "minimise",
            "params-discover",
            "token-attack"
        ]
    );
}

/// bn-3k31k: only an ended message, a completed flow or a head that rules a
/// body out is "no body"; a flow in progress may still bring one, and one
/// that broke off may have had one.
#[test]
fn no_recorded_body_is_not_no_body() {
    use BodyPresence::{Absent, Lost, Open, Recorded};
    let bare = |state: FlowState, method: &str, status: u16| {
        let mut flow = sample_flow();
        flow.state = state;
        flow.request_sent = None;
        flow.request.line.as_mut().expect("line").method = method.into();
        let response = flow.response.as_mut().expect("response");
        response.line.as_mut().expect("line").status = status;
        response.body = None;
        response.timing.body_done = None;
        flow
    };
    for (state, expected) in [
        (FlowState::Live, Open),
        (FlowState::Intercepted, Open),
        (FlowState::Interrupted, Lost),
        (FlowState::Error, Lost),
        (FlowState::Malformed, Lost),
        (FlowState::Complete, Absent),
    ] {
        let flow = bare(state, "GET", 200);
        assert_eq!(flow.response_body_presence(), expected, "{state}");
        // The head, or a recorded end, decides whatever the state.
        for (method, status) in [("HEAD", 200), ("GET", 204), ("GET", 304), ("GET", 101)] {
            let flow = bare(state, method, status);
            assert_eq!(flow.response_body_presence(), Absent, "{state} {method}");
        }
        let mut ended = bare(state, "GET", 200);
        ended.response.as_mut().expect("response").timing.body_done =
            Some(datetime!(2026-11-19 10:00:01 UTC));
        assert_eq!(ended.response_body_presence(), Absent, "{state}");
        // Pieces of a body are not the body.
        let mut some = bare(state, "GET", 200);
        let mut body = Body::complete_bytes(b"<html>".to_vec());
        body.completeness = Completeness::Partial;
        some.response.as_mut().expect("response").body = Some(body.clone());
        let partly = if state.is_final() { Lost } else { Open };
        assert_eq!(some.response_body_presence(), partly, "{state}");
        body.completeness = Completeness::Interrupted;
        some.response.as_mut().expect("response").body = Some(body);
        assert_eq!(some.response_body_presence(), Recorded, "{state}");
        // No response at all: it may still come, or never came.
        let mut none = bare(state, "GET", 200);
        none.response = None;
        let expected = if state.is_final() { Absent } else { Open };
        assert_eq!(none.response_body_presence(), expected, "{state}");
    }
}

/// bn-3k31k: an HTTP/1 request that declares no body has none, at any time;
/// one that does and has none recorded is open, or lost. An HTTP/2 stream may
/// carry one whatever the head and the method say, until its recorded end.
#[test]
fn a_request_has_no_body_when_http1_says_so_or_its_end_is_recorded() {
    use BodyPresence::{Absent, Lost, Open};
    let with = |state: FlowState, method: &str, version, headers: &[(&str, &str)]| {
        let mut flow = sample_flow();
        flow.state = state;
        flow.http_version = Some(version);
        flow.request.line.as_mut().expect("line").method = method.into();
        flow.request.body = None;
        flow.request.headers = headers.iter().map(|(n, v)| (*n, v.as_bytes())).collect();
        flow.request_body_presence()
    };
    let (h1, h2) = (FlowHttpVersion::Http1_1, FlowHttpVersion::Http2);
    let (live, cut) = (FlowState::Live, FlowState::Interrupted);
    for (state, declared) in [(live, Open), (cut, Lost)] {
        assert_eq!(with(state, "GET", h1, &[]), Absent);
        assert_eq!(with(state, "POST", h1, &[]), Absent);
        assert_eq!(
            with(state, "POST", h1, &[("Content-Length", " 0 ")]),
            Absent
        );
        assert_eq!(
            with(state, "POST", h1, &[("Content-Length", "5")]),
            declared
        );
        assert_eq!(
            with(state, "POST", h1, &[("Transfer-Encoding", "chunked")]),
            declared
        );
        // th-3spgm5: every field and list member counts.
        for (fields, expected) in [
            (&["0", "5"][..], declared),
            (&["5", "0"], declared),
            (&["0, 5"], declared),
            (&["0", " 0 "], Absent),
            (&["0, 0"], Absent),
        ] {
            let fields: Vec<_> = fields.iter().map(|v| ("Content-Length", *v)).collect();
            assert_eq!(with(state, "POST", h1, &fields), expected, "{fields:?}");
        }
        for method in ["GET", "HEAD", "OPTIONS", "DELETE", "TRACE", "POST"] {
            assert_eq!(with(state, method, h2, &[]), declared, "{method}");
            let zero = [("Content-Length", "0")];
            assert_eq!(with(state, method, h2, &zero), declared, "{method}");
        }
        let mut ended = sample_flow();
        ended.state = state;
        ended.http_version = Some(h2);
        ended.request.body = None;
        ended.request.timing.body_done = Some(datetime!(2026-11-19 10:00:01 UTC));
        assert_eq!(ended.request_body_presence(), Absent);
    }
    assert_eq!(with(FlowState::Complete, "POST", h2, &[]), Absent);
}

/// bn-92d4e (review cr-1dvpeu, th-ujgr83): an announced body with no record is
/// a gap, whatever the state and whether or not the message's end is recorded.
#[test]
fn an_announced_body_that_is_not_stored_is_a_gap_even_when_its_end_is_recorded() {
    for state in [FlowState::Live, FlowState::Complete, FlowState::Interrupted] {
        for (name, value) in [("Transfer-Encoding", "chunked"), ("Content-Length", "5")] {
            let mut flow = sample_flow();
            flow.state = state;
            flow.request_sent = None;
            let done = Some(datetime!(2026-11-19 10:00:01 UTC));
            flow.request.headers = std::iter::once((name, value.as_bytes())).collect();
            flow.request.body = None;
            flow.request.timing.body_done = done;
            let response = flow.response.as_mut().expect("response");
            response.headers = flow.request.headers.clone();
            response.body = None;
            response.timing.body_done = done;
            let gap = if state == FlowState::Interrupted {
                BodyGap::Lost
            } else {
                BodyGap::NotStored
            };
            assert_eq!(flow.request_gap(&flow.request), Some(gap), "{state} {name}");
            assert_eq!(flow.response_gap(), Some(gap), "{state} {name}");
            // One that ended empty has an empty body.
            flow.request.body = Some(Body::complete_bytes(Vec::new()));
            flow.response.as_mut().expect("response").body = flow.request.body.clone();
            assert_eq!(flow.request_gap(&flow.request), None);
            assert_eq!(flow.response_gap(), None);
        }
    }
}

/// bn-92d4e (review cr-1dvpeu, th-21jj2z): after an edit of the method each
/// response is judged by the request it answers.
#[test]
fn a_response_is_bodiless_by_the_method_of_the_request_it_answers() {
    for (client, sent) in [("HEAD", "GET"), ("GET", "HEAD")] {
        let mut flow = sample_flow();
        flow.state = FlowState::Complete;
        flow.request.line.as_mut().expect("line").method = client.into();
        let mut edited = flow.request.clone();
        edited.line.as_mut().expect("line").method = sent.into();
        flow.request_sent = Some(edited);
        let response = flow.response.as_mut().expect("response");
        response.headers = std::iter::once(("Content-Length", "5")).collect();
        response.body = None;
        flow.response_sent = flow.response.clone();
        let gap = |method: &str| (method == "GET").then_some(BodyGap::NotStored);
        assert_eq!(flow.response_gap(), gap(sent), "{client} to {sent}");
        assert_eq!(flow.response_sent_gap(), gap(client), "{client} to {sent}");
    }
}
