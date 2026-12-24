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
