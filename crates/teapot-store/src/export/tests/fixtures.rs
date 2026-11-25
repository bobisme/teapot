//! Flows for the export tests.

use teapot_core::flow::{
    Annotations, Anomaly, AnomalyKind, Body, ConnectionFacts, Destination, Flow, FlowId, FlowState,
    Headers, HttpVersion, Origin, Provenance, Request, RequestLine, Response,
    ResponseRepresentation, Scheme, StatusLine, Timing, UpstreamBackend,
};
use time::OffsetDateTime;
use time::macros::datetime;

pub const T0: OffsetDateTime = datetime!(2026-11-19 10:00:00 UTC);

pub type Fields<'a> = &'a [(&'a [u8], &'a [u8])];

pub fn head(start: &[u8], headers: Fields<'_>) -> Vec<u8> {
    let mut out = start.to_vec();
    out.extend_from_slice(b"\r\n");
    for (name, value) in headers {
        out.extend_from_slice(name);
        out.extend_from_slice(b":");
        if !value.is_empty() {
            out.extend_from_slice(b" ");
        }
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Fields with `Content-Length: auto` filled in from the body.
fn fixed(fields: Fields<'_>, body: Option<&[u8]>) -> Vec<(Vec<u8>, Vec<u8>)> {
    fields
        .iter()
        .map(|(n, v)| {
            let value = if n.eq_ignore_ascii_case(b"content-length") && *v == b"auto" {
                body.map_or(0, <[u8]>::len).to_string().into_bytes()
            } else {
                v.to_vec()
            };
            (n.to_vec(), value)
        })
        .collect()
}

pub fn headers(fields: Fields<'_>) -> Headers {
    fields.iter().map(|(n, v)| (*n, *v)).collect()
}

pub fn request(
    method: &str,
    target: &[u8],
    version: &str,
    fields: Fields<'_>,
    body: Option<&[u8]>,
) -> Request {
    let owned = fixed(fields, body);
    let fields: Vec<(&[u8], &[u8])> = owned.iter().map(|(n, v)| (&n[..], &v[..])).collect();
    let fields = &fields[..];
    let mut start = method.as_bytes().to_vec();
    start.push(b' ');
    start.extend_from_slice(target);
    start.push(b' ');
    start.extend_from_slice(version.as_bytes());
    Request {
        line: Some(RequestLine {
            method: method.into(),
            target: target.into(),
            version: HttpVersion::from_bytes(version.as_bytes()),
        }),
        headers: headers(fields),
        body: body.map(|b| Body::complete_bytes(b.to_vec())),
        trailers: None,
        raw_head: head(&start, fields).into(),
        anomalies: Vec::new(),
        timing: Timing {
            start: T0,
            headers_done: Some(T0 + time::Duration::milliseconds(1)),
            body_done: Some(T0 + time::Duration::milliseconds(2)),
        },
    }
}

pub fn response(status: u16, reason: &str, fields: Fields<'_>, body: Option<&[u8]>) -> Response {
    let owned = fixed(fields, body);
    let fields: Vec<(&[u8], &[u8])> = owned.iter().map(|(n, v)| (&n[..], &v[..])).collect();
    let fields = &fields[..];
    let start = format!("HTTP/1.1 {status} {reason}");
    Response {
        line: Some(StatusLine {
            version: HttpVersion::Http11,
            status,
            reason: reason.into(),
        }),
        headers: headers(fields),
        body: body.map(|b| Body::complete_bytes(b.to_vec())),
        trailers: None,
        raw_head: head(start.as_bytes(), fields).into(),
        anomalies: Vec::new(),
        timing: Timing {
            start: T0 + time::Duration::milliseconds(32),
            headers_done: Some(T0 + time::Duration::milliseconds(33)),
            body_done: Some(T0 + time::Duration::milliseconds(40)),
        },
    }
}

pub fn make_flow(
    id: u64,
    scheme: Scheme,
    host: &str,
    port: u16,
    request: Request,
    response: Option<Response>,
) -> Flow {
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(id),
        state: if response.is_some() {
            FlowState::Complete
        } else {
            FlowState::Error
        },
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Relayed,
        destination: Some(Destination {
            scheme,
            host: host.to_owned(),
            port,
        }),
        connection: ConnectionFacts {
            server_addr: "192.0.2.10:443".parse().ok(),
            upstream_backend: Some(UpstreamBackend::Native),
            upstream_response_representation: ResponseRepresentation::PhysicalUpstream,
            ..ConnectionFacts::default()
        },
        request,
        request_sent: None,
        response,
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

/// The fixed set the golden files cover.
#[expect(clippy::too_many_lines, reason = "a table of fixtures")]
pub fn cases() -> Vec<(&'static str, Flow)> {
    let json = b"application/json".as_slice();
    let get = make_flow(
        1,
        Scheme::Https,
        "api.example.com",
        443,
        request(
            "GET",
            b"/api/items?page=2&access_token=tok-abc-123",
            "HTTP/1.1",
            &[
                (b"Host", b"api.example.com"),
                (b"Authorization", b"Bearer abc.def.ghi-123456"),
                (b"Cookie", b"sid=abc123; theme=dark"),
                (b"User-Agent", b"test/1.0"),
                (b"Accept", json),
            ],
            None,
        ),
        Some(response(
            200,
            "OK",
            &[
                (b"Content-Type", b"application/json; charset=utf-8"),
                (
                    b"Set-Cookie",
                    b"sid=zzz999; Path=/; HttpOnly; Secure; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
                ),
                (b"Content-Length", b"auto"),
            ],
            Some(br#"{"items":[1,2],"api_key":"key-777-888"}"#),
        )),
    );
    let form = make_flow(
        2,
        Scheme::Http,
        "app.test",
        8080,
        request(
            "POST",
            b"/login",
            "HTTP/1.1",
            &[
                (b"Host", b"app.test:8080"),
                (b"Content-Type", b"application/x-www-form-urlencoded"),
                (b"Content-Length", b"auto"),
            ],
            Some(b"user=bob%40x.test&password=hunter2&remember=1"),
        ),
        Some(response(
            302,
            "Found",
            &[
                (b"Location", b"/home?token=abc123def456"),
                (b"Content-Length", b"auto"),
            ],
            None,
        )),
    );
    let post_json = make_flow(
        3,
        Scheme::Https,
        "shop.example.com",
        8443,
        request(
            "POST",
            b"/v1/orders",
            "HTTP/1.1",
            &[
                (b"Host", b"shop.example.com:8443"),
                (b"Content-Type", json),
                (b"Content-Length", b"auto"),
            ],
            Some(br#"{"item":"x","card":{"number":"4111","cvv":"123"},"token":"t-1","n":[1,2]}"#),
        ),
        Some(response(
            201,
            "Created",
            &[(b"Content-Type", json), (b"Content-Length", b"auto")],
            Some(br#"{"id":"o-9"}"#),
        )),
    );
    let binary = make_flow(
        4,
        Scheme::Http,
        "files.test",
        80,
        request(
            "PUT",
            b"/blob",
            "HTTP/1.1",
            &[
                (b"Host", b"files.test"),
                (b"Content-Type", b"application/octet-stream"),
                (b"Content-Length", b"auto"),
            ],
            Some(&[0, 1, 2, 0xff, 0xfe, b'\'', b'%', b'\\', 0, b'@']),
        ),
        Some(response(
            200,
            "OK",
            &[
                (b"Content-Type", b"image/png"),
                (b"Content-Length", b"auto"),
            ],
            Some(&[0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', 0, 0]),
        )),
    );
    let dup = make_flow(
        5,
        Scheme::Http,
        "dup.test",
        80,
        request(
            "GET",
            b"/dup",
            "HTTP/1.1",
            &[
                (b"Host", b"dup.test"),
                (b"X-Dup", b"1"),
                (b"Accept", b"text/html"),
                (b"X-Dup", b"2"),
                (b"Accept", b"text/plain"),
                (b"Cookie", b"a=1"),
                (b"Cookie", b"b=2"),
                (b"X-Empty", b""),
            ],
            None,
        ),
        Some(response(
            200,
            "OK",
            &[
                (b"Set-Cookie", b"a=1; Path=/"),
                (b"Set-Cookie", b"b=2; Domain=dup.test"),
                (b"Content-Length", b"auto"),
            ],
            None,
        )),
    );
    let old = make_flow(
        6,
        Scheme::Http,
        "old.test",
        80,
        request("GET", b"/old", "HTTP/1.0", &[], None),
        Some({
            let mut r = response(200, "OK", &[(b"Content-Length", b"auto")], Some(b"ok"));
            r.line = Some(StatusLine {
                version: HttpVersion::Http10,
                status: 200,
                reason: "OK".into(),
            });
            r.raw_head = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n"
                .to_vec()
                .into();
            r
        }),
    );
    let mut bad = make_flow(
        7,
        Scheme::Http,
        "bad.test",
        8081,
        {
            let mut r = request("GET", b"/a b#c", "HTTP/1.1", &[], None);
            r.headers = headers(&[
                (b"Host", b"bad.test"),
                (b"X-Evil", b"it's \"q\" $(id) `id` \\ %s ;"),
                (b"X-Bin", b"\xff\xfe\x01"),
                (b"X-Sp ", b"v"),
            ]);
            r.raw_head = b"GET /a b#c HTTP/1.1\nHost: bad.test\nX-Evil: it's \"q\" $(id) `id` \\ %s ;\nX-Bin: \xff\xfe\x01\nX-Sp : v\n\n".to_vec().into();
            r.anomalies = vec![
                Anomaly::new(AnomalyKind::BareLf),
                Anomaly::new(AnomalyKind::WhitespaceBeforeColon),
            ];
            r
        },
        None,
    );
    bad.state = FlowState::Malformed;
    bad.error = Some("invalid request target".to_owned());
    vec![
        ("get_auth", get),
        ("post_form", form),
        ("post_json", post_json),
        ("binary", binary),
        ("dup_headers", dup),
        ("http10", old),
        ("malformed", bad),
    ]
}
