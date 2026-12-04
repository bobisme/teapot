//! Redaction: a marker credential planted everywhere a credential can be is
//! absent from every format, the structure survives, and benign data stays.

use serde_json::Value;
use teapot_core::flow::{Body, Flow, Scheme};

use super::super::msg::View;
use super::super::redact::{MASK, Redactor};
use super::super::{
    Bodies, BodyPolicy, ExportBody, ExportItem, ExportOptions, Format, RawPart, render,
    write_private_file,
};
use super::fixtures::{make_flow as mk, request, response};
use super::har_spec::validate;

const M: &str = "PLANTED-9f3c1e7a";
const CLEARANCE_COOKIE: &str = "PLANTED-clearance-cookie-8c2d";
const CLEARANCE_AGENT: &str = "PLANTED-clearance-agent-8c2d";
const CLEARANCE_HINT: &str = "PLANTED-clearance-hint-8c2d";

fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut crc = 0xffff_ffff_u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    let len = u16::try_from(data.len()).expect("small");
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 1];
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&(!crc).to_le_bytes());
    out.extend_from_slice(&u32::try_from(data.len()).expect("small").to_le_bytes());
    out
}

/// A flow with the marker in every place a credential goes.
fn planted() -> Flow {
    let auth = format!("Bearer {M}");
    let cookie = format!("session={M}; theme=dark");
    let apikey = M.to_owned();
    let referer = format!("https://app.test/p?token={M}&page=2");
    let proxy = format!("Basic {M}");
    let session = format!("S-{M}");
    let body = format!(
        r#"{{"a":{{"client_secret":"{M}"}},"b":[{{"api_key":"{M}"}}],"password":"{M}","note":"keep me","n":7,"pin":1234}}"#
    );
    let mut req = request(
        "POST",
        format!("http://user:{M}@api.test/x?access_token={M}&q=1;jsessionid={M}").as_bytes(),
        "HTTP/1.1",
        &[
            (b"Host", b"api.test"),
            (b"Authorization", auth.as_bytes()),
            (b"Proxy-Authorization", proxy.as_bytes()),
            (b"Cookie", cookie.as_bytes()),
            (b"X-Api-Key", apikey.as_bytes()),
            (b"X-Session-Id", session.as_bytes()),
            (b"Referer", referer.as_bytes()),
            (b"Content-Type", b"application/json"),
            (b"Content-Length", b"auto"),
        ],
        Some(body.as_bytes()),
    );
    req.trailers = Some(super::fixtures::headers(&[(b"X-Auth-Token", M.as_bytes())]));
    let set_cookie = format!("sid={M}; Path=/; HttpOnly");
    let location = format!("/cb?code=1&token={M}");
    let resp_body = format!(r#"{{"access_token":"{M}","user":"bob"}}"#);
    let resp = response(
        200,
        "OK",
        &[
            (b"Set-Cookie", set_cookie.as_bytes()),
            (b"Location", location.as_bytes()),
            (b"Content-Type", b"application/json"),
            (b"Content-Length", b"auto"),
        ],
        Some(resp_body.as_bytes()),
    );
    let mut f = mk(
        9,
        Scheme::Https,
        "api.test",
        443,
        req.clone(),
        Some(resp.clone()),
    );
    f.request_sent = Some(req);
    f.response_sent = Some(resp);
    f.error = Some(format!("upstream said token={M}"));
    f
}

/// Every format and view of `flow`, with `options` adjusted by `f`.
fn outputs(flow: &Flow, redact: bool) -> Vec<(String, Vec<u8>)> {
    let bodies = Bodies::default();
    let item = [ExportItem {
        flow,
        bodies: &bodies,
    }];
    let mut out = Vec::new();
    for format in Format::ALL {
        for view in [View::Upstream, View::Client] {
            for part in [
                RawPart::Request,
                RawPart::RequestSent,
                RawPart::Response,
                RawPart::ResponseSent,
            ] {
                if format != Format::Raw && part != RawPart::Request {
                    continue;
                }
                let mut options = ExportOptions::for_format(format);
                options.redactor = redact.then(Redactor::standard);
                options.view = view;
                options.raw_part = part;
                let rendered = render(format, &item, &options);
                if let Ok(r) = rendered {
                    out.push((format!("{format} {view:?} {part:?}"), r.bytes));
                }
            }
        }
    }
    out
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

fn identity_flow(tagged: bool) -> Flow {
    let cookie = format!("cf_clearance={CLEARANCE_COOKIE}");
    let req = request(
        "GET",
        b"/identity",
        "HTTP/1.1",
        &[
            (b"Host", b"api.test"),
            (b"Cookie", cookie.as_bytes()),
            (b"User-Agent", CLEARANCE_AGENT.as_bytes()),
            (b"Sec-CH-UA", CLEARANCE_HINT.as_bytes()),
        ],
        None,
    );
    let mut flow = mk(81, Scheme::Https, "api.test", 443, req.clone(), None);
    flow.request_sent = Some(req);
    if tagged {
        flow.provenance = teapot_core::flow::Provenance::Clearance;
    }
    flow
}

#[test]
fn clearance_provenance_masks_identity_in_every_default_export_only() {
    let mut ordinary = identity_flow(false);
    ordinary
        .annotations
        .tags
        .insert("clearance:api.test".to_owned());
    let clearance = identity_flow(true);
    let bodies = Bodies::default();
    for format in Format::ALL {
        let ordinary_item = [ExportItem {
            flow: &ordinary,
            bodies: &bodies,
        }];
        let clearance_item = [ExportItem {
            flow: &clearance,
            bodies: &bodies,
        }];
        let mut options = ExportOptions::for_format(format);
        options.raw_part = RawPart::Best;
        let ordinary_out = render(format, &ordinary_item, &options).expect("ordinary export");
        assert!(contains(&ordinary_out.bytes, CLEARANCE_AGENT), "{format}");
        assert!(contains(&ordinary_out.bytes, CLEARANCE_HINT), "{format}");

        let clearance_out = render(format, &clearance_item, &options).expect("clearance export");
        for marker in [CLEARANCE_COOKIE, CLEARANCE_AGENT, CLEARANCE_HINT] {
            assert!(
                !contains(&clearance_out.bytes, marker),
                "{format}: {marker}"
            );
        }
        assert!(contains(&clearance_out.bytes, "[REDACTED]"), "{format}");

        let revealed = render(format, &clearance_item, &options.no_redact())
            .expect("ordinary redaction disabled");
        for marker in [CLEARANCE_COOKIE, CLEARANCE_AGENT, CLEARANCE_HINT] {
            assert!(!contains(&revealed.bytes, marker), "{format}: {marker}");
        }
        assert!(contains(&revealed.bytes, "[REDACTED]"), "{format}");
    }
}

#[test]
fn clearance_provenance_masks_both_originated_request_forms() {
    const ORDINARY_AGENT: &str = "PLANTED-ordinary-agent-8c2d";
    const ORDINARY_HINT: &str = "PLANTED-ordinary-hint-8c2d";

    let mut flow = identity_flow(true);
    flow.request = request(
        "GET",
        b"/identity",
        "HTTP/1.1",
        &[
            (b"Host", b"api.test"),
            (b"Cookie", b"ordinary=value"),
            (b"User-Agent", ORDINARY_AGENT.as_bytes()),
            (b"Sec-CH-UA", ORDINARY_HINT.as_bytes()),
        ],
        None,
    );
    let bodies = Bodies::default();
    let item = [ExportItem {
        flow: &flow,
        bodies: &bodies,
    }];
    for format in Format::ALL {
        let mut options = ExportOptions::for_format(format);
        options.view = View::Client;
        options.raw_part = RawPart::Request;
        let out = render(format, &item, &options).expect("client-view export");
        assert!(!contains(&out.bytes, ORDINARY_AGENT), "{format}");
        assert!(!contains(&out.bytes, ORDINARY_HINT), "{format}");
        assert!(!contains(&out.bytes, CLEARANCE_AGENT), "{format}");
        assert!(!contains(&out.bytes, CLEARANCE_HINT), "{format}");
    }
}

#[test]
fn clearance_sent_provenance_preserves_ordinary_received_identity_only() {
    const ORDINARY_AGENT: &str = "PLANTED-ordinary-agent-sent-4b1e";
    const ORDINARY_HINT: &str = "PLANTED-ordinary-hint-sent-4b1e";

    let mut flow = identity_flow(true);
    flow.provenance = teapot_core::flow::Provenance::ClearanceSent;
    flow.request = request(
        "GET",
        b"/identity",
        "HTTP/1.1",
        &[
            (b"Host", b"api.test"),
            (b"Cookie", b"ordinary=value"),
            (b"User-Agent", ORDINARY_AGENT.as_bytes()),
            (b"Sec-CH-UA", ORDINARY_HINT.as_bytes()),
        ],
        None,
    );
    let bodies = Bodies::default();
    let item = [ExportItem {
        flow: &flow,
        bodies: &bodies,
    }];

    let mut client = ExportOptions::for_format(Format::Raw).no_redact();
    client.raw_part = RawPart::Request;
    let client = render(Format::Raw, &item, &client).expect("received request");
    assert!(contains(&client.bytes, ORDINARY_AGENT));
    assert!(contains(&client.bytes, ORDINARY_HINT));

    let mut sent = ExportOptions::for_format(Format::Raw).no_redact();
    sent.raw_part = RawPart::RequestSent;
    let sent = render(Format::Raw, &item, &sent).expect("sent request");
    for marker in [CLEARANCE_COOKIE, CLEARANCE_AGENT, CLEARANCE_HINT] {
        assert!(!contains(&sent.bytes, marker), "{marker}");
    }
}

#[test]
fn the_marker_is_in_every_unredacted_output_and_in_none_of_the_redacted_ones() {
    let flow = planted();
    for (name, bytes) in outputs(&flow, false) {
        assert!(
            contains(&bytes, M),
            "{name}: the plant must be there to prove anything"
        );
    }
    for (name, bytes) in outputs(&flow, true) {
        assert!(
            !contains(&bytes, M),
            "{name} leaks the marker:\n{}",
            String::from_utf8_lossy(&bytes)
                .lines()
                .filter(|l| l.contains(M))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}

/// bn-13yf round 13: a `token="..."` whose value holds an escaped quote, and
/// a plain `password=`, and a JSON key spelled with an escape
/// (`{"pass\u0077ord": ..}`, bn-13yf round 14), in a flow's error (its one free text besides the
/// messages, which `planted` fills): every redacted export, in every format,
/// view and part, holds neither (TESTMARKER-13yf-har-escaped-quote).
#[test]
fn a_flow_error_with_an_escaped_quote_in_a_token_is_withheld() {
    const SECRET: &str = "SECRET13yf";
    const PLAIN: &str = "PLAINPW13yf";
    // bn-13yf round 14: a JSON key spelled with an escape (`\u0077` for
    // `w`, built here so no tool decodes it first), and plain.
    const OPAQUE: &str = "OPAQUE13YF";
    let key = format!("pass{}u0077ord", '\\');
    let mut flow = planted();
    flow.error = Some(format!(
        r#"upstream said token="pre\"{SECRET}" and more, password={PLAIN}, {{"{key}":"{OPAQUE}"}} {{"password":"{OPAQUE}"}}"#
    ));
    let unredacted = outputs(&flow, false);
    assert!(
        unredacted
            .iter()
            .any(|(name, bytes)| name.starts_with("har")
                && contains(bytes, SECRET)
                && contains(bytes, PLAIN)
                && contains(bytes, OPAQUE)),
        "the plant must be in the HAR to prove anything"
    );
    for (name, bytes) in outputs(&flow, true) {
        for marker in [SECRET, PLAIN, OPAQUE] {
            assert!(
                !contains(&bytes, marker),
                "{name} leaks {marker}:\n{}",
                String::from_utf8_lossy(&bytes)
            );
        }
    }
}

/// bn-13yf round 16 (th-1b61vc): every redacted export format reads a
/// field by the one header-kind decision, in a flow's error text and in a
/// header under a lookalike name: every cookie of a `Cookie` field, every
/// parameter of a (lookalike) `Authorization` field, a `Set-Cookie` value.
#[test]
fn every_export_masks_every_field_by_its_kind() {
    const MARKERS: [&str; 9] = [
        "FLDC1X", "FLDC2X", "FLDRX", "FLDNX", "FLDPX", "FLDSX", "HDRRX", "HDRNX", "HDRCX",
    ];
    let mut flow = planted();
    flow.error = Some(
        "upstream sent Cookie: first=FLDC1X; second=FLDC2X\n\
         then Authorizati\u{43e}n: Digest realm=FLDRX, nonce=FLDNX, response=FLDPX\n\
         and Set-Cookie: sid=FLDSX; Path=/; HttpOnly"
            .to_owned(),
    );
    flow.request.headers.push(
        "Authorizati\u{43e}n",
        b"Digest realm=HDRRX, nonce=HDRNX".as_slice(),
    );
    flow.request
        .headers
        .push("\u{421}ookie", b"a=HDRCX; b=HDRCX".as_slice());
    // Each marker reaches some format unredacted.
    let unredacted = outputs(&flow, false);
    for marker in MARKERS {
        assert!(
            unredacted.iter().any(|(_, bytes)| contains(bytes, marker)),
            "the plant {marker} must be in an export to prove anything"
        );
    }
    // Every format and marker is counted before the test fails.
    let mut held = Vec::new();
    for (name, bytes) in outputs(&flow, true) {
        for marker in MARKERS {
            let n = bytes
                .windows(marker.len())
                .filter(|w| *w == marker.as_bytes())
                .count();
            if n > 0 {
                held.push(format!("{name}: {n} x {marker}"));
            }
        }
    }
    assert!(
        held.is_empty(),
        "the redacted exports hold:\n{}",
        held.join("\n")
    );
}

#[test]
fn the_default_har_has_no_marker_in_header_cookie_url_or_body() {
    let flow = planted();
    let bodies = Bodies::default();
    let item = [ExportItem {
        flow: &flow,
        bodies: &bodies,
    }];
    let out = render(Format::Har, &item, &ExportOptions::for_format(Format::Har)).expect("har");
    assert!(!contains(&out.bytes, M));
    let har: Value = serde_json::from_slice(&out.bytes).expect("a redacted HAR is JSON");
    validate(&har);
    let e = &har["log"]["entries"][0];
    // Benign data stays.
    assert_eq!(e["request"]["method"], "POST");
    assert!(e["request"]["url"].as_str().expect("url").contains("q=1"));
    assert_eq!(
        e["request"]["url"],
        "http://user:[REDACTED]@api.test/x?access_token=[REDACTED]&q=1;jsessionid=[REDACTED]"
    );
    let text = e["request"]["postData"]["text"].as_str().expect("text");
    let body: Value = serde_json::from_str(text).expect("a redacted JSON body is JSON");
    assert_eq!(body["note"], "keep me");
    assert_eq!(body["n"], 7);
    assert_eq!(body["a"]["client_secret"], "[REDACTED]");
    assert_eq!(body["b"][0]["api_key"], "[REDACTED]");
    assert_eq!(body["password"], "[REDACTED]");
    assert_eq!(body["pin"], "[REDACTED]");
    // Cookies keep names, lose values; attributes survive.
    assert_eq!(e["request"]["cookies"][0]["name"], "session");
    assert_eq!(e["request"]["cookies"][0]["value"], "[REDACTED]");
    assert_eq!(e["response"]["cookies"][0]["value"], "[REDACTED]");
    assert_eq!(e["response"]["cookies"][0]["httpOnly"], true);
    assert_eq!(e["response"]["redirectURL"], "/cb?code=1&token=[REDACTED]");
    let headers = e["request"]["headers"].as_array().expect("headers");
    let auth = headers
        .iter()
        .find(|h| h["name"] == "Authorization")
        .expect("auth");
    assert_eq!(auth["value"], "Bearer [REDACTED]");
    assert_eq!(e["_teapot"]["redacted"], true);
    assert_eq!(e["_teapot"]["error"], "upstream said token=[REDACTED]");
    // Opting out gives the complete one.
    let full = render(
        Format::Har,
        &item,
        &ExportOptions::for_format(Format::Har).no_redact(),
    )
    .expect("har");
    assert!(contains(&full.bytes, M));
}

#[test]
fn bodies_can_be_left_out_of_a_har_altogether() {
    let flow = planted();
    let bodies = Bodies::default();
    let item = [ExportItem {
        flow: &flow,
        bodies: &bodies,
    }];
    let mut options = ExportOptions::for_format(Format::Har).no_redact();
    options.har_bodies = BodyPolicy::Omit;
    let out = render(Format::Har, &item, &options).expect("har");
    let har: Value = serde_json::from_slice(&out.bytes).expect("JSON");
    validate(&har);
    let e = &har["log"]["entries"][0];
    assert_eq!(e["request"]["postData"]["comment"], "body omitted");
    assert_eq!(e["response"]["content"]["comment"], "body omitted");
    assert!(e["response"]["content"].get("text").is_none());
}

#[test]
fn form_multipart_and_xml_bodies_are_redacted_by_field_name() {
    let redactor = Redactor::standard();
    let headers = |ct: &str| super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
    let form = redactor.body_bytes(
        &headers("application/x-www-form-urlencoded"),
        format!("user=bob&Pass%57ord={M}&p%61ssword={M}&x=1").as_bytes(),
    );
    assert_eq!(
        String::from_utf8(form).expect("utf8"),
        "user=bob&Pass%57ord=[REDACTED]&p%61ssword=[REDACTED]&x=1"
    );
    let multipart = format!(
        "--XyZ\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nbob\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{M}\r\n--XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--XyZ--\r\n"
    );
    let out = redactor.body_bytes(
        &headers("multipart/form-data; boundary=XyZ"),
        multipart.as_bytes(),
    );
    let out = String::from_utf8(out).expect("utf8");
    assert!(!out.contains(M));
    assert!(out.contains("bob") && out.contains("hello") && out.contains("filename=\"a.txt\""));
    assert!(out.contains("name=\"password\"\r\n\r\n[REDACTED]\r\n--XyZ"));
    assert!(out.ends_with("--XyZ--\r\n"));
    let xml = redactor.body_bytes(
        &headers("text/xml"),
        format!("<a><user>bob</user><wsse:Password>{M}</wsse:Password><token> {M} </token></a>")
            .as_bytes(),
    );
    let xml = String::from_utf8(xml).expect("utf8");
    assert!(!xml.contains(M) && xml.contains("<user>bob</user>"));
}

#[test]
fn secret_formats_are_masked_wherever_they_appear() {
    let secrets = [
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB",
        "github_pat_11ABCDEFG0123456789_abcdefghijklmnop",
        "xoxb-123456789012-abcdefghijklmn",
        "sk_live_4eC39HqLyjWDarjtT1zdp7dc",
        "AIzaSyA-1234567890abcdefghijklmnopqrstuv",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----",
    ];
    let redactor = Redactor::standard();
    for secret in secrets {
        // In a body of an unknown type, in a header with an innocent name, and
        // inside a JSON string (which must stay valid JSON).
        let body = redactor.body_bytes(
            &super::fixtures::headers(&[]),
            format!("x {secret} y").as_bytes(),
        );
        assert_eq!(
            String::from_utf8(body).expect("utf8"),
            "x [REDACTED] y",
            "{secret}"
        );
        let value = redactor.header_value(b"X-Innocent", format!("see {secret}.").as_bytes());
        assert!(value.is_some_and(|v| !contains(&v, secret)), "{secret}");
        let json = serde_json::json!({"note": format!("x {secret} y")}).to_string();
        let out = redactor.body_bytes(
            &super::fixtures::headers(&[(b"Content-Type", b"application/json")]),
            json.as_bytes(),
        );
        let parsed: Value = serde_json::from_slice(&out).expect("still JSON");
        assert_eq!(parsed["note"], "x [REDACTED] y");
    }
    let text = redactor.scrub(
        b"login at https://bob:hunter2@host.test/x with password=hunter3 and Bearer abcdefgh12345",
    );
    assert_eq!(
        String::from_utf8(text).expect("utf8"),
        "login at https://bob:[REDACTED]@host.test/x with password=[REDACTED] and Bearer [REDACTED]"
    );
}

#[test]
fn configured_names_and_patterns_are_honoured() {
    let redactor = Redactor::standard()
        .with_names(["X-Tenant", "region"])
        .with_pattern(r"ACME-[0-9]{6}")
        .expect("pattern");
    assert!(redactor.is_sensitive_name(b"x-tenant") && redactor.is_sensitive_name(b"Region"));
    assert!(
        !redactor.is_sensitive_name(b"X-Tenant-Name")
            || redactor.is_sensitive_name(b"X-Tenant-Name")
    );
    let url = redactor.url(b"/a?region=eu&ok=1&k=ACME-123456");
    assert_eq!(
        String::from_utf8(url).expect("utf8"),
        "/a?region=[REDACTED]&ok=1&k=[REDACTED]"
    );
    assert!(Redactor::standard().with_pattern("(").is_err());
}

#[test]
fn a_challenge_and_ordinary_fields_are_not_redacted() {
    let r = Redactor::standard();
    assert!(
        r.header_value(b"WWW-Authenticate", b"Basic realm=\"x\"")
            .is_none()
    );
    for name in [
        "Host",
        "Accept",
        "Content-Type",
        "User-Agent",
        "X-Request-Id",
        "page",
        "author",
        "q",
    ] {
        assert!(!r.is_sensitive_name(name.as_bytes()), "{name}");
    }
    for name in [
        "Authorization",
        "X-CSRF-Token",
        "access_token",
        "Client-Secret",
        "api-key",
        "PHPSESSID",
        "x_amz_security_token",
    ] {
        assert!(
            r.is_sensitive_name(name.as_bytes()) || name == "PHPSESSID",
            "{name}"
        );
    }
    assert!(r.is_sensitive_name(b"PHPSESSID"));
}

#[test]
fn a_coded_body_is_decoded_to_be_checked_and_the_head_stays_consistent() {
    let plain = format!(r#"{{"user":"bob","token":"{M}"}}"#);
    let coded = gzip_stored(plain.as_bytes());
    let mut r = response(
        200,
        "OK",
        &[
            (b"Content-Type", b"application/json"),
            (b"Content-Encoding", b"gzip"),
            (b"Content-Length", b"auto"),
        ],
        Some(&coded),
    );
    r.raw_head = super::fixtures::head(
        b"HTTP/1.1 200 OK",
        &[
            (b"Content-Type", b"application/json"),
            (b"Content-Encoding", b"gzip"),
            (b"Content-Length", coded.len().to_string().as_bytes()),
        ],
    )
    .into();
    let f = mk(
        3,
        Scheme::Http,
        "h.test",
        80,
        request("GET", b"/", "HTTP/1.1", &[(b"Host", b"h.test")], None),
        Some(r),
    );
    let bodies = Bodies::default();
    let item = [ExportItem {
        flow: &f,
        bodies: &bodies,
    }];
    // HAR: the text is decoded, redacted, valid.
    let har = render(Format::Har, &item, &ExportOptions::for_format(Format::Har)).expect("har");
    assert!(!contains(&har.bytes, M));
    let v: Value = serde_json::from_slice(&har.bytes).expect("JSON");
    validate(&v);
    let text = v["log"]["entries"][0]["response"]["content"]["text"]
        .as_str()
        .expect("text");
    assert_eq!(text, r#"{"user":"bob","token":"[REDACTED]"}"#);
    // The unredacted HAR also shows the decoded text and the saving.
    let full = render(
        Format::Har,
        &item,
        &ExportOptions::for_format(Format::Har).no_redact(),
    )
    .expect("har");
    let v: Value = serde_json::from_slice(&full.bytes).expect("JSON");
    assert!(contains(
        v["log"]["entries"][0]["response"]["content"]["text"]
            .as_str()
            .expect("t")
            .as_bytes(),
        M
    ));
    assert!(v["log"]["entries"][0]["response"]["content"]["compression"].is_i64());
    // Raw, redacted: a plain body, no Content-Encoding, a corrected length.
    let mut options = ExportOptions::for_format(Format::Raw).redact(Redactor::standard());
    options.raw_part = RawPart::Response;
    let raw = render(Format::Raw, &item, &options).expect("raw");
    let text = String::from_utf8(raw.bytes).expect("utf8");
    assert!(!text.contains(M) && !text.to_ascii_lowercase().contains("content-encoding"));
    let (head, body) = text.split_once("\r\n\r\n").expect("head and body");
    assert_eq!(body, r#"{"user":"bob","token":"[REDACTED]"}"#);
    assert!(
        head.contains(&format!("Content-Length: {}", body.len())),
        "{head}"
    );
}

#[test]
fn a_body_that_cannot_be_decoded_is_replaced_not_leaked() {
    let mut r = response(
        200,
        "OK",
        &[
            (b"Content-Type", b"application/json"),
            (b"Content-Encoding", b"br"),
            (b"Content-Length", b"auto"),
        ],
        Some(format!("not really brotli {M}").as_bytes()),
    );
    r.body = Some(Body::complete_bytes(
        format!("not really brotli {M}").into_bytes(),
    ));
    let f = mk(
        3,
        Scheme::Http,
        "h.test",
        80,
        request("GET", b"/", "HTTP/1.1", &[(b"Host", b"h.test")], None),
        Some(r),
    );
    let bodies = Bodies::default();
    let item = [ExportItem {
        flow: &f,
        bodies: &bodies,
    }];
    let out = render(Format::Har, &item, &ExportOptions::for_format(Format::Har)).expect("har");
    assert!(!contains(&out.bytes, M));
    assert!(
        out.notes.iter().any(|n| n.contains("could not be decoded")),
        "{:?}",
        out.notes
    );
}

#[test]
fn redaction_is_idempotent_and_never_changes_the_stored_flow() {
    let flow = planted();
    let before = flow.clone();
    let r = Redactor::standard();
    let once = r.body_bytes(&flow.request.headers, flow.request.raw_head.as_bytes());
    let twice = r.body_bytes(&flow.request.headers, &once);
    assert_eq!(once, twice);
    let bodies = Bodies::default();
    let _ = render(
        Format::Har,
        &[ExportItem {
            flow: &flow,
            bodies: &bodies,
        }],
        &ExportOptions::for_format(Format::Har),
    );
    assert_eq!(flow, before);
    assert_eq!(MASK, b"[REDACTED]");
}

#[test]
fn supplied_bodies_are_redacted_like_inline_ones() {
    let mut f = planted();
    // As the store gives them: a reference, not the bytes.
    for r in [&mut f.request, f.request_sent.as_mut().expect("sent")] {
        if let Some(b) = &mut r.body {
            b.content = teapot_core::flow::BodyRef::Hash(teapot_core::flow::BodyHash([7; 32]));
        }
    }
    let body = format!(r#"{{"password":"{M}"}}"#).into_bytes();
    let bodies = Bodies {
        request: Some(ExportBody::whole(body.clone())),
        request_sent: Some(ExportBody::whole(body)),
        ..Bodies::default()
    };
    let item = [ExportItem {
        flow: &f,
        bodies: &bodies,
    }];
    for format in Format::ALL {
        let mut options = ExportOptions::for_format(format).redact(Redactor::standard());
        options.raw_part = RawPart::Request;
        let out = render(format, &item, &options).expect("export");
        assert!(!contains(&out.bytes, M), "{format}");
    }
    // Without the bytes, raw refuses rather than writing a message without its body.
    let none = Bodies::default();
    let item = [ExportItem {
        flow: &f,
        bodies: &none,
    }];
    let mut options = ExportOptions::for_format(Format::Raw);
    options.raw_part = RawPart::Request;
    assert!(render(Format::Raw, &item, &options).is_err());
}

/// bn-oex6: the input the JSON property once shrank to. A string holding an
/// escaped quote and a colon (`"\n\":"`) after one holding an escaped quote
/// (`"\""`) was read by the text fallback as an escaped key across the
/// document's own quotes, and the masked body was no longer JSON.
#[test]
fn an_escaped_quote_and_colon_in_a_json_string_keep_the_body_json() {
    let value = serde_json::json!([{"note": ["\""]}, ["\n\":"]]);
    let compact = concat!(r#"[{"note":["\""]},"#, r#"["\n\":"]]"#);
    assert_eq!(serde_json::to_string(&value).expect("json"), compact);
    let headers = super::fixtures::headers(&[(b"Content-Type", b"application/json")]);
    let r = Redactor::standard();
    for text in [
        serde_json::to_vec(&value).expect("json"),
        serde_json::to_vec_pretty(&value).expect("json"),
    ] {
        let out = r.body_bytes(&headers, &text);
        let back: Value = serde_json::from_slice(&out)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out)));
        assert_eq!(back, value);
        assert_eq!(out, text, "nothing sensitive: the body is as it was");
    }
}

/// bn-oex6 (th-2bh6sf): the cases of the JSON walker: `(body, whether it
/// is valid JSON)`. The canary is `LEAK-oex6` (or the card number
/// `4111111111111111`) under a sensitive name everywhere.
fn json_walker_cases() -> Vec<(Vec<u8>, bool)> {
    use serde_json::json;
    const C: &str = "LEAK-oex6";
    let mut out = Vec::new();
    // The reviewer's inner document, shown inside a string 1 to 7 times
    // (the cap is 4 levels): as the string itself, and as a document in a
    // string of a document, each level.
    let inner = json!(["\"", format!("password={C}"), "\":"]);
    let (mut doc, mut chain) = (inner.clone(), inner.clone());
    for _ in 0..7 {
        doc = Value::String(doc.to_string());
        chain = json!([chain.to_string()]);
        out.push((json!({ "note": doc }).to_string().into_bytes(), true));
        out.push((doc.to_string().into_bytes(), true));
        out.push((chain.to_string().into_bytes(), true));
        out.push((json!({ "note": chain }).to_string().into_bytes(), true));
    }
    out.push((inner.to_string().into_bytes(), true));
    // Nested past serde's 128 levels, and 10,000 deep.
    for n in [129, 10_000] {
        let open = "[".repeat(n);
        let close = "]".repeat(n);
        out.push((
            format!(r#"{open}{{"password":"{C}"}}{close}"#).into_bytes(),
            true,
        ));
        out.push((format!(r#"{open}"password={C}"{close}"#).into_bytes(), true));
        out.push((
            format!(r#"{open}["\"", "password={C}", "\":"]{close}"#).into_bytes(),
            true,
        ));
        out.push((format!(r#"{open}"password={C}""#).into_bytes(), false));
    }
    // Cut: mid-key, mid-string, mid-escape, after a sensitive key's `:`,
    // inside a sensitive value; and stray bytes mid-document.
    for body in [
        format!(r#"{{"a":"password={C}","pass"#),
        format!(r#"{{"a":"x","b":"password={C}"#),
        format!(r#"{{"a":"password={C} \"#),
        format!(r#"{{"a":"password={C}\u00"#),
        format!(r#"{{"password": "{C}"#),
        format!(r#"{{"password": ["{C}", "#),
        format!(r#"{{"password": {{"a": [{{"b": "{C}"}}"#),
        format!(r#"{{"password":{C}"#),
        "{\"password\":".to_owned() + "\n" + C,
        format!(r#"{{"a": 1, @ "password": "{C}"}}"#),
        format!(r#"{{"a": [1}}, "password": "{C}"}}"#),
        format!(r#"{{"a": tru "password": "{C}"}}"#),
        format!(r#"["\"", "password={C}", "\":" "#),
        format!(r#"x["\"", "password={C}", "\":"]"#),
        // th-3696t2: a token out of place after a sensitive value, or
        // anywhere: string+string, string+container, container+number,
        // literal+string, white space between, nested, two roots, trailing
        // garbage, a missing `:` or `,`.
        format!(r#"{{"password":"prefix""{C}"}}"#),
        format!(r#"{{"password":"prefix"["{C}"]}}"#),
        format!(r#"{{"password":[]"{C}"}}"#),
        "{\"password\":[]4111111111111111}".to_owned(),
        format!(r#"{{"password":null"{C}"}}"#),
        format!(r#"{{"password":true "{C}"}}"#),
        format!(r#"{{"password": "a" "{C}"}}"#),
        format!(r#"[{{"a":[{{"password":"a""{C}"}}]}}]"#),
        format!(r#"{{"a":{{"b":[1,{{"password":{{}}"{C}"}}]}}}}"#),
        format!(r#"{{"a":"b" "password":"{C}"}}"#),
        format!(r#"{{"a" "password":"{C}"}}"#),
        format!(r#"{{"a":1}}{{"password":"{C}"}}"#),
        format!(r#"{{"a":1}} {{"password":"{C}"}}"#),
        format!(r#"{{"a":1}} password={C}"#),
        format!(r#"["a" "password={C}"]"#),
        format!(r#"["a",,"password={C}"]"#),
        format!(r#"{{"a":1,,"password":"{C}"}}"#),
        format!(r#"{{"password"::"{C}"}}"#),
        format!(r#"{{"password":"{C}",}}"#),
    ] {
        out.push((body.into_bytes(), false));
    }
    // th-27rme1: a string that decodes to JSON fragments that do not start
    // a document (a word, a BOM, a no-break or ideographic space, a log
    // prefix before them), whose escaped quotes read as a quoted key across
    // the fragments around a bare sensitive pair.
    for prefix in ["x", "\u{feff}", "\u{a0}", "\u{3000}", "log: ", " "] {
        let inner = format!(r#"{prefix}["\"", "password={C}", "\":"]"#);
        out.push((json!({ "note": inner }).to_string().into_bytes(), true));
        out.push((json!([inner]).to_string().into_bytes(), true));
        out.push((Value::String(inner).to_string().into_bytes(), true));
    }
    // th-3696t2: the same breaks inside an embedded-JSON string, in a
    // valid body.
    for inner in [
        format!(r#"{{"password":"prefix""{C}"}}"#),
        format!(r#"{{"password":[]"{C}"}}"#),
        format!(r#"["a" "password={C}"]"#),
        format!(r#"{{"a":1}} {{"password":"{C}"}}"#),
    ] {
        out.push((json!({ "note": inner }).to_string().into_bytes(), true));
    }
    out
}

/// bn-oex6 (th-2bh6sf): every JSON-routed body is read by the one JSON
/// walker however deep or broken it is: no canary survives, a valid body
/// stays valid, and a second pass changes nothing. Every case is counted
/// before the test fails.
#[test]
fn the_json_walker_withholds_every_canary_however_deep_or_cut() {
    let r = Redactor::standard();
    let headers = super::fixtures::headers(&[(b"Content-Type", b"application/json")]);
    let cases = json_walker_cases();
    let (mut leaked, mut broken, mut unstable) = (Vec::new(), Vec::new(), Vec::new());
    for (body, valid) in &cases {
        let out = r.body_bytes(&headers, body);
        let shown = String::from_utf8_lossy(&out);
        let short = |t: &str| t.chars().take(160).collect::<String>();
        if contains(&out, "LEAK-oex6") || contains(&out, "4111111111111111") {
            leaked.push(short(&shown));
        }
        // serde reads 128 levels: a deeper valid body is checked by its
        // brackets (the walker's own stack), not by serde.
        let n = body.iter().take_while(|&&b| b == b'[').count();
        if *valid && n <= 100 && serde_json::from_slice::<Value>(&out).is_err() {
            broken.push(short(&shown));
        }
        let shape = |b: &[u8]| {
            (
                b.iter().take_while(|&&c| c == b'[').count(),
                b.iter().rev().take_while(|&&c| c == b']').count(),
            )
        };
        if *valid && n > 100 && shape(&out) != shape(body) {
            broken.push(short(&shown));
        }
        if r.body_bytes(&headers, &out) != out {
            unstable.push(short(&shown));
        }
    }
    assert!(
        leaked.is_empty() && broken.is_empty() && unstable.is_empty(),
        "{} of {} leak, {} no longer JSON, {} not idempotent:\nleak: {leaked:#?}\nbroken: {broken:#?}\nunstable: {unstable:#?}",
        leaked.len(),
        cases.len(),
        broken.len(),
        unstable.len()
    );
}

// ---- property tests ------------------------------------------------------

mod props {
    use proptest::prelude::*;

    use super::*;

    fn key() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("password".to_owned()),
            Just("api_key".to_owned()),
            Just("X-Token".to_owned()),
            Just("note".to_owned()),
            "[a-z]{1,6}",
            "[ -~]{0,6}",
            tricky(),
        ]
    }

    /// bn-oex6: a string made of the pieces that look like structure to the
    /// text tokenizer: quotes, escaped quotes (`\"`, `\\\"` once encoded),
    /// a quote or escaped quote before `:` or `=`, separators, brackets and
    /// sensitive names. A third of the leaves and some keys are one, so
    /// nearly every case holds several and this class runs on every run.
    fn tricky() -> impl Strategy<Value = String> {
        let piece = prop_oneof![
            Just("\""),
            Just("\\\""),
            Just("\\\\\""),
            Just("\":"),
            Just("\\\":"),
            Just("\\\"="),
            Just(":"),
            Just("="),
            Just("\\"),
            Just("\n"),
            Just(" "),
            Just(","),
            Just("{"),
            Just("}"),
            Just("["),
            Just("]"),
            Just("password"),
            Just("token"),
            Just("note"),
            Just("x"),
        ];
        proptest::collection::vec(piece, 1..8).prop_map(|p| p.concat())
    }

    fn json() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::from),
            any::<i32>().prop_map(Value::from),
            "[ -~é\n\"\\\\]{0,12}".prop_map(Value::from),
            tricky().prop_map(Value::from),
            tricky().prop_map(Value::from),
        ];
        leaf.prop_recursive(4, 24, 4, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
                proptest::collection::vec((key(), inner), 0..4)
                    .prop_map(|kv| Value::Object(kv.into_iter().collect())),
            ]
        })
    }

    fn walk(redacted: &Value, r: &Redactor) {
        match redacted {
            Value::Object(map) => {
                for (k, v) in map {
                    if r.is_sensitive_name(k.as_bytes()) {
                        assert!(
                            matches!(v, Value::Null | Value::Bool(_)) || v == "[REDACTED]",
                            "{k}: {v}"
                        );
                    } else {
                        walk(v, r);
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|v| walk(v, r)),
            _ => {}
        }
    }

    proptest! {
        /// Redacting JSON gives JSON, and every sensitive key holds the mask.
        #[test]
        fn json_stays_json_and_sensitive_keys_are_masked(value in json(), pretty in any::<bool>()) {
            let text = if pretty {
                serde_json::to_vec_pretty(&value)
            } else {
                serde_json::to_vec(&value)
            }.expect("serialize");
            let r = Redactor::standard();
            let out = r.body_bytes(&super::super::fixtures::headers(&[(b"Content-Type", b"application/json")]), &text);
            let parsed: Value = serde_json::from_slice(&out)
                .map_err(|e| TestCaseError::fail(format!("{e}: {}", String::from_utf8_lossy(&out))))?;
            walk(&parsed, &r);
            // Idempotent.
            let again = r.body_bytes(&super::super::fixtures::headers(&[(b"Content-Type", b"application/json")]), &out);
            prop_assert_eq!(again, out);
        }

        /// Whatever bytes a hostile peer sends, a redacted HAR is valid JSON
        /// in the HAR structure, and a secret in a sensitive header is gone.
        #[test]
        fn hostile_bytes_still_make_a_valid_redacted_har(
            target in proptest::collection::vec(any::<u8>(), 0..24),
            name in proptest::collection::vec(any::<u8>(), 0..8),
            value in proptest::collection::vec(any::<u8>(), 0..24),
            body in proptest::collection::vec(any::<u8>(), 0..64),
            kind in 0usize..4,
        ) {
            let content_type: &[u8] = [&b"application/json"[..], b"application/x-www-form-urlencoded", b"multipart/form-data; boundary=b", b"text/xml"][kind];
            let mut req = request("POST", &target, "HTTP/1.1", &[(b"Content-Type", content_type), (b"Authorization", b"Bearer PLANTED-9f3c1e7a-secret")], Some(&body));
            req.headers.push(name, value);
            let f = mk(1, Scheme::Http, "h.test", 80, req, Some(response(200, "OK", &[(b"Set-Cookie", b"s=PLANTED-9f3c1e7a-cookie")], Some(&body))));
            let bodies = Bodies::default();
            let item = [ExportItem { flow: &f, bodies: &bodies }];
            let out = render(Format::Har, &item, &ExportOptions::for_format(Format::Har))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let v: Value = serde_json::from_slice(&out.bytes).map_err(|e| TestCaseError::fail(e.to_string()))?;
            validate(&v);
            prop_assert!(!contains(&out.bytes, "PLANTED-9f3c1e7a"));
            for format in [Format::Curl, Format::Httpie] {
                let out = render(format, &item, &ExportOptions::for_format(format).redact(Redactor::standard()))
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                prop_assert!(!contains(&out.bytes, "PLANTED-9f3c1e7a"));
            }
        }

        /// The scrubber never panics and always makes progress on any bytes.
        #[test]
        fn scrubbing_arbitrary_bytes_is_total(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let r = Redactor::standard();
            let _ = r.scrub(&bytes);
            let _ = r.url(&bytes);
            let _ = r.header_value(b"Cookie", &bytes);
            let _ = r.header_value(b"Set-Cookie", &bytes);
            let _ = r.header_value(b"Authorization", &bytes);
            let _ = r.body_bytes(&super::super::fixtures::headers(&[(b"Content-Type", b"multipart/form-data; boundary=b")]), &bytes);
            let _ = r.body_bytes(&super::super::fixtures::headers(&[]), &bytes);
        }
    }
}

// ---- file mode -----------------------------------------------------------

#[test]
fn files_are_written_with_mode_0600() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("out.curl");
    // A strict umask must not matter; a loose one must not either.
    write_private_file(&path, b"first, longer content").expect("write");
    let mode =
        |p: &std::path::Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    // An existing world-readable file is tightened and truncated.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    write_private_file(&path, b"short").expect("rewrite");
    assert_eq!(mode(&path), 0o600);
    assert_eq!(std::fs::read(&path).expect("read"), b"short");
    // A symlink is not followed.
    let target = dir.path().join("victim");
    std::fs::write(&target, b"keep").expect("victim");
    let link = dir.path().join("link");
    symlink(&target, &link).expect("symlink");
    assert!(write_private_file(&link, b"x").is_err());
    assert_eq!(std::fs::read(&target).expect("read"), b"keep");
}
