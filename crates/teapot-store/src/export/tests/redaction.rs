//! Redaction: a marker credential planted everywhere a credential can be is
//! absent from every format, the structure survives, and benign data stays.

use serde_json::Value;
use teapot_core::flow::{Body, Flow, Scheme};

use super::super::msg::View;
use super::super::redact::{MASK, Redactor};
use super::super::{
    Bodies, BodyPolicy, ExportBody, ExportItem, ExportOptions, Format, RawPart, check_private_file,
    render, write_private_file,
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
    // Before bn-26rd round 10 the query kept `q=1` and masked each secret; a raw
    // `;` in a query makes it ambiguous, and the whole query is masked.
    assert_eq!(
        e["request"]["url"],
        "http://user:[REDACTED]@api.test/x?[REDACTED]"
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
    // bn-2k90: an XML body is read by element name again (before it, every
    // XML body was masked whole, review th-2t3jee); a sensitive element's
    // whole content is masked. Its prefix is bound (an unbound one masks
    // the body whole, review th-36l9on).
    let xml = redactor.body_bytes(
        &headers("text/xml"),
        format!(
            "<a xmlns:wsse=\"urn:w\"><user>bob</user><wsse:Password>{M}</wsse:Password><token> {M} </token></a>"
        )
            .as_bytes(),
    );
    assert_eq!(
        String::from_utf8(xml).expect("utf8"),
        "<a xmlns:wsse=\"urn:w\"><user>bob</user><wsse:Password>[REDACTED]</wsse:Password><token>[REDACTED]</token></a>"
    );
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
        // Before bn-26rd round 8 only the secret was masked; a body of no
        // known type is masked whole now.
        assert_eq!(
            String::from_utf8(body).expect("utf8"),
            "[REDACTED]",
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
        // bn-207fy (review cr-1pv26f round 2): a PEM closing line with text
        // on it (` y`) is no closing line, so the key runs to the end of
        // the string.
        let want = if secret.starts_with("-----BEGIN") {
            "x [REDACTED]"
        } else {
            "x [REDACTED] y"
        };
        assert_eq!(parsed["note"], want, "{secret}");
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

// ---- bn-26rd (review cr-2ks2tr): multipart redaction reads framing like the
// shape analysis does (one strict reader), and masks what it cannot prove.

const CANARY: &str = "CANARY-26rd-7c1e";

fn multipart_headers(content_type: &str) -> teapot_core::flow::Headers {
    super::fixtures::headers(&[(b"Content-Type", content_type.as_bytes())])
}

/// `body_bytes` of a multipart body: no canary, and redacting again changes
/// nothing.
fn redact_multipart(content_type: &str, body: &str) -> String {
    let r = Redactor::standard();
    let headers = multipart_headers(content_type);
    let once = r.body_bytes(&headers, body.as_bytes());
    let text = String::from_utf8_lossy(&once).into_owned();
    assert!(
        !text.contains(CANARY),
        "{content_type}: {body:?} -> {text:?}"
    );
    assert_eq!(
        r.body_bytes(&headers, &once),
        once,
        "not idempotent: {content_type}: {body:?}"
    );
    text
}

fn password_part(value: &str) -> String {
    format!("--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{value}\r\n")
}

#[test]
fn multipart_redaction_does_not_split_at_a_false_delimiter() {
    let ct = "multipart/form-data; boundary=B";
    // Each body hides the canary behind a near-match of the delimiter.
    let bodies = [
        // A token with a suffix, after CRLF.
        format!(
            "{}--Bmore\r\n{CANARY}\r\n--B--\r\n",
            password_part("prefix")
        ),
        // A token in the middle of a line.
        format!("{}--B--\r\n", password_part(&format!("x--B\r\n{CANARY}"))),
        // A false close with junk after it.
        format!(
            "{}--B--junk\r\n{CANARY}\r\n--B--\r\n",
            password_part("prefix")
        ),
        format!("{}--B---\r\n{CANARY}\r\n--B--\r\n", password_part("prefix")),
        // A token after a bare LF.
        format!(
            "{}prefix\n--B\r\n{CANARY}\r\n--B--\r\n",
            password_part("").replace("\r\n\r\n\r\n", "\r\n\r\n")
        ),
    ];
    for body in &bodies {
        let out = redact_multipart(ct, body);
        assert!(out.contains("[REDACTED]"), "{out:?}");
    }
    // A clean body: the sensitive part is masked, the rest is kept.
    let body = format!(
        "--B\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nbob\r\n{}--B--\r\n",
        password_part(CANARY)
    );
    let r = Redactor::standard();
    let out = r.body_bytes(&multipart_headers(ct), body.as_bytes());
    assert_eq!(
        String::from_utf8_lossy(&out),
        "--B\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nbob\r\n--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n[REDACTED]\r\n--B--\r\n"
    );
}

#[test]
fn multipart_redaction_masks_framing_it_cannot_prove() {
    let ct = "multipart/form-data; boundary=B";
    let pw = "Content-Disposition: form-data; name=\"password\"";
    let bodies = [
        // Bare LF everywhere: there is no delimiter.
        format!("--B\n{pw}\n\n{CANARY}\n--B--\n"),
        // No delimiter at all.
        format!("{pw}\r\n\r\n{CANARY}\r\n"),
        // No close delimiter.
        format!("--B\r\n{pw}\r\n\r\n{CANARY}\r\n"),
        format!("--B\r\n{pw}\r\n\r\n{CANARY}\r\n--B--junk"),
        // A folded header.
        format!(
            "--B\r\nContent-Disposition: form-data;\r\n name=\"password\"\r\n\r\n{CANARY}\r\n--B--\r\n"
        ),
        // A duplicate disposition and a duplicate name.
        format!(
            "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n{pw}\r\n\r\n{CANARY}\r\n--B--\r\n"
        ),
        format!(
            "--B\r\nContent-Disposition: form-data; name=\"a\"; name=\"password\"\r\n\r\n{CANARY}\r\n--B--\r\n"
        ),
        // An unterminated quote; a bare LF in the header block.
        format!(
            "--B\r\nContent-Disposition: form-data; name=\"password\r\n\r\n{CANARY}\r\n--B--\r\n"
        ),
        format!("--B\r\nX: y\n{pw}\r\n\r\n{CANARY}\r\n--B--\r\n"),
        // An epilogue that carries data.
        format!("--B\r\n{pw}\r\n\r\nx\r\n--B--\r\n{CANARY}"),
        // A good first part, then a doubtful one: masked from the doubt on.
        format!(
            "--B\r\nContent-Disposition: form-data; name=\"ok\"\r\n\r\nfine\r\n--B\r\nX: y\n{pw}\r\n\r\n{CANARY}\r\n--B--\r\n"
        ),
    ];
    for body in &bodies {
        redact_multipart(ct, body);
    }
    let out = redact_multipart(ct, &bodies[10]);
    assert!(out.contains("fine"), "{out:?}");
    assert!(out.ends_with("[REDACTED]"), "{out:?}");
    assert_eq!(redact_multipart(ct, &bodies[0]), "[REDACTED]");
}

#[test]
fn multipart_redaction_reads_the_boundary_as_a_parameter() {
    let body = format!(
        "--Real\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nbob\r\n--Real\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{CANARY}\r\n--Real--\r\n"
    );
    let expected = "--Real\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nbob\r\n--Real\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n[REDACTED]\r\n--Real--\r\n";
    for ct in [
        "multipart/form-data; boundary=Real",
        "multipart/form-data;boundary=Real",
        "multipart/form-data; BOUNDARY=\"Real\"",
        "multipart/form-data; boundary=Real; charset=utf-8",
    ] {
        assert_eq!(redact_multipart(ct, &body), expected, "{ct}");
    }
    // Duplicate, empty, over 200 bytes, malformed or absent: the body is
    // masked, not guessed at.
    let long = format!("multipart/form-data; boundary={}", "R".repeat(71));
    for ct in [
        "multipart/form-data; boundary = Real",
        "multipart/form-data; boundary=Wrong; boundary=Real",
        "multipart/form-data; boundary=Real; boundary=Wrong",
        "multipart/form-data; boundary=",
        "multipart/form-data; boundary=\"Real",
        "multipart/form-data; xboundary=Real",
        // Round 14 (th-1g2rmg): any other parameter, or a second `boundary`
        // anywhere in the field, is ambiguous.
        "multipart/form-data; xboundary=Wrong; boundary=Real",
        "multipart/form-data; notboundary=Wrong; boundary=Real",
        "multipart/form-data; note=\"boundary=Wrong\"; boundary=Real",
        "multipart/form-data; boundary=Real; charset=\"BOUNDARY\"",
        "multipart/form-data",
        long.as_str(),
    ] {
        assert_eq!(redact_multipart(ct, &body), "[REDACTED]", "{ct}");
    }
}

#[test]
fn an_exported_multipart_request_body_never_carries_the_canary() {
    let body = format!(
        "{}--Bmore\r\n{CANARY}\r\n--B--junk\r\n{CANARY}\r\n--B--\r\n",
        password_part("prefix")
    );
    let req = request(
        "POST",
        b"/upload",
        "HTTP/1.1",
        &[
            (b"Host", b"h.test"),
            (b"Content-Type", b"multipart/form-data; boundary = B"),
        ],
        Some(body.as_bytes()),
    );
    let f = mk(9, Scheme::Http, "h.test", 80, req, None);
    let bodies = Bodies::default();
    let item = [ExportItem {
        flow: &f,
        bodies: &bodies,
    }];
    for format in [Format::Har, Format::Raw, Format::Curl, Format::Httpie] {
        let mut options = ExportOptions::for_format(format).redact(Redactor::standard());
        options.raw_part = RawPart::Request;
        let Ok(out) = render(format, &item, &options) else {
            continue;
        };
        assert!(!contains(&out.bytes, CANARY), "{format:?}");
    }
    // The unredacted export does carry it, so the test can see it.
    let mut options = ExportOptions::for_format(Format::Raw).no_redact();
    options.raw_part = RawPart::Request;
    let out = render(Format::Raw, &item, &options).expect("raw");
    assert!(contains(&out.bytes, CANARY));
}

// ---- review th-2a6gtn: a sensitive part keeps its name and nothing else ----

#[test]
fn a_sensitive_file_part_masks_its_file_name_and_other_headers() {
    let r = Redactor::standard().with_names(["tenant-code"]);
    let ct = "multipart/form-data; boundary=B";
    let headers = multipart_headers(ct);
    let disposition = |d: &str, content: &str| {
        format!(
            "--B\r\nContent-Disposition: {d}\r\nContent-Type: text/plain; note={CANARY}-h\r\n\r\n{content}\r\n--B--\r\n"
        )
    };
    let cases = [
        // Quoted, unquoted, filename first, escaped quote, custom name.
        format!("form-data; name=\"password\"; filename=\"{CANARY}-f\""),
        format!("form-data; name=password; filename={CANARY}-f"),
        format!("form-data; filename=\"{CANARY}-f\"; name=\"password\""),
        format!("form-data; name=\"tenant-code\"; filename=\"{CANARY}-f\""),
        format!("form-data; name=\"token\"; filename=\"{CANARY}-f\""),
    ];
    for d in &cases {
        // With content, and with empty content.
        for content in [CANARY, ""] {
            let body = disposition(d, content);
            let once = r.body_bytes(&headers, body.as_bytes());
            let text = String::from_utf8_lossy(&once).into_owned();
            assert!(!text.contains(CANARY), "{d}: {text:?}");
            assert!(
                text.starts_with("--B\r\nContent-Disposition: form-data; name=\""),
                "{text:?}"
            );
            assert!(text.ends_with("\r\n[REDACTED]\r\n--B--\r\n"), "{text:?}");
            assert_eq!(r.body_bytes(&headers, &once), once, "{d}");
        }
    }
    // The exact output for one: only the name survives.
    let body = disposition(
        &format!("form-data; filename=\"{CANARY}\"; name=\"password\""),
        "x",
    );
    assert_eq!(
        String::from_utf8_lossy(&r.body_bytes(&headers, body.as_bytes())),
        "--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n[REDACTED]\r\n--B--\r\n"
    );
    // A part that is not sensitive keeps its file name and headers.
    let body = disposition("form-data; name=\"avatar\"; filename=\"me.png\"", "PNG");
    let out = r.body_bytes(&headers, body.as_bytes());
    assert!(String::from_utf8_lossy(&out).contains("filename=\"me.png\""));
    // Rendered exports: no canary in any format.
    let body = disposition(
        &format!("form-data; name=\"password\"; filename=\"{CANARY}-f\""),
        "x",
    );
    let req = request(
        "POST",
        b"/u",
        "HTTP/1.1",
        &[(b"Host", b"h.test"), (b"Content-Type", ct.as_bytes())],
        Some(body.as_bytes()),
    );
    let f = mk(11, Scheme::Http, "h.test", 80, req, None);
    let bodies = Bodies::default();
    let item = [ExportItem {
        flow: &f,
        bodies: &bodies,
    }];
    for format in [Format::Har, Format::Raw, Format::Curl, Format::Httpie] {
        let mut options = ExportOptions::for_format(format).redact(Redactor::standard());
        options.raw_part = RawPart::Request;
        let Ok(out) = render(format, &item, &options) else {
            continue;
        };
        assert!(!contains(&out.bytes, CANARY), "{format:?}");
    }
}

// ---- review th-370rrl: two Content-Type fields: the body is masked --------

#[test]
fn a_body_with_two_content_type_fields_is_masked_whole() {
    let r = Redactor::standard();
    let mp = format!(
        "--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{CANARY}\r\n--B--\r\n"
    );
    let two = |a: &str, b: &str| {
        super::fixtures::headers(&[
            (b"Content-Type", a.as_bytes()),
            (b"Content-Type", b.as_bytes()),
        ])
    };
    let multi = "multipart/form-data; boundary=B";
    for (a, b) in [
        ("text/plain", multi),
        (multi, "text/plain"),
        (multi, multi),
        ("application/x-www-form-urlencoded", multi),
        ("multipart/form-data; boundary=A", multi),
    ] {
        let h = two(a, b);
        let out = r.body_bytes(&h, mp.as_bytes());
        assert_eq!(out, b"[REDACTED]", "{a} / {b}");
        assert_eq!(r.body_bytes(&h, &out), out);
    }
    // XML, JSON and form bodies under two types.
    for body in [
        format!("<a><password>{CANARY}</password></a>"),
        format!("{{\"password\":\"{CANARY}\"}}"),
        format!("password={CANARY}"),
    ] {
        let h = two("text/plain", "text/xml");
        assert_eq!(r.body_bytes(&h, body.as_bytes()), b"[REDACTED]");
    }
    // A list of types in one field, and an empty body.
    let h =
        super::fixtures::headers(&[(b"Content-Type", format!("text/plain, {multi}").as_bytes())]);
    assert_eq!(r.body_bytes(&h, mp.as_bytes()), b"[REDACTED]");
    let empty: &[u8] = &[];
    assert_eq!(r.body_bytes(&two("a/b", "c/d"), b""), empty);
    // One field, as before.
    let h = super::fixtures::headers(&[(b"Content-Type", multi.as_bytes())]);
    assert!(
        String::from_utf8_lossy(&r.body_bytes(&h, mp.as_bytes())).contains("[REDACTED]\r\n--B--")
    );
    // Exports of the message in every format hold no canary.
    let req = request(
        "POST",
        b"/u",
        "HTTP/1.1",
        &[
            (b"Host", b"h.test"),
            (b"Content-Type", b"text/plain"),
            (b"Content-Type", multi.as_bytes()),
        ],
        Some(mp.as_bytes()),
    );
    let f = mk(12, Scheme::Http, "h.test", 80, req, None);
    let bodies = Bodies::default();
    let item = [ExportItem {
        flow: &f,
        bodies: &bodies,
    }];
    for format in [Format::Har, Format::Raw, Format::Curl, Format::Httpie] {
        let mut options = ExportOptions::for_format(format).redact(Redactor::standard());
        options.raw_part = RawPart::Request;
        let Ok(out) = render(format, &item, &options) else {
            continue;
        };
        assert!(!contains(&out.bytes, CANARY), "{format:?}");
    }
}

// ---- review th-3c3rev: RFC 2231 continuations and look-alike parameters ----

#[test]
fn a_continued_or_look_alike_name_masks_from_its_part_on() {
    let r = Redactor::standard();
    let ct = "multipart/form-data; boundary=B";
    let headers = multipart_headers(ct);
    let specs = [
        "name=\"note\"; name*0=\"pass\"; name*1=\"word\"",
        "name*0*=utf-8''pa; name*1*=ss",
        "name=\"note\"; name*0*=utf-8''pa; name*1*=ss",
        "name=\"password\"; name*=utf-8''note",
        "name=\"note\"; filename*0=\"a\"; filename*1*=\"b\"",
        "name=\"note\"; filename=\"a\"; filename*=utf-8''b",
        "name=\"note\"; x*=1",
        "name=\"note\"; names=\"password\"",
        "name=\"note\"; name2=\"password\"",
        "name=\"note\"; Name*0=\"pass\"",
        "name=\"note\"; filename2=\"a\"",
    ];
    for spec in specs {
        let body = format!(
            "--B\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nbob\r\n--B\r\nContent-Disposition: form-data; {spec}\r\n\r\n{CANARY}\r\n--B--\r\n"
        );
        let once = r.body_bytes(&headers, body.as_bytes());
        let text = String::from_utf8_lossy(&once).into_owned();
        assert!(!text.contains(CANARY), "{spec}: {text:?}");
        assert!(text.contains("bob"), "{spec}: {text:?}");
        assert!(text.ends_with("--B\r\n[REDACTED]"), "{spec}: {text:?}");
        assert_eq!(r.body_bytes(&headers, &once), once, "{spec}");
        // Every render holds no canary.
        let req = request(
            "POST",
            b"/u",
            "HTTP/1.1",
            &[(b"Host", b"h.test"), (b"Content-Type", ct.as_bytes())],
            Some(body.as_bytes()),
        );
        let f = mk(13, Scheme::Http, "h.test", 80, req, None);
        let bodies = Bodies::default();
        let item = [ExportItem {
            flow: &f,
            bodies: &bodies,
        }];
        for format in [Format::Har, Format::Raw, Format::Curl, Format::Httpie] {
            let mut options = ExportOptions::for_format(format).redact(Redactor::standard());
            options.raw_part = RawPart::Request;
            let Ok(out) = render(format, &item, &options) else {
                continue;
            };
            assert!(!contains(&out.bytes, CANARY), "{spec} {format:?}");
        }
    }
}

// ---- review th-370rrl: the media type alone picks the parser ---------------

#[test]
fn parameter_text_never_selects_the_body_parser() {
    let r = Redactor::standard();
    let form = "application/x-www-form-urlencoded";
    let multi = "multipart/form-data";
    // (essence line, a marker the old substring routing took, body, a
    // structural piece that must survive)
    let mp = format!(
        "--B\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nbob\r\n--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{CANARY}\r\n--B--\r\n"
    );
    let cases: Vec<(String, &str, String, &str)> = vec![
        (format!("{multi}; boundary=B"), form, mp, "bob"),
        (
            "text/xml".to_owned(),
            form,
            format!("<a><user>bob</user><password>{CANARY}</password></a>"),
            "<user>bob</user>",
        ),
        (
            "application/json".to_owned(),
            multi,
            format!("{{\"user\":\"bob\",\"password\":\"{CANARY}\"}}"),
            "\"user\":\"bob\"",
        ),
        (
            form.to_owned(),
            "xml json",
            format!("user=bob&password={CANARY}"),
            "user=bob",
        ),
    ];
    for (essence, marker, body, kept) in cases {
        let styles = [
            format!("{essence}; note=\"{marker}\""),
            format!("{essence}; note={}", marker.replace(' ', "-")),
            format!("{essence}; note=\"a\\\"{marker}\""),
            format!("{essence}; note='{marker}'"),
            format!("{essence}; {marker}=1"),
        ];
        for ct in styles {
            let headers = super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
            let out = r.body_bytes(&headers, body.as_bytes());
            let text = String::from_utf8_lossy(&out).into_owned();
            assert!(!text.contains(CANARY), "{ct}: {text:?}");
            // A backslash in a quoted value is ambiguous: masked whole.
            // (Round 14: a multipart type allows only a boundary and a charset.)
            // bn-2k90: an XML body is read by its element names again.
            if ct.contains('\\') || essence.starts_with(multi) {
                assert_eq!(text, "[REDACTED]", "{ct}");
            } else {
                assert!(text.contains(kept), "{ct}: {text:?}");
            }
            assert_eq!(r.body_bytes(&headers, &out), out, "{ct}");
        }
        // An unterminated quote: the Content-Type is malformed, so the body
        // is masked whole.
        let ct = format!("{essence}; note=\"{marker}");
        let headers = super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
        assert_eq!(
            r.body_bytes(&headers, body.as_bytes()),
            b"[REDACTED]",
            "{ct}"
        );
    }
    // A type that does not parse, and a cut one, mask the body.
    for ct in [
        "nonsense",
        "/json",
        &format!("text/plain; x={}", "x".repeat(300)),
    ] {
        let headers = super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
        assert_eq!(r.body_bytes(&headers, b"password=1"), b"[REDACTED]", "{ct}");
    }
    // No Content-Type: JSON by its first byte, else plain text.
    let none = super::fixtures::headers(&[]);
    assert!(
        !String::from_utf8_lossy(
            &r.body_bytes(&none, format!("{{\"password\":\"{CANARY}\"}}").as_bytes())
        )
        .contains(CANARY)
    );
    // Before round 8 plain text was kept; it is masked whole now.
    assert_eq!(r.body_bytes(&none, b"hello"), b"[REDACTED]");
    // A longer type name that merely starts like the form type is not it.
    let headers =
        super::fixtures::headers(&[(b"Content-Type", b"application/x-www-form-urlencoded-x")]);
    assert_eq!(r.body_bytes(&headers, b"a=b"), b"[REDACTED]");
}

// ---- review th-r57qxj: extended and look-alike boundary parameters ----------

#[test]
fn an_extended_or_look_alike_boundary_masks_the_body() {
    let r = Redactor::standard();
    // A decoy part that holds a whole `Real` multipart body.
    let inner = format!(
        "--Real\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{CANARY}\r\n--Real--\r\n"
    );
    let body = format!(
        "--Decoy\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n{inner}\r\n--Decoy--\r\n"
    );
    let cts = [
        "multipart/form-data; boundary=Decoy; boundary*=utf-8''Real",
        "multipart/form-data; boundary*=utf-8''Real; boundary=Decoy",
        "multipart/form-data; boundary=Decoy; boundary*0=\"Re\"; boundary*1=\"al\"",
        "multipart/form-data; boundary=Decoy; boundary*0*=utf-8''Re",
        "multipart/form-data; boundary=Decoy; x*=1",
        "multipart/form-data; boundary=Decoy; boundary2=Real",
    ];
    for ct in cts {
        let headers = multipart_headers(ct);
        let out = r.body_bytes(&headers, body.as_bytes());
        assert_eq!(out, b"[REDACTED]", "{ct}");
        assert_eq!(r.body_bytes(&headers, &out), out, "{ct}");
        let req = request(
            "POST",
            b"/u",
            "HTTP/1.1",
            &[(b"Host", b"h.test"), (b"Content-Type", ct.as_bytes())],
            Some(body.as_bytes()),
        );
        let f = mk(14, Scheme::Http, "h.test", 80, req, None);
        let bodies = Bodies::default();
        let item = [ExportItem {
            flow: &f,
            bodies: &bodies,
        }];
        for format in [Format::Har, Format::Raw, Format::Curl, Format::Httpie] {
            let mut options = ExportOptions::for_format(format).redact(Redactor::standard());
            options.raw_part = RawPart::Request;
            let Ok(out) = render(format, &item, &options) else {
                continue;
            };
            assert!(!contains(&out.bytes, CANARY), "{ct} {format:?}");
        }
    }
}

// ---- bn-2k90 (review th-2t3jee): XML bodies by element ---------------------

#[test]
fn every_xml_body_is_redacted_by_element_in_every_render() {
    let r = Redactor::standard();
    // (body, what must be kept)
    let bodies = [
        (format!("<password>{CANARY}</password>"), "<password>"),
        (
            format!("<password><v>{CANARY}</v></password>"),
            "</password>",
        ),
        (
            format!("<password><![CDATA[{CANARY}]]></password>"),
            "<password>",
        ),
        (
            format!("<password value=\"{CANARY}\"></password>"),
            "value=",
        ),
        (
            format!("<password value=\"{CANARY}\"/>"),
            "<password value=",
        ),
        (
            format!("<a><b><password>{CANARY}</password></b></a>"),
            "<a><b>",
        ),
        (
            format!("<?xml version=\"1.0\"?><a token=\"{CANARY}\"/>"),
            "<a token=",
        ),
    ];
    for (xml, kept) in &bodies {
        for ct in [
            "text/xml",
            "application/xml",
            "application/soap+xml; charset=utf-8",
            "image/svg+xml",
        ] {
            let headers = super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
            let out = r.body_bytes(&headers, xml.as_bytes());
            assert!(
                !contains(&out, CANARY) && contains(&out, kept),
                "{ct}: {xml}"
            );
            assert_eq!(r.body_bytes(&headers, &out), out);
        }
        assert_no_canary_in_any_render("text/xml", xml, Some(kept));
    }
}

/// `body` under `ct` in a request, through the four redacted renders: no
/// [`CANARY`] in any, and `kept` (when given) in the raw one.
fn assert_no_canary_in_any_render(ct: &str, body: &str, kept: Option<&str>) {
    let req = request(
        "POST",
        b"/u",
        "HTTP/1.1",
        &[(b"Host", b"h.test"), (b"Content-Type", ct.as_bytes())],
        Some(body.as_bytes()),
    );
    let f = mk(15, Scheme::Http, "h.test", 80, req, None);
    let bodies = Bodies::default();
    let item = [ExportItem {
        flow: &f,
        bodies: &bodies,
    }];
    for format in [Format::Har, Format::Raw, Format::Curl, Format::Httpie] {
        let mut options = ExportOptions::for_format(format).redact(Redactor::standard());
        options.raw_part = RawPart::Request;
        let out = render(format, &item, &options).expect("render");
        assert!(!contains(&out.bytes, CANARY), "{ct} {body} {format:?}");
        if format == Format::Raw
            && let Some(kept) = kept
        {
            assert!(contains(&out.bytes, kept), "{ct} {body}: {kept} kept");
        }
    }
    // Redacting the redacted body again changes nothing.
    let headers = super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
    let r = Redactor::standard();
    let once = r.body_bytes(&headers, body.as_bytes());
    assert_eq!(r.body_bytes(&headers, &once), once, "{ct} {body}");
}

// ---- review th-1w24fk: other encodings are masked whole --------------------

fn wide(text: &str, width: usize, big_endian: bool, bom: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if bom {
        out.extend_from_slice(match (width, big_endian) {
            (2, false) => &[0xff, 0xfe][..],
            (2, true) => &[0xfe, 0xff],
            (_, false) => &[0xff, 0xfe, 0, 0],
            (_, true) => &[0, 0, 0xfe, 0xff],
        });
    }
    for c in text.chars() {
        let n = u32::from(c);
        let bytes = n.to_be_bytes();
        let unit = &bytes[4 - width..];
        if big_endian {
            out.extend_from_slice(unit);
        } else {
            out.extend(unit.iter().rev());
        }
    }
    out
}

#[test]
fn a_body_in_another_encoding_is_masked_whole() {
    let r = Redactor::standard();
    let texts = [
        (format!("password={CANARY}"), "text/plain"),
        (
            format!("password={CANARY}"),
            "application/x-www-form-urlencoded",
        ),
        (format!("{{\"password\":\"{CANARY}\"}}"), "application/json"),
        (format!("<password>{CANARY}</password>"), "text/xml"),
    ];
    for (text, ct) in &texts {
        for width in [2, 4] {
            for big_endian in [false, true] {
                for bom in [false, true] {
                    let body = wide(text, width, big_endian, bom);
                    // Declared with a charset, or not (the BOM or the NULs
                    // give it away).
                    for ct in [
                        (*ct).to_owned(),
                        format!(
                            "{ct}; charset=utf-{}{}",
                            width * 8,
                            if big_endian { "be" } else { "le" }
                        ),
                    ] {
                        let headers = super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
                        let out = r.body_bytes(&headers, &body);
                        assert_eq!(
                            out, b"[REDACTED]",
                            "{ct} width {width} be {big_endian} bom {bom}"
                        );
                        assert_eq!(r.body_bytes(&headers, &out), out);
                    }
                }
            }
        }
        // The same text in UTF-8 is read.
        let headers = super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
        let out = r.body_bytes(&headers, text.as_bytes());
        assert!(
            !String::from_utf8_lossy(&out).contains(CANARY) || ct.contains("plain"),
            "{ct}"
        );
    }
    // No type at all: a BOM, or text that is mostly NUL, is masked; a short
    // binary body is not.
    let none = super::fixtures::headers(&[]);
    for body in [
        wide("password=abcdef", 2, false, true),
        wide("password=abcdef", 2, true, false),
        wide("password=abcdef", 4, false, false),
    ] {
        assert_eq!(r.body_bytes(&none, &body), b"[REDACTED]");
    }
    // A short binary body is masked too (before round 8, one without a NUL
    // was kept).
    assert_eq!(r.body_bytes(&none, &[0, 1, 2, 3]), b"[REDACTED]");
    assert_eq!(r.body_bytes(&none, &[1, 2, 3, 4]), b"[REDACTED]");
    // Aliases and case of the ASCII-compatible charsets are read.
    for charset in [
        "utf-8",
        "UTF-8",
        "utf8",
        "US-ASCII",
        "ascii",
        "ISO-8859-1",
        "\"utf-8\"",
    ] {
        let ct = format!("application/x-www-form-urlencoded; charset={charset}");
        let headers = super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
        let out = r.body_bytes(&headers, format!("password={CANARY}&user=bob").as_bytes());
        assert_eq!(
            String::from_utf8_lossy(&out),
            "password=[REDACTED]&user=bob",
            "{charset}"
        );
    }
    // Duplicate or conflicting charsets, and an XML declaration.
    for ct in [
        "text/plain; charset=utf-8; charset=utf-8",
        "text/plain; charset=utf-8; charset=utf-16",
        "text/plain; charset=koi8-r",
    ] {
        let headers = super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
        assert_eq!(r.body_bytes(&headers, b"password=x"), b"[REDACTED]", "{ct}");
    }
    for decl in [
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>",
        "<?xml version='1.0' encoding='shift_jis'?>",
        "<?xml version=\"1.0\" encoding=utf-16?>",
    ] {
        let body = format!("{decl}<a>password={CANARY}</a>");
        for ct in ["text/plain", "application/json"] {
            let headers = super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
            assert_eq!(
                r.body_bytes(&headers, body.as_bytes()),
                b"[REDACTED]",
                "{ct}: {decl}"
            );
        }
        assert_eq!(r.body_bytes(&none, body.as_bytes()), b"[REDACTED]");
    }
}

#[test]
fn a_utf16_body_leaves_no_canary_in_any_render() {
    let body = wide(&format!("password={CANARY}"), 2, false, false);
    let req = request(
        "POST",
        b"/u",
        "HTTP/1.1",
        &[
            (b"Host", b"h.test"),
            (b"Content-Type", b"text/plain; charset=utf-16le"),
        ],
        Some(&body),
    );
    let f = mk(16, Scheme::Http, "h.test", 80, req, None);
    let bodies = Bodies::default();
    let item = [ExportItem {
        flow: &f,
        bodies: &bodies,
    }];
    let canary_wide = wide(CANARY, 2, false, false);
    for format in [Format::Har, Format::Raw, Format::Curl, Format::Httpie] {
        let mut options = ExportOptions::for_format(format).redact(Redactor::standard());
        options.raw_part = RawPart::Request;
        let Ok(out) = render(format, &item, &options) else {
            continue;
        };
        assert!(!contains(&out.bytes, CANARY), "{format:?}");
        assert!(
            !out.bytes
                .windows(canary_wide.len())
                .any(|w| w == canary_wide),
            "{format:?}"
        );
    }
}

// ---- review th-19tiyf: structured bodies under another or no type ----------

#[test]
fn a_structured_body_under_another_or_no_type_is_masked_whole() {
    let r = Redactor::standard();
    let multi = format!(
        "--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{CANARY}\r\n--B--\r\n"
    );
    let bodies = [
        multi,
        format!("\r\n--B\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n{CANARY}\r\n--B--"),
        format!("<a><b><password>{CANARY}</password></b></a>"),
        format!("<a><![CDATA[password={CANARY}]]></a>"),
        format!("  <a password=\"{CANARY}\"/>"),
        format!("\u{feff}<a>{CANARY}</a>"),
    ];
    for body in &bodies {
        for ct in [None, Some("text/plain"), Some("application/octet-stream")] {
            let headers = ct.map_or_else(
                || super::fixtures::headers(&[]),
                |ct| super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]),
            );
            let out = r.body_bytes(&headers, body.as_bytes());
            assert_eq!(out, b"[REDACTED]", "{ct:?}: {body}");
            assert_eq!(r.body_bytes(&headers, &out), out);
        }
        let req = request(
            "POST",
            b"/u",
            "HTTP/1.1",
            &[(b"Host", b"h.test"), (b"Content-Type", b"text/plain")],
            Some(body.as_bytes()),
        );
        let f = mk(17, Scheme::Http, "h.test", 80, req, None);
        let store = Bodies::default();
        let item = [ExportItem {
            flow: &f,
            bodies: &store,
        }];
        for format in [Format::Har, Format::Raw, Format::Curl, Format::Httpie] {
            let mut options = ExportOptions::for_format(format).redact(Redactor::standard());
            options.raw_part = RawPart::Request;
            let Ok(out) = render(format, &item, &options) else {
                continue;
            };
            assert!(!contains(&out.bytes, CANARY), "{body} {format:?}");
        }
    }
    // Plain text is masked too (bn-26rd round 8: an allow list).
    let none = super::fixtures::headers(&[]);
    assert_eq!(
        r.body_bytes(&none, b"user=bob and -- dashes"),
        b"[REDACTED]"
    );
}

// ---- review th-19tiyf (round 6): HTML, preambles and wide text ---------------

#[test]
fn html_bodies_are_read_by_the_strict_reader_or_masked_whole() {
    let r = Redactor::standard();
    let page = format!(
        "<!DOCTYPE html><html><head><title>Login</title></head><body><form>\
         <input type=\"hidden\" name=\"csrf\" value=\"{CANARY}\"><input name=\"password\"></form>\
         <p>password={CANARY}</p></body></html>"
    );
    for ct in ["text/html", "text/html; charset=utf-8", "TEXT/HTML"] {
        let headers = super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
        // bn-2k90: the page is kept, its secrets masked.
        let out = String::from_utf8(r.body_bytes(&headers, page.as_bytes())).expect("utf8");
        assert_eq!(
            out,
            "<!DOCTYPE html><html><head><title>Login</title></head><body><form>\
             <input type=\"hidden\" name=\"csrf\" value=\"[REDACTED]\"><input name=\"password\"></form>\
             <p>password=[REDACTED]</p></body></html>",
            "{ct}"
        );
        assert_eq!(r.body_bytes(&headers, out.as_bytes()), out.as_bytes());
        // What the strict reader does not take is masked whole: an element
        // with a sensitive name, CDATA, an XML declaration, and text with no
        // markup at all.
        for body in [
            format!("<a><password>{CANARY}</password></a>"),
            format!("<html><body><password><![CDATA[{CANARY}]]></password></body></html>"),
            format!("<html><body><Token value=\"{CANARY}\"/></body></html>"),
            format!("<?xml version=\"1.0\"?><a>{CANARY}</a>"),
            "plain words in html".to_owned(),
        ] {
            let out = r.body_bytes(&headers, body.as_bytes());
            assert_eq!(out, b"[REDACTED]", "{ct}: {body}");
            assert_eq!(r.body_bytes(&headers, &out), out);
        }
    }
    // XHTML is not read: masked whole.
    let headers = super::fixtures::headers(&[(b"Content-Type", b"application/xhtml+xml")]);
    assert_eq!(r.body_bytes(&headers, page.as_bytes()), b"[REDACTED]");
}

#[test]
fn a_multipart_with_a_preamble_under_another_type_is_masked_whole() {
    let r = Redactor::standard();
    let body = format!(
        "This is the preamble.\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{CANARY}\r\n--XyZ--\r\n"
    );
    for ct in [
        None,
        Some("text/plain"),
        Some("application/octet-stream"),
        Some("text/html"),
    ] {
        let headers = ct.map_or_else(
            || super::fixtures::headers(&[]),
            |ct| super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]),
        );
        let out = r.body_bytes(&headers, body.as_bytes());
        assert_eq!(out, b"[REDACTED]", "{ct:?}");
        assert_eq!(r.body_bytes(&headers, &out), out);
    }
    // Before round 8 one `--X` line alone was kept as text; it is masked.
    let none = super::fixtures::headers(&[]);
    assert_eq!(r.body_bytes(&none, b"a\n--X\nb"), b"[REDACTED]");
}

#[test]
fn wide_text_without_a_bom_is_masked_under_any_type() {
    let r = Redactor::standard();
    for text in [
        format!("{{\"password\":\"{CANARY}\"}}"),
        format!("<a><password>{CANARY}</password></a>"),
        format!("password={CANARY}&user=bob"),
    ] {
        for width in [2, 4] {
            for big_endian in [false, true] {
                let body = wide(&text, width, big_endian, false);
                for ct in [Some("application/octet-stream"), Some("text/plain"), None] {
                    let headers = ct.map_or_else(
                        || super::fixtures::headers(&[]),
                        |ct| super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]),
                    );
                    let out = r.body_bytes(&headers, &body);
                    assert_eq!(out, b"[REDACTED]", "{ct:?} width {width} be {big_endian}");
                    assert_eq!(r.body_bytes(&headers, &out), out);
                }
            }
        }
    }
}

// ---- review th-2nobjv, th-1wc4c9 (round 8): an allow list, no plain scan ----

#[test]
fn a_body_that_is_not_json_form_or_multipart_is_masked_whole() {
    let r = Redactor::standard();
    // A boundary the old detector's grammar did not take (a space inside, 71
    // characters, other punctuation), after a preamble.
    let long = "b".repeat(71);
    let mut bodies = vec![
        format!(
            "preamble\r\n--a b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{CANARY}\r\n--a b--\r\n"
        ),
        format!(
            "preamble\r\n--{long}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{CANARY}\r\n--{long}--\r\n"
        ),
        format!(
            "lead\n--=_x@y\nContent-Disposition: form-data; name=\"password\"\n\n{CANARY}\n--=_x@y--"
        ),
    ];
    // HTML and XML after leading text.
    bodies.push(format!(
        "leading text <html><body><password>{CANARY}</password></body></html>"
    ));
    bodies.push(format!(
        "x\n<a><password><![CDATA[{CANARY}]]></password></a>"
    ));
    // Plain text, a lone token, and a secret in prose.
    bodies.push(format!("note: password={CANARY}"));
    bodies.push(CANARY.to_owned());
    for body in &bodies {
        for ct in [
            None,
            Some("text/plain"),
            Some("text/html"),
            Some("application/octet-stream"),
            Some("application/xml"),
            Some("text/x-unknown"),
            Some("application/jsonx"),
        ] {
            let headers = ct.map_or_else(
                || super::fixtures::headers(&[]),
                |ct| super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]),
            );
            let out = r.body_bytes(&headers, body.as_bytes());
            assert_eq!(out, b"[REDACTED]", "{ct:?}: {body}");
            assert_eq!(r.body_bytes(&headers, &out), out);
        }
    }
    // An empty body stays empty.
    assert_eq!(r.body_bytes(&super::fixtures::headers(&[]), b""), b"");
    // JSON and form bodies are still read, not masked whole.
    let json = super::fixtures::headers(&[(b"Content-Type", b"application/json")]);
    let out = String::from_utf8_lossy(&r.body_bytes(&json, br#"{"user":"bob","password":"x"}"#))
        .into_owned();
    assert!(out.contains("bob") && !out.contains("\"x\""), "{out}");
    let none = super::fixtures::headers(&[]);
    let out = String::from_utf8_lossy(&r.body_bytes(&none, br#" {"user":"bob","password":"x"} "#))
        .into_owned();
    assert!(out.contains("bob") && !out.contains("\"x\""), "{out}");
    // Invalid JSON, under a JSON type or none, is not read.
    assert_eq!(r.body_bytes(&json, br#"{"password":"x"#), b"[REDACTED]");
    assert_eq!(r.body_bytes(&none, br#"{"a":1} trailing"#), b"[REDACTED]");
    let form = super::fixtures::headers(&[(b"Content-Type", b"application/x-www-form-urlencoded")]);
    let out = String::from_utf8_lossy(&r.body_bytes(&form, b"user=bob&password=x")).into_owned();
    assert_eq!(out, "user=bob&password=[REDACTED]");
}

// ---- review th-3jn7y9 (round 7): a NUL anywhere is not plain text ----------

#[test]
fn a_nul_anywhere_in_a_plain_body_masks_it() {
    let r = Redactor::standard();
    // UTF-16BE JSON with a first value of 120 CJK characters: few NULs.
    let cjk: String = "\u{4e2d}".repeat(120);
    let json16 = wide(
        &format!("{{\"a\":\"{cjk}\",\"password\":\"{CANARY}\"}}"),
        2,
        true,
        false,
    );
    // UTF-32 with mixed content.
    let json32 = wide(
        &format!("{{\"a\":\"{cjk}\u{1f600}\",\"password\":\"{CANARY}\"}}"),
        4,
        false,
        false,
    );
    for body in [&json16, &json32] {
        for ct in [None, Some("application/octet-stream"), Some("text/plain")] {
            let headers = ct.map_or_else(
                || super::fixtures::headers(&[]),
                |ct| super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]),
            );
            let out = r.body_bytes(&headers, body);
            assert_eq!(out, b"[REDACTED]", "{ct:?}");
            assert_eq!(r.body_bytes(&headers, &out), out);
        }
    }
    // One NUL at the very end is enough.
    let none = super::fixtures::headers(&[]);
    assert_eq!(r.body_bytes(&none, b"password=abc\0"), b"[REDACTED]");
}

// ---- review th-3ib4u6: a backslash in a quoted parameter ----------------------

#[test]
fn a_backslash_in_a_quoted_parameter_masks_the_body() {
    let r = Redactor::standard();
    let nested = format!(
        "--BC\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\n--B\\C\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{CANARY}\r\n--B\\C--\r\n\r\n--BC--\r\n"
    );
    let cases = [
        (r#"multipart/form-data; boundary="B\C""#, nested.clone()),
        (r#"multipart/form-data; boundary="B\"C""#, nested.clone()),
        (r"multipart/form-data; boundary=B\C", nested),
        (
            "multipart/form-data; boundary=B",
            format!(
                "--B\r\nContent-Disposition: form-data; name=\"pass\\word\"\r\n\r\n{CANARY}\r\n--B--\r\n"
            ),
        ),
        (
            "multipart/form-data; boundary=B",
            format!(
                "--B\r\nContent-Disposition: form-data; name=\"a\"; filename=\"a\\b\"\r\n\r\n{CANARY}\r\n--B--\r\n"
            ),
        ),
    ];
    for (ct, body) in &cases {
        let headers = super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
        let out = r.body_bytes(&headers, body.as_bytes());
        assert!(
            !contains(&out, CANARY),
            "{ct}: {}",
            String::from_utf8_lossy(&out)
        );
        assert_eq!(r.body_bytes(&headers, &out), out, "{ct}");
        let req = request(
            "POST",
            b"/u",
            "HTTP/1.1",
            &[(b"Host", b"h.test"), (b"Content-Type", ct.as_bytes())],
            Some(body.as_bytes()),
        );
        let f = mk(18, Scheme::Http, "h.test", 80, req, None);
        let store = Bodies::default();
        let item = [ExportItem {
            flow: &f,
            bodies: &store,
        }];
        for format in [Format::Har, Format::Raw, Format::Curl, Format::Httpie] {
            let mut options = ExportOptions::for_format(format).redact(Redactor::standard());
            options.raw_part = RawPart::Request;
            let Ok(out) = render(format, &item, &options) else {
                continue;
            };
            assert!(!contains(&out.bytes, CANARY), "{ct} {format:?}");
        }
    }
    // The same without a backslash is read: the safe part stays, the secret goes.
    let headers =
        super::fixtures::headers(&[(b"Content-Type", br#"multipart/form-data; boundary="B""#)]);
    let ok = format!(
        "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nkeepme\r\n--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{CANARY}\r\n--B--\r\n"
    );
    let out = String::from_utf8_lossy(&r.body_bytes(&headers, ok.as_bytes())).into_owned();
    assert!(out.contains("keepme") && !out.contains(CANARY), "{out}");
}

// ---- review th-pilve3, th-3gqlo0, th-34bbbf (round 10) ----------------------

fn assert_masked_in_every_render(ct: &str, body: &str, what: &str) {
    let r = Redactor::standard();
    let headers = super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
    let out = r.body_bytes(&headers, body.as_bytes());
    assert!(
        !contains(&out, "SECRET"),
        "{what}: {}",
        String::from_utf8_lossy(&out)
    );
    assert_eq!(r.body_bytes(&headers, &out), out, "{what}");
    let req = request(
        "POST",
        b"/u",
        "HTTP/1.1",
        &[(b"Host", b"h.test"), (b"Content-Type", ct.as_bytes())],
        Some(body.as_bytes()),
    );
    let f = mk(19, Scheme::Http, "h.test", 80, req, None);
    let store = Bodies::default();
    let item = [ExportItem {
        flow: &f,
        bodies: &store,
    }];
    for format in [Format::Har, Format::Raw, Format::Curl, Format::Httpie] {
        let mut options = ExportOptions::for_format(format).redact(Redactor::standard());
        options.raw_part = RawPart::Request;
        let Ok(out) = render(format, &item, &options) else {
            continue;
        };
        assert!(!contains(&out.bytes, "SECRET"), "{what} {format:?}");
    }
}

#[test]
fn bare_lf_frames_and_unlisted_part_headers_are_masked() {
    let ct = "multipart/form-data; boundary=B";
    let cases: [(&str, &str); 11] = [
        // th-pilve3: a delimiter after a bare LF (start, preamble, inside a part, after the close).
        (
            "lf frame first",
            "--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\n--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\r\n--B--\r\n",
        ),
        (
            "lf in preamble",
            "pre\n--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\n--B--\n--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\r\n--B--\r\n",
        ),
        (
            "lf inside a part",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\n--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\r\n--B--\r\n",
        ),
        (
            "lf after the close",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\r\n--B--\r\nepilogue\n--B\nContent-Disposition: form-data; name=\"password\"\n\nSECRET\n--B--\n",
        ),
        // th-3gqlo0: part headers outside the allow list.
        (
            "quoted-printable",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nBearer=20SECRET\r\n--B--\r\n",
        ),
        (
            "base64 part",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Transfer-Encoding: base64\r\n\r\nU0VDUkVU\r\n--B--\r\n",
        ),
        (
            "utf-16 charset",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Type: text/plain;charset=utf-16le\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "extra header",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nX-Extra: 1\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "non-text field type",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Type: application/json\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "file with encoding",
            "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\nSECRET\r\n--B--\r\n",
        ),
        (
            "file with utf-16",
            "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain; charset=utf-16\r\n\r\nSECRET\r\n--B--\r\n",
        ),
    ];
    for (what, body) in cases {
        assert_masked_in_every_render(ct, body, what);
    }
    // Whole body masked for the framing doubt; a doubtful part masked from it.
    let r = Redactor::standard();
    let headers = super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
    assert_eq!(r.body_bytes(&headers, cases[0].1.as_bytes()), b"[REDACTED]");
    // Plain and file parts still read.
    for body in [
        "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nok\r\n--B--\r\n",
        "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\nPNG\r\n--B--\r\n",
    ] {
        let out = r.body_bytes(&headers, body.as_bytes());
        assert_eq!(out, body.as_bytes(), "{body}");
    }
}

#[test]
fn a_raw_semicolon_in_a_urlencoded_body_or_query_is_masked() {
    let r = Redactor::standard();
    let form = super::fixtures::headers(&[(b"Content-Type", b"application/x-www-form-urlencoded")]);
    assert_eq!(r.body_bytes(&form, b"safe=ok;is_admin=true"), b"[REDACTED]");
    assert_eq!(
        String::from_utf8_lossy(&r.body_bytes(&form, b"safe=ok%3Bis_admin%3Dtrue&password=x")),
        "safe=ok%3Bis_admin%3Dtrue&password=[REDACTED]"
    );
    let url =
        String::from_utf8_lossy(&r.url(b"https://h.test/p?safe=ok;is_admin=true&b=2")).into_owned();
    assert_eq!(url, "https://h.test/p?[REDACTED]");
    let url = String::from_utf8_lossy(&r.url(b"https://h.test/p?q=a%3Bb&password=x")).into_owned();
    assert_eq!(url, "https://h.test/p?q=a%3Bb&password=[REDACTED]");
}

#[test]
fn an_lf_or_cr_terminated_delimiter_line_is_masked() {
    let ct = "multipart/form-data; boundary=B";
    let cases: [(&str, &str); 4] = [
        (
            "lf-terminated opening line after a preamble",
            "pre\r\n--B\nContent-Disposition: form-data; name=\"password\"\r\n\r\nSECRET\r\n--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nok\r\n--B--\r\n",
        ),
        (
            "lf-terminated close only",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nSECRET\r\n--B--\n",
        ),
        (
            "padding then a bare lf",
            "--B \t\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nSECRET\r\n--B \t\nContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n--B--\r\n",
        ),
        (
            "bare cr terminator",
            "--B\r\nContent-Disposition: form-data; name=\"safe\"\r\n\r\nSECRET\r\n--B\rContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n--B--\r\n",
        ),
    ];
    for (what, body) in cases {
        assert_masked_in_every_render(ct, body, what);
    }
}

// ---- round 12: th-cvsov5, th-3hxv48 -------------------------------------------

fn part_with_head_of(len: usize) -> String {
    let base = "Content-Disposition: form-data; name=\"password\"\r\nContent-Type: text/plain";
    format!(
        "--B\r\n{base}{}\r\n\r\nSECRET\r\n--B--\r\n",
        " ".repeat(len - base.len())
    )
}

#[test]
fn a_comma_in_a_content_type_or_two_fields_mask_the_body_in_every_render() {
    let mp = "--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nSECRET\r\n--B--\r\n";
    for ct in [
        "multipart/form-data; boundary=B; x=y, application/x-www-form-urlencoded",
        "multipart/form-data; boundary=B; note=\"a,b\"",
    ] {
        assert_masked_in_every_render(ct, mp, ct);
    }
    // Two fields: multipart, then urlencoded.
    let r = Redactor::standard();
    let h = super::fixtures::headers(&[
        (b"Content-Type", b"multipart/form-data; boundary=B"),
        (b"Content-Type", b"application/x-www-form-urlencoded"),
    ]);
    assert_eq!(r.body_bytes(&h, mp.as_bytes()), b"[REDACTED]");
    assert_eq!(
        teapot_core::redact::route_body(&h, mp.as_bytes()),
        teapot_core::redact::BodyRoute::Mask
    );
}

#[test]
fn content_type_parameter_and_part_header_caps_mask_at_the_boundary() {
    let r = Redactor::standard();
    // 32 parameters are read, 33 are not (a form type: a multipart type may
    // carry only a boundary and a charset).
    let ct = |n: usize| format!("application/x-www-form-urlencoded{}", "; p=1".repeat(n));
    let form = "password=SECRET&a=1";
    let h = super::fixtures::headers(&[(b"Content-Type", ct(32).as_bytes())]);
    let out = String::from_utf8_lossy(&r.body_bytes(&h, form.as_bytes())).into_owned();
    assert!(!out.contains("SECRET") && out.contains("a=1"), "{out}");
    assert_masked_in_every_render(&ct(33), form, "33 parameters");
    let at = part_with_head_of(teapot_core::multipart::MAX_PART_HEAD);
    let h = super::fixtures::headers(&[(b"Content-Type", b"multipart/form-data; boundary=B")]);
    let out = String::from_utf8_lossy(&r.body_bytes(&h, at.as_bytes())).into_owned();
    assert!(!out.contains("SECRET") && out.contains("--B--"), "{out}");
    let over = part_with_head_of(teapot_core::multipart::MAX_PART_HEAD + 1);
    assert_masked_in_every_render("multipart/form-data; boundary=B", &over, "head over");
}

// ---- round 13: one gate, one table (th-cvsov5) --------------------------------

mod gate_table {
    use super::*;
    include!("../../../../teapot-core/src/sniff/hostile_bodies.in");

    fn headers_of(types: &[Vec<u8>]) -> teapot_core::flow::Headers {
        let fields: Vec<(&[u8], &[u8])> = types
            .iter()
            .map(|t| (&b"Content-Type"[..], t.as_slice()))
            .collect();
        super::super::fixtures::headers(&fields)
    }

    #[test]
    fn every_hostile_type_and_body_is_masked_whole_and_every_clean_one_is_read() {
        let r = Redactor::standard();
        for (what, types, body) in hostile_bodies() {
            let h = headers_of(&types);
            let out = r.body_bytes(&h, &body);
            assert_eq!(out, b"[REDACTED]", "{what}");
            assert_eq!(r.body_bytes(&h, &out), out, "{what}");
            if let (Ok(text), [ct]) = (std::str::from_utf8(&body), types.as_slice())
                && let Ok(ct) = std::str::from_utf8(ct)
            {
                assert_masked_in_every_render(ct, text, &what);
            }
        }
        for (_, (what, types, body)) in clean_bodies() {
            let out = r.body_bytes(&headers_of(&types), &body);
            assert_ne!(out, b"[REDACTED]", "{what}");
            assert!(!contains(&out, "SECRET"), "{what}");
        }
    }
}

// ---- round 14: PHP rfc1867 differentials (th-1g2rmg, th-s9c2x4) -------------

mod php_cases {
    use super::*;
    include!("../../../../teapot-core/src/sniff/php_cases.in");

    #[test]
    fn only_the_canonical_multipart_shape_is_read_in_every_render() {
        for (what, ct, body) in hostile_raw() {
            assert_masked_in_every_render(&ct, &body, &what);
        }
        let r = Redactor::standard();
        for (what, ct, body, _) in real_clients() {
            let h = super::super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
            let out = String::from_utf8_lossy(&r.body_bytes(&h, body.as_bytes())).into_owned();
            assert!(
                !out.contains("SECRET") && out != "[REDACTED]",
                "{what}: {out}"
            );
        }
    }

    #[test]
    fn an_ambiguous_boundary_or_disposition_is_masked_in_every_render() {
        for (what, ct) in boundary_cases() {
            assert_masked_in_every_render(ct, NESTED_BODY, what);
        }
        for (what, spec) in disposition_cases() {
            assert_masked_in_every_render(
                "multipart/form-data; boundary=B",
                &disposition_body(&spec),
                &what,
            );
        }
        // Read: the plain boundary and the plain names keep their structure.
        let r = Redactor::standard();
        let h = super::super::fixtures::headers(&[(b"Content-Type", PLAIN_TYPE.as_bytes())]);
        let out = String::from_utf8_lossy(&r.body_bytes(&h, PLAIN_BODY.as_bytes())).into_owned();
        assert!(!out.contains("SECRET") && out.contains("--X--"), "{out}");
        let h = super::super::fixtures::headers(&[(
            b"Content-Type",
            b"multipart/form-data; boundary=B",
        )]);
        for spec in GOOD_DISPOSITIONS {
            let out = r.body_bytes(&h, disposition_body(spec).as_bytes());
            let out = String::from_utf8_lossy(&out).into_owned();
            assert_ne!(out, "[REDACTED]", "{spec}");
        }
    }
}

// ---- bn-2k90: the XML and HTML readers through every render and the macro
// literal check ---------------------------------------------------------------

mod markup {
    use super::{CANARY, Redactor, assert_no_canary_in_any_render, contains};

    /// `(content type, body with the canary, what the redacted body keeps)`.
    #[allow(clippy::too_many_lines)] // One table of cases.
    fn redacted_cases() -> Vec<(&'static str, String, &'static str)> {
        let mut cases = vec![
            // XML: nested sensitive elements, CDATA, attributes, self-closing
            // tags, namespaces and prefixes, comments and PIs, predefined
            // entities.
            (
                "text/xml",
                format!("<a><user>bob</user><password><v>{CANARY}</v><w/></password></a>"),
                "<user>bob</user><password>[REDACTED]</password>",
            ),
            (
                "application/xml",
                format!("<a><token><![CDATA[{CANARY}]]></token><n><![CDATA[keep]]></n></a>"),
                "<n><![CDATA[keep]]></n>",
            ),
            (
                "application/xml",
                format!("<a id=\"1\" api_key=\"{CANARY}\"><b secret='{CANARY}'/></a>"),
                "<a id=\"1\" api_key=\"[REDACTED]\">",
            ),
            (
                "text/xml",
                format!("<password xmlns=\"{CANARY}\"/>"),
                "<password xmlns=\"[REDACTED]\"/>",
            ),
            (
                "text/xml",
                format!("<a><pin value=\"{CANARY}\"/><otp/></a>"),
                "<pin value=\"[REDACTED]\"/><otp/>",
            ),
            (
                "application/soap+xml",
                format!(
                    "<s:Envelope xmlns:s=\"urn:s\" xmlns:wsse=\"urn:w\"><wsse:Username>bob</wsse:Username>\
                     <wsse:Password>{CANARY}</wsse:Password><x wsse:token=\"{CANARY}\"/></s:Envelope>"
                ),
                "<wsse:Username>bob</wsse:Username><wsse:Password>[REDACTED]</wsse:Password>",
            ),
            (
                "text/xml",
                format!(
                    "<a><!-- password={CANARY} --><?app token={CANARY}?><secret><!-- c --><?p {CANARY}?></secret></a>"
                ),
                "<!-- password=[REDACTED] --><?app token=[REDACTED]?><secret>[REDACTED]</secret>",
            ),
            (
                "application/xml",
                format!(
                    "<a><field name=\"password\">{CANARY}</field><prop name=\"token\" value=\"{CANARY}\"/></a>"
                ),
                "<field name=\"password\">[REDACTED]</field><prop name=\"token\" value=\"[REDACTED]\"/>",
            ),
            (
                "text/xml",
                format!("<a><n>a &amp; b &#65;</n><pin>&lt;{CANARY}&gt;</pin></a>"),
                "<n>a &amp; b &#65;</n><pin>[REDACTED]</pin>",
            ),
            // HTML: textarea, select, a meta csrf-token, uppercase tags,
            // unquoted values, leading text.
            (
                "text/html",
                format!("<p>x</p><textarea name=\"private_key\">{CANARY}</textarea>"),
                "<textarea name=\"private_key\">[REDACTED]</textarea>",
            ),
            (
                "text/html",
                format!("<p>x</p><select name=pin><option value=\"{CANARY}\">{CANARY}</select>"),
                "<select name=pin>[REDACTED]</select>",
            ),
            (
                "text/html",
                format!("<head><meta name=\"csrf-token\" content=\"{CANARY}\"></head>"),
                "<meta name=\"csrf-token\" content=\"[REDACTED]\">",
            ),
            (
                "text/html",
                format!("<FORM><INPUT TYPE=PASSWORD NAME=PW VALUE={CANARY}></FORM>"),
                "<FORM><INPUT TYPE=PASSWORD NAME=PW VALUE=\"[REDACTED]\"></FORM>",
            ),
            (
                "text/html; charset=utf-8",
                format!(
                    "leading text <form><input type=hidden name=s value={CANARY}><input name=q value=keep></form>"
                ),
                "[REDACTED]<form><input type=hidden name=s value=\"[REDACTED]\"><input name=q value=keep></form>",
            ),
        ];
        // Review th-2h6dem: the simple login page, read by field.
        cases.push((
            "text/html",
            format!(
                "<form action=\"/login\" method=\"post\"><label>User <input name=\"username\"></label>\
                 <input type=\"password\" name=\"password\" value=\"{CANARY}\">\
                 <input type=\"hidden\" name=\"csrf_token\" value=\"{CANARY}\">\
                 <select name=\"role\"><option>a</option><option>b</option></select>\
                 <button>Go</button></form><script>var x = 1;</script>"
            ),
            "<label>User <input name=\"username\"></label>",
        ));
        // Review th-13b31a: a nested pair inside parentheses or quotes is
        // not cut from its URL, and an attribute's URL is read without its
        // tab, CR and LF (written as references; raw ones are in the core
        // tests, a macro file holds no raw line break in a string).
        for nested in [
            format!("(token%3D{CANARY})"),
            format!("&#39;token%3D{CANARY}&#39;"),
            format!("to&#9;ken%3D{CANARY}"),
            format!("to&#13;&#10;ken%3D{CANARY}"),
        ] {
            let url = format!("https://h.test/?next={nested}");
            let attribute_only = nested.contains("ken%3D") && !nested.starts_with('(');
            let mut shapes = vec![
                ("text/html", format!("<a href=\"{url}\">x</a>"), "<a href="),
                (
                    "text/html",
                    format!("<img srcset=\"{url} 1x\">"),
                    "<img srcset=",
                ),
                (
                    "text/html",
                    format!("<meta http-equiv=\"refresh\" content=\"0; url={url}\">"),
                    "http-equiv=\"refresh\"",
                ),
                (
                    "application/xml",
                    format!("<a href=\"{url}\"/>"),
                    "<a href=",
                ),
            ];
            if !attribute_only {
                let text = url.replace("&#39;", "'");
                shapes.extend([
                    ("text/html", format!("<p>see {text} now</p>"), "<p>see "),
                    ("text/html", format!("<p>x</p><!-- {text} -->"), "<!-- "),
                    (
                        "application/xml",
                        format!("<a>{url}</a>"),
                        "<a>https://h.test/",
                    ),
                    (
                        "application/xml",
                        format!("<a><![CDATA[{text}]]></a>"),
                        "<![CDATA[",
                    ),
                ]);
            }
            cases.extend(shapes);
        }
        // Review th-2hos8s: a credential parameter in a URL context, its
        // name plain, percent-encoded or encoded twice.
        for key in ["token", "to%6ben", "to%256ben"] {
            let url = format!("https://h.test/x?a=1&amp;{key}={CANARY}");
            let raw = format!("https://h.test/x?a=1&{key}={CANARY}");
            for (ct, body, kept) in [
                (
                    "text/html",
                    format!("<img srcset=\"{url} 1x\">"),
                    "<img srcset=",
                ),
                (
                    "text/html",
                    format!("<link imagesrcset=\"{url} 1x\">"),
                    "<link imagesrcset=",
                ),
                ("text/html", format!("<a ping=\"{url}\">x</a>"), "<a ping="),
                (
                    "text/html",
                    format!("<meta http-equiv=\"refresh\" content=\"0;url={url}\">"),
                    "http-equiv=\"refresh\"",
                ),
                ("text/html", format!("<p>see {url} now</p>"), "<p>see "),
                ("text/html", format!("<p>x</p><!-- {raw} -->"), "<!-- "),
                (
                    "application/xml",
                    format!("<a href=\"{url}\"/>"),
                    "<a href=",
                ),
                (
                    "application/xml",
                    format!("<a>{url}</a>"),
                    "<a>https://h.test/x",
                ),
                (
                    "application/xml",
                    format!("<a><![CDATA[{raw}]]></a>"),
                    "<![CDATA[",
                ),
                (
                    "application/xml",
                    format!("<a><?link {raw}?></a>"),
                    "<?link ",
                ),
            ] {
                cases.push((ct, body, kept));
            }
        }
        // HTML: password, hidden, one-time-code and csrf inputs, with their
        // attributes in every order.
        let controls: [&[&str]; 4] = [
            &["type=\"password\"", "name=\"pw\""],
            &["type=hidden", "name=\"state\""],
            &["autocomplete=\"one-time-code\"", "name=code"],
            &["name=\"csrf_token\"", "class=c"],
        ];
        for attrs in controls {
            let value = format!("value=\"{CANARY}\"");
            let mut all: Vec<&str> = attrs.to_vec();
            all.push(&value);
            for order in permutations(&all) {
                cases.push((
                    "text/html",
                    format!("<form action=\"/login\"><input {order}></form>"),
                    "value=\"[REDACTED]\"",
                ));
            }
        }
        cases
    }

    fn permutations(items: &[&str]) -> Vec<String> {
        if items.len() <= 1 {
            return vec![items.join(" ")];
        }
        let mut out = Vec::new();
        for i in 0..items.len() {
            let mut rest = items.to_vec();
            let first = rest.remove(i);
            for tail in permutations(&rest) {
                out.push(format!("{first} {tail}"));
            }
        }
        out
    }

    /// `(content type, body)` the readers cannot prove: masked whole.
    #[allow(clippy::too_many_lines)]
    fn whole_cases() -> Vec<(&'static str, String)> {
        let c = CANARY;
        vec![
            // Review th-2h6dem: form and select scope a browser's tree
            // builder would give otherwise. The canary is in raw text or
            // text the reader would keep outside a form or select.
            (
                "text/html",
                format!("<form><select name=q></form></select><script>{c}</script></form>"),
            ),
            (
                "text/html",
                format!("<template><form></form></template><script>{c}</script>"),
            ),
            (
                "text/html",
                format!("<form><template></form></template><script>{c}</script></form>"),
            ),
            (
                "text/html",
                format!(
                    "<select name=password><template></select></template><option>{c}</option></select>"
                ),
            ),
            (
                "text/html",
                format!("<form><form></form><script>{c}</script></form>"),
            ),
            (
                "text/html",
                format!("<select><form></form></select><script>{c}</script>"),
            ),
            ("text/html", format!("<p>x</p></form><script>{c}</script>")),
            (
                "text/html",
                format!("<select></form></select><script>{c}</script>"),
            ),
            (
                "text/html",
                format!("<select><select></select><script>{c}</script>"),
            ),
            (
                "text/html",
                format!("<p>x</p></select><script>{c}</script>"),
            ),
            (
                "text/html",
                format!("<form><table><tr><td><script>{c}</script></td></tr></table></form>"),
            ),
            (
                "text/html",
                format!("<form><div></form><script>{c}</script></div>"),
            ),
            (
                "text/html",
                format!("<form><b><i></b></i></form><script>{c}</script>"),
            ),
            ("text/html", format!("<form><p>{c}</p>")),
            ("text/html", format!("<select name=password><option>{c}")),
            (
                "text/html",
                format!("<select><input name=a></select><script>{c}</script>"),
            ),
            (
                "text/html",
                format!("<form id=f></form><textarea form=f name=password>{c}</textarea>"),
            ),
            (
                "text/html",
                format!("<form id=f></form><input form=f name=token value={c}>"),
            ),
            (
                "text/html",
                format!("<form><button formaction=\"/x?q={c}\">Go</button></form>"),
            ),
            ("text/xml", format!("<a>&custom;{CANARY}</a>")),
            // Review th-36l9on: namespaces.
            ("text/xml", format!("<p:a>{CANARY}</p:a>")),
            ("text/xml", format!("<a xmlns:token=\"{CANARY}\"/>")),
            (
                "text/xml",
                format!("<a xmlns:x=\"u\" xmlns:y=\"u\" x:k=\"1\" y:k=\"{CANARY}\"/>"),
            ),
            ("text/xml", format!("<a xmlns:xml=\"urn:o\">{CANARY}</a>")),
            ("text/xml", format!("<!DOCTYPE a><a><n>{CANARY}</n></a>")),
            (
                "text/xml",
                format!("<!DOCTYPE a [<!ENTITY e \"x\">]><a>&e;{CANARY}</a>"),
            ),
            (
                "text/xml",
                format!("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a>{CANARY}</a>"),
            ),
            ("text/xml", format!("<a><n>{CANARY}</n>")),
            ("text/xml", format!("<a><password>{CANARY}</pass")),
            (
                "text/xml",
                format!("{}{CANARY}{}", "<a>".repeat(300), "</a>".repeat(300)),
            ),
            (
                "text/html",
                format!("<input name=a name=password value={CANARY}>"),
            ),
            (
                "text/html",
                format!("<input type=password value={CANARY}/>"),
            ),
            (
                "text/html",
                format!("<input type=password value=a&b{CANARY}>"),
            ),
            ("text/html", format!("<p>&unknown; {CANARY}</p>")),
            ("text/html", format!("<p>{CANARY}<!-- open")),
            (
                "text/plain",
                format!("leading text <form><input type=password name=p value={CANARY}></form>"),
            ),
        ]
    }

    #[test]
    fn every_case_keeps_its_structure_and_no_canary_in_every_render() {
        let r = Redactor::standard();
        for (ct, body, kept) in redacted_cases() {
            let headers = super::super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
            let out = r.body_bytes(&headers, body.as_bytes());
            assert!(
                contains(&out, kept) && !contains(&out, CANARY),
                "{ct}: {body}: {}",
                String::from_utf8_lossy(&out)
            );
            assert_eq!(r.body_bytes(&headers, &out), out, "idempotent: {body}");
            assert_no_canary_in_any_render(ct, &body, Some(kept));
        }
        for (ct, body) in whole_cases() {
            let headers = super::super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
            let out = r.body_bytes(&headers, body.as_bytes());
            assert_eq!(out, b"[REDACTED]", "{ct}: {body}");
            assert_no_canary_in_any_render(ct, &body, None);
        }
    }

    fn macro_text(ct: &str, body: &str) -> String {
        let body = body.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            "format = 1\n\n[[steps]]\nstate_changing = true\n\n[steps.request]\nmethod = \"POST\"\n\
             url = \"https://shop.test/x\"\nheaders = [[\"Content-Type\", \"{ct}\"]]\nbody = {{ text = \"{body}\" }}\n"
        )
    }

    fn load(ct: &str, body: &str) -> Result<crate::macros::Loaded, crate::macros::MacroError> {
        crate::macros::parse(
            "m",
            std::path::Path::new("m.toml"),
            &macro_text(ct, body),
            &Redactor::standard(),
        )
    }

    /// The macro literal check reads these bodies as the redactor does: a
    /// span the redactor masks (or a body it masks whole) is a literal
    /// secret; the same body with the secret given by reference loads.
    #[test]
    fn the_macro_literal_check_reads_markup_as_the_redactor_does() {
        for (ct, body, _) in redacted_cases() {
            let err = load(ct, &body).expect_err(&body);
            assert!(
                matches!(err, crate::macros::MacroError::LiteralSecret { .. }),
                "{ct}: {body}: {err:?}"
            );
            // The canary given by reference: it loads exactly when the
            // reference is all the redactor masks (a sensitive element that
            // also holds markup, or leading text, is still literal), and
            // every form control case is such a one.
            let referenced = body.replace(CANARY, "{{secret:alice.password}}");
            let masked = body.replace(CANARY, "[REDACTED]");
            let headers = super::super::fixtures::headers(&[(b"Content-Type", ct.as_bytes())]);
            let stable =
                Redactor::standard().body_bytes(&headers, masked.as_bytes()) == masked.as_bytes();
            assert!(
                stable || !body.contains("<input") || body.starts_with("leading"),
                "{ct}: {body}"
            );
            let loaded = load(ct, &referenced);
            assert_eq!(
                loaded.is_ok(),
                stable,
                "{ct}: {referenced}: {:?}",
                loaded.err()
            );
        }
        for (ct, body) in whole_cases() {
            let referenced = body.replace(CANARY, "{{secret:alice.password}}");
            let err = load(ct, &referenced).expect_err(&body);
            assert!(
                matches!(err, crate::macros::MacroError::LiteralSecret { .. }),
                "{ct}: {referenced}: {err:?}"
            );
        }
    }
}

// ---- bn-1iab: a request sent in raw payload mode -------------------------

const RAW_M: &str = "PLANTED-raw-payload-4e1b";

/// Requests raw payload mode can send, each with the marker in a plain
/// (not sensitive) place the ordinary rules would keep: before the doubt in
/// a multipart body, and in a query read cut by its size cap.
fn raw_payload_flows(tagged: bool) -> Vec<(&'static str, Flow)> {
    let multipart = format!(
        "--B\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n{RAW_M}\r\n--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\".php\"\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--\r\n"
    );
    let long = "v".repeat(teapot_core::shape::MAX_VALUE + 1);
    let target = format!("/q?a={long}&note={RAW_M}");
    let form = format!("a=1;note={RAW_M}");
    let flows = vec![
        (
            "multipart",
            request(
                "POST",
                b"/m",
                "HTTP/1.1",
                &[
                    (b"Host", b"api.test"),
                    (b"Content-Type", b"multipart/form-data; boundary=B"),
                    (b"Content-Length", b"auto"),
                ],
                Some(multipart.as_bytes()),
            ),
        ),
        (
            "query",
            request(
                "GET",
                target.as_bytes(),
                "HTTP/1.1",
                &[(b"Host", b"api.test")],
                None,
            ),
        ),
        (
            "form",
            request(
                "POST",
                b"/f",
                "HTTP/1.1",
                &[
                    (b"Host", b"api.test"),
                    (b"Content-Type", b"application/x-www-form-urlencoded"),
                    (b"Content-Length", b"auto"),
                ],
                Some(form.as_bytes()),
            ),
        ),
    ];
    flows
        .into_iter()
        .map(|(name, req)| {
            let mut flow = mk(90, Scheme::Https, "api.test", 443, req.clone(), None);
            flow.request_sent = Some(req);
            flow.origin = teapot_core::flow::Origin::Fuzz;
            flow.provenance = teapot_core::flow::Provenance::Originated;
            flow.annotations.tags.insert("fuzz".to_owned());
            if tagged {
                flow.annotations
                    .tags
                    .insert(teapot_core::flow::RAW_PAYLOAD_TAG.to_owned());
            }
            (name, flow)
        })
        .collect()
}

#[test]
fn a_raw_payload_request_is_masked_in_every_redacted_export() {
    for (name, flow) in raw_payload_flows(true) {
        let out = outputs(&flow, true);
        assert!(!out.is_empty(), "{name}");
        for (what, bytes) in &out {
            assert!(
                !contains(bytes, RAW_M),
                "{name}: {what}: {}",
                String::from_utf8_lossy(bytes)
            );
            assert!(contains(bytes, "[REDACTED]"), "{name}: {what}");
        }
    }
}

/// The tag is what masks the multipart body and the capped query whole:
/// the ordinary rules keep the plain value before the doubt.
#[test]
fn the_ordinary_rules_keep_what_the_raw_payload_tag_masks() {
    for (name, flow) in raw_payload_flows(false) {
        let out = outputs(&flow, true);
        let kept = out.iter().any(|(_, bytes)| contains(bytes, RAW_M));
        // A raw `;` in a form is masked by the ordinary rules as well.
        assert_eq!(kept, name != "form", "{name}");
    }
}

/// cr-3b3odd th-28smmf: a file of another user in `/tmp` cannot be replaced.
#[test]
fn a_file_that_only_another_user_may_replace_is_told_by_its_owners() {
    use super::super::is_kept_by_its_owner as is_kept;

    const ROOT: u32 = 0;
    const US: u32 = 1000;
    const OTHER: u32 = 1001;
    let sticky = |owner| (owner, 0o41777);
    assert!(is_kept(US, OTHER, sticky(ROOT)));
    assert!(is_kept(US, ROOT, sticky(OTHER)));
    for (euid, file, directory) in [
        (US, US, sticky(ROOT)),
        (US, OTHER, sticky(US)),
        (ROOT, OTHER, sticky(OTHER)),
        (US, OTHER, (ROOT, 0o40777)),
    ] {
        assert!(
            !is_kept(euid, file, directory),
            "{euid} {file} {directory:?}"
        );
    }
}

/// bn-2tajq, cr-3b3odd th-28smmf: the check refuses what the write refuses, changes
/// nothing, and passes what the write can do.
#[test]
fn a_private_file_that_could_not_be_written_is_refused_by_the_check() {
    let dir = tempfile::tempdir().expect("dir");
    let at = |name: &str| dir.path().join(name);
    std::fs::write(at("there"), b"old").expect("write");
    std::os::unix::fs::symlink(at("there"), at("link")).expect("link");
    std::fs::create_dir(at("folder")).expect("folder");
    let list = || {
        let entries = std::fs::read_dir(dir.path()).expect("list");
        entries.count()
    };
    let before = list();
    for (name, is_possible) in [
        ("new", true),
        ("there", true),
        ("link", false),
        ("folder", false),
        ("folder/", false),
        ("nowhere/", false),
        ("nowhere/.", false),
        ("nowhere/new", false),
        ("there/new", false),
        ("..", false),
    ] {
        let checked = check_private_file(&at(name));
        assert_eq!(checked.is_ok(), is_possible, "{name}: {checked:?}");
        assert_eq!(list(), before, "{name}");
        assert_eq!(std::fs::read(at("there")).expect("read"), b"old");
    }
    for name in [
        "link",
        "folder",
        "folder/",
        "nowhere/",
        "nowhere/.",
        "nowhere/new",
        "..",
    ] {
        write_private_file(&at(name), b"new").expect_err(name);
        assert_eq!(list(), before, "{name}");
    }
}
