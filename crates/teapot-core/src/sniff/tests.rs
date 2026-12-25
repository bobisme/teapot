//! The sniffing table, charset choice, pretty-printers, and properties over
//! arbitrary bytes.

use proptest::prelude::*;

use super::detect::{JsonScan, scan_json};
use super::pretty::{form, json, markup, pretty};
use super::*;

fn gql(operation_type: Option<&str>, operation_name: Option<&str>) -> Kind {
    Kind::GraphQl {
        operation_type: operation_type.map(str::to_owned),
        operation_name: operation_name.map(str::to_owned),
    }
}

fn image(format: ImageFormat) -> Kind {
    Kind::Image { format }
}

fn multipart(boundary: &str) -> Kind {
    Kind::Multipart {
        boundary: Some(boundary.to_owned()),
    }
}

const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

/// (declared Content-Type, body, expected kind, expected mislabelled)
#[allow(clippy::too_many_lines, reason = "a table, one row per case")]
fn table() -> Vec<(Option<&'static str>, Vec<u8>, Kind, bool)> {
    let b = |s: &str| s.as_bytes().to_vec();
    vec![
        // JSON, labelled right, labelled wrong, not labelled.
        (
            Some("application/json"),
            b(r#"{"a": [1, 2.5e3, true, null]}"#),
            Kind::Json,
            false,
        ),
        (
            Some("text/html; charset=utf-8"),
            b(r#"{"user": {"id": 7}}"#),
            Kind::Json,
            true,
        ),
        (Some("text/plain"), b("[1,2,3]\n"), Kind::Json, false),
        (None, b("  {\"x\": \"y\"}  "), Kind::Json, false),
        (Some("application/vnd.api+json"), b("{}"), Kind::Json, false),
        (Some("application/octet-stream"), b("[]"), Kind::Json, false),
        // Declared JSON that is not JSON.
        (Some("application/json"), b("{not json"), Kind::Text, true),
        (
            Some("application/json"),
            b("<html><body>error</body></html>"),
            Kind::Html,
            true,
        ),
        // Forms.
        (
            Some("application/x-www-form-urlencoded"),
            b("user=bob&pass=hunter2"),
            Kind::Form,
            false,
        ),
        (None, b("q=tea+pot&page=2&x=%2F"), Kind::Form, false),
        (
            Some("application/x-www-form-urlencoded"),
            b("flag"),
            Kind::Form,
            false,
        ),
        (None, b("flag"), Kind::Text, false),
        (
            Some("text/plain"),
            b("hello world = not a form"),
            Kind::Text,
            false,
        ),
        // Multipart.
        (
            Some("multipart/form-data; boundary=XyZ"),
            b("--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--XyZ--\r\n"),
            multipart("XyZ"),
            false,
        ),
        (
            None,
            b("--abc123\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--abc123--"),
            multipart("abc123"),
            false,
        ),
        // Markup.
        (
            Some("text/html"),
            b("<!DOCTYPE html><html><head></head></html>"),
            Kind::Html,
            false,
        ),
        (
            None,
            b("\n<html lang=en><body>hi</body></html>"),
            Kind::Html,
            false,
        ),
        (None, b("<!-- comment --><div>x</div>"), Kind::Html, false),
        (
            Some("application/xml"),
            b("<?xml version=\"1.0\"?><feed/>"),
            Kind::Xml,
            false,
        ),
        (
            None,
            b("<rss version=\"2.0\"><channel/></rss>"),
            Kind::Xml,
            false,
        ),
        (
            Some("image/svg+xml"),
            b("<svg xmlns=\"http://www.w3.org/2000/svg\"/>"),
            Kind::Xml,
            false,
        ),
        (
            Some("text/xml"),
            b("<?xml version=\"1.0\"?>\n<!DOCTYPE html><html/>"),
            Kind::Html,
            true,
        ),
        (Some("text/html"), b("just words"), Kind::Html, false),
        // JWT and base64-wrapped JSON.
        (Some("text/plain"), b(JWT), Kind::Jwt, false),
        // bn-1u5ys: the one recognizer, no `eyJ` prefix: a header with white
        // space before its `{`, padded segments, a claim twice (refused).
        (
            Some("text/plain"),
            b("IHsiYWxnIjoibm9uZSJ9.eyJzdWIiOiJhbGljZSIsInN1YiI6ImFkbWluIn0."),
            Kind::Jwt,
            false,
        ),
        (
            Some("text/plain"),
            b("eyJhbGciOiJub25lIn0=.eyJzdWIiOiJhbGljZSIsInN1YiI6ImFkbWluIn0=."),
            Kind::Jwt,
            false,
        ),
        (
            Some("application/jwt"),
            b(&format!("{JWT}\n")),
            Kind::Jwt,
            false,
        ),
        (None, b("eyJub3QiOiJhIGp3dCJ9"), Kind::Base64Json, false),
        (
            Some("text/plain"),
            b("W3siaWQiOjF9LHsiaWQiOjJ9XQ=="),
            Kind::Base64Json,
            false,
        ),
        (None, b("aGVsbG8gd29ybGQ="), Kind::Text, false),
        // GraphQL.
        (
            Some("application/json"),
            b(
                r#"{"operationName":"GetUser","variables":{"id":1},"query":"query GetUser($id: ID!) { user(id: $id) { name } }"}"#,
            ),
            gql(Some("query"), Some("GetUser")),
            false,
        ),
        (
            Some("application/json"),
            b(r#"{"query":"mutation AddTodo { add { id } }"}"#),
            gql(Some("mutation"), Some("AddTodo")),
            false,
        ),
        (
            Some("application/json"),
            b(r#"{"query":"{ me { id } }"}"#),
            gql(Some("query"), None),
            false,
        ),
        (
            Some("application/json"),
            b(r#"[{"query":"fragment F on U { id } query Second { ...F }"},{"query":"{a}"}]"#),
            gql(Some("query"), Some("Second")),
            false,
        ),
        (
            Some("application/json"),
            b(
                r#"{"operationName":"Feed","extensions":{"persistedQuery":{"version":1,"sha256Hash":"ab"}}}"#,
            ),
            gql(None, Some("Feed")),
            false,
        ),
        (
            Some("application/json"),
            b(r#"{"operationName":"\u001b[31mevil","query":"query Real { x }"}"#),
            gql(Some("query"), Some("Real")),
            false,
        ),
        (
            Some("application/json"),
            b(r#"{"query":"SELECT * FROM t"}"#),
            Kind::Json,
            false,
        ),
        (
            Some("application/graphql"),
            b("{ viewer { login } }"),
            gql(Some("query"), None),
            false,
        ),
        (
            None,
            b("subscription OnEvent { event { id } }"),
            gql(Some("subscription"), Some("OnEvent")),
            false,
        ),
        (None, b("query is a word people write"), Kind::Text, false),
        // Images by magic, whatever the label says.
        (
            Some("image/png"),
            b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec(),
            image(ImageFormat::Png),
            false,
        ),
        (
            Some("text/html"),
            b"\xFF\xD8\xFF\xE0\0\x10JFIF".to_vec(),
            image(ImageFormat::Jpeg),
            true,
        ),
        (
            Some("image/png"),
            b"GIF89a\x01\0\x01\0".to_vec(),
            image(ImageFormat::Gif),
            false,
        ),
        (
            None,
            b"RIFF\x24\0\0\0WEBPVP8 ".to_vec(),
            image(ImageFormat::Webp),
            false,
        ),
        (
            None,
            b"\0\0\0\x1cftypavif\0\0\0\0".to_vec(),
            image(ImageFormat::Avif),
            false,
        ),
        (
            None,
            b"\0\0\x01\0\x01\0\x10\x10".to_vec(),
            image(ImageFormat::Ico),
            false,
        ),
        (
            None,
            b"BM\x36\0\0\0\0\0\0\0\x36\0".to_vec(),
            image(ImageFormat::Bmp),
            false,
        ),
        (None, b("BMW is a car"), Kind::Text, false),
        // Binary.
        (
            Some("application/pdf"),
            b("%PDF-1.7\n"),
            Kind::Binary,
            false,
        ),
        (
            Some("application/json"),
            b"\x1f\x8b\x08\0\0\0\0\0".to_vec(),
            Kind::Binary,
            true,
        ),
        (None, vec![1, 2, 3, 0, 5, 6, 7, 8], Kind::Binary, false),
        (
            Some("text/plain"),
            (0u8..=255).cycle().take(4096).collect(),
            Kind::Binary,
            true,
        ),
        // Empty and plain text.
        (Some("application/json"), Vec::new(), Kind::Empty, false),
        (None, b("Hello, world.\n"), Kind::Text, false),
        (
            Some("application/javascript"),
            b("function f() { return 1; }"),
            Kind::Text,
            false,
        ),
    ]
}

#[test]
fn sniffing_table() {
    for (declared, body, kind, mislabelled) in table() {
        let got = sniff(declared.map(str::as_bytes), &body);
        let shown = String::from_utf8_lossy(&body[..body.len().min(60)]).into_owned();
        assert_eq!(got.kind, kind, "{declared:?} {shown:?}");
        assert_eq!(
            got.mislabelled(),
            mislabelled,
            "mislabelled: {declared:?} {shown:?} -> {got:?}"
        );
        assert!(!got.partial);
    }
}

#[test]
fn mislabelled_json_body() {
    let body = br#"{"error": "not found", "code": 404}"#;
    let got = sniff(Some(b"text/html; charset=iso-8859-1"), body);
    assert_eq!(got.kind, Kind::Json);
    assert_eq!(got.declared, Some(Kind::Html));
    assert!(got.mislabelled());
    assert_eq!(got.charset, Some(Charset::Windows1252));
}

#[test]
fn a_long_json_body_is_judged_by_its_prefix() {
    let mut body = b"[".to_vec();
    while body.len() <= SNIFF_WINDOW * 2 {
        body.extend_from_slice(br#"{"id": 12345, "name": "a fairly long name here"},"#);
    }
    body.extend_from_slice(b"{}]");
    let got = sniff(Some(b"application/json"), &body);
    assert_eq!(got.kind, Kind::Json);
    assert!(got.partial);
}

#[test]
fn charset_choice() {
    // A BOM beats the header.
    let got = sniff(
        Some(b"text/plain; charset=iso-8859-1"),
        b"\xEF\xBB\xBFcaf\xC3\xA9",
    );
    assert_eq!((got.charset.clone(), got.bom_len), (Some(Charset::Utf8), 3));
    assert_eq!(
        got.text(b"\xEF\xBB\xBFcaf\xC3\xA9", 100).map(|t| t.text),
        Some("café".to_owned())
    );

    // UTF-16 with a BOM: JSON underneath.
    let mut utf16 = vec![0xFF, 0xFE];
    for unit in r#"{"k": "v"}"#.encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    let got = sniff(Some(b"application/json"), &utf16);
    assert_eq!(
        (got.kind.clone(), got.charset.clone()),
        (Kind::Json, Some(Charset::Utf16Le))
    );
    assert_eq!(
        got.text(&utf16, 100).map(|t| t.text),
        Some(r#"{"k": "v"}"#.to_owned())
    );

    // The header's charset.
    let got = sniff(Some(b"text/plain; charset=\"windows-1252\""), b"caf\xE9");
    assert_eq!(got.charset, Some(Charset::Windows1252));
    assert_eq!(
        got.text(b"caf\xE9", 100).map(|t| t.text),
        Some("café".to_owned())
    );

    // Not UTF-8 and nothing declared: windows-1252.
    let got = sniff(None, b"na\xEFve text");
    assert_eq!(
        (got.kind, got.charset),
        (Kind::Text, Some(Charset::Windows1252))
    );

    // A document's meta charset, when the header says none.
    let html = b"<html><head><meta charset=\"ISO-8859-1\"></head><body>\xE9</body></html>";
    let got = sniff(Some(b"text/html"), html);
    assert_eq!(got.charset, Some(Charset::Windows1252));
    let xml = b"<?xml version='1.0' encoding='Shift_JIS'?><a/>";
    let got = sniff(None, xml);
    assert_eq!(
        got.charset,
        Some(Charset::Unsupported("shift_jis".to_owned()))
    );
    assert!(got.text(xml, 100).is_some_and(|t| t.lossy));
    // The header wins over the document.
    let got = sniff(Some(b"text/html; charset=utf-8"), html);
    assert_eq!(got.charset, Some(Charset::Utf8));
}

#[test]
fn content_type_parsing() {
    let ct = parse_content_type(b"Multipart/Form-Data; Boundary=\"a b\"; charset=UTF-8");
    assert_eq!(
        ct,
        Some(ContentType {
            essence: "multipart/form-data".to_owned(),
            charset: Some("UTF-8".to_owned()),
            boundary: Some("a b".to_owned()),
            cut: false,
            malformed: false,
            charset_doubt: false,
        })
    );
    // bn-26rd: parameters are a list, and a cut or doubtful header says so.
    let long = format!("multipart/form-data; x={}; boundary=B", "x".repeat(300));
    let ct = parse_content_type(long.as_bytes()).expect("parses");
    assert!(ct.cut);
    assert_eq!(ct.boundary, None);
    let ct = parse_content_type(b"multipart/form-data; xboundary=W; boundary = R").expect("parses");
    assert_eq!(
        (ct.boundary.as_deref(), ct.cut, ct.malformed),
        (Some("R"), false, false)
    );
    let ct = parse_content_type(b"multipart/form-data; boundary=A; boundary=B").expect("parses");
    assert_eq!((ct.boundary, ct.malformed), (None, true));
    let ct = parse_content_type(b"multipart/form-data; boundary=\"a;b\"").expect("parses");
    assert_eq!(ct.boundary.as_deref(), Some("a;b"));
    // A cut that splits a character is not a failure to parse.
    let split = format!("multipart/form-data; x={}\u{e9}", "x".repeat(232));
    assert!(parse_content_type(split.as_bytes()).is_some_and(|c| c.cut));
    assert_eq!(parse_content_type(b"nonsense"), None);
    assert_eq!(parse_content_type(b"/json"), None);
    assert_eq!(parse_content_type(b"\xff/\xfe"), None);
}

#[test]
fn json_scanner() {
    for good in [
        r"{}",
        "[]",
        r#"{"a":{"b":[1,-0.5,2e-3,"é\n"]}}"#,
        " [ true , false , null ] ",
    ] {
        assert_eq!(scan_json(good.as_bytes()), JsonScan::Complete, "{good}");
    }
    for prefix in [
        r#"{"a": [1, 2"#,
        r#"{"a"#,
        "[tr",
        r#"{"a": "x\"#,
        "[1.",
        "[-",
    ] {
        assert_eq!(scan_json(prefix.as_bytes()), JsonScan::Prefix, "{prefix}");
    }
    for bad in [
        "{]",
        "[1,]x",
        r#"{"a" 1}"#,
        "[01]",
        "[1] [2]",
        "{'a': 1}",
        "[\"\u{1}\"]",
        "[1.e5]",
        "{,}",
    ] {
        assert_eq!(scan_json(bad.as_bytes()), JsonScan::Invalid, "{bad}");
    }
    // Depth costs nothing but a byte per level.
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    assert_eq!(scan_json(deep.as_bytes()), JsonScan::Complete);
}

#[test]
fn pretty_json() {
    let p = json(r#"{"a":[1,2,{}],"b":"x,{y}","c":[]}"#, 1000);
    assert_eq!(
        p.text,
        "{\n  \"a\": [\n    1,\n    2,\n    {}\n  ],\n  \"b\": \"x,{y}\",\n  \"c\": []\n}"
    );
    assert!(!p.truncated);
    let p = json(r#"{"a":"\"quoted\""}"#, 1000);
    assert_eq!(p.text, "{\n  \"a\": \"\\\"quoted\\\"\"\n}");
    // Bounded, on a char boundary.
    let p = json(r#"["ééééééé"]"#, 8);
    assert!(p.truncated && p.text.len() <= 8);
    // Hostile depth does not explode the output.
    let deep = "[".repeat(10_000);
    let p = json(&deep, 1 << 20);
    assert!(p.text.len() < 10_000 * (2 + 2 * 64));
}

#[test]
fn pretty_form_and_markup() {
    assert_eq!(
        form("a=1&b=tea+pot&c=%2F%E2%82%AC&flag", 1000).text,
        "a = 1\nb = tea pot\nc = /€\nflag = "
    );
    assert_eq!(
        markup("<root><a x=\"1>2\">text</a><b/></root>", 1000, false).text,
        "<root>\n  <a x=\"1>2\">\n    text\n  </a>\n  <b/>\n</root>"
    );
    assert_eq!(
        markup(
            "<div><br><script>if (a<b) {}</script><p>x</p></div>",
            1000,
            true
        )
        .text,
        "<div>\n  <br>\n  <script>if (a<b) {}</script>\n  <p>\n    x\n  </p>\n</div>"
    );
    let jwt = pretty(&Kind::Jwt, JWT, 1000).text;
    assert!(jwt.contains("\"alg\": \"HS256\""), "{jwt}");
    assert!(jwt.contains("\"name\": \"John Doe\""), "{jwt}");
    assert!(jwt.ends_with("signature: 32 bytes (not verified)"), "{jwt}");
    let b64 = pretty(&Kind::Base64Json, "eyJub3QiOiJhIGp3dCJ9", 1000).text;
    assert_eq!(b64, "{\n  \"not\": \"a jwt\"\n}");
}

#[test]
fn sniff_message_reads_the_header() {
    let mut headers = crate::flow::Headers::default();
    headers.push(&b"Content-Type"[..], &b"application/json"[..]);
    let got = sniff_message(&headers, b"<p>oops</p>");
    assert_eq!(got.kind, Kind::Html);
    assert!(got.mislabelled());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn arbitrary_bodies_never_panic(
        declared in proptest::option::of("[a-z+/*.-]{0,30}(; ?charset=[a-zA-Z0-9-]{0,12})?"),
        body in proptest::collection::vec(any::<u8>(), 0..2000),
    ) {
        let got = sniff(declared.as_deref().map(str::as_bytes), &body);
        if let Some(text) = got.text(&body, 1000) {
            prop_assert!(text.text.len() <= 1000);
            let p = pretty(&got.kind, &text.text, 3000);
            prop_assert!(p.text.len() <= 3000);
        }
    }

    #[test]
    fn printers_never_panic_and_stay_bounded(text in "\\PC{0,500}", max in 0usize..2000) {
        for kind in [Kind::Json, Kind::Form, Kind::Xml, Kind::Html, Kind::Jwt, Kind::Base64Json, gql(None, None)] {
            let p = pretty(&kind, &text, max);
            prop_assert!(p.text.len() <= max);
        }
    }

    #[test]
    fn structured_text_never_panics(text in "[{}\\[\\]\":,<>/!?=&%a-z0-9 \\\\.-]{0,400}") {
        let got = sniff(None, text.as_bytes());
        let _ = pretty(&got.kind, &text, 4000);
        let _ = scan_json(text.as_bytes());
    }

    #[test]
    fn pretty_json_keeps_valid_json_equal(value in arb_json()) {
        let compact = value.to_string();
        let p = json(&compact, 1 << 20);
        let back: Result<serde_json::Value, _> = serde_json::from_str(&p.text);
        prop_assert_eq!(back.ok(), Some(value));
        prop_assert_eq!(scan_json(compact.as_bytes()), JsonScan::Complete);
    }
}

fn arb_json() -> impl Strategy<Value = serde_json::Value> {
    let leaf = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i32>().prop_map(serde_json::Value::from),
        "\\PC{0,12}".prop_map(serde_json::Value::String),
    ];
    leaf.prop_recursive(4, 32, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(serde_json::Value::Array),
            proptest::collection::btree_map("[a-z,:{}\"]{0,6}", inner, 0..6)
                .prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
        ]
    })
}

#[test]
fn the_body_gate_gives_an_exact_type_or_doubt() {
    use super::{Doubt, Readable, readable_body};
    let ok = |fields: &[&[u8]], body: &[u8]| readable_body(fields, body);
    assert_eq!(ok(&[], b"x=1"), Ok(Readable::Absent));
    assert_eq!(
        ok(&[b"Application/JSON; charset=utf-8"], b"{}"),
        Ok(Readable::Json)
    );
    assert_eq!(
        ok(&[b"multipart/form-data; boundary=B"], b"x"),
        Ok(Readable::Multipart("B".to_owned()))
    );
    assert_eq!(ok(&[b"multipart/form-data"], b"x"), Err(Doubt));
    assert_eq!(ok(&[b"text/html"], b"<p>"), Ok(Readable::Html));
    assert_eq!(
        ok(&[b"text/plain"], b"x"),
        Ok(Readable::Other("text/plain".to_owned()))
    );
    // No field and a BOM, or wide text: doubt.
    assert_eq!(ok(&[], b"\xff\xfea\0"), Err(Doubt));
}

mod gate_table {
    use super::super::{Doubt, readable_body};
    include!("hostile_bodies.in");

    #[test]
    fn the_shared_table_is_doubt_or_read() {
        for (what, types, body) in hostile_bodies() {
            let fields: Vec<&[u8]> = types.iter().map(Vec::as_slice).collect();
            assert_eq!(readable_body(&fields, &body), Err(Doubt), "{what}");
        }
        for (_, (what, types, body)) in clean_bodies() {
            let fields: Vec<&[u8]> = types.iter().map(Vec::as_slice).collect();
            assert!(readable_body(&fields, &body).is_ok(), "{what}");
        }
    }
}

mod php_cases {
    use super::super::{Doubt, Readable, readable_body};
    include!("php_cases.in");

    #[test]
    fn only_the_canonical_multipart_type_is_read() {
        for (what, ct) in hostile_types() {
            assert_eq!(
                readable_body(&[ct.as_bytes()], canon_body("B").as_bytes()),
                Err(Doubt),
                "{what}"
            );
        }
        for (what, ct, body, boundary) in real_clients() {
            assert_eq!(
                readable_body(&[ct.as_bytes()], body.as_bytes()),
                Ok(Readable::Multipart(boundary)),
                "{what}"
            );
        }
    }

    #[test]
    fn a_multipart_type_names_one_boundary_or_is_doubtful() {
        for (what, ct) in boundary_cases() {
            assert_eq!(
                readable_body(&[ct.as_bytes()], NESTED_BODY.as_bytes()),
                Err(Doubt),
                "{what}"
            );
        }
        assert_eq!(
            readable_body(&[PLAIN_TYPE.as_bytes()], PLAIN_BODY.as_bytes()),
            Ok(Readable::Multipart("X".to_owned()))
        );
        assert_eq!(
            readable_body(
                &[b"multipart/form-data; Boundary=\"X\"; charset=US-ASCII"],
                b"x"
            ),
            Ok(Readable::Multipart("X".to_owned()))
        );
    }
}

/// bn-1m7hp: a field selected only through a fragment is selected.
#[test]
fn graphql_root_fields_are_read_through_fragments() {
    use super::graphql_root_fields as fields;
    for (document, expected) in [
        // Defined before or after, more than one step away, in the place of the
        // spread; with an alias, a directive and a field of its own.
        (
            "query Q { first ...A last } \
             fragment A on Query { me: user(id: 1) { ...B name } ...B } \
             fragment B on Query @x(y: {z: 1}) { health { ok } }",
            &["query first", "query user", "query health", "query last"][..],
        ),
        (
            "fragment A on Mutation { logout } mutation { ...A @include(if: $x) login }",
            &["mutation logout", "mutation login"],
        ),
        // Inline ones: with a type, a directive or nothing, in each other.
        (
            "{ a ... on Query { b ... @skip(if: false) { c { no } ...F } d } ... { e } f }
             fragment F on Query { g }",
            &[
                "query a", "query b", "query c", "query g", "query d", "query e", "query f",
            ],
        ),
        // Only what the operation reaches: not a fragment of another field, one that
        // is not spread, another operation's, or a name that nothing defines.
        (
            "query A { a { ...F } ...Nobody } fragment F on T { no } \
             fragment G on Query { no } query B { ...G }",
            &["query a"],
        ),
        // `on` and `fragment` can be fields.
        (
            "{ on fragment ...F } fragment F on Query { query }",
            &["query on", "query fragment", "query query"],
        ),
        // A circle, itself, and a name defined twice.
        (
            "{ ...A } fragment A on Q { a ...B ...A } fragment B on Q { b ...A } \
             fragment B on Q { no }",
            &["query a", "query b"],
        ),
        ("{ a } }", &[]),
        ("{ ... on", &[]),
        ("{ a ...", &["query a"]),
    ] {
        let json = serde_json::json!({ "query": document }).to_string();
        assert_eq!(fields(json.as_bytes()), expected, "{document}");
        // On its own, one that begins with a brace is read as JSON.
        if !document.starts_with('{') {
            assert_eq!(fields(document.as_bytes()), expected, "{document}");
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    /// Whatever the document, each field read is a word of it, once.
    #[test]
    fn graphql_root_fields_are_words_of_the_document(
        parts in proptest::collection::vec(
            proptest::sample::select(vec![
                "{", "}", "...", "on ", "a ", "b: ", "F ", "G ", "fragment ", "query ", "mutation ",
                "@d ", "(", ")", "\"", "\"\"\"", "#", "\n", "é", ".", "$",
            ]),
            0..80,
        ),
    ) {
        let document = format!("query {{ {}", parts.concat());
        let fields = super::graphql_root_fields(document.as_bytes());
        let mut seen = std::collections::BTreeSet::new();
        for field in &fields {
            let name = field.strip_prefix("query ").expect("the first operation");
            prop_assert!(document.contains(name), "{name}: {document}");
            prop_assert!(seen.insert(name), "{name} twice: {document}");
        }
    }
}

/// Each fragment spreads the next one twice: followed each time, that is 2^1500 steps.
#[test]
fn graphql_fragments_are_followed_once_each() {
    use std::fmt::Write as _;

    let mut document = String::from("query { ...F0 }");
    for n in 0..1500 {
        let _ = write!(document, "fragment F{n} on Q{{...F{0} ...F{0}}}", n + 1);
    }
    document.push_str("fragment F1500 on Q { deep }");
    assert!(document.len() < super::SNIFF_WINDOW);
    let fields = super::graphql_root_fields(document.as_bytes());
    assert_eq!(fields, ["query deep"]);
}

#[test]
fn graphql_root_fields_are_the_selected_fields_not_the_operation_name() {
    use super::graphql_root_fields as fields;
    // The operation name is independent of the selection.
    assert_eq!(
        fields(br#"{"operationName":"user","query":"query user { health }"}"#),
        ["query health"]
    );
    // Shorthand, aliases, arguments (with objects and strings), directives,
    // nested selections, fragment spreads and inline fragments.
    assert_eq!(
        fields(
            br#"{"query":"{ me: user(id: \"}\", where: {a: 1}) @include(if: true) { name friends { id } } ...F ... on Query { hidden } health }"}"#
        ),
        ["query user", "query hidden", "query health"]
    );
    assert_eq!(
        fields(b"mutation M($a: Int!) { login(a: $a) { ok } logout }"),
        ["mutation login", "mutation logout"]
    );
    assert_eq!(fields(b"subscription { tick }"), ["subscription tick"]);
    // `operationName` picks one of several operations; none picks the first.
    let two =
        br#"{"operationName":"B","query":"query A { a } fragment F on T { x } query B { b }"}"#;
    assert_eq!(fields(two), ["query b"]);
    assert_eq!(
        fields(br#"{"query":"query A { a } query B { b }"}"#),
        ["query a"]
    );
    // A batch reads its first request; a persisted query, a non-GraphQL JSON
    // body and prose read none.
    assert_eq!(
        fields(br#"[{"query":"{ a }"},{"query":"{ b }"}]"#),
        ["query a"]
    );
    let none: [&str; 0] = [];
    assert_eq!(
        fields(br#"{"operationName":"X","extensions":{"persistedQuery":{}}}"#),
        none
    );
    assert_eq!(fields(br#"{"query":"what is this"}"#), none);
    assert_eq!(fields(br#"{"a":1}"#), none);
    assert_eq!(fields(b"query me please"), none);
}
