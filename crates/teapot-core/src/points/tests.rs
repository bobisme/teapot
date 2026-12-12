//! Table tests per location and class, the id vectors, agreement with the
//! parameter inventory, limits, and properties.

// Each table imports its class aliases (`use PointClass::Query as Q;`)
// next to the rows that use them.
#![allow(clippy::items_after_statements)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use proptest::prelude::*;

use super::*;
use crate::flow::Headers;
use crate::shape;

const FORM: &str = "application/x-www-form-urlencoded";

fn headers(list: &[(&str, &str)]) -> Headers {
    let mut out = Headers::new();
    for (name, value) in list {
        out.push(name.as_bytes(), value.as_bytes());
    }
    out
}

fn run_with(
    method: &str,
    target: &str,
    list: &[(&str, &str)],
    body: &[u8],
    options: &Options,
) -> Extraction {
    let headers = headers(list);
    extract(
        &Parts {
            method: method.as_bytes(),
            target: target.as_bytes(),
            headers: &headers,
            body,
        },
        options,
    )
}

/// No configured headers, so a table shows only the location under test.
fn bare() -> Options {
    Options {
        headers: Vec::new(),
        session_cookies: Vec::new(),
    }
}

fn run(target: &str, list: &[(&str, &str)], body: &[u8]) -> Extraction {
    run_with("POST", target, list, body, &bare())
}

/// `(id, name, value, class)` of every point.
fn rows(extraction: &Extraction) -> Vec<(String, String, String, PointClass)> {
    extraction
        .points
        .iter()
        .map(|p| (p.id.to_string(), p.name.clone(), p.value.clone(), p.class))
        .collect()
}

fn row(
    id: &str,
    name: &str,
    value: &str,
    class: PointClass,
) -> (String, String, String, PointClass) {
    (id.to_owned(), name.to_owned(), value.to_owned(), class)
}

fn find<'a>(extraction: &'a Extraction, id: &str) -> &'a Point {
    extraction
        .points
        .iter()
        .find(|p| p.id.as_str() == id)
        .unwrap_or_else(|| panic!("no point {id} in {:?}", ids(extraction)))
}

fn ids(extraction: &Extraction) -> Vec<String> {
    extraction.points.iter().map(|p| p.id.to_string()).collect()
}

// ---- locations -------------------------------------------------------------

#[test]
fn query_repeated_names_and_empty_values() {
    let out = run("/s?q=a&id=7&q=b%20c&empty=&flag&&=x", &[], b"");
    let query: Vec<_> = rows(&out)
        .into_iter()
        .filter(|r| r.0.starts_with("p1:query:"))
        .collect();
    use PointClass::Query as Q;
    assert_eq!(
        query,
        [
            row("p1:query:q", "q", "a", Q),
            row("p1:query:id", "id", "7", Q),
            row("p1:query:q#1", "q", "b c", Q),
            row("p1:query:empty", "empty", "", Q),
            row("p1:query:flag", "flag", "", Q),
        ]
    );
    let second = find(&out, "p1:query:q#1");
    assert_eq!(
        second.address,
        Address::Name {
            name: "q".to_owned(),
            occurrence: 1
        }
    );
    let span = second.span.expect("query values have a span");
    assert_eq!(span.part, Part::Query);
    assert_eq!(
        &"q=a&id=7&q=b%20c&empty=&flag&&=x"[span.start..span.end],
        "b%20c"
    );
    assert!(out.notes.is_empty(), "{:?}", out.notes);
}

#[test]
fn form_fields_decode_names_and_values() {
    let out = run(
        "/login",
        &[("Content-Type", FORM)],
        b"user+name=a%26b&pass=p%3Dq&user+name=",
    );
    use PointClass::Body as B;
    assert_eq!(
        rows(&out)[1..],
        [
            row("p1:form:user%20name", "user name", "a&b", B),
            row("p1:form:pass", "pass", "p=q", B),
            row("p1:form:user%20name#1", "user name", "", B),
        ]
    );
    assert_eq!(out.points[1].location, Location::Form);
    assert_eq!(out.points[0].id.as_str(), "p1:path:1");
}

#[test]
fn multipart_field_and_file_parts() {
    let body = b"--XyZ\r\n\
Content-Disposition: form-data; name=\"title\"\r\n\r\n\
Hello\r\n\
--XyZ\r\n\
Content-Disposition: form-data; name=\"avatar\"; filename=\"me.png\"\r\n\
Content-Type: image/png\r\n\r\n\
\x89PNG...\r\n\
--XyZ\r\n\
Content-Disposition: form-data; name=\"title\"\r\n\r\n\
\r\n\
--XyZ--\r\n";
    let out = run(
        "/upload",
        &[("Content-Type", "multipart/form-data; boundary=XyZ")],
        body,
    );
    let parts: Vec<&Point> = out
        .points
        .iter()
        .filter(|p| p.location == Location::Multipart)
        .collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0].id.as_str(), "p1:multipart:title");
    assert_eq!(parts[0].value, "Hello");
    assert!(!parts[0].file);
    let span = parts[0].span.expect("a field part has a span");
    assert_eq!(&body[span.start..span.end], b"Hello");
    assert_eq!(parts[1].id.as_str(), "p1:multipart:avatar");
    assert_eq!(parts[1].value, "me.png", "a file part's value is its name");
    assert!(parts[1].file);
    assert_eq!(parts[1].span, None);
    assert_eq!(parts[2].id.as_str(), "p1:multipart:title#1");
    assert_eq!(parts[2].value, "");
    assert!(parts.iter().all(|p| p.class == PointClass::Body));
}

#[test]
fn json_nested_objects_and_arrays() {
    let body = br#"{"user":{"name":"n%41","roles":["a","b"]},"items":[{"qty":1},{"qty":-2.5}],
        "ok":true,"none":null,"e":{},"l":[],"a b":"x","":"blank"}"#;
    let out = run("/api", &[("Content-Type", "application/json")], body);
    let json: Vec<_> = rows(&out)
        .into_iter()
        .filter(|r| r.0.starts_with("p1:json:"))
        .collect();
    use PointClass::Body as B;
    // Object keys in byte order (the inventory's order), arrays in order.
    assert_eq!(
        json,
        [
            row("p1:json:$[\"\"]", "$[\"\"]", "blank", B),
            row("p1:json:$[\"a%20b\"]", "$[\"a b\"]", "x", B),
            row("p1:json:$.e", "$.e", "{}", B),
            row("p1:json:$.items[0].qty", "$.items[0].qty", "1", B),
            row("p1:json:$.items[1].qty", "$.items[1].qty", "-2.5", B),
            row("p1:json:$.l", "$.l", "[]", B),
            row("p1:json:$.none", "$.none", "null", B),
            row("p1:json:$.ok", "$.ok", "true", B),
            row("p1:json:$.user.name", "$.user.name", "n%41", B),
            row("p1:json:$.user.roles[0]", "$.user.roles[0]", "a", B),
            row("p1:json:$.user.roles[1]", "$.user.roles[1]", "b", B),
        ]
    );
    let qty = find(&out, "p1:json:$.items[1].qty");
    let Address::Json { path } = &qty.address else {
        panic!("json address");
    };
    assert_eq!(path.to_string(), "items[1].qty");
}

#[test]
fn json_sent_as_text_plain_is_still_json() {
    let out = run("/api", &[("Content-Type", "text/plain")], br#"{"a":1}"#);
    assert!(ids(&out).contains(&"p1:json:$.a".to_owned()));
}

#[test]
fn xml_leaves_attributes_and_positions() {
    let body = br#"<?xml version="1.0"?>
<!DOCTYPE r [ <!ENTITY x SYSTEM "file:///etc/passwd"> ]>
<!-- a comment -->
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" lang='en'>
  <soap:Body>
    <getUser id="7" note="a &amp; b">
      <id>1</id>
      <id>2</id>
      <name><![CDATA[<b>x</b>]]> &lt;y&gt; &#65;&#x42;<!-- c --></name>
      <empty></empty>
      <none/>
      <ref>&x;</ref>
    </getUser>
  </soap:Body>
</soap:Envelope>"#;
    let out = run("/ws", &[("Content-Type", "text/xml; charset=utf-8")], body);
    let xml: Vec<_> = rows(&out)
        .into_iter()
        .filter(|r| r.0.starts_with("p1:xml:"))
        .map(|r| (r.0, r.2))
        .collect();
    let base = "/soap:Envelope/soap:Body/getUser";
    let want: Vec<(String, String)> = [
        ("/soap:Envelope/@lang", "en"),
        (&format!("{base}/@id"), "7"),
        (&format!("{base}/@note"), "a & b"),
        (&format!("{base}/id"), "1"),
        (&format!("{base}/id[2]"), "2"),
        (&format!("{base}/name"), "<b>x</b> <y> AB"),
        (&format!("{base}/empty"), ""),
        (&format!("{base}/none"), ""),
        (&format!("{base}/ref"), "&x;"),
    ]
    .iter()
    .map(|(path, value)| (format!("p1:xml:{path}"), (*value).to_owned()))
    .collect();
    assert_eq!(xml, want);
    assert!(out.notes.is_empty(), "{:?}", out.notes);
    let id2 = find(&out, &format!("p1:xml:{base}/id[2]"));
    let span = id2.span.expect("element text has a span");
    assert_eq!(&body[span.start..span.end], b"2");
    let note = find(&out, &format!("p1:xml:{base}/@note"));
    let span = note.span.expect("attribute value has a span");
    assert_eq!(&body[span.start..span.end], b"a &amp; b");
    assert_eq!(find(&out, &format!("p1:xml:{base}/none")).span, None);
    assert!(
        out.points
            .iter()
            .filter(|p| p.location == Location::Xml)
            .all(|p| p.class == PointClass::Body)
    );
}

#[test]
fn xml_malformed_and_too_deep_list_no_point() {
    let out = run(
        "/x",
        &[("Content-Type", "application/xml")],
        b"<a><b>1</b><c>2</d></a>",
    );
    // bn-26rd (review th-2mfpw1): a document not proven whole lists no
    // point, only the note.
    assert_eq!(ids(&out)[1..], [] as [&str; 0]);
    assert_eq!(out.notes, [Note::XmlMalformed]);

    let deep = format!("<r>{}x{}</r>", "<a>".repeat(40), "</a>".repeat(40));
    let out = run(
        "/x",
        &[("Content-Type", "application/xml")],
        deep.as_bytes(),
    );
    assert_eq!(out.notes, [Note::XmlLimit]);

    let unclosed = run("/x", &[("Content-Type", "application/xml")], b"<a><b>1</b>");
    assert_eq!(ids(&unclosed)[1..], [] as [&str; 0]);
    assert_eq!(unclosed.notes, [Note::XmlMalformed]);
}

#[test]
fn xml_end_tag_must_match_the_raw_name() {
    let xml = |body: &[u8]| run("/x", &[("Content-Type", "application/xml")], body);
    let long = "n".repeat(crate::shape::MAX_NAME + 8);
    // bn-u7mj: names equal up to the cut, different past it.
    let body = format!("<r><{long}x>1</{long}y></r>");
    let out = xml(body.as_bytes());
    assert_eq!(ids(&out)[1..], [] as [&str; 0]);
    assert_eq!(out.notes, [Note::XmlMalformed]);
    // Names that differ only in invalid UTF-8 bytes (both lossy to U+FFFD).
    let out = xml(b"<r><a\xFF>1</a\xFE></r>");
    assert_eq!(ids(&out)[1..], [] as [&str; 0]);
    assert_eq!(out.notes, [Note::XmlMalformed]);
    // The same long name and the same invalid bytes on both tags still read.
    let body = format!("<r><{long}x>1</{long}x></r>");
    let out = xml(body.as_bytes());
    assert_eq!(out.notes, [] as [Note; 0]);
    assert_eq!(ids(&out).len(), 2);
    let out = xml(b"<r><a\xFF>1</a\xFF></r>");
    assert_eq!(out.notes, [] as [Note; 0]);
    assert_eq!(ids(&out).len(), 2);
}

#[test]
fn path_segments_every_one_named_by_the_template() {
    let target = "/api/v1//users/./x/../42/edit;jsessionid=ABC?x=1";
    let out = run_with("GET", target, &[], b"", &bare());
    let path: Vec<_> = rows(&out)
        .into_iter()
        .filter(|r| r.0.starts_with("p1:path:"))
        .collect();
    use PointClass::Path as P;
    assert_eq!(
        path,
        [
            row("p1:path:1", "api@1", "api", P),
            row("p1:path:2", "v1@2", "v1", P),
            row("p1:path:3", "users@3", "users", P),
            row("p1:path:4", "{id}@4", "42", P),
            row("p1:path:5", "edit@5", "edit", P),
        ]
    );
    let seg = find(&out, "p1:path:4");
    let span = seg.span.expect("segments have spans");
    assert_eq!(span.part, Part::Path);
    assert_eq!(&target[span.start..span.end], "42");
    let edit = find(&out, "p1:path:5").span.expect("span");
    assert_eq!(
        &target[edit.start..edit.end],
        "edit",
        "jsessionid is not in the segment"
    );

    let encoded = run_with("GET", "/caf%C3%A9/a+b/report.pdf", &[], b"", &bare());
    assert_eq!(
        rows(&encoded),
        [
            row("p1:path:1", "caf%C3%A9@1", "café", P),
            row("p1:path:2", "a+b@2", "a+b", P),
            row("p1:path:3", "report.pdf@3", "report.pdf", P),
        ]
    );
    assert_eq!(ids(&run_with("OPTIONS", "*", &[], b"", &bare())), [""; 0]);
    assert_eq!(ids(&run_with("GET", "/", &[], b"", &bare())), [""; 0]);

    let long: String = (0..40).fold(String::new(), |mut s, n| {
        let _ = write!(s, "/s{n}");
        s
    });
    let long = run_with("GET", &long, &[], b"", &bare());
    assert_eq!(long.points.len(), 32, "the template keeps 32 segments");
}

#[test]
fn headers_configured_present_absent_and_ambient() {
    let list = [
        ("Host", "example.com"),
        ("User-Agent", "Mozilla/5.0"),
        ("referer", "https://example.com/"),
        ("X-Forwarded-For", "10.0.0.1"),
        ("X-Forwarded-For", "10.0.0.2"),
        ("Authorization", "Bearer secret"),
    ];
    let out = run_with("GET", "/", &list, b"", &Options::default());
    let got: Vec<(String, String, PointClass, bool)> = out
        .points
        .iter()
        .map(|p| (p.id.to_string(), p.value.clone(), p.class, p.present))
        .collect();
    let want = [
        (
            "p1:header:user-agent",
            "Mozilla/5.0",
            PointClass::Ambient,
            true,
        ),
        (
            "p1:header:referer",
            "https://example.com/",
            PointClass::Ambient,
            true,
        ),
        (
            "p1:header:x-forwarded-for",
            "10.0.0.1",
            PointClass::Header,
            true,
        ),
        (
            "p1:header:x-forwarded-for#1",
            "10.0.0.2",
            PointClass::Header,
            true,
        ),
        ("p1:header:x-forwarded-host", "", PointClass::Header, false),
        ("p1:header:origin", "", PointClass::Header, false),
    ]
    .map(|(id, value, class, present)| (id.to_owned(), value.to_owned(), class, present));
    assert_eq!(got, want);
    assert!(
        !ids(&out).iter().any(|id| id.contains("authorization")),
        "credential headers are not points by default"
    );
    let configured = Options {
        headers: vec!["X-Api".to_owned(), " x-api ".to_owned(), String::new()],
        session_cookies: Vec::new(),
    };
    let out = run_with("GET", "/", &[("x-API", "k")], b"", &configured);
    assert_eq!(ids(&out), ["p1:header:x-api"]);
    assert_eq!(out.points[0].name, "x-api");
}

#[test]
fn cookies_and_the_session_cookie_is_ambient() {
    let options = Options {
        headers: Vec::new(),
        session_cookies: vec!["sid".to_owned()],
    };
    let out = run_with(
        "GET",
        "/",
        &[
            ("Cookie", "sid=abc; theme=dark;;=x; flag"),
            ("Cookie", "sid=two; SID=up"),
        ],
        b"",
        &options,
    );
    use PointClass::{Ambient as A, Cookie as C};
    assert_eq!(
        rows(&out),
        [
            row("p1:cookie:sid", "sid", "abc", A),
            row("p1:cookie:theme", "theme", "dark", C),
            row("p1:cookie:flag", "flag", "", C),
            row("p1:cookie:sid#1", "sid", "two", A),
            row("p1:cookie:SID", "SID", "up", C),
        ]
    );
}

#[test]
fn classes_parse_with_nearest_name_errors() {
    assert_eq!(
        PointClass::parse_list("query,body, path,query"),
        Ok(vec![PointClass::Query, PointClass::Body, PointClass::Path])
    );
    assert_eq!(
        PointClass::parse_list("AMBIENT"),
        Ok(vec![PointClass::Ambient])
    );
    for (given, nearest) in [
        ("qeury", Some("query")),
        ("bdy", Some("body")),
        ("cookies", Some("cookie")),
        ("headers", Some("header")),
        ("ambiant", Some("ambient")),
        ("zzzzzzzz", None),
    ] {
        let err = PointClass::parse_list(given).expect_err(given);
        assert_eq!(
            err,
            ClassError::Unknown {
                given: given.to_owned(),
                nearest
            }
        );
        let text = err.to_string();
        assert!(
            text.contains("one of query, body, path, cookie, header, ambient"),
            "{text}"
        );
        if let Some(n) = nearest {
            assert!(text.contains(&format!("did you mean {n:?}")), "{text}");
        }
    }
    assert_eq!(PointClass::parse_list(""), Err(ClassError::Empty));
    assert_eq!(
        PointClass::parse_list("query,,body"),
        Err(ClassError::Empty)
    );
    for class in PointClass::ALL {
        assert_eq!(class.as_str().parse::<PointClass>(), Ok(*class));
    }
}

#[test]
fn class_of_every_location() {
    use Location as L;
    use PointClass as C;
    for (location, class) in [
        (L::Query, C::Query),
        (L::Form, C::Body),
        (L::Json, C::Body),
        (L::Xml, C::Body),
        (L::Multipart, C::Body),
        (L::Nested, C::Body),
        (L::Cookie, C::Cookie),
        (L::Header, C::Header),
        (L::Path, C::Path),
    ] {
        assert_eq!(location.class(), class, "{location}");
    }
}

// ---- ids -------------------------------------------------------------------

#[test]
fn id_vectors() {
    let json = run(
        "/",
        &[("Content-Type", "application/json")],
        br#"{"items":[{"qty":1}],"a b":2}"#,
    );
    let xml = run(
        "/",
        &[("Content-Type", "application/xml")],
        br#"<r lang="en"><id>1</id><id>2</id></r>"#,
    );
    let multipart = run(
        "/",
        &[("Content-Type", "multipart/form-data; boundary=b")],
        b"--b\r\nContent-Disposition: form-data; name=\"avatar\"\r\n\r\nx\r\n--b--\r\n",
    );
    let others = run_with(
        "GET",
        "/users/42/edit?id=7&a=1&a=2",
        &[("Cookie", "sid=s"), ("User-Agent", "u")],
        b"",
        &Options::default(),
    );
    let form = run("/", &[("Content-Type", FORM)], b"user%20name=x");
    for (extraction, id) in [
        (&others, "p1:query:id"),
        (&others, "p1:query:a#1"),
        (&form, "p1:form:user%20name"),
        (&json, "p1:json:$.items[0].qty"),
        (&json, "p1:json:$[\"a%20b\"]"),
        (&xml, "p1:xml:/r/id[2]"),
        (&xml, "p1:xml:/r/@lang"),
        (&multipart, "p1:multipart:avatar"),
        (&others, "p1:cookie:sid"),
        (&others, "p1:header:user-agent"),
        (&others, "p1:path:2"),
    ] {
        find(extraction, id);
        assert_eq!(
            id.parse::<PointId>().map(|p| p.to_string()),
            Ok(id.to_owned())
        );
    }
    let data = find(&others, "p1:cookie:sid");
    let nested = Point::nested(
        data,
        "base64",
        Step {
            location: Location::Json,
            address: Address::Json {
                path: JsonPath::parse("role").expect("path"),
            },
        },
        "$.role".to_owned(),
        "admin".to_owned(),
    )
    .expect("a valid encoding");
    assert_eq!(nested.id.as_str(), "p1:cookie:sid>base64>json:$.role");
    assert_eq!(nested.location, Location::Nested);
    assert_eq!(
        nested.class,
        PointClass::Ambient.max(data.class).min(data.class)
    );
    let twice = Point::nested(
        &nested,
        "json-string",
        Step {
            location: Location::Form,
            address: Address::Name {
                name: "q".to_owned(),
                occurrence: 1,
            },
        },
        "q".to_owned(),
        String::new(),
    )
    .expect("valid");
    assert_eq!(
        twice.id.as_str(),
        "p1:cookie:sid>base64>json:$.role>json-string>form:q#1"
    );
    assert!(twice.id.as_str().parse::<PointId>().is_ok());
    for bad in ["", "Base64", "base 64", "b>c", &"x".repeat(33)] {
        assert!(
            Point::nested(data, bad, nested_step(), String::new(), String::new()).is_none(),
            "{bad:?}"
        );
    }
}

fn nested_step() -> Step {
    Step {
        location: Location::Json,
        address: Address::Json {
            path: JsonPath::default(),
        },
    }
}

#[test]
fn names_with_reserved_bytes_are_escaped() {
    let out = run_with(
        "GET",
        "/?a%23b=1&c%3Ed=2&e~f=3&g%25h=4&i%0Aj=5&k:l=6",
        &[],
        b"",
        &bare(),
    );
    assert_eq!(
        ids(&out),
        [
            "p1:query:a%23b",
            "p1:query:c%3Ed",
            "p1:query:e%7Ef",
            "p1:query:g%25h",
            "p1:query:i%0Aj",
            "p1:query:k:l",
        ]
    );
    for id in ids(&out) {
        assert!(id.parse::<PointId>().is_ok(), "{id}");
    }
}

#[test]
fn long_ids_are_bounded_and_still_unique() {
    let key = "k".repeat(200);
    let open = format!("{{\"{key}\":").repeat(5);
    let mut a = open.clone();
    let mut b = open;
    a.push_str("{\"x\":1}");
    b.push_str("{\"y\":1}");
    a.push_str(&"}".repeat(5));
    b.push_str(&"}".repeat(5));
    let ct = [("Content-Type", "application/json")];
    let ia = ids(&run("/", &ct, a.as_bytes()));
    let ib = ids(&run("/", &ct, b.as_bytes()));
    let (ia, ib) = (&ia[ia.len() - 1], &ib[ib.len() - 1]);
    assert_eq!(ia.len(), MAX_ID_LEN);
    assert_ne!(ia, ib);
    assert!(ia.parse::<PointId>().is_ok(), "{ia}");
    let tail = &ia[ia.len() - 33..];
    assert!(tail.starts_with('~'));
}

#[test]
fn id_text_is_checked() {
    for good in [
        "p1:query:a",
        "p1:path:3",
        "p1:cookie:d>base64>json:$.a",
        "p1:xml:/a/@b",
    ] {
        assert!(good.parse::<PointId>().is_ok(), "{good}");
    }
    for bad in [
        "",
        "p1:",
        "p2:query:a",
        "p1:query:",
        "p1:nested:a",
        "p1:bogus:a",
        "p1:query:a b",
        "p1:cookie:d>base64",
        "p1:cookie:d>BASE>json:$",
        "p1:query:a~short",
    ] {
        assert!(bad.parse::<PointId>().is_err(), "{bad}");
    }
    let json = serde_json::to_string(&PointId::of(
        Location::Query,
        &Address::Name {
            name: "q".to_owned(),
            occurrence: 0,
        },
    ))
    .expect("json");
    assert_eq!(json, "\"p1:query:q\"");
    assert!(serde_json::from_str::<PointId>("\"nope\"").is_err());
}

#[test]
fn the_json_form_and_debug_never_hold_the_value() {
    let out = run_with(
        "GET",
        "/?token=SECRETVALUE",
        &[("Cookie", "sid=SECRETVALUE")],
        b"",
        &bare(),
    );
    for point in &out.points {
        let json = serde_json::to_string(point).expect("json");
        assert!(!json.contains("SECRETVALUE"), "{json}");
        assert!(!format!("{point:?}").contains("SECRETVALUE"));
        let back: Point = serde_json::from_str(&json).expect("reads back");
        assert_eq!(back.id, point.id);
        assert_eq!(back.address, point.address);
        assert_eq!(back.class, point.class);
        assert!(back.present);
        assert_eq!(back.value, "");
    }
    let json = serde_json::to_value(find(&out, "p1:query:token")).expect("json");
    assert_eq!(
        json,
        serde_json::json!({
            "id": "p1:query:token",
            "location": "query",
            "name": "token",
            "address": {"kind": "name", "name": "token", "occurrence": 0},
            "class": "query",
            "present": true,
            "file": false
        })
    );
}

// ---- agreement with the inventory --------------------------------------------

/// The inventory's `(location, name, occurrence)` for the locations both
/// read the same way, and its path segments `(number, name, span)`.
#[test]
fn agrees_with_the_parameter_inventory() {
    type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a [u8]);
    let cases: &[Case<'_>] = &[
        ("/a/42/b?x=1&x=2&y", &[("Cookie", "a=1; b; a=2")], b""),
        (
            "/orders/7f3a9c2b11/items/2024-01-02",
            &[("Content-Type", FORM)],
            b"q=1&ids[0]=a&ids[1]=b&q=",
        ),
        (
            "/v1/users/123?expand=all",
            &[("Content-Type", "application/json")],
            br#"{"a":{"b":[1,{"c":null}]},"d":"e"}"#,
        ),
        (
            "/up",
            &[("Content-Type", "multipart/form-data; boundary=q")],
            b"--q\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\nX\r\n--q\r\nContent-Disposition: form-data; name=\"g\"\r\n\r\nG\r\n--q--",
        ),
    ];
    for (target, list, body) in cases {
        let hs = headers(list);
        let input = shape::Input::new(b"POST", "http", "h", 80, target.as_bytes())
            .with_headers(&hs)
            .with_body(body);
        let params = shape::params(&input);
        let out = run(target, list, body);
        let inventory: Vec<(Location, String, usize)> = params
            .iter()
            .filter(|p| {
                p.location != shape::Location::Path && p.location != shape::Location::Header
            })
            .map(|p| (Location::from(p.location), p.name.clone(), p.occurrence))
            .collect();
        let mine: Vec<(Location, String, usize)> = out
            .points
            .iter()
            .filter(|p| !matches!(p.location, Location::Path | Location::Header))
            .map(|p| {
                let occurrence = match &p.address {
                    Address::Name { occurrence, .. } => *occurrence,
                    _ => 0,
                };
                (p.location, p.name.clone(), occurrence)
            })
            .collect();
        assert_eq!(mine, inventory, "{target}: same parameters, same order");
        for param in params
            .iter()
            .filter(|p| p.location == shape::Location::Path)
        {
            let number = param.segment.expect("path params have a segment");
            let point = find(&out, &format!("p1:path:{number}"));
            assert_eq!(point.name, param.name, "{target}");
            assert_eq!(point.value, param.value, "{target}");
            assert_eq!(point.span, param.value_range, "{target}");
        }
        for param in &params {
            if param.location == shape::Location::Path {
                continue;
            }
            let same = out.points.iter().find(|p| {
                p.location == Location::from(param.location)
                    && p.name == param.name
                    && p.span == param.value_range
            });
            assert!(same.is_some(), "{target}: {param:?}");
        }
    }
}

// ---- values and limits -------------------------------------------------------

#[test]
fn whole_values_beyond_the_inventory_copy() {
    let long = "v".repeat(5000);
    let out = run_with(
        "GET",
        &format!("/?q={long}"),
        &[("Cookie", &format!("jwt={long}"))],
        b"",
        &bare(),
    );
    assert_eq!(find(&out, "p1:query:q").value, long);
    assert_eq!(find(&out, "p1:cookie:jwt").value, long);
    let json = format!("{{\"t\":\"{long}\"}}");
    let out = run(
        "/",
        &[("Content-Type", "application/json")],
        json.as_bytes(),
    );
    assert_eq!(find(&out, "p1:json:$.t").value, long);
    assert_eq!(out.notes, [Note::Cap; 0]);

    let huge = "w".repeat(MAX_POINT_VALUE + 10);
    let out = run_with(
        "GET",
        "/",
        &[("Cookie", &format!("big={huge}"))],
        b"",
        &bare(),
    );
    assert_eq!(find(&out, "p1:cookie:big").value.len(), MAX_POINT_VALUE);
    assert_eq!(out.notes, [Note::ValueCut]);
}

#[test]
fn the_point_cap_holds() {
    let cookies: String = (0..1000).fold(String::new(), |mut s, n| {
        let _ = write!(s, "c{n}=v; ");
        s
    });
    let out = run_with(
        "GET",
        "/a/b?x=1",
        &[("Cookie", &cookies)],
        b"",
        &Options::default(),
    );
    assert_eq!(out.points.len(), MAX_POINTS);
    assert!(out.notes.contains(&Note::Cap));
    assert_eq!(
        out.points[0].id.as_str(),
        "p1:path:1",
        "earlier locations first"
    );

    let xml: String = (0..2000).fold(String::from("<r>"), |mut s, n| {
        let _ = write!(s, "<i a=\"{n}\">{n}</i>");
        s
    }) + "</r>";
    let out = run("/", &[("Content-Type", "application/xml")], xml.as_bytes());
    // More leaves than the cap: the document is not proven whole, so no XML
    // point is listed (th-2mfpw1).
    assert_eq!(out.points.len(), 0);
    assert!(out.notes.contains(&Note::Cap));

    let exact: String = (0..(MAX_POINTS - 1)).fold(String::from("<r>"), |mut s, _| {
        s.push_str("<i/>");
        s
    }) + "</r>";
    let out = run(
        "/a",
        &[("Content-Type", "application/xml")],
        exact.as_bytes(),
    );
    assert_eq!(out.points.len(), MAX_POINTS, "path segment and 511 leaves");
    assert!(
        out.notes.is_empty(),
        "exactly full is not cut: {:?}",
        out.notes
    );

    let elements: String = "<i/>".repeat(MAX_XML_ELEMENTS + 5);
    let out = run(
        "",
        &[("Content-Type", "application/xml")],
        format!("<r>{elements}</r>").as_bytes(),
    );
    assert!(out.notes.contains(&Note::Cap) || out.notes.contains(&Note::XmlLimit));
}

#[test]
fn a_body_too_large_keeps_the_points_before_it() {
    let mut body = String::from("{\"a\":\"");
    body.push_str(&"x".repeat(shape::MAX_BODY));
    body.push_str("\"}");
    let out = run(
        "/big?q=1",
        &[("Content-Type", "application/json")],
        body.as_bytes(),
    );
    assert_eq!(ids(&out), ["p1:path:1", "p1:query:q"]);
    assert_eq!(out.notes, [Note::BodyTooLarge]);

    let xml = format!("<a>{}</a>", "x".repeat(shape::MAX_BODY));
    let out = run(
        "/big",
        &[("Content-Type", "application/xml")],
        xml.as_bytes(),
    );
    assert_eq!(ids(&out), ["p1:path:1"]);
    assert_eq!(out.notes, [Note::BodyTooLarge]);

    let binary = vec![0u8; shape::MAX_BODY + 1];
    let out = run(
        "/big",
        &[("Content-Type", "application/octet-stream")],
        &binary,
    );
    assert!(out.notes.is_empty(), "an opaque body is not read at all");
}

#[test]
fn points_of_a_captured_request() {
    use crate::codec::head::{Feed, HeadParser, MessageKind};
    use crate::codec::limits::Limits;
    use crate::flow::Timing;
    let raw = b"POST /cart/9?coupon=X HTTP/1.1\r\nHost: shop\r\nUser-Agent: ua\r\nCookie: sid=1\r\nContent-Type: application/json\r\n\r\n";
    let mut parser = HeadParser::new(MessageKind::Request, Limits::default());
    let Feed::Done(done) = parser.feed(raw) else {
        panic!("head did not parse");
    };
    let Some(head) = done.event.as_head().cloned() else {
        panic!("no head");
    };
    let request = head.into_request(Timing::starting(time::OffsetDateTime::UNIX_EPOCH));
    let options = Options {
        session_cookies: vec!["sid".to_owned()],
        ..Options::default()
    };
    let got: Vec<(String, PointClass)> = points(&request, br#"{"qty":2}"#, &options)
        .into_iter()
        .map(|p| (p.id.to_string(), p.class))
        .collect();
    let want = [
        ("p1:path:1", PointClass::Path),
        ("p1:path:2", PointClass::Path),
        ("p1:query:coupon", PointClass::Query),
        ("p1:cookie:sid", PointClass::Ambient),
        ("p1:header:user-agent", PointClass::Ambient),
        ("p1:header:referer", PointClass::Ambient),
        ("p1:header:x-forwarded-for", PointClass::Header),
        ("p1:header:x-forwarded-host", PointClass::Header),
        ("p1:header:origin", PointClass::Header),
        ("p1:json:$.qty", PointClass::Body),
    ]
    .map(|(id, class)| (id.to_owned(), class));
    assert_eq!(got, want);
}

// ---- properties --------------------------------------------------------------

/// A name the strategies use: never contains the value marker's letters
/// in order.
fn name() -> impl Strategy<Value = String> {
    "[a-f]{1,3}"
}

/// A value: any text, sometimes the marker that must never reach an id.
fn value() -> impl Strategy<Value = String> {
    prop_oneof![
        ".{0,12}",
        Just("ZQVALUEMARK".to_owned()),
        Just(String::new()),
    ]
}

fn percent(text: &str) -> String {
    text.bytes().fold(String::new(), |mut s, b| {
        if b.is_ascii_alphanumeric() {
            s.push(char::from(b));
        } else {
            let _ = write!(s, "%{b:02X}");
        }
        s
    })
}

fn xml_escape(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .map(|c| match c {
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            '&' => "&amp;".to_owned(),
            '"' => "&quot;".to_owned(),
            '\'' => "&apos;".to_owned(),
            c => c.to_string(),
        })
        .collect()
}

#[derive(Debug, Clone, Copy)]
enum BodyKind {
    Form,
    Json,
    Xml,
}

/// A request from `(name, value)` lists: query, cookies and a body.
fn build(
    query: &[(String, String)],
    cookies: &[(String, String)],
    body: &[(String, String)],
    kind: BodyKind,
) -> Extraction {
    let target = query.iter().fold(String::from("/p/1?"), |mut s, (n, v)| {
        let _ = write!(s, "{n}={}&", percent(v));
        s
    });
    let cookie = cookies.iter().fold(String::new(), |mut s, (n, v)| {
        let _ = write!(s, "{n}={}; ", percent(v));
        s
    });
    let (content_type, body) = match kind {
        BodyKind::Form => (
            FORM,
            body.iter().fold(String::new(), |mut s, (n, v)| {
                let _ = write!(s, "{n}={}&", percent(v));
                s
            }),
        ),
        BodyKind::Json => {
            let mut map = serde_json::Map::new();
            for (n, v) in body {
                map.insert(n.clone(), serde_json::Value::String(v.clone()));
            }
            (
                "application/json",
                serde_json::Value::Object(map).to_string(),
            )
        }
        BodyKind::Xml => (
            "application/xml",
            body.iter().fold(String::from("<r>"), |mut s, (n, v)| {
                let v = xml_escape(v);
                let _ = write!(s, "<{n} k=\"{v}\">{v}</{n}>");
                s
            }) + "</r>",
        ),
    };
    run_with(
        "POST",
        &target,
        &[
            ("Cookie", &cookie),
            ("Content-Type", content_type),
            ("User-Agent", "ZQVALUEMARK"),
        ],
        body.as_bytes(),
        &Options::default(),
    )
}

fn kind() -> impl Strategy<Value = BodyKind> {
    prop_oneof![
        Just(BodyKind::Form),
        Just(BodyKind::Json),
        Just(BodyKind::Xml)
    ]
}

fn pairs() -> impl Strategy<Value = Vec<(String, String)>> {
    proptest::collection::vec((name(), value()), 0..8)
}

/// JSON object keys are unique, so a JSON body takes the last of each.
fn unique(list: &[(String, String)]) -> Vec<(String, String)> {
    let mut seen = BTreeMap::new();
    for (n, v) in list {
        seen.insert(n.clone(), v.clone());
    }
    seen.into_iter().collect()
}

/// Every id with the value found there, in order.
fn id_values(extraction: &Extraction) -> Vec<(String, String)> {
    extraction
        .points
        .iter()
        .map(|p| (p.id.to_string(), p.value.clone()))
        .collect()
}

/// A permutation of `list` that keeps the order among items of one name.
fn reorder(list: &[(String, String)], keys: &[u8]) -> Vec<(String, String)> {
    let mut order: Vec<usize> = (0..list.len()).collect();
    order.sort_by_key(|&n| keys.get(n).copied().unwrap_or(0));
    let mut groups: BTreeMap<&str, std::collections::VecDeque<&(String, String)>> = BTreeMap::new();
    for item in list {
        groups.entry(item.0.as_str()).or_default().push_back(item);
    }
    order
        .iter()
        .filter_map(|&n| {
            groups
                .get_mut(list[n].0.as_str())
                .and_then(std::collections::VecDeque::pop_front)
        })
        .cloned()
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Changing every value changes no id.
    #[test]
    fn ids_are_invariant_under_value_changes(
        query in pairs(),
        cookies in pairs(),
        body in pairs(),
        kind in kind(),
        other in value(),
    ) {
        let body = if matches!(kind, BodyKind::Json) { unique(&body) } else { body };
        let changed = |list: &[(String, String)]| -> Vec<(String, String)> {
            list.iter().map(|(n, v)| (n.clone(), format!("{other}{v}x"))).collect()
        };
        let a = build(&query, &cookies, &body, kind);
        let b = build(&changed(&query), &changed(&cookies), &changed(&body), kind);
        prop_assert_eq!(ids(&a), ids(&b));
        for id in ids(&a).iter().chain(ids(&b).iter()) {
            prop_assert!(!id.contains("ZQVALUEMARK"), "a value reached an id: {}", id);
        }
    }

    /// Reordering parameters keeps the set of ids; keeping the order among
    /// one name's copies also keeps every id's value.
    #[test]
    fn ids_are_invariant_under_parameter_order(
        query in pairs(),
        cookies in pairs(),
        body in pairs(),
        keys in proptest::collection::vec(any::<u8>(), 8),
        kind in prop_oneof![Just(BodyKind::Form), Just(BodyKind::Xml)],
    ) {
        let a = build(&query, &cookies, &body, kind);
        let b = build(&reorder(&query, &keys), &reorder(&cookies, &keys), &reorder(&body, &keys), kind);
        let mut va = id_values(&a);
        let mut vb = id_values(&b);
        va.sort();
        vb.sort();
        // XML ids count position among same-named siblings, which the
        // reorder keeps; attributes are per element.
        prop_assert_eq!(va, vb);
    }

    /// Any bytes: no panic, the cap holds, ids are valid and never hold a
    /// value, spans lie inside their part, and the result is the same twice.
    #[test]
    fn arbitrary_bytes(
        method in proptest::collection::vec(any::<u8>(), 0..8),
        target in proptest::collection::vec(any::<u8>(), 0..64),
        header_values in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..48), 0..4),
        body in proptest::collection::vec(any::<u8>(), 0..256),
        content_type in prop_oneof![
            Just("application/json"),
            Just("application/xml"),
            Just(FORM),
            Just("multipart/form-data; boundary=b"),
            Just("text/plain"),
            Just(""),
        ],
    ) {
        let mut hs = Headers::new();
        hs.push("Content-Type", content_type);
        for (n, v) in header_values.iter().enumerate() {
            let name = ["Cookie", "User-Agent", "Referer", "X-Forwarded-For"][n % 4];
            hs.push(name, v.clone());
        }
        let parts = Parts { method: &method, target: &target, headers: &hs, body: &body };
        let options = Options { session_cookies: vec!["a".to_owned()], ..Options::default() };
        let one = extract(&parts, &options);
        let two = extract(&parts, &options);
        prop_assert_eq!(&one, &two);
        prop_assert!(one.points.len() <= MAX_POINTS);
        let input = shape::Input::new(&method, "http", "", 0, &target);
        for point in &one.points {
            prop_assert!(point.id.as_str().parse::<PointId>().is_ok(), "{}", point.id);
            prop_assert_eq!(&PointId::of(point.location, &point.address), &point.id);
            if let Some(span) = point.span {
                let len = match span.part {
                    Part::Path => input.path.len(),
                    Part::Query => input.query.map_or(0, <[u8]>::len),
                    Part::Body => body.len(),
                };
                prop_assert!(span.start <= span.end && span.end <= len, "{:?}", span);
            }
        }
    }

    /// Bodies with many leaves and many cookies stay within the cap.
    #[test]
    fn the_cap_is_never_exceeded(
        cookies in 0usize..700,
        leaves in 0usize..700,
        attributes in 0usize..3,
    ) {
        let cookie: String = (0..cookies).fold(String::new(), |mut s, n| {
            let _ = write!(s, "c{n}=1;");
            s
        });
        let xml: String = (0..leaves).fold(String::from("<r>"), |mut s, n| {
            s.push_str("<i");
            for a in 0..attributes {
                let _ = write!(s, " a{a}=\"{n}\"");
            }
            s.push_str(">x</i>");
            s
        }) + "</r>";
        let out = run_with(
            "POST",
            "/a/b/c",
            &[("Cookie", &cookie), ("Content-Type", "application/xml")],
            xml.as_bytes(),
            &Options::default(),
        );
        prop_assert!(out.points.len() <= MAX_POINTS);
        // With no leaves the body is `<r></r>`: an empty element is itself a
        // point, so the root counts once (bn-2n7z).
        let from_xml = if leaves == 0 { 1 } else { leaves * (1 + attributes) };
        let others = 3 + cookies + Options::default().headers.len();
        let wanted = others + from_xml;
        // A document that does not fit lists no XML point (th-2mfpw1).
        let expected = if wanted > MAX_POINTS { others.min(MAX_POINTS) } else { wanted };
        prop_assert_eq!(out.points.len(), expected);
        prop_assert!(out.points.len() <= MAX_POINTS);
        prop_assert_eq!(out.notes.contains(&Note::Cap), wanted > MAX_POINTS);
    }
}
