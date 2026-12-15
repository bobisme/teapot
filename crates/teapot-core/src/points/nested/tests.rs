//! Nested points: the acceptance cases of bn-1cea, the id vectors, the
//! evidence and round-trip rules, the limits, and properties (write of the
//! original gives the original request; ids stable under value changes;
//! any bytes: no panic, deterministic).

use std::fmt::Write as _;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

use super::*;
use crate::flow::Headers;
use crate::points::{Extraction, Note, Options, Parts, PointClass, extract};

/// One request: a target, header fields in order, a body.
#[derive(Debug, Clone)]
struct Req {
    target: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Req {
    fn cookie(name: &str, value: &str) -> Self {
        Self {
            target: "/".to_owned(),
            headers: vec![("Cookie".to_owned(), format!("{name}={value}"))],
            body: String::new(),
        }
    }

    fn header_list(&self) -> Headers {
        let mut out = Headers::new();
        for (name, value) in &self.headers {
            out.push(name.as_bytes(), value.as_bytes());
        }
        out
    }

    fn extract(&self) -> Extraction {
        let headers = self.header_list();
        extract(
            &Parts {
                method: b"POST",
                target: self.target.as_bytes(),
                headers: &headers,
                body: self.body.as_bytes(),
            },
            &options(),
        )
    }

    /// The bytes of the request as sent.
    fn wire(&self) -> Vec<u8> {
        let mut out = format!("POST {} HTTP/1.1\r\n", self.target);
        for (name, value) in &self.headers {
            let _ = write!(out, "{name}: {value}\r\n");
        }
        out.push_str("\r\n");
        out.push_str(&self.body);
        out.into_bytes()
    }

    /// This request with the value of a cookie or `X-Data` point replaced
    /// (the raw value: neither location decodes). What bn-3ig5's writer
    /// does for these two locations.
    fn with(&self, point: &Point, value: &str) -> Self {
        let mut out = self.clone();
        let Address::Name { name, occurrence } = &point.address else {
            panic!("tests write cookies and headers only: {}", point.id);
        };
        match point.location {
            Location::Cookie => {
                let mut seen = 0;
                for (field, list) in &mut out.headers {
                    if !field.eq_ignore_ascii_case("cookie") {
                        continue;
                    }
                    let pairs: Vec<String> = list
                        .split(';')
                        .map(|pair| {
                            let trimmed = pair.trim();
                            match trimmed.split_once('=') {
                                Some((n, _)) if n.trim() == name => {
                                    seen += 1;
                                    if seen - 1 == *occurrence {
                                        return format!("{n}={value}");
                                    }
                                    trimmed.to_owned()
                                }
                                _ => trimmed.to_owned(),
                            }
                        })
                        .collect();
                    *list = pairs.join("; ");
                }
            }
            Location::Header => {
                let field = out
                    .headers
                    .iter_mut()
                    .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                    .nth(*occurrence)
                    .expect("header");
                field.1 = value.to_owned();
            }
            other => panic!("not written by the tests: {other}"),
        }
        out
    }
}

fn options() -> Options {
    Options {
        headers: vec!["X-Data".to_owned()],
        session_cookies: Vec::new(),
    }
}

fn find<'a>(extraction: &'a Extraction, id: &str) -> &'a Point {
    extraction
        .points
        .iter()
        .find(|p| p.id.as_str() == id)
        .unwrap_or_else(|| panic!("no point {id} in {:?}", nested_ids(extraction)))
}

fn nested_ids(extraction: &Extraction) -> Vec<String> {
    extraction
        .points
        .iter()
        .filter(|p| p.location == Location::Nested)
        .map(|p| p.id.to_string())
        .collect()
}

/// Writes `payload` at `id` through every link and returns the request.
fn write(req: &Req, id: &str, payload: &str, options: WriteOptions) -> Req {
    let out = req.extract();
    let point = find(&out, id);
    let rw = rewrite(&out.points, point, payload, options).expect("rewrite");
    req.with(rw.outermost, &rw.value)
}

fn cookie_value(req: &Req) -> String {
    let (_, list) = &req.headers[0];
    list.split_once('=').expect("pair").1.to_owned()
}

// ---- acceptance ----------------------------------------------------------------

/// bn-1cea criterion 1: JSON inside base64 inside a cookie yields its
/// leaves; writing `'` into a leaf gives a cookie that decodes to the
/// edited JSON with the original padding style (and alphabet).
#[test]
fn json_in_base64_in_a_cookie_writes_with_the_original_padding() {
    type Decode = fn(&str) -> Vec<u8>;
    let doc = r#"{"id":7,"role":"admin"}"#;
    let edited = r#"{"id":7,"role":"'"}"#;
    let cases: [(&str, String, Decode); 2] = [
        ("standard padded", STANDARD.encode(doc), |t| {
            STANDARD.decode(t).expect("standard padded")
        }),
        ("url-safe unpadded", URL_SAFE_NO_PAD.encode(doc), |t| {
            URL_SAFE_NO_PAD.decode(t).expect("url-safe unpadded")
        }),
    ];
    for (what, encoded, decode) in cases {
        let req = Req::cookie("data", &encoded);
        let out = req.extract();
        assert_eq!(
            nested_ids(&out),
            [
                "p1:cookie:data>base64>json:$.id",
                "p1:cookie:data>base64>json:$.role"
            ],
            "{what}"
        );
        let role = find(&out, "p1:cookie:data>base64>json:$.role");
        assert_eq!(role.value, "admin");
        assert_eq!(role.name, "data>base64>$.role");
        assert_eq!(role.class, PointClass::Cookie);
        assert_eq!(find(&out, "p1:cookie:data>base64>json:$.id").value, "7");

        let written = write(
            &req,
            "p1:cookie:data>base64>json:$.role",
            "'",
            WriteOptions::default(),
        );
        let value = cookie_value(&written);
        assert_eq!(decode(&value), edited.as_bytes(), "{what}: {value}");
        // 19 bytes need padding: written only when the original had it.
        assert_eq!(value.ends_with("=="), what == "standard padded", "{what}");
        if what != "standard padded" {
            assert!(!value.contains('='), "{what}: {value}");
        }
        // The edited request reads back with the payload at the same id.
        let again = written.extract();
        assert_eq!(find(&again, "p1:cookie:data>base64>json:$.role").value, "'");
    }
}

/// The alphabet survives: a value that shows `-`/`_` is written URL-safe,
/// one that shows `+`/`/` standard.
#[test]
fn the_alphabet_of_the_original_is_kept() {
    // `{"k":"??>"}`: `?` and `>` give `/` and `+` (standard) or `_` and `-`.
    let doc = r#"{"k":"??>>","n":1}"#;
    for (encoded, url_safe) in [(STANDARD.encode(doc), false), (URL_SAFE.encode(doc), true)] {
        assert_ne!(
            encoded.contains('-') || encoded.contains('_'),
            !url_safe,
            "{encoded}"
        );
        let req = Req::cookie("d", &encoded);
        let written = write(
            &req,
            "p1:cookie:d>base64>json:$.k",
            "???>>>",
            WriteOptions::default(),
        );
        let value = cookie_value(&written);
        let (doc, alphabet) = b64::decode(&value, 1 << 20).expect("base64");
        assert_eq!(doc, br#"{"k":"???>>>","n":1}"#.to_vec());
        let wanted = if url_safe {
            b64::Alphabet::UrlSafe
        } else {
            b64::Alphabet::Standard
        };
        assert_eq!(alphabet, wanted, "{value}");
        // An original that needed no padding: standard is written padded,
        // URL-safe unpadded (module doc, "Styles").
        assert_eq!(value.ends_with('='), !url_safe, "{value}");
    }
}

/// bn-1cea criterion 2: a value that does not round-trip is not offered.
#[test]
fn values_that_do_not_round_trip_are_not_offered() {
    let doc = r#"{"role":"admin"}"#;
    let good = STANDARD.encode(doc);
    // Non-zero trailing bits: decodes to the same bytes, encodes otherwise.
    let mut bits = good.trim_end_matches('=').to_owned();
    let last = bits.pop().expect("char");
    let next = match last {
        'Q' => 'R',
        'R' => 'S',
        'g' => 'h',
        'w' => 'x',
        other => panic!("unexpected tail {other}"),
    };
    bits.push(next);
    let url = "%7B%22role%22%3A%22admin%22%7D";
    let claims = r#"{"sub":"1"}"#;
    assert_eq!(URL_SAFE_NO_PAD.encode(claims).len() % 4, 3);
    let jwt_padded = format!(
        "{}.{}=.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256"}"#),
        URL_SAFE_NO_PAD.encode(claims),
        URL_SAFE_NO_PAD.encode(b"sig")
    );
    for (what, value) in [
        ("trailing bits", bits.clone()),
        ("mixed hex case", url.replacen("%7B", "%7b", 1)),
        (
            "byte both escaped and literal",
            "%7B%22role%22%3A%22a{%22%7D".to_owned(),
        ),
        ("bare percent", "%7B%22role%22%3A%22100%%22%7D".to_owned()),
        ("padding a JWT never has", jwt_padded),
        ("too much padding", format!("{good}==")),
    ] {
        let out = Req::cookie("d", &value).extract();
        assert!(
            nested_ids(&out).is_empty(),
            "{what}: {:?}",
            nested_ids(&out)
        );
    }
    // The good forms are offered, so the cases above fail on their flaw.
    assert_eq!(nested_ids(&Req::cookie("d", &good).extract()).len(), 1);
    assert_eq!(
        nested_ids(&Req::cookie("d", url).extract()),
        ["p1:cookie:d>text>json:$.role"]
    );
    let jwt_good = jwt(claims);
    assert_eq!(
        nested_ids(&Req::cookie("d", &jwt_good).extract()),
        ["p1:cookie:d>jwt>json:$.sub"]
    );
}

/// Values that decode to nothing structured give no nested points: a wrong
/// guess would make garbage points.
#[test]
fn no_guessing_without_evidence() {
    for value in [
        "admin",
        "username",     // valid base64, decodes to binary
        "dXNlcg==",     // base64 of `user`: text, no structure
        "eyJhIjoxfQ.",  // base64 of `{"a":1}` and a dot: not a JWT
        "a=b&c=d",      // a plain value is never read as a form
        "abc%3D%3D",    // one URL-encoded pair: a value with `=`, not a form
        "mark%3Dx",     // the same
        "dXNlcg%3D%3D", // URL-encoded base64 of `user`: not the field `dXNlcg`
        "%41%42",       // url of `AB`: text, no structure
        "W10=",         // base64 of `[]`: JSON, no leaf
        "e30.e30.",     // a JWT with an empty payload: no leaf
        "PGI+PC9i",     // base64 of `<b></b` (cut): not well formed
        "1234",         // base64 of binary
    ] {
        let out = Req::cookie("d", value).extract();
        assert!(
            nested_ids(&out).is_empty(),
            "{value}: {:?}",
            nested_ids(&out)
        );
    }
}

/// bn-1yzh: a JWT whose claims or header have a key twice gives no JWT
/// point (a server may read either value) and a `jwt-refused` note, also
/// inside another encoding. The same token with each key once gives its
/// points and no note.
#[test]
fn a_jwt_with_a_duplicate_key_gives_no_point_and_a_note() {
    let header = |h: &str, claims: &str| {
        format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(h),
            URL_SAFE_NO_PAD.encode(claims),
            URL_SAFE_NO_PAD.encode(b"sig")
        )
    };
    let dup_claims = jwt(r#"{"sub":"alice","sub":"admin"}"#);
    let dup_header = header(r#"{"alg":"HS256","alg":"none"}"#, r#"{"sub":"alice"}"#);
    let wrapped = STANDARD.encode(json!({ "t": dup_claims }).to_string());
    for (what, value) in [
        ("duplicate claim", dup_claims.as_str()),
        ("duplicate header key", dup_header.as_str()),
    ] {
        let out = Req::cookie("d", value).extract();
        assert!(
            nested_ids(&out).is_empty(),
            "{what}: {:?}",
            nested_ids(&out)
        );
        assert_eq!(out.notes, [Note::JwtRefusedDuplicateKey], "{what}");
        // bn-1u5ys: the note is the reader's word, and the extraction
        // keeps the refusal to say why.
        let refusal = out.jwt_refused.expect("the refusal");
        assert_eq!(Note::JwtRefusedDuplicateKey.as_str(), refusal.reason());
        assert_eq!(refusal.reason(), "jwt-refused-duplicate-key");
    }
    // Inside base64 JSON: the outer point stays, the JWT gives none.
    let out = Req::cookie("d", &wrapped).extract();
    assert_eq!(nested_ids(&out), ["p1:cookie:d>base64>json:$.t"]);
    assert_eq!(out.notes, [Note::JwtRefusedDuplicateKey]);
    // Each key once: the points, and no note.
    let out = Req::cookie("d", &jwt(r#"{"sub":"alice","role":"admin"}"#)).extract();
    assert_eq!(
        nested_ids(&out),
        ["p1:cookie:d>jwt>json:$.role", "p1:cookie:d>jwt>json:$.sub"]
    );
    assert!(out.notes.is_empty(), "{:?}", out.notes);
    assert_eq!(out.jwt_refused, None);
}

/// bn-1cea criterion 2: four layers stop at three.
#[test]
fn four_layers_stop_at_three() {
    let mut value = STANDARD.encode(r#"{"d":"4"}"#);
    for key in ["c", "b", "a"] {
        value = STANDARD.encode(json!({ key: value }).to_string());
    }
    let out = Req::cookie("x", &value).extract();
    assert_eq!(
        nested_ids(&out),
        [
            "p1:cookie:x>base64>json:$.a",
            "p1:cookie:x>base64>json:$.a>base64>json:$.b",
            "p1:cookie:x>base64>json:$.a>base64>json:$.b>base64>json:$.c",
        ]
    );
    let third = find(
        &out,
        "p1:cookie:x>base64>json:$.a>base64>json:$.b>base64>json:$.c",
    );
    assert_eq!(depth(&third.address), MAX_NESTED_DEPTH);
    assert!(
        !out.notes.contains(&Note::Cap),
        "the depth limit is not a cut"
    );
    // Writing three levels down re-encodes all three.
    let req = Req::cookie("x", &value);
    let written = write(
        &req,
        "p1:cookie:x>base64>json:$.a>base64>json:$.b>base64>json:$.c",
        "'",
        WriteOptions::default(),
    );
    let again = written.extract();
    assert_eq!(
        find(
            &again,
            "p1:cookie:x>base64>json:$.a>base64>json:$.b>base64>json:$.c"
        )
        .value,
        "'"
    );
}

// ---- encodings and structures ---------------------------------------------------

fn jwt(payload: &str) -> String {
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(payload),
        URL_SAFE_NO_PAD.encode(b"0123456789abcdef0123456789abcdef")
    )
}

/// The id vectors of the module doc.
#[test]
fn id_vectors() {
    let b64_json = STANDARD.encode(r#"{"role":"user"}"#);
    let url_b64 = STANDARD
        .encode(r#"{"a":"bb"}"#)
        .replace('=', "%3D")
        .replace('+', "%2B");
    assert!(url_b64.contains('%'), "{url_b64}");
    let two = STANDARD.encode(json!({"inner": STANDARD.encode(r#"{"x":1}"#)}).to_string());
    let cases: [(Req, &str, &str); 7] = [
        (
            Req::cookie("data", &b64_json),
            "p1:cookie:data>base64>json:$.role",
            "user",
        ),
        (
            Req::cookie("t", &url_b64),
            "p1:cookie:t>base64>json:$.a",
            "bb",
        ),
        (
            Req::cookie("jwt", &jwt(r#"{"sub":"42"}"#)),
            "p1:cookie:jwt>jwt>json:$.sub",
            "42",
        ),
        (
            Req {
                target: "/".to_owned(),
                headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
                body: r#"{"data":"{\"role\":1}"}"#.to_owned(),
            },
            "p1:json:$.data>text>json:$.role",
            "1",
        ),
        (
            Req {
                target: format!(
                    "/?s={}",
                    STANDARD
                        .encode("<r><id>1</id></r>")
                        .replace('=', "%3D")
                        .replace('+', "%2B")
                ),
                headers: Vec::new(),
                body: String::new(),
            },
            "p1:query:s>base64>xml:/r/id",
            "1",
        ),
        (
            Req::cookie("prefs", "lang%3Den%26theme%3Ddark"),
            "p1:cookie:prefs>text>form:theme",
            "dark",
        ),
        (
            Req::cookie("d", &two),
            "p1:cookie:d>base64>json:$.inner>base64>json:$.x",
            "1",
        ),
    ];
    for (req, id, value) in cases {
        let out = req.extract();
        let point = find(&out, id);
        assert_eq!(point.value, value, "{id}");
        assert_eq!(point.location, Location::Nested);
        assert_eq!(
            id.parse::<PointId>().map(|p| p.to_string()),
            Ok(id.to_owned())
        );
        assert_eq!(PointId::of(point.location, &point.address), point.id);
        // Writing the original value back changes nothing; a payload is
        // read back at the same id (the JSON body and query are bn-3ig5's
        // to write, so only the value is checked for them).
        let rw = rewrite(&out.points, point, value, WriteOptions { jwt: true }).expect(id);
        assert_eq!(rw.value, rw.outermost.value, "{id}");
    }
}

#[test]
fn a_jwt_payload_is_read_only_and_its_signature_is_no_point() {
    let token = jwt(r#"{"exp":1700000000,"role":"user","sub":"42"}"#);
    let req = Req::cookie("session", &token);
    let out = req.extract();
    assert_eq!(
        nested_ids(&out),
        [
            "p1:cookie:session>jwt>json:$.exp",
            "p1:cookie:session>jwt>json:$.role",
            "p1:cookie:session>jwt>json:$.sub",
        ],
        "the payload's claims only: no header, no signature"
    );
    let role = find(&out, "p1:cookie:session>jwt>json:$.role");
    assert!(read_only(role));
    assert!(!read_only(find(&out, "p1:cookie:session")));
    let refused = rewrite(&out.points, role, "admin", WriteOptions::default());
    assert!(
        matches!(refused, Err(WriteError::ReadOnly { .. })),
        "{refused:?}"
    );
    let text = refused.expect_err("refused").to_string();
    assert!(!text.contains("user") && !text.contains(&token), "{text}");

    let written = write(
        &req,
        "p1:cookie:session>jwt>json:$.role",
        "admin",
        WriteOptions { jwt: true },
    );
    let new = cookie_value(&written);
    let (old_parts, new_parts): (Vec<&str>, Vec<&str>) =
        (token.split('.').collect(), new.split('.').collect());
    assert_eq!(new_parts[0], old_parts[0], "the header is kept");
    assert_eq!(new_parts[2], old_parts[2], "the signature is kept");
    assert_eq!(
        URL_SAFE_NO_PAD.decode(new_parts[1]).expect("payload"),
        br#"{"exp":1700000000,"role":"admin","sub":"42"}"#.to_vec()
    );
}

#[test]
fn percent_encoded_form_and_json_keep_their_style() {
    // URL-encoded form in a cookie.
    let req = Req::cookie("prefs", "lang%3Den%26theme%3Ddark%26theme%3Dlight");
    let out = req.extract();
    assert_eq!(
        nested_ids(&out),
        [
            "p1:cookie:prefs>text>form:lang",
            "p1:cookie:prefs>text>form:theme",
            "p1:cookie:prefs>text>form:theme#1",
        ]
    );
    let written = write(
        &req,
        "p1:cookie:prefs>text>form:theme#1",
        "a b'&",
        WriteOptions::default(),
    );
    assert_eq!(
        cookie_value(&written),
        "lang%3Den%26theme%3Ddark%26theme%3Da%2520b%2527%2526"
    );
    assert_eq!(
        find(&written.extract(), "p1:cookie:prefs>text>form:theme#1").value,
        "a b'&"
    );

    // Lower-case hex and literal bytes are kept.
    let req = Req::cookie("d", "{%22a%22:%22b%22}");
    let written = write(
        &req,
        "p1:cookie:d>text>json:$.a",
        "x\"y",
        WriteOptions::default(),
    );
    assert_eq!(cookie_value(&written), "{%22a%22:%22x%5C%22y%22}");
    let req = Req::cookie("d", "%7b%22a%22%3a%22b%22%7d");
    let written = write(
        &req,
        "p1:cookie:d>text>json:$.a",
        "'",
        WriteOptions::default(),
    );
    assert_eq!(cookie_value(&written), "%7b%22a%22%3a%22%27%22%7d");
}

/// Siblings kept (module doc, bn-34au): a URL-encoded form or XML is read
/// on the evidence of a `%XX`; a write that takes the last one away would
/// make the next extraction read plain text and lose the points beside
/// the written one, so it is refused. A payload that needs an escape, a
/// write that leaves another escape, and the own value are written.
#[test]
fn a_write_that_would_lose_the_points_beside_it_is_refused() {
    for (value, id, sibling) in [
        (
            "a=1&b=%40",
            "p1:cookie:c>text>form:b",
            "p1:cookie:c>text>form:a",
        ),
        (
            "<r><a>%40</a><b>1</b></r>",
            "p1:cookie:c>text>xml:/r/a",
            "p1:cookie:c>text>xml:/r/b",
        ),
    ] {
        let req = Req::cookie("c", value);
        let out = req.extract();
        let point = find(&out, id);
        for payload in ["", "1", "abc"] {
            let error =
                rewrite(&out.points, point, payload, WriteOptions::default()).expect_err(payload);
            assert!(
                matches!(&error, WriteError::ContainerChanges { id } if id.as_str() == "p1:cookie:c"),
                "{error:?}"
            );
            assert!(!format!("{error}").contains("%40"), "{error}");
        }
        let written = write(&req, id, "x y", WriteOptions::default());
        let again = written.extract();
        assert_eq!(find(&again, id).value, "x y");
        find(&again, sibling);
        let own = rewrite(&out.points, point, &point.value, WriteOptions::default()).expect("own");
        assert_eq!(own.value, value);
    }
    // The escape is the sibling's: taking the written leaf's away is fine.
    let req = Req::cookie("c", "a=%40&b=1");
    let written = write(&req, "p1:cookie:c>text>form:b", "", WriteOptions::default());
    assert_eq!(cookie_value(&written), "a=%40&b=");
    assert_eq!(
        nested_ids(&written.extract()),
        ["p1:cookie:c>text>form:a", "p1:cookie:c>text>form:b"]
    );
}

#[test]
fn base64_xml_and_json_in_a_json_string() {
    // Base64 XML in a header: a text leaf and an attribute; `<a/>` is none.
    let xml = r#"<r lang="en"><id>1</id><e/></r>"#;
    let req = Req {
        target: "/".to_owned(),
        headers: vec![("X-Data".to_owned(), STANDARD.encode(xml))],
        body: String::new(),
    };
    let out = req.extract();
    assert_eq!(
        nested_ids(&out),
        [
            "p1:header:x-data>base64>xml:/r/@lang",
            "p1:header:x-data>base64>xml:/r/id"
        ]
    );
    let written = write(
        &req,
        "p1:header:x-data>base64>xml:/r/id",
        "<'&>",
        WriteOptions::default(),
    );
    assert_eq!(
        STANDARD.decode(&written.headers[0].1).expect("b64"),
        br#"<r lang="en"><id>&lt;&apos;&amp;&gt;</id><e/></r>"#.to_vec()
    );

    // JSON in a JSON string, and a number leaf written as JSON or a string.
    let req = Req::cookie("d", &STANDARD.encode(r#"{"n":1,"s":"{\"k\":true}"}"#));
    let out = req.extract();
    assert_eq!(
        nested_ids(&out),
        [
            "p1:cookie:d>base64>json:$.n",
            "p1:cookie:d>base64>json:$.s",
            "p1:cookie:d>base64>json:$.s>text>json:$.k",
        ]
    );
    let doc = |req: &Req| {
        String::from_utf8(STANDARD.decode(cookie_value(req)).expect("b64")).expect("utf-8")
    };
    let w = write(
        &req,
        "p1:cookie:d>base64>json:$.n",
        "-1",
        WriteOptions::default(),
    );
    assert_eq!(doc(&w), r#"{"n":-1,"s":"{\"k\":true}"}"#);
    let w = write(
        &req,
        "p1:cookie:d>base64>json:$.n",
        "1'",
        WriteOptions::default(),
    );
    assert_eq!(doc(&w), r#"{"n":"1'","s":"{\"k\":true}"}"#);
    let w = write(
        &req,
        "p1:cookie:d>base64>json:$.s>text>json:$.k",
        "'",
        WriteOptions::default(),
    );
    assert_eq!(doc(&w), r#"{"n":1,"s":"{\"k\":\"'\"}"}"#);
}

#[test]
fn writing_the_original_keeps_escapes() {
    // An escaped `A` (backslash, u, 0041) and `\/`: a re-serialisation
    // would drop both.
    let doc = format!(r#"{{"a":"{}0041\/","b":1.50}}"#, '\\'.to_string() + "u");
    let escape = String::from('\\') + "u0041";
    assert!(doc.contains(&escape), "{doc}");
    let req = Req::cookie("d", &STANDARD.encode(&doc));
    let out = req.extract();
    assert_eq!(find(&out, "p1:cookie:d>base64>json:$.a").value, "A/");
    assert_eq!(find(&out, "p1:cookie:d>base64>json:$.b").value, "1.50");
    for id in ["p1:cookie:d>base64>json:$.a", "p1:cookie:d>base64>json:$.b"] {
        let point = find(&out, id);
        let rw = rewrite(&out.points, point, &point.value, WriteOptions::default()).expect(id);
        assert_eq!(rw.value, rw.outermost.value, "{id}");
    }
}

#[test]
fn rewrite_errors_name_ids_never_values() {
    let req = Req::cookie("d", &STANDARD.encode(r#"{"secret":"hunter2"}"#));
    let out = req.extract();
    let top = find(&out, "p1:cookie:d");
    assert!(matches!(
        rewrite(&out.points, top, "x", WriteOptions::default()),
        Err(WriteError::NotNested { .. })
    ));
    let point = find(&out, "p1:cookie:d>base64>json:$.secret");
    let missing = rewrite(&[], point, "x", WriteOptions::default()).expect_err("missing");
    assert!(matches!(missing, WriteError::OuterMissing { .. }));
    // The holder's value changed under the point: stale, not a guess.
    let mut points = out.points.clone();
    points[0].value = "not base64!".to_owned();
    let stale = rewrite(&points, point, "x", WriteOptions::default()).expect_err("stale");
    assert!(matches!(stale, WriteError::Stale { .. }), "{stale:?}");
    let mut odd = point.clone();
    if let Address::Nested { encoding, .. } = &mut odd.address {
        *encoding = "rot13".to_owned();
    }
    let unknown = rewrite(&out.points, &odd, "x", WriteOptions::default()).expect_err("unknown");
    assert!(matches!(unknown, WriteError::UnknownEncoding { .. }));
    for error in [missing, stale, unknown] {
        let text = format!("{error} {error:?}");
        assert!(!text.contains("hunter2"), "{text}");
    }
    // Debug of points and of a rewrite never holds a value.
    let rw = rewrite(&out.points, point, "payload-zq", WriteOptions::default()).expect("ok");
    let text = format!("{out:?} {rw:?}");
    assert!(
        !text.contains("hunter2") && !text.contains("payload-zq"),
        "{text}"
    );
    let json = serde_json::to_string(point).expect("json");
    assert!(!json.contains("hunter2"), "{json}");
}

#[test]
fn nested_points_stay_within_the_cap() {
    // 600 leaves inside one cookie: the request's own points first, then
    // nested ones up to the cap, noted.
    let mut map = Map::new();
    for n in 0..600 {
        map.insert(format!("k{n:03}"), Value::from(n));
    }
    let value = STANDARD.encode(Value::Object(map).to_string());
    let req = Req {
        target: "/a/b?q=1".to_owned(),
        headers: vec![("Cookie".to_owned(), format!("d={value}; e=1"))],
        body: String::new(),
    };
    let out = req.extract();
    assert_eq!(out.points.len(), MAX_POINTS);
    assert!(out.notes.contains(&Note::Cap));
    let own: Vec<_> = out
        .points
        .iter()
        .take_while(|p| p.location != Location::Nested)
        .map(|p| p.id.to_string())
        .collect();
    assert_eq!(
        own,
        [
            "p1:path:1",
            "p1:path:2",
            "p1:query:q",
            "p1:cookie:d",
            "p1:cookie:e",
            "p1:header:x-data"
        ]
    );
    assert!(
        out.points[own.len()..]
            .iter()
            .all(|p| p.location == Location::Nested)
    );

    // Exactly full: no note.
    let mut map = Map::new();
    for n in 0..(MAX_POINTS - 2) {
        map.insert(format!("k{n:03}"), Value::from(n));
    }
    let req = Req::cookie("d", &STANDARD.encode(Value::Object(map).to_string()));
    let out = req.extract();
    assert_eq!(
        out.points.len(),
        MAX_POINTS,
        "the cookie, the absent header and the leaves"
    );
    assert!(out.notes.is_empty(), "{:?}", out.notes);
}

#[test]
fn the_work_budget_stops_and_notes() {
    // A 60 KiB JSON document with many leaves, in many cookies: each leaf
    // costs a scan of its document, so the budget runs out before the cap.
    let mut map = Map::new();
    for n in 0..100 {
        map.insert(format!("k{n:03}"), Value::from("x".repeat(400)));
    }
    let value = STANDARD.encode(Value::Object(map).to_string());
    assert!(value.len() < MAX_POINT_VALUE - 4);
    let cookies: Vec<String> = (0..6).map(|n| format!("c{n}={value}")).collect();
    let req = Req {
        target: "/".to_owned(),
        headers: vec![("Cookie".to_owned(), cookies.join("; "))],
        body: String::new(),
    };
    let out = req.extract();
    assert!(out.points.len() < MAX_POINTS, "{}", out.points.len());
    assert!(out.notes.contains(&Note::Cap));
    let nested = nested_ids(&out).len();
    assert!((100..600).contains(&nested), "{nested}");
}

// ---- properties ------------------------------------------------------------------

/// How one layer is wrapped around a document.
#[derive(Debug, Clone, Copy)]
enum Wrap {
    B64 { url_safe: bool, padded: bool },
    Url,
    UrlB64,
    Jwt,
    Plain,
}

fn wrap_doc(doc: &str, how: Wrap) -> String {
    let b64 = |url_safe: bool, padded: bool| match (url_safe, padded) {
        (false, true) => STANDARD.encode(doc),
        (false, false) => STANDARD_NO_PAD.encode(doc),
        (true, true) => URL_SAFE.encode(doc),
        (true, false) => URL_SAFE_NO_PAD.encode(doc),
    };
    match how {
        Wrap::B64 { url_safe, padded } => b64(url_safe, padded),
        Wrap::Url => form_encode(doc),
        Wrap::UrlB64 => form_encode(&STANDARD.encode(doc)),
        Wrap::Jwt => jwt(doc),
        Wrap::Plain => doc.to_owned(),
    }
}

/// A wrap for the outermost layer (a cookie value: no `;`, no space).
fn outer_wrap() -> impl Strategy<Value = Wrap> {
    prop_oneof![
        (any::<bool>(), any::<bool>())
            .prop_map(|(url_safe, padded)| Wrap::B64 { url_safe, padded }),
        Just(Wrap::Url),
        Just(Wrap::UrlB64),
        Just(Wrap::Jwt),
    ]
}

fn inner_wrap() -> impl Strategy<Value = Wrap> {
    prop_oneof![outer_wrap(), Just(Wrap::Plain)]
}

/// A document of `leaves` (key, value) and, when `inner` is given, the key
/// `n` holding it; wrapped by `how`.
fn layer(leaves: &[(String, String)], inner: Option<String>, how: Wrap) -> String {
    let mut map = Map::new();
    for (key, value) in leaves {
        map.insert(key.clone(), Value::from(value.clone()));
    }
    if let Some(inner) = inner {
        map.insert("n".to_owned(), Value::from(inner));
    }
    wrap_doc(&Value::Object(map).to_string(), how)
}

/// A nested value: `levels` (outermost first) of wraps and leaves.
fn nested_value(levels: &[(Wrap, Vec<(String, String)>)]) -> String {
    let mut inner = None;
    for (how, leaves) in levels.iter().rev() {
        inner = Some(layer(leaves, inner, *how));
    }
    inner.unwrap_or_default()
}

fn levels(values: &'static str) -> impl Strategy<Value = Vec<(Wrap, Vec<(String, String)>)>> {
    let leaves = || {
        proptest::collection::btree_map("[a-m]{1,5}", values, 1..4)
            .prop_map(|m| m.into_iter().collect::<Vec<_>>())
    };
    (
        (outer_wrap(), leaves()),
        proptest::collection::vec((inner_wrap(), leaves()), 0..3),
    )
        .prop_map(|(first, rest)| std::iter::once(first).chain(rest).collect())
}

fn two_value_request(a: &str, b: &str) -> Req {
    Req {
        target: "/p".to_owned(),
        headers: vec![
            ("Cookie".to_owned(), format!("a=1; d={a}")),
            ("X-Data".to_owned(), b.to_owned()),
        ],
        body: String::new(),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// bn-1cea criterion 3: writing its original value at any nested point
    /// gives the original request bytes; and a payload written there reads
    /// back at the same id.
    #[test]
    fn writing_the_original_gives_the_original_request(
        a in levels("[ -~]{0,12}"),
        b in levels("[ -~]{0,12}"),
        payload in "[ -~]{0,16}",
    ) {
        let req = two_value_request(&nested_value(&a), &nested_value(&b));
        let out = req.extract();
        let nested: Vec<&Point> = out.points.iter().filter(|p| p.location == Location::Nested).collect();
        prop_assert!(!nested.is_empty());
        for point in nested {
            let rw = rewrite(&out.points, point, &point.value, WriteOptions { jwt: true })
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(req.with(rw.outermost, &rw.value).wire(), req.wire(), "{}", point.id);

            let rw = rewrite(&out.points, point, &payload, WriteOptions { jwt: true })
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let again = req.with(rw.outermost, &rw.value).extract();
            let back = again.points.iter().find(|p| p.id == point.id);
            prop_assert_eq!(back.map(|p| p.value.as_str()), Some(payload.as_str()), "{}", point.id);
        }
    }

    /// Changing every leaf value changes no nested id (values with a space
    /// decode to nothing, so the set of points is the same).
    #[test]
    fn nested_ids_are_stable_under_value_changes(
        a in levels("[a-z]{0,5} [a-z0-9]{0,5}"),
        suffix in "[a-z]{1,6}",
    ) {
        let changed: Vec<_> = a
            .iter()
            .map(|(how, leaves)| {
                (*how, leaves.iter().map(|(k, v)| (k.clone(), format!("{v}{suffix} ZQVALUE"))).collect())
            })
            .collect();
        let one = two_value_request(&nested_value(&a), "").extract();
        let two = two_value_request(&nested_value(&changed), "").extract();
        prop_assert_eq!(nested_ids(&one), nested_ids(&two));
        prop_assert!(nested_ids(&one).len() >= a.len());
        for id in nested_ids(&two) {
            prop_assert!(!id.contains("ZQVALUE"), "{}", id);
        }
    }

    /// Any bytes, raw or wrapped in base64 or percent-encoding: no panic,
    /// the cap holds, ids valid, the result is the same twice, and a write
    /// of any payload at any nested point does not panic.
    #[test]
    fn arbitrary_values_never_panic(
        raw in proptest::collection::vec(any::<u8>(), 0..200),
        how in 0usize..4,
        payload in ".{0,8}",
    ) {
        let text = String::from_utf8_lossy(&raw).into_owned();
        let value = match how {
            0 => text.replace([';', '\r', '\n'], ""),
            1 => STANDARD.encode(&raw),
            2 => form_encode(&text),
            _ => URL_SAFE_NO_PAD.encode(&raw),
        };
        let req = Req {
            target: "/".to_owned(),
            headers: vec![
                ("Cookie".to_owned(), format!("d={value}")),
                ("X-Data".to_owned(), STANDARD.encode(&text)),
            ],
            body: String::new(),
        };
        let one = req.extract();
        prop_assert_eq!(&one, &req.extract());
        prop_assert!(one.points.len() <= MAX_POINTS);
        for point in &one.points {
            prop_assert!(point.id.as_str().parse::<PointId>().is_ok(), "{}", point.id);
            if point.location == Location::Nested {
                prop_assert!(depth(&point.address) <= MAX_NESTED_DEPTH);
                let _ = rewrite(&one.points, point, &payload, WriteOptions { jwt: true });
            }
        }
    }
}
