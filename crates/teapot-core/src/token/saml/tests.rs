use base64::engine::general_purpose::STANDARD;

use super::*;
use crate::flow::Headers;

const NS: &str = "xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"";

fn response() -> String {
    format!(
        "<samlp:Response {NS} ID=\"r1\" Destination=\"https://sp.test/acs\" InResponseTo=\"req1\" IssueInstant=\"2026-12-01T10:00:00Z\">\
         <saml:Issuer>https://idp.test</saml:Issuer>\
         <samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>\
         <saml:Assertion ID=\"a1\"><saml:Issuer>https://idp.test</saml:Issuer>\
         <ds:Signature><ds:SignedInfo><ds:SignatureMethod Algorithm=\"rsa-sha256\"/><ds:Reference URI=\"#a1\"><ds:DigestMethod Algorithm=\"sha256\"/></ds:Reference></ds:SignedInfo><ds:SignatureValue>QUJD</ds:SignatureValue></ds:Signature>\
         <saml:Subject><saml:NameID Format=\"urn:x:emailAddress\">alice@example.test</saml:NameID>\
         <saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData Recipient=\"https://sp.test/acs\" NotOnOrAfter=\"2026-12-01T10:05:00Z\"/></saml:SubjectConfirmation></saml:Subject>\
         <saml:Conditions NotBefore=\"2026-12-01T09:59:00Z\" NotOnOrAfter=\"2026-12-01T10:05:00Z\"><saml:AudienceRestriction><saml:Audience>https://sp.test</saml:Audience></saml:AudienceRestriction></saml:Conditions>\
         <saml:AttributeStatement><saml:Attribute Name=\"role\"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>\
         </saml:Assertion></samlp:Response>"
    )
}

fn deflate(xml: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(xml).expect("write");
    e.finish().expect("finish")
}

fn query_message(xml: &str) -> String {
    format!(
        "/sso?SAMLRequest={}&RelayState=x",
        percent_encode(&STANDARD.encode(deflate(xml.as_bytes())))
    )
}

fn search_request(target: &str, body: Option<&[u8]>, form: bool) -> Search {
    let mut headers = Headers::default();
    if form {
        headers.push(
            &b"Content-Type"[..],
            &b"application/x-www-form-urlencoded"[..],
        );
    }
    find(
        Message {
            headers: &headers,
            target: Some(target.as_bytes()),
            body,
            body_whole: true,
            pending: false,
        },
        None,
    )
}

#[test]
fn redirect_binding_round_trips_byte_for_byte() {
    let target = query_message(&response());
    let found = search_request(&target, None, false);
    assert_eq!(found.candidates.len(), 1);
    let c = &found.candidates[0];
    assert_eq!(c.place.binding(), Binding::Redirect);
    let saml = c.decode().expect("decodes");
    assert!(saml.deflated);
    assert_eq!(saml.xml, response().as_bytes());
    assert_eq!(saml.encode(&saml.xml).expect("encode"), c.raw);
    // An edit is encoded in the same binding and decodes to the edit.
    let edited = response().replace("alice", "bob  ");
    let again = saml.encode(edited.as_bytes()).expect("encode");
    let back = Candidate {
        raw: again,
        ..c.clone()
    }
    .decode()
    .expect("decode");
    assert_eq!(back.xml, edited.as_bytes());
    assert!(back.deflated);
}

#[test]
fn post_binding_round_trips_byte_for_byte() {
    // base64 with line breaks and `+`, as one SP writes it.
    let xml = response();
    let b64 = STANDARD.encode(xml.as_bytes());
    let body = format!("SAMLResponse={}&RelayState=r", percent_encode(&b64));
    let found = search_request("/acs", Some(body.as_bytes()), true);
    let c = &found.candidates[0];
    assert_eq!(c.place.binding(), Binding::Post);
    let saml = c.decode().expect("decodes");
    assert!(!saml.deflated);
    assert_eq!(saml.xml, xml.as_bytes());
    assert_eq!(saml.encode(&saml.xml).expect("encode"), c.raw);
    let edited = xml.replace("admin", "root");
    let again = saml.encode(edited.as_bytes()).expect("encode");
    let back = Candidate {
        raw: again,
        ..c.clone()
    }
    .decode()
    .expect("decode");
    assert_eq!(back.xml, edited.as_bytes());
}

#[test]
fn a_response_page_form_is_found_and_kept_as_written() {
    let b64 = STANDARD.encode(response().as_bytes());
    let wrapped = b64
        .as_bytes()
        .chunks(76)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    let page = format!(
        "<html><body><form method=\"post\" action=\"https://sp.test/acs\"><input type=\"hidden\" name=\"SAMLResponse\" value=\"{wrapped}\"/></form></body></html>"
    );
    let headers = Headers::default();
    let req = Message {
        headers: &headers,
        target: Some(b"/sso"),
        body: None,
        body_whole: true,
        pending: false,
    };
    let resp = Message {
        headers: &headers,
        target: None,
        body: Some(page.as_bytes()),
        body_whole: true,
        pending: false,
    };
    let found = find(req, Some(resp));
    let c = &found.candidates[0];
    assert_eq!(c.place, Place::ResponsePage);
    let saml = c.decode().expect("decodes");
    assert_eq!(saml.xml, response().as_bytes());
    assert_eq!(saml.encode(&saml.xml).expect("encode"), wrapped);
}

#[test]
fn the_summary_names_the_message_signature_subject_conditions_and_audience() {
    let s = summarize(response().as_bytes()).expect("summary");
    assert_eq!(s.message_type, "Response");
    assert_eq!(s.destination.as_deref(), Some("https://sp.test/acs"));
    assert_eq!(
        s.status.as_deref(),
        Some("urn:oasis:names:tc:SAML:2.0:status:Success")
    );
    assert_eq!(s.signature_count, 1);
    assert_eq!(s.signatures[0].on, "Assertion");
    assert_eq!(s.signatures[0].references, ["#a1"]);
    let a = &s.assertions[0];
    assert_eq!(a.parent, "Response");
    assert_eq!(a.name_id.as_deref(), Some("alice@example.test"));
    assert_eq!(a.not_on_or_after.as_deref(), Some("2026-12-01T10:05:00Z"));
    assert_eq!(a.audiences, ["https://sp.test"]);
    assert_eq!(a.attributes, ["role"]);
    assert!(a.signed);
}

#[test]
fn a_prefix_for_another_namespace_is_not_saml() {
    let xml = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:evil\"><saml:Assertion ID=\"x\"/></samlp:Response>";
    let s = summarize(xml.as_bytes()).expect("summary");
    assert_eq!(s.assertion_count, 0);
}

#[test]
fn credentials_in_shown_text_are_masked() {
    let xml = response().replace(
        "https://idp.test</saml:Issuer>\
         <samlp:Status>",
        "https://idp.test/?api_key=SECRETVALUE1234567890&amp;password=hunter2</saml:Issuer><samlp:Status>",
    );
    let s = summarize(xml.as_bytes()).expect("summary");
    let shown = format!("{s:?}");
    assert!(shown.contains("[REDACTED]"), "{shown}");
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(!shown.contains("SECRETVALUE"), "{shown}");
    assert!(
        !shown.contains("QUJD"),
        "the signature value is never copied"
    );
}

#[test]
fn hostile_documents_are_refused_within_limits() {
    // Entity expansion and external entities: a DOCTYPE is refused whole.
    let bomb = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;\">]><r>&b;</r>";
    assert_eq!(summarize(bomb.as_bytes()), Err(SamlError::Dtd));
    let xxe = "<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>";
    assert_eq!(summarize(xxe.as_bytes()), Err(SamlError::Dtd));
    // Deep nesting, far past the limit and past what recursion survives.
    let deep = format!("{}{}", "<a>".repeat(100_000), "</a>".repeat(100_000));
    assert!(matches!(
        summarize(deep.as_bytes()),
        Err(SamlError::TooDeep | SamlError::TooManyNodes)
    ));
    let ok_deep = format!("{}{}", "<a>".repeat(MAX_DEPTH), "</a>".repeat(MAX_DEPTH));
    assert!(summarize(ok_deep.as_bytes()).is_ok());
    // Many nodes.
    let wide = format!("<r>{}</r>", "<a/>".repeat(MAX_NODES as usize + 10));
    assert_eq!(summarize(wide.as_bytes()), Err(SamlError::TooManyNodes));
    // A huge attribute.
    let big = format!("<r a=\"{}\"/>", "x".repeat(MAX_ATTRIBUTE + 1));
    assert_eq!(summarize(big.as_bytes()), Err(SamlError::AttributeTooLarge));
    // Not UTF-8, not XML.
    assert_eq!(summarize(b"<r>\xff</r>"), Err(SamlError::NotUtf8));
    assert_eq!(summarize(b"<r>"), Err(SamlError::NotXml));
}

#[test]
fn a_deflate_bomb_is_not_inflated() {
    let xml = format!("<r>{}</r>", " ".repeat(8 * 1024 * 1024));
    let raw = percent_encode(&STANDARD.encode(deflate(xml.as_bytes())));
    let c = Candidate {
        param: Param::Request,
        place: Place::RequestQuery,
        raw,
        query_signed: false,
        relay_state: false,
    };
    assert_eq!(c.decode(), Err(SamlError::TooLarge));
    let c = Candidate {
        raw: "!!!".into(),
        ..c
    };
    assert_eq!(c.decode(), Err(SamlError::NotBase64));
    let c = Candidate {
        raw: STANDARD.encode(b"\x07garbage that is not deflate"),
        ..c
    };
    assert_eq!(c.decode(), Err(SamlError::NotDeflate));
}

#[test]
fn the_search_notes_a_body_it_could_not_read_whole() {
    let headers = Headers::default();
    let req = Message {
        headers: &headers,
        target: Some(b"/"),
        body: Some(b"x"),
        body_whole: false,
        pending: false,
    };
    let found = find(req, None);
    assert_eq!(found.candidates.len(), 0);
    assert_eq!(found.gaps.len(), 1);
}

// Review cr-jco7cx round 1.

fn b64(xml: &str) -> String {
    percent_encode(&STANDARD.encode(xml.as_bytes()))
}

#[test]
fn a_long_url_password_is_masked_before_the_text_is_cut() {
    // th-2ascs3: cutting first dropped the `@` and showed the secret prefix.
    let secret = "S".repeat(300);
    let xml = response().replace(
        "<saml:Issuer>https://idp.test</saml:Issuer><samlp:Status>",
        &format!("<saml:Issuer>https://user:{secret}@idp.test</saml:Issuer><samlp:Status>"),
    );
    let s = summarize(xml.as_bytes()).expect("summary");
    let shown = format!("{s:?}");
    assert!(!shown.contains("SSSSSSSS"), "{shown}");
}

#[test]
fn a_cap_reached_is_a_gap_of_the_search() {
    // th-knto3p: nine messages; eight are listed and the search says so.
    let xml = response();
    let query: String = (0..9)
        .map(|i| format!("SAMLRequest={}", b64(&xml.replace("r1", &format!("r{i}")))))
        .collect::<Vec<_>>()
        .join("&");
    let found = search_request(&format!("/sso?{query}"), None, false);
    assert_eq!(found.candidates.len(), MAX_MESSAGES);
    assert_eq!(found.gaps.len(), 1, "{:?}", found.gaps);
    // Eight is complete.
    let query: String = (0..8)
        .map(|i| format!("SAMLRequest={}", b64(&xml.replace("r1", &format!("r{i}")))))
        .collect::<Vec<_>>()
        .join("&");
    assert_eq!(
        search_request(&format!("/sso?{query}"), None, false)
            .gaps
            .len(),
        0
    );
    // The same, as nine fields of a page, and the HTML reader's field cap.
    let inputs = |n: usize| -> String {
        let mut out = String::new();
        for i in 0..n {
            let value = STANDARD.encode(xml.replace("r1", &format!("r{i}")));
            let _ = write!(out, "<input name=\"SAMLResponse\" value=\"{value}\">");
        }
        out
    };
    for n in [9, 1001] {
        let page = format!("<form>{}</form>", inputs(n));
        let headers = Headers::default();
        let req = Message {
            headers: &headers,
            target: Some(b"/"),
            body: None,
            body_whole: true,
            pending: false,
        };
        let resp = Message {
            headers: &headers,
            target: None,
            body: Some(page.as_bytes()),
            body_whole: true,
            pending: false,
        };
        let found = find(req, Some(resp));
        assert_eq!(found.candidates.len(), MAX_MESSAGES, "{n}");
        assert!(!found.gaps.is_empty(), "{n}");
    }
}

#[test]
fn a_list_cut_in_the_document_is_reported() {
    let mut audiences = String::new();
    for i in 0..=MAX_ITEMS {
        let _ = write!(audiences, "<saml:Audience>a{i}</saml:Audience>");
    }
    let xml = response().replace("<saml:Audience>https://sp.test</saml:Audience>", &audiences);
    let s = summarize(xml.as_bytes()).expect("summary");
    assert_eq!(s.assertions[0].audiences.len(), MAX_ITEMS);
    assert!(s.truncated);
    assert!(!summarize(response().as_bytes()).expect("summary").truncated);
}

#[test]
fn encoded_parameter_names_are_read_as_the_receiver_reads_them() {
    // th-34aw9t: query, form, Location and page, every encoding.
    let xml = response();
    let value = b64(&xml);
    let found = search_request(
        &format!("/acs?%53AMLResponse={value}&%52elayState=r&%53ignature=x&Sig%41lg=y"),
        None,
        false,
    );
    assert_eq!(found.candidates.len(), 1);
    assert!(found.candidates[0].query_signed && found.candidates[0].relay_state);
    let body = format!("%73amlresponse=no&%53AMLResponse={value}");
    let found = search_request("/acs", Some(body.as_bytes()), true);
    assert_eq!(found.candidates.len(), 1);
    assert_eq!(found.candidates[0].place, Place::RequestForm);
    let headers = {
        let mut h = Headers::default();
        h.push(
            &b"Location"[..],
            format!("https://sp.test/acs?%53AMLRequest={value}").into_bytes(),
        );
        h
    };
    let none = Headers::default();
    let req = Message {
        headers: &none,
        target: Some(b"/"),
        body: None,
        body_whole: true,
        pending: false,
    };
    let resp = Message {
        headers: &headers,
        target: None,
        body: None,
        body_whole: true,
        pending: false,
    };
    let found = find(req, Some(resp));
    assert_eq!(found.candidates.len(), 1);
    assert_eq!(found.candidates[0].param, Param::Request);
    // An input whose name is written with character references.
    for name in ["&#83;AMLResponse", "&#x53;AMLResponse", "SAML&#82;esponse"] {
        let page = format!(
            "<form><INPUT name=\"{name}\" value=\"{}\"></form>",
            STANDARD.encode(&xml)
        );
        let resp = Message {
            headers: &none,
            target: None,
            body: Some(page.as_bytes()),
            body_whole: true,
            pending: false,
        };
        let req = Message {
            headers: &none,
            target: Some(b"/"),
            body: None,
            body_whole: true,
            pending: false,
        };
        let found = find(req, Some(resp));
        assert_eq!(found.candidates.len(), 1, "{name}");
        assert_eq!(found.gaps.len(), 0);
    }
}
