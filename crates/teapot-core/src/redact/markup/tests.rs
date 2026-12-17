//! bn-2k90: the XML and HTML readers, case by case. Each case is redacted
//! through [`Redactor::body_bytes`] under its declared type, checked against
//! what is kept and what is masked, and redacted again (idempotent). The
//! export renders and the macro literal check are run over the same shapes
//! in `teapot-store` (`export/tests/redaction.rs`, `macros/tests.rs`).

use crate::flow::Headers;
use crate::redact::{MASK, Redactor};

const S: &str = "CANARY-2k90";

fn typed(ct: &str) -> Headers {
    let mut h = Headers::new();
    h.push("Content-Type", ct);
    h
}

fn run(r: &Redactor, ct: &str, body: &str) -> String {
    let h = typed(ct);
    let out = r.body_bytes(&h, body.as_bytes());
    assert_eq!(r.body_bytes(&h, &out), out, "idempotent: {ct}: {body}");
    assert!(out.len() <= 2 * body.len() + 64, "bounded: {body}");
    String::from_utf8(out).expect("utf8")
}

fn xml(body: &str) -> String {
    run(&Redactor::standard(), "text/xml", body)
}

fn html(body: &str) -> String {
    run(&Redactor::standard(), "text/html", body)
}

fn whole(out: &str) -> bool {
    out.as_bytes() == MASK
}

#[test]
fn xml_masks_a_sensitive_element_whole_and_keeps_the_rest() {
    for (input, want) in [
        // Nested children, an attribute and a self-closing child.
        (
            format!("<a><user>bob</user><password><v>{S}</v><w x=\"{S}\"/></password></a>"),
            "<a><user>bob</user><password>[REDACTED]</password></a>".to_owned(),
        ),
        // CDATA, in a sensitive element and not.
        (
            format!("<a><token><![CDATA[{S}]]></token><note><![CDATA[keep <me>]]></note></a>"),
            "<a><token>[REDACTED]</token><note><![CDATA[keep <me>]]></note></a>".to_owned(),
        ),
        // Sensitive attributes; others kept.
        (
            format!("<a user=\"bob\" api_key=\"{S}\" x='y' Session-Id='{S}'/>"),
            "<a user=\"bob\" api_key=\"[REDACTED]\" x='y' Session-Id='[REDACTED]'/>".to_owned(),
        ),
        // A self-closing sensitive element: every attribute value masked.
        (
            format!("<password value=\"{S}\" kind=\"{S}\"/>"),
            "<password value=\"[REDACTED]\" kind=\"[REDACTED]\"/>".to_owned(),
        ),
        // Namespaces and prefixes: by the local name and the prefixed name;
        // a sensitive element's namespace declarations are masked too.
        (
            format!(
                "<s:Envelope xmlns:s=\"urn:s\" xmlns:wsse=\"urn:w\" xmlns:p=\"urn:p\"><wsse:Username>bob</wsse:Username>\
                 <wsse:Password Type=\"t\" xmlns:q=\"urn:q\">{S}</wsse:Password><b wsse:Nonce=\"n\" p:token=\"{S}\"/></s:Envelope>"
            ),
            "<s:Envelope xmlns:s=\"urn:s\" xmlns:wsse=\"urn:w\" xmlns:p=\"urn:p\"><wsse:Username>bob</wsse:Username>\
             <wsse:Password Type=\"[REDACTED]\" xmlns:q=\"[REDACTED]\">[REDACTED]</wsse:Password><b wsse:Nonce=\"n\" p:token=\"[REDACTED]\"/></s:Envelope>"
                .to_owned(),
        ),
        // Comments and PIs: scanned outside, masked inside.
        (
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!-- c --><a><!-- password={S} --><?pi token={S}?>\
                 <secret><!-- {S} --><?x {S}?></secret></a><!-- end -->"
            ),
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!-- c --><a><!-- password=[REDACTED] --><?pi token=[REDACTED]?>\
             <secret>[REDACTED]</secret></a><!-- end -->"
                .to_owned(),
        ),
        // Predefined entities and character references are decoded to be
        // scanned; unchanged text is written as it was.
        (
            format!("<a><note>a &amp; b &#65;&#x42;</note><pin>&lt;{S}&gt;</pin><t>pass&#119;ord={S}</t></a>"),
            "<a><note>a &amp; b &#65;&#x42;</note><pin>[REDACTED]</pin><t>password=[REDACTED]</t></a>".to_owned(),
        ),
        // A secret format in any text node.
        (
            "<a><note>key AKIAIOSFODNN7EXAMPLE</note></a>".to_owned(),
            "<a><note>key [REDACTED]</note></a>".to_owned(),
        ),
        // Key and value XML: an element named by a sensitive attribute.
        (
            format!("<a><field name=\"password\">{S}</field><property name=\"api_key\" value=\"{S}\"/><entry id=\"user\">bob</entry></a>"),
            "<a><field name=\"password\">[REDACTED]</field><property name=\"api_key\" value=\"[REDACTED]\"/><entry id=\"user\">bob</entry></a>".to_owned(),
        ),
        // An empty sensitive element stays empty.
        (
            "<a><password></password><token/></a>".to_owned(),
            "<a><password></password><token/></a>".to_owned(),
        ),
    ] {
        let out = xml(&input);
        assert_eq!(out, want, "{input}");
        assert!(!out.contains(S));
    }
}

#[test]
fn xml_with_html_controls_masks_their_values() {
    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><foreignObject><form xmlns=\"http://www.w3.org/1999/xhtml\">\
         <input type=\"password\" name=\"p\" value=\"{S}\"/><input name=\"q\" value=\"keep\"/>\
         <textarea name=\"pin\">{S}</textarea><meta name=\"csrf-token\" content=\"{S}\"/></form></foreignObject></svg>"
    );
    let out = run(&Redactor::standard(), "image/svg+xml", &svg);
    assert!(!out.contains(S), "{out}");
    assert!(
        out.contains("value=\"keep\"")
            && out.contains("<textarea name=\"pin\">[REDACTED]</textarea>"),
        "{out}"
    );
}

#[test]
fn xml_the_reader_cannot_prove_is_masked_whole() {
    let deep = format!("{}{S}{}", "<a>".repeat(300), "</a>".repeat(300));
    for input in [
        format!("<!DOCTYPE a><a>{S}</a>"),
        format!("<!DOCTYPE a [<!ENTITY e \"{S}\">]><a>&e;</a>"),
        format!("<a>&custom;{S}</a>"),
        format!("<a>&#0;{S}</a>"),
        format!("<a>&#xD800;{S}</a>"),
        format!("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a>{S}</a>"),
        format!("<?xml version=\"1.1\"?><a>{S}</a>"),
        format!("<?xml version='1.0' standalone='yes' encoding='UTF-8'?><a>{S}</a>"),
        format!("<a><?xml version=\"1.0\"?>{S}</a>"),
        // Cut bodies.
        format!("<a><b>{S}</b>"),
        format!("<a><password>{S}</pass"),
        format!("<a x=\"{S}"),
        format!("<a><!-- {S}"),
        format!("<a><![CDATA[{S}"),
        // Malformed markup.
        format!("<a></b>{S}"),
        format!("<a x=\"1\" x=\"2\">{S}</a>"),
        format!("<a x=1>{S}</a>"),
        format!("<a x=\"1\"y=\"2\">{S}</a>"),
        format!("<a:b:c>{S}</a:b:c>"),
        format!("<a>]]>{S}</a>"),
        format!("<a><!-- a -- b -->{S}</a>"),
        format!("<a>{S}</a><b/>"),
        format!("text <a>{S}</a>"),
        format!("<a>{S}</a> trailing"),
        format!("<a>\u{1}{S}</a>"),
        // Caps.
        deep,
    ] {
        assert!(whole(&xml(&input)), "{input}");
    }
    // Invalid UTF-8.
    let r = Redactor::standard();
    let mut bad = b"<a>".to_vec();
    bad.extend_from_slice(&[0xff, 0xfe]);
    bad.extend_from_slice(b"</a>");
    assert_eq!(r.body_bytes(&typed("text/xml"), &bad), MASK);
    // The size cap.
    let big = format!("<a>{}</a>", "x".repeat(super::MAX_MARKUP));
    assert_eq!(r.body_bytes(&typed("text/xml"), big.as_bytes()), MASK);
}

#[test]
fn xml_follows_custom_names() {
    let r = Redactor::standard().with_names(["acct_no"]);
    let out = run(
        &r,
        "application/xml",
        &format!(
            "<a><Acct-No>{S}</Acct-No><b acct_no=\"{S}\"/><x:acct_no xmlns:x=\"u\"><c>{S}</c></x:acct_no></a>"
        ),
    );
    assert!(!out.contains(S), "{out}");
    assert!(out.contains("<Acct-No>[REDACTED]</Acct-No>"), "{out}");
}

/// Every order of the attributes of a tag, written by `attrs`.
fn orders(attrs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let n = attrs.len();
    let mut idx: Vec<usize> = (0..n).collect();
    // Heap's algorithm.
    let mut c = vec![0; n];
    out.push(
        idx.iter()
            .map(|&i| attrs[i].as_str())
            .collect::<Vec<_>>()
            .join(" "),
    );
    let mut i = 0;
    while i < n {
        if c[i] < i {
            if i % 2 == 0 {
                idx.swap(0, i);
            } else {
                idx.swap(c[i], i);
            }
            out.push(
                idx.iter()
                    .map(|&i| attrs[i].as_str())
                    .collect::<Vec<_>>()
                    .join(" "),
            );
            c[i] += 1;
            i = 0;
        } else {
            c[i] = 0;
            i += 1;
        }
    }
    out
}

#[test]
fn html_masks_sensitive_control_values_in_every_attribute_order() {
    let controls: Vec<Vec<String>> = vec![
        vec![
            "type=\"password\"".into(),
            "name=\"pw\"".into(),
            format!("value=\"{S}\""),
        ],
        vec![
            "type=hidden".into(),
            "name=state".into(),
            format!("value='{S}'"),
        ],
        vec![
            "autocomplete=\"one-time-code\"".into(),
            "name=\"code\"".into(),
            "inputmode=numeric".into(),
            format!("value=\"{S}\""),
        ],
        vec!["name=\"csrf_token\"".into(), format!("value=\"{S}\"")],
        vec!["id=\"authenticity_token\"".into(), format!("value=\"{S}\"")],
        vec![
            "autocomplete=\"current-password\"".into(),
            format!("value=\"{S}\""),
        ],
        vec![
            "TYPE=PASSWORD".into(),
            "NAME=PW".into(),
            format!("VALUE=\"{S}\""),
        ],
    ];
    for attrs in &controls {
        for order in orders(attrs) {
            for tag in ["input", "INPUT", "button"] {
                // A `button` is closed before its form ends (review
                // th-2h6dem: an element left open at `</form>` masks whole).
                let close = if tag == "button" { "</button>" } else { "" };
                let page = format!("<form><{tag} {order}>{close}</form>");
                let out = html(&page);
                assert!(!out.contains(S), "{page}: {out}");
                assert!(
                    out.contains("[REDACTED]") && out.starts_with("<form>"),
                    "{page}: {out}"
                );
            }
        }
    }
    // A control that is not sensitive keeps its value.
    let out = html(
        "<form><input type=\"text\" name=\"q\" value=\"shoes\"><button name=go value=1>Go</button></form>",
    );
    assert_eq!(
        out,
        "<form><input type=\"text\" name=\"q\" value=\"shoes\"><button name=go value=1>Go</button></form>"
    );
}

#[test]
fn html_masks_textarea_select_meta_and_sensitive_attributes() {
    for (input, want) in [
        (
            format!("<p>x</p><textarea name=\"private_key\">{S}</textarea><textarea name=\"bio\">hi &amp; bye</textarea>"),
            "<p>x</p><textarea name=\"private_key\">[REDACTED]</textarea><textarea name=\"bio\">hi &amp; bye</textarea>".to_owned(),
        ),
        (
            format!("<p>x</p><select name=\"pin\"><option value=\"{S}\">{S}</option><option>2</option></select><p>after</p>"),
            "<p>x</p><select name=\"pin\">[REDACTED]</select><p>after</p>".to_owned(),
        ),
        (
            "<p>x</p><select name=\"size\"><option value=\"m\">M</option></select>".to_owned(),
            "<p>x</p><select name=\"size\"><option value=\"m\">M</option></select>".to_owned(),
        ),
        (
            format!("<head><meta name=\"csrf-token\" content=\"{S}\"><meta property=\"og:title\" content=\"Hi\"><meta http-equiv=\"Set-Cookie\" content=\"sid={S}\"></head>"),
            "<head><meta name=\"csrf-token\" content=\"[REDACTED]\"><meta property=\"og:title\" content=\"Hi\"><meta http-equiv=\"Set-Cookie\" content=\"[REDACTED]\"></head>".to_owned(),
        ),
        (
            format!("<div data-csrf=\"{S}\" data-api-key={S} class=\"c\">t</div>"),
            "<div data-csrf=\"[REDACTED]\" data-api-key=\"[REDACTED]\" class=\"c\">t</div>".to_owned(),
        ),
        // A raw-text element inside a form is masked whole; outside it is
        // scanned.
        (
            format!("<form><script>var x = \"{S}\";</script></form><script>var a = 1; token = \"{S}\"</script>"),
            "<form><script>[REDACTED]</script></form><script>var a = 1; token = \"[REDACTED]\"</script>".to_owned(),
        ),
        // A URL attribute and text are scanned.
        (
            format!("<a href=\"/reset?token={S}&amp;x=1\">password: {S}</a>"),
            "<a href=\"/reset?token=[REDACTED]&amp;x=1\">password: [REDACTED]</a>".to_owned(),
        ),
        // Ordinary pages are kept as written.
        (
            "<!DOCTYPE html><html><head><title>A &amp; B</title><style>p.c b</style></head>\
             <body class=main><p>a < b &copy; <br/>&nbsp;<img src=\"/x.png\" alt=''></p><!-- note --></body></html>".to_owned(),
            "<!DOCTYPE html><html><head><title>A &amp; B</title><style>p.c b</style></head>\
             <body class=main><p>a < b &copy; <br/>&nbsp;<img src=\"/x.png\" alt=''></p><!-- note --></body></html>".to_owned(),
        ),
    ] {
        let out = html(&input);
        assert_eq!(out, want, "{input}");
        assert!(!out.contains(S));
    }
}

#[test]
fn html_after_leading_text_is_read_and_the_text_masked() {
    let body = format!(
        "leading text <form><input type=password name=p value={S}><input name=q value=keep></form>"
    );
    let out = html(&body);
    assert_eq!(
        out,
        "[REDACTED]<form><input type=password name=p value=\"[REDACTED]\"><input name=q value=keep></form>"
    );
    // Under text/plain the same body is masked whole.
    assert!(whole(&run(&Redactor::standard(), "text/plain", &body)));
    // And with no type, or XHTML.
    let r = Redactor::standard();
    assert_eq!(r.body_bytes(&Headers::new(), body.as_bytes()), MASK);
    assert!(whole(&run(&r, "application/xhtml+xml", &body)));
}

#[test]
fn html_the_reader_cannot_prove_is_masked_whole() {
    for input in [
        format!("<input name=a name=password value={S}>"),
        format!("<input value=a/b name=pin x={S}>"),
        format!("<input type=password value={S}/>"),
        format!("<input type=password value=a\"{S}>"),
        format!("<input type=password value=`{S}`>"),
        format!("<input type=password value=\"{S}\"name=x>"),
        format!("<input type=password value=\"{S}\""),
        format!("<p>{S}<!-- unterminated"),
        format!("<!--> <input type=password value={S}> -->"),
        format!("<p>&bogus; {S}</p>"),
        format!("<p>&#128; {S}</p>"),
        format!("<p>&#65 {S}</p>"),
        format!("<p>&copy {S}</p>"),
        format!("<a title=\"&amp\">{S}</a>"),
        format!("<p><![CDATA[{S}]]></p>"),
        format!("<?xml version=\"1.0\"?><p>{S}</p>"),
        format!("<p></ p>{S}"),
        format!("<p></p x>{S}"),
        format!("<svg><style><input type=password value={S}></style></svg>"),
        format!("<noscript><p title=\"</noscript><input type=password value={S}>\"></noscript>"),
        format!("<script><!-- <script></script> {S} --></script>"),
        format!("<textarea name=pin>{S}"),
        format!("<password>{S}</password>"),
        format!("<html><body><Token value=\"{S}\"/></body></html>"),
        format!("<select name=pin><select>{S}</select>"),
        format!("<meta charset=\"shift_jis\"><p>{S}</p>"),
        format!("<meta http-equiv=content-type content=\"text/html; charset=utf-7\"><p>{S}</p>"),
        format!("<p>{S}\u{1}</p>"),
        format!("<a:b>{S}</a:b>"),
        format!("<p a<b=1>{S}</p>"),
    ] {
        assert!(whole(&html(&input)), "{input}");
    }
    let r = Redactor::standard();
    assert_eq!(r.body_bytes(&typed("text/html"), b"<p>\xff</p>"), MASK);
    // Under another charset with non-ASCII bytes: masked whole.
    assert_eq!(
        r.body_bytes(
            &typed("text/html; charset=iso-8859-1"),
            "<p>é</p>".as_bytes()
        ),
        MASK
    );
    assert_eq!(
        r.body_bytes(&typed("text/html; charset=iso-8859-1"), b"<p>e</p>"),
        b"<p>e</p>"
    );
}

#[test]
fn html_attributes_that_need_no_decoding_keep_their_ampersands() {
    // `&b=` in a URL is no reference in an attribute: kept.
    let page = "<a href=\"/x?a=1&b=2&notice=3\">x &amp; y</a>";
    assert_eq!(html(page), page);
}

#[test]
fn a_body_of_many_tags_is_read_in_one_pass() {
    // Linear: 200k tags and 200k nested-looking comments are read, not
    // masked, and a second read changes nothing (asserted by `run`).
    let flat = "<p class=a>x</p><!-- c -->".repeat(100_000);
    assert_eq!(html(&flat), flat);
    let items = "<i n=\"1\">x</i>".repeat(100_000);
    let doc = format!("<a>{items}</a>");
    assert_eq!(xml(&doc), doc);
    // The token cap masks a body with more tokens.
    let many = "<b/>".repeat(super::MAX_TOKENS + 1);
    assert!(whole(&xml(&format!("<a>{many}</a>"))));
}

/// Review th-2hos8s: a credential parameter in any URL context, its name
/// plain, percent-encoded or encoded twice, is masked in both readers.
#[test]
fn url_contexts_mask_plain_and_encoded_credential_names() {
    let r = Redactor::standard();
    for key in ["token", "to%6ben", "to%256ben", "TO%6BEN"] {
        let url = format!("https://h.test/x?a=1&amp;{key}={S}");
        let raw_url = format!("https://h.test/x?a=1&{key}={S}");
        let html_cases = [
            format!("<img srcset=\"{url} 1x, /b.png 2x\">"),
            format!("<link rel=preload imagesrcset=\"{url} 1x\">"),
            format!("<a ping=\"{url}\" href=\"/\">x</a>"),
            format!("<a archive=\"{url}\">x</a>"),
            format!("<meta http-equiv=\"refresh\" content=\"0;url={url}\">"),
            format!("<p>see {url} now</p>"),
            format!("<p>x</p><!-- {raw_url} -->"),
            format!("<p>x</p><script>location = \"{raw_url}\";</script>"),
            format!("<title>{url}</title>"),
        ];
        for body in &html_cases {
            let out = run(&r, "text/html", body);
            assert!(!out.contains(S), "{body}: {out}");
            assert!(!whole(&out), "{body}: read, not masked whole");
        }
        let xml_cases = [
            format!("<a href=\"{url}\"/>"),
            format!("<a xmlns:x=\"urn:x\"><x:link x:href='{url}'/></a>"),
            format!("<a>{url}</a>"),
            format!("<a><![CDATA[{raw_url}]]></a>"),
            format!("<a><?link {raw_url}?></a>"),
            format!("<a><!-- {raw_url} --></a>"),
        ];
        for body in &xml_cases {
            let out = run(&r, "application/xml", body);
            assert!(!out.contains(S), "{body}: {out}");
            assert!(!whole(&out), "{body}: read, not masked whole");
        }
    }
    // A name encoded past the layer limit is taken for a secret.
    let deep = format!("<p>x</p><!-- a%25252525=v{S} -->");
    assert!(!run(&r, "text/html", &deep).contains(S));
}

/// Review th-39foz6: references are budgeted over both reads, and a legacy
/// name is found in a few binary searches, so a body of references is
/// masked fast.
#[test]
fn references_are_budgeted_over_both_reads() {
    let r = Redactor::standard();
    // Both reads of a body that is kept read its references: half the
    // budget each.
    let half = super::MAX_REFERENCES / 2;
    let kept = format!("<p>{}</p>", "&amp;".repeat(half));
    assert_eq!(html(&kept), kept);
    let over = format!("<p>{}</p>", "&amp;".repeat(half + 1));
    assert!(whole(&html(&over)));
    let kept = format!("<a>{}</a>", "&amp;".repeat(half));
    assert_eq!(xml(&kept), kept);
    assert!(whole(&xml(&format!("<a>{}</a>", "&amp;".repeat(half + 1)))));
    // Near the size cap, in text and in an attribute: masked at the
    // references cap, within the work meter (bn-1lfi8: the cap and the
    // meter, not a wall clock, bound the time).
    let n = (super::MAX_MARKUP - 64) / 2;
    for body in [
        format!("<p>{}</p>", "&z".repeat(n)),
        format!("<p title=\"{}\">x</p>", "&z".repeat(n - 8)),
    ] {
        let _ = super::take_steps();
        let _ = crate::redact::work::take_used();
        assert_eq!(r.body_bytes(&typed("text/html"), body.as_bytes()), MASK);
        let references = super::take_steps();
        assert!(
            references <= super::MAX_REFERENCES + 1,
            "{references} references"
        );
        let used = crate::redact::work::take_used();
        let limit = u64::try_from(body.len()).expect("len") * crate::redact::work::WORK_PER_BYTE
            + crate::redact::work::WORK_BASE;
        assert!(used <= limit, "{used} units past {limit}");
    }
    // A legacy name is found by its prefix, whatever the run's length.
    assert_eq!(
        super::super::html::legacy_prefix_for_test("notice"),
        Some(3)
    );
    assert_eq!(
        super::super::html::legacy_prefix_for_test("frac12x"),
        Some(6)
    );
    assert_eq!(super::super::html::legacy_prefix_for_test("zzzzzzzz"), None);
}

/// Review th-3gewrw: the output never holds more than twice the input and
/// 64 bytes, even for a near-cap node that a rewrite would once have
/// escaped five-fold: quotes in text are not escaped, and the writer stops
/// at the bound.
#[test]
fn a_near_cap_node_of_quotes_stays_within_the_bound() {
    let r = Redactor::standard();
    let n = super::MAX_MARKUP - 4096;
    for (ct, body) in [
        ("text/xml", format!("<a>{} password=x</a>", "\"".repeat(n))),
        ("text/html", format!("<p>{} password=x</p>", "\"".repeat(n))),
        ("text/xml", format!("<a v='{} token=x'/>", "\"".repeat(n))),
        (
            "text/html",
            format!("<p title='{} token=x'>t</p>", "\"".repeat(n)),
        ),
    ] {
        let _ = super::take_peak();
        let out = r.body_bytes(&typed(ct), body.as_bytes());
        let peak = super::take_peak();
        // Each read's writer and what it holds stay in its own bound: the
        // first read's, or the fixed-point read's (twice the output).
        assert!(
            peak <= (2 * body.len() + 64).max(2 * out.len() + 64) + super::HOLD_SLACK,
            "{ct}: peak {peak} for {}",
            body.len()
        );
        assert!(
            !out.windows(3).any(|w| w == b"=x<"),
            "{ct}: the secret is masked"
        );
    }
    // The writer refuses a write past its bound.
    let budget = super::Budget::default();
    let mut out = super::Out::new(4, 0, &budget);
    assert!(out.put(b"abcd").is_some());
    assert!(out.put(b"e").is_none());
}

/// Review th-36l9on: namespaces are checked, and declarations are not
/// exempt from masking.
#[test]
fn xml_namespaces_are_checked_and_declarations_masked() {
    for body in [
        format!("<p:a>{S}</p:a>"),
        format!("<a><p:b>{S}</p:b></a>"),
        format!("<a p:x=\"1\">{S}</a>"),
        format!("<a xmlns:token=\"{S}\"/>"),
        format!("<a xmlns:x=\"u\" xmlns:y=\"u\" x:k=\"1\" y:k=\"{S}\"/>"),
        format!("<a xmlns:xml=\"urn:other\">{S}</a>"),
        format!("<a xmlns:xmlns=\"urn:x\">{S}</a>"),
        format!("<a xmlns:p=\"http://www.w3.org/2000/xmlns/\">{S}</a>"),
        format!("<a xmlns:p=\"\">{S}</a>"),
        format!("<xmlns:a>{S}</xmlns:a>"),
        format!("<xml:a>{S}</xml:a>"),
        // A binding ends with its element.
        format!("<a><b xmlns:p=\"u\"/><p:c>{S}</p:c></a>"),
    ] {
        assert!(whole(&xml(&body)), "{body}");
    }
    // A sensitive element's declarations are masked like any attribute.
    assert_eq!(
        xml(&format!("<password xmlns=\"{S}\"/>")),
        "<password xmlns=\"[REDACTED]\"/>"
    );
    // A valid namespaced document is still read by field, `xml:` included.
    assert_eq!(
        xml(&format!(
            "<r xmlns=\"urn:d\" xmlns:a=\"urn:a\" xml:lang=\"en\"><a:user>bob</a:user><a:token>{S}</a:token><n a:k=\"v\"/></r>"
        )),
        "<r xmlns=\"urn:d\" xmlns:a=\"urn:a\" xml:lang=\"en\"><a:user>bob</a:user><a:token>[REDACTED]</a:token><n a:k=\"v\"/></r>"
    );
    // A name holding a secret format is not written back.
    assert!(whole(&xml(
        "<a ghp_0123456789abcdefghijklmnopqrstuvwxyzAB=\"1\"/>"
    )));
    assert!(whole(&html(
        "<p ghp_0123456789abcdefghijklmnopqrstuvwxyzAB=1>x</p>"
    )));
}

/// Review th-3gewrw round 2: [`super::growth`], the worst output held
/// before a scrub or URL call, holds for random text over the separators,
/// with one-byte custom names and with an added pattern that matches one
/// byte.
#[test]
fn the_growth_bound_holds_for_custom_names_and_patterns() {
    let named = Redactor::standard().with_names(["a", "b"]);
    let patterned = Redactor::standard()
        .with_names(["a"])
        .with_pattern("x")
        .expect("pattern");
    let alpha: &[u8] = b"ab=&:@?/;#% \"'.,-_[]{}()<>|\\\nx1%3D";
    let mut seed: u64 = 0x2090_9E37_79B9;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..100_000 {
        let len = 1 + usize::try_from(next() % 32).expect("small");
        let text: Vec<u8> = (0..len)
            .map(|_| alpha[usize::try_from(next() % alpha.len() as u64).expect("small")])
            .collect();
        for r in [&named, &patterned] {
            let bound = super::growth(r, text.len());
            for (what, got) in [("url", r.url(&text)), ("scrub", r.scrub(&text))] {
                assert!(
                    got.len() <= bound,
                    "{what}: {} > {bound} for {:?}",
                    got.len(),
                    String::from_utf8_lossy(&text)
                );
            }
        }
    }
    for unit in ["a=;", "a= ", "a=&", ";a=", "b:a", "a=b&", "x", "a=x;"] {
        let text = unit.repeat(10_000);
        for r in [&named, &patterned] {
            let bound = super::growth(r, text.len());
            assert!(r.url(text.as_bytes()).len() <= bound, "url {unit}");
            assert!(r.scrub(text.as_bytes()).len() <= bound, "scrub {unit}");
        }
    }
}

/// Runs `body` under `ct` through `r`, and checks the budget: the steps
/// over both reads stay at their caps (one charge past, at most), the
/// writers and every temporary they held stay in their bound, and the work
/// meter stayed within its limit (the deterministic bound on the time; no
/// wall clock, which races a slow runner, bn-1lfi8). The output.
fn bounded(r: &Redactor, ct: &str, body: &str) -> Vec<u8> {
    let _ = super::take_peak();
    let out = r.body_bytes(&typed(ct), body.as_bytes());
    let peak = super::take_peak();
    let references = super::take_steps();
    let used = crate::redact::work::take_used();
    let limit = u64::try_from(body.len()).expect("len") * crate::redact::work::WORK_PER_BYTE
        + crate::redact::work::WORK_BASE;
    let what = &body[..body.len().min(40)];
    assert!(
        references <= super::MAX_REFERENCES + 1,
        "{what}: {references} references"
    );
    assert!(used <= limit, "{what}: {used} units of work past {limit}");
    let bound = (2 * body.len() + 64).max(2 * out.len() + 64) + super::HOLD_SLACK;
    assert!(peak <= bound, "{what}: peak {peak} > {bound}");
    assert!(
        !out.windows(S.len()).any(|w| w == S.as_bytes()),
        "{what}: the canary is kept"
    );
    out
}

/// Review th-3gewrw round 2 and th-2dm4fr: the reviewer's cases, each
/// masked whole (or at its control) within the budget, in HTML and XML,
/// text and attribute.
#[test]
fn the_reviewers_resource_cases_stay_in_the_budget() {
    let standard = Redactor::standard();
    let custom = Redactor::standard().with_names(["z"]);
    let n = super::MAX_MARKUP - 4096;
    // A near-16 MiB one-token query of `pin=&` pairs, and of a one-byte
    // custom name: masked whole before the URL grammar builds anything.
    let pins = format!("https://h.test/x?{}token={S}", "pin=&".repeat(n / 5 - 16));
    let ps = format!("https://h.test/x?{}token={S}", "z=&".repeat(n / 3 - 16));
    // `&`-free (no reference cap, valid XML): path parameters under `z`.
    let zs = format!("https://h.test/x{}?token={S}", ";z=".repeat(n / 3 - 16));
    // A near-cap run of `? `: masked whole at the URL call cap.
    let marks = format!("{}token={S}", "? ".repeat(n / 2 - 16));
    for (r, value) in [
        (&standard, &pins),
        (&custom, &ps),
        (&custom, &zs),
        (&standard, &marks),
    ] {
        for (ct, body) in [
            ("text/html", format!("<p>{value}</p>")),
            ("text/html", format!("<a title=\"{value}\">x</a>")),
            ("text/xml", format!("<a>{value}</a>")),
            ("text/xml", format!("<a v=\"{value}\"/>")),
        ] {
            assert_eq!(bounded(r, ct, &body), MASK, "{ct}: {}", &body[..40]);
        }
    }
    // Kept: URL tokens under the call cap, each read (user information,
    // a path parameter under the custom name, a query).
    let tokens = format!(
        "<p>{}</p>",
        format!("https://u:{S}@h.test/x;z=1?token={S} ").repeat(1000)
    );
    let out = bounded(&custom, "text/html", &tokens);
    assert_ne!(out, MASK);
    let tokens = format!(
        "<a>{}</a>",
        format!("https://u:{S}@h.test/x;z=1?token={S} ").repeat(1000)
    );
    assert_ne!(bounded(&custom, "text/xml", &tokens), MASK);
    // The work meter, by itself, on a body small enough to hold: one URL
    // pipeline per `?` token, past the meter's allowance for the body.
    let calls = format!("<p>{}</p>", "a? ".repeat(64 << 10));
    assert_eq!(bounded(&standard, "text/html", &calls), MASK);
    let calls = format!("<p>{}</p>", "a? ".repeat(1024));
    assert_ne!(bounded(&standard, "text/html", &calls), MASK);
    // `a.a.a...` in a name and an id, and a long list of safe
    // autocomplete tokens: the control is sensitive, its value masked,
    // with no splitting loop.
    let dots = "a.".repeat(32 << 10);
    for attr in ["name", "id"] {
        let body = format!("<form><input {attr}=\"{dots}\" value=\"{S}\"></form>");
        let out = bounded(&standard, "text/html", &body);
        assert!(out.ends_with(b"value=\"[REDACTED]\"></form>"), "{attr}");
        let body = format!("<a><input {attr}=\"{dots}\" value=\"{S}\"/></a>");
        let out = bounded(&standard, "text/xml", &body);
        assert!(out.ends_with(b"value=\"[REDACTED]\"/></a>"), "xml {attr}");
    }
    let body = format!("<a><field name=\"{dots}\">{S}</field></a>");
    assert!(bounded(&standard, "text/xml", &body).ends_with(b">[REDACTED]</field></a>"));
    let body = format!("<meta name=\"{dots}\" content=\"{S}\">");
    assert!(bounded(&standard, "text/html", &body).ends_with(b"content=\"[REDACTED]\">"));
    for list in [
        "webauthn ".repeat(4 << 10),
        "on ".repeat(super::MAX_AUTOCOMPLETE_TOKENS + 1),
    ] {
        let body = format!("<input autocomplete=\"{list}\" value=\"{S}\">");
        let out = bounded(&standard, "text/html", &body);
        assert!(out.ends_with(b"value=\"[REDACTED]\">"), "{}", list.len());
        let body = format!("<a><input autocomplete=\"{list}\" value=\"{S}\"/></a>");
        let out = bounded(&standard, "text/xml", &body);
        assert!(
            out.ends_with(b"value=\"[REDACTED]\"/></a>"),
            "xml {}",
            list.len()
        );
    }
    // A short safe list is still kept.
    assert_eq!(
        html("<input autocomplete=\"shipping street-address\" value=\"x\">"),
        "<input autocomplete=\"shipping street-address\" value=\"x\">"
    );
    // A near-cap name of dots: masked whole (its scrub cannot be held) or
    // at its control; never kept, always within the budget.
    let dots = "a.".repeat(n / 2 - 64);
    let body = format!("<input name=\"{dots}\" value=\"{S}\">");
    let _ = bounded(&standard, "text/html", &body);
}

/// Runs `f`, and checks the work meter stayed within its limit for `len`
/// bytes. Its output.
///
/// The meter is the bound on the time: every inner loop charges it before
/// its work, so the work is linear in `len` whatever the runner's speed. A
/// wall-clock bound here raced slow CI runners (bn-1lfi8) and is gone.
fn metered<T>(what: &str, len: usize, f: impl FnOnce() -> T) -> T {
    use crate::redact::work;
    let _ = work::take_used();
    let out = f();
    let used = work::take_used();
    let limit = u64::try_from(len).expect("len") * work::WORK_PER_BYTE + work::WORK_BASE;
    assert!(
        used > 0 && used <= limit,
        "{what}: {used} units, limit {limit}"
    );
    out
}

/// Review th-1qvux3: the inner work of the URL grammar and the scrub is
/// metered, through markup and through the plain header and URL paths.
#[test]
fn inner_work_is_metered_on_every_path() {
    let r = Redactor::standard();
    let no_canary = |what: &str, out: &[u8]| {
        assert!(
            !out.windows(S.len()).any(|w| w == S.as_bytes()),
            "{what}: the canary is kept"
        );
    };
    // A 64 KiB token of `a=x&` pairs: one nested pipeline per pair.
    let token = format!("https://h.test/x?{}token={S}", "a=x&".repeat(16 << 10));
    let out = metered("url, 64 KiB", token.len(), || r.url(token.as_bytes()));
    no_canary("url, 64 KiB", &out);
    let out = metered("header, 64 KiB", token.len(), || {
        r.header_value(b"location", token.as_bytes())
    });
    no_canary("header, 64 KiB", &out.unwrap_or_default());
    // Near the cap: the same pairs as one URL, and 256 tokens of them in a
    // comment and a CDATA section (no references to cap them first).
    let n = super::MAX_MARKUP - 4096;
    let huge = format!("https://h.test/x?{}token={S}", "a=x&".repeat(n / 4 - 16));
    let out = metered("url, near cap", huge.len(), || r.url(huge.as_bytes()));
    // Past the meter: masked whole, not read to its end.
    assert_eq!(out, MASK, "url, near cap");
    let tokens = format!("{token} ").repeat(256);
    let tokens = &tokens[..tokens.len().min(n)];
    for (ct, body) in [
        ("text/html", format!("<p>x</p><!-- {tokens} -->")),
        ("text/xml", format!("<a><![CDATA[{tokens}]]></a>")),
    ] {
        let out = metered(ct, body.len(), || r.body_bytes(&typed(ct), body.as_bytes()));
        assert_eq!(out, MASK, "{ct}: 256 tokens");
    }
    // A near-cap line of `Authorization:` keys with no white space: each
    // field value runs to the line's end, masked once.
    let line = format!("{}token={S}", "Authorization:".repeat(n / 14 - 8));
    let out = metered("scrub, Authorization", line.len(), || {
        r.scrub(line.as_bytes())
    });
    no_canary("scrub, Authorization", &out);
    let out = metered("header, Authorization", line.len(), || {
        r.header_value(b"x-note", line.as_bytes())
    });
    no_canary("header, Authorization", &out.unwrap_or_default());
    for (ct, body) in [
        ("text/html", format!("<p>{line}</p>")),
        ("text/xml", format!("<a>{line}</a>")),
    ] {
        let out = metered(ct, body.len(), || r.body_bytes(&typed(ct), body.as_bytes()));
        no_canary(ct, &out);
    }
    // Ordinary input is not cut short by the meter.
    let url = format!("https://h.test/x?{}token={S}", "a=x&".repeat(64));
    let out = metered("url, short", url.len(), || r.url(url.as_bytes()));
    assert!(
        out.starts_with(b"https://h.test/x?a=x&a=x&"),
        "{}",
        String::from_utf8_lossy(&out)
    );
    assert!(out.ends_with(b"token=[REDACTED]"));
}

/// Review th-13b31a: a URL token is not cut at `'`, `(` or `)`, and an
/// attribute value is read without its tab, CR and LF, as a browser reads
/// it; a nested pair under a sensitive name is masked.
#[test]
fn url_tokens_are_read_whole() {
    let r = Redactor::standard();
    // The URL grammar itself masks a nested pair, however it is wrapped.
    for value in [
        "(token%3D{S})",
        "'token%3D{S}'",
        "token%3D{S}",
        "%28token%253D{S}%29",
    ] {
        let url = format!("https://h.test/?next={}", value.replace("{S}", S));
        let out = r.url(url.as_bytes());
        assert!(!out.windows(S.len()).any(|w| w == S.as_bytes()), "{url}");
    }
    for nested in ["(token%3D{S})", "'token%3D{S}'"] {
        let url = format!("https://h.test/?next={}", nested.replace("{S}", S));
        let quoted = url.replace('\'', "&#39;");
        for (ct, body) in [
            ("text/html", format!("<p>see {url} now</p>")),
            ("text/html", format!("<p>x</p><!-- {url} -->")),
            ("text/html", format!("<a href=\"{url}\">x</a>")),
            ("text/html", format!("<a href='{quoted}'>x</a>")),
            ("text/html", format!("<img srcset=\"{url} 1x, /b.png 2x\">")),
            (
                "text/html",
                format!("<meta http-equiv=\"refresh\" content=\"0; url={url}\">"),
            ),
            ("text/xml", format!("<a>{url}</a>")),
            ("text/xml", format!("<a><![CDATA[{url}]]></a>")),
            ("text/xml", format!("<a href=\"{url}\"/>")),
        ] {
            let out = run(&r, ct, &body);
            assert!(!out.contains(S), "{body}: {out}");
            assert!(!whole(&out), "{body}: read, not masked whole");
        }
    }
    // Tab, CR and LF inside an attribute's URL, as references or raw.
    for gap in ["&#9;", "&#13;", "&#10;", "&#x0A;", "\n", "\t"] {
        let url = format!("https://h.test/?next=to{gap}ken%3D{S}");
        for (ct, body) in [
            ("text/html", format!("<a href=\"{url}\">x</a>")),
            ("text/html", format!("<img srcset=\"{url} 1x\">")),
            (
                "text/html",
                format!("<meta http-equiv=\"refresh\" content=\"0;url={url}\">"),
            ),
            ("text/xml", format!("<a href=\"{url}\"/>")),
        ] {
            let out = run(&r, ct, &body);
            assert!(!out.contains(S), "{body}: {out}");
            assert!(!whole(&out), "{body}: read, not masked whole");
        }
    }
    // An attribute whose URL needs nothing is written back as it was, tab
    // and all.
    let kept = "<a href=\"https://h.test/?a=1&#9;b\">x</a>";
    assert_eq!(html(kept), kept);
}

/// Review th-1scs3c: added patterns are one pass with the built-in
/// formats, an empty-match pattern is refused, and the growth bound holds
/// for patterns that match every byte or the mask itself.
#[test]
fn added_patterns_are_one_pass_within_the_growth_bound() {
    for empty in ["", "a*", r"\b", "^", "$", "(?m)^", "x?"] {
        assert!(
            Redactor::standard().with_pattern(empty).is_err(),
            "{empty:?}"
        );
    }
    let every = Redactor::standard()
        .with_pattern(".")
        .and_then(|r| r.with_pattern("[^z]"))
        .expect("patterns");
    let mask = Redactor::standard()
        .with_pattern(r"\[REDACTED\]")
        .and_then(|r| r.with_pattern("[A-Z]"))
        .and_then(|r| r.with_pattern("ACME-[0-9]{6}"))
        .expect("patterns");
    let text = format!("a=1 b=[REDACTED] ACME-123456 {S} ").repeat(2048);
    for r in [&every, &mask] {
        let bound = super::growth(r, text.len());
        for (what, got) in [
            ("scrub", r.scrub(text.as_bytes())),
            ("url", r.url(text.as_bytes())),
        ] {
            assert!(got.len() <= bound, "{what}: {} > {bound}", got.len());
            // Read again (the fixed-point read): within the bound again.
            let again = r.scrub(&got);
            assert!(again.len() <= super::growth(r, got.len()), "{what}: again");
        }
        let out = bounded(r, "text/html", &format!("<p>{text}</p>"));
        assert!(out.len() <= 2 * text.len() + 128);
    }
    // Each match is masked once: `ACME-123456` is one mask, not one per
    // byte.
    let one = Redactor::standard()
        .with_pattern("ACME-[0-9]{6}")
        .and_then(|r| r.with_pattern("[0-9]"))
        .expect("patterns");
    assert_eq!(one.scrub(b"id ACME-123456 end"), b"id [REDACTED] end");
}

/// Review th-2h6dem: only form and select shapes whose scope is the one a
/// browser builds are read; the simple login page is read by field.
#[test]
fn html_form_and_select_scope_is_the_browsers_or_masked_whole() {
    for body in [
        format!("<form><select name=q></form></select><script>{S}</script></form>"),
        format!("<template><p>{S}</p></template>"),
        format!("<form><template></form></template><script>{S}</script></form>"),
        format!(
            "<select name=password><template></select></template><option>{S}</option></select>"
        ),
        format!("<form><form></form><script>{S}</script></form>"),
        format!("<select><form></form></select><script>{S}</script>"),
        format!("<p>x</p></form><script>{S}</script>"),
        format!("<select></form></select><script>{S}</script>"),
        format!("<select><select></select><script>{S}</script>"),
        format!("<p>x</p></select><script>{S}</script>"),
        format!("<form><table><tr><td><script>{S}</script></td></tr></table></form>"),
        format!("<form><TR><td>{S}</td></form>"),
        format!("<select><table></table></select><script>{S}</script>"),
        format!("<form><div></form><script>{S}</script></div>"),
        format!("<form><b><i></b></i></form><script>{S}</script>"),
        format!("<form><p>a<p>b</form><script>{S}</script>"),
        format!("<form><p>{S}</p>"),
        format!("<select name=password><option>{S}"),
        format!("<select><input name=a></select><script>{S}</script>"),
        format!("<select><textarea>x</textarea></select><script>{S}</script>"),
        // Associated with a form by id, or retargeting its submission.
        format!("<form id=f></form><textarea form=f name=password>{S}</textarea>"),
        format!("<form id=f></form><input form=f name=token value={S}>"),
        format!("<form><button formaction=\"/x?q={S}\">Go</button></form>"),
        format!("<form><input type=submit formmethod=get formtarget=_blank value={S}></form>"),
        format!("<form><button formenctype=text/plain>{S}</button></form>"),
    ] {
        assert!(whole(&html(&body)), "{body}");
    }
    let page = format!(
        "<!DOCTYPE html><html><body><form action=\"/login\" method=\"post\">\
         <label>User <input name=\"username\"></label>\
         <input type=\"password\" name=\"password\" value=\"{S}\">\
         <input type=\"hidden\" name=\"csrf_token\" value=\"{S}\">\
         <select name=\"role\"><option>a</option><option>b</option></select>\
         <select name=\"api_token\"><option>{S}</option></select>\
         <button>Go</button></form><script>var x = 1;</script></body></html>"
    );
    let out = html(&page);
    assert!(!out.contains(S), "{out}");
    assert!(
        out.contains("<label>User <input name=\"username\"></label>"),
        "{out}"
    );
    assert!(
        out.contains("<option>a</option><option>b</option>"),
        "{out}"
    );
    assert!(
        out.contains("<select name=\"api_token\">[REDACTED]</select>"),
        "{out}"
    );
    assert!(
        out.ends_with("<script>var x = 1;</script></body></html>"),
        "{out}"
    );
}

/// Review th-chj60z: a declared markup body past the cap is masked before
/// a reader runs, and an output past the cap is not read again.
#[test]
fn markup_past_the_cap_is_masked_before_it_is_read() {
    let r = Redactor::standard();
    let over = format!("<a>{}</a>", "x".repeat(super::MAX_MARKUP - 6));
    assert_eq!(over.len(), super::MAX_MARKUP + 1);
    for ct in [
        "text/html",
        "text/xml",
        "application/xml",
        "application/atom+xml",
    ] {
        let _ = super::take_peak();
        assert_eq!(r.body_bytes(&typed(ct), over.as_bytes()), MASK, "{ct}");
        assert_eq!(super::take_peak(), 0, "{ct}: no writer was made");
        assert_eq!(
            crate::redact::route_body(&typed(ct), over.as_bytes()),
            crate::redact::BodyRoute::Mask,
            "{ct}"
        );
    }
    // An in-cap body whose output passes the cap: the first read's output
    // is not read again.
    let tag = "<i password=1 class=abcdefghijklmnopqrstuv></i>";
    let body = format!("<a>{}</a>", tag.repeat(super::MAX_MARKUP / tag.len() - 1));
    assert!(body.len() <= super::MAX_MARKUP);
    let _ = super::take_peak();
    assert_eq!(r.body_bytes(&typed("text/xml"), body.as_bytes()), MASK);
    assert!(super::take_peak() <= 2 * body.len() + 64 + super::HOLD_SLACK);
}

/// Review th-3d7k5e: the elements open in a form are capped at
/// [`super::MAX_DEPTH`], with no allocation per element; one more masks.
#[test]
fn html_form_depth_is_capped() {
    for (depth, read) in [(255, true), (256, true), (257, false)] {
        let body = format!(
            "<form><input type=password name=pw value={S}>{}x{}</form>",
            "<b>".repeat(depth),
            "</b>".repeat(depth)
        );
        let out = html(&body);
        assert!(!out.contains(S), "{depth}");
        assert_eq!(!whole(&out), read, "{depth}: {}", &out[..out.len().min(80)]);
    }
}

/// bn-207fy: the lines of a PEM private key, of letters no markup, filler
/// or mask here holds four of together, so a 4-byte piece of one found in
/// the output is the key's.
const KEY_LINES: [&str; 3] = [
    "QXZJVKqxzjvkQXZJ+/qxzjvkVKQX",
    "zjvkQXZJVKqx/+ZJVKqxzjvkQXZJ",
    "VKqxzjvk+QXZJVKqxzjvkQXZJ/VK",
];

const BEGIN: &str = "-----BEGIN RSA PRIVATE KEY-----";
const END: &str = "-----END RSA PRIVATE KEY-----";

/// The first 4-byte piece of a key line in `out`.
fn key_piece(out: &str, lines: &[&str]) -> Option<String> {
    lines
        .iter()
        .flat_map(|l| l.as_bytes().windows(4))
        .find(|w| out.as_bytes().windows(4).any(|o| o == *w))
        .map(|w| String::from_utf8_lossy(w).into_owned())
}

/// `lines` between `before` and `after`, each joined to the next by `sep`.
fn split_key(lines: &[&str], sep: &str, before: &str, after: &str, end: bool) -> String {
    let mut all = vec![BEGIN];
    all.extend_from_slice(lines);
    if end {
        all.push(END);
    }
    format!("{before}{}{after}", all.join(sep))
}

/// bn-207fy: a PEM key whose lines markup splits into separate nodes is
/// masked from its opening line to its closing line, in HTML and in XML,
/// with and without a closing line (then to the end of the text), and the
/// text around it is kept. The markup between its lines is kept.
#[test]
fn a_pem_key_split_into_nodes_keeps_no_line() {
    let html_forms: &[(&str, &str, &str, &str)] = &[
        ("br", "<br>", "<p>", "</p>"),
        ("br/", "<br/>", "<p>", "</p>"),
        ("br and newline", "<br>\n", "<pre>", "</pre>"),
        ("paragraphs", "</p><p>", "<p>", "</p>"),
        ("paragraphs and newline", "</p>\n<p>", "<p>", "</p>"),
        ("divs", "</div><div>", "<div>", "</div>"),
        ("spans", "</span>\n<span>", "<span>", "</span>"),
        ("comment", "<!-- line -->", "<p>", "</p>"),
        ("entity newline and wbr", "&#10;<wbr>", "<p>", "</p>"),
        ("entity newline", "&#10;", "<p>", "</p>"),
        ("list items", "</li><li>", "<ul><li>", "</li></ul>"),
        (
            "table cells",
            "</td></tr><tr><td>",
            "<table><tr><td>",
            "</td></tr></table>",
        ),
    ];
    let xml_forms: &[(&str, &str, &str, &str)] = &[
        ("elements", "</l><l>", "<l>", "</l>"),
        ("empty element", "<br/>", "<l>", "</l>"),
        ("comment", "<!-- line -->", "<l>", "</l>"),
        ("cdata", "]]><![CDATA[", "<l><![CDATA[", "]]></l>"),
        (
            "cdata and text",
            "]]>\n<![CDATA[",
            "<l><![CDATA[",
            "]]></l>",
        ),
        ("pi", "<?br?>", "<l>", "</l>"),
        ("entity newline and element", "&#10;<x/>", "<l>", "</l>"),
    ];
    for (ct, forms, page) in [
        (
            "text/html",
            html_forms,
            ("<html><body><h1>Keys</h1>", "<p>the end</p></body></html>"),
        ),
        (
            "text/xml",
            xml_forms,
            ("<doc><h>Keys</h>", "<t>the end</t></doc>"),
        ),
    ] {
        for &(name, sep, before, after) in forms {
            for end in [true, false] {
                let key = split_key(&KEY_LINES, sep, before, after, end);
                let body = format!("{}{key}{}", page.0, page.1);
                let out = run(&Redactor::standard(), ct, &body);
                assert!(!whole(&out), "{ct} {name} {end}: read: {out}");
                assert_eq!(
                    key_piece(&out, &KEY_LINES),
                    None,
                    "{ct} {name}, closing line {end}: {out}"
                );
                assert!(out.contains("Keys"), "{ct} {name} {end}: {out}");
                if end {
                    assert!(out.contains("the end"), "{ct} {name}: {out}");
                }
            }
        }
    }
}

/// bn-207fy: the opening or closing line itself split by markup; text
/// before the key and after its closing line in the same node is kept.
#[test]
fn a_pem_key_with_split_opening_and_closing_lines_keeps_no_line() {
    let lines = KEY_LINES.join("<br>");
    for body in [
        format!("<p>-----BEGIN RSA <b>PRIVATE</b> KEY-----<br>{lines}<br>{END}</p>"),
        format!("<p>{BEGIN}<br>{lines}<br>-----END RSA <i>PRIVATE KEY</i>-----</p>"),
        format!("<p>-----BEGIN<!-- x --> RSA PRIVATE KEY-----<br>{lines}</p>"),
        // A line in a comment, with and without a closing line after it.
        format!("<p>{BEGIN}<br><!--{}--><br>{END}</p>", KEY_LINES[0]),
        format!("<p>{BEGIN}<br>{}<!--{}--></p>", KEY_LINES[1], KEY_LINES[0]),
    ] {
        let out = html(&body);
        assert!(!whole(&out), "{out}");
        assert_eq!(key_piece(&out, &KEY_LINES), None, "{body}: {out}");
    }
    // Text on the closing line's own line would make it no closing line
    // (review cr-1pv26f round 2): the text after it stands on a line of
    // its own here.
    let body = format!("<p>before it {BEGIN}<br>{lines}<br>{END}<br> after it</p>");
    let out = html(&body);
    assert_eq!(key_piece(&out, &KEY_LINES), None, "{out}");
    assert!(
        out.contains("before it ") && out.contains(" after it"),
        "{out}"
    );
    assert!(out.contains("<br>"), "the markup is kept: {out}");
    // A comment before the opening line or after the closing line is kept.
    let body = format!("<p><!-- a -->{BEGIN}<br>{lines}<br>{END}<!-- b --></p>");
    let out = html(&body);
    assert!(
        out.contains("<!-- a -->") && out.contains("<!-- b -->"),
        "{out}"
    );
    // A quote in the page after a key with no closing line ends nothing.
    let body = format!("<p>{BEGIN}<br>{lines}</p><p>he said \"hi\"</p>");
    let out = html(&body);
    assert_eq!(key_piece(&out, &KEY_LINES), None, "{out}");
}

mod split_key_property {
    use proptest::prelude::*;

    use super::{KEY_LINES, key_piece, run, split_key};
    use crate::redact::Redactor;

    /// A separator markup puts between two lines of a key, in HTML.
    fn html_separator() -> impl Strategy<Value = String> {
        let one = prop_oneof![
            Just("<br>".to_owned()),
            Just("<br/>".to_owned()),
            Just("<br class=\"k\">".to_owned()),
            Just("</p><p>".to_owned()),
            Just("</div><div>".to_owned()),
            Just("<span></span>".to_owned()),
            Just("<!-- c -->".to_owned()),
            Just("&#10;".to_owned()),
            Just("&#x0A;".to_owned()),
            Just("&#13;&#10;".to_owned()),
            Just("\n".to_owned()),
            Just(" ".to_owned()),
            Just("<wbr>".to_owned()),
            Just("<b>\"</b>".to_owned()),
        ];
        prop::collection::vec(one, 1..4).prop_map(|v| v.concat())
    }

    /// The same, in XML.
    fn xml_separator() -> impl Strategy<Value = String> {
        let one = prop_oneof![
            Just("<br/>".to_owned()),
            Just("</l><l>".to_owned()),
            Just("<!-- c -->".to_owned()),
            Just("<?pi x?>".to_owned()),
            Just("<![CDATA[\n]]>".to_owned()),
            Just("&#10;".to_owned()),
            Just("&#xA;".to_owned()),
            Just("\n".to_owned()),
            Just("<e a=\"&quot;\"/>".to_owned()),
        ];
        prop::collection::vec(one, 1..4).prop_map(|v| v.concat())
    }

    /// Key lines: one to three of [`KEY_LINES`], each cut to a length.
    fn lines() -> impl Strategy<Value = Vec<String>> {
        prop::collection::vec((0..KEY_LINES.len(), 8_usize..=28), 1..=3).prop_map(|v| {
            v.into_iter()
                .map(|(i, n)| KEY_LINES[i][..n].to_owned())
                .collect()
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// bn-207fy: whatever tags, entities and comments stand between
        /// its lines, no 4-byte piece of a key's body lines survives.
        #[test]
        fn no_line_of_a_split_pem_key_survives(
            lines in lines(),
            html_seps in prop::collection::vec(html_separator(), 4),
            xml_seps in prop::collection::vec(xml_separator(), 4),
            end in any::<bool>(),
        ) {
            let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
            for (ct, seps, before, after) in [
                ("text/html", &html_seps, "<html><body><p>", "</p></body></html>"),
                ("text/xml", &xml_seps, "<doc><l>", "</l></doc>"),
            ] {
                // Each gap its own separator.
                let joined = split_key(&lines, "\u{1}", before, after, end);
                let mut body = String::new();
                for (i, piece) in joined.split('\u{1}').enumerate() {
                    if i > 0 {
                        body.push_str(&seps[(i - 1) % seps.len()]);
                    }
                    body.push_str(piece);
                }
                let out = run(&Redactor::standard(), ct, &body);
                prop_assert_eq!(key_piece(&out, &lines), None, "{} {}: {}", ct, body, out);
            }
        }
    }
}

/// Review cr-1pv26f (th-1ok787, th-2ebzv7): a key may open, run on or
/// close in any part (a comment, a PI, an attribute value), and only a
/// whole closing line of its own label ends it: a part line or another
/// label leaves it running to the end of the body.
#[test]
fn a_pem_key_opening_in_any_part_or_with_no_whole_closing_line_keeps_no_line() {
    let [a, b, c] = KEY_LINES;
    let cases: &[(&str, String)] = &[
        // th-1ok787: the opening line in a comment, a PI or an attribute.
        (
            "text/html",
            format!("<div><!-- {BEGIN} --><p>{a}<br>{b}<br>{END}</p></div>"),
        ),
        (
            "text/xml",
            // An XML comment cannot hold `--`, so not an opening line: a
            // line there.
            format!("<r><p>{BEGIN}</p><!--{a}--><p>{b}</p><p>{END}</p></r>"),
        ),
        (
            "text/xml",
            format!("<r><?x {BEGIN}?><p>{a}</p><p>{b}</p><p>{END}</p></r>"),
        ),
        (
            "text/html",
            format!("<div data-note=\"{BEGIN}\"><p>{a}<br>{b}<br>{END}</p></div>"),
        ),
        (
            "text/xml",
            format!("<r note=\"{BEGIN}\"><p>{a}</p><p>{b}</p></r>"),
        ),
        // A key in attributes and comments only.
        (
            "text/html",
            format!(
                "<p title=\"{BEGIN}\"></p><p title=\"{a}\"></p><!--{b}--><p title=\"{END}\"></p>"
            ),
        ),
        // th-2ebzv7: a part of a closing line, or another label's, closes
        // nothing; the comment or PI after it is in the key.
        (
            "text/html",
            format!("<p>{BEGIN}<br>{a}<br>-----END incomplete</p><!--{b}-->"),
        ),
        (
            "text/xml",
            format!("<r><p>{BEGIN}</p><p>{a}</p><p>-----END incomplete</p><!--{b}--></r>"),
        ),
        (
            "text/xml",
            format!("<r><p>{BEGIN}</p><p>{a}</p><p>-----END incomplete</p><?x {b}?></r>"),
        ),
        (
            "text/html",
            format!("<p>{BEGIN}<br>{a}<br>-----END EC PRIVATE KEY-----</p><!--{b}--><p>{c}</p>"),
        ),
        (
            "text/html",
            format!("<p>{BEGIN}<br>{a}<br>-----END RSA PRIVATE KEY</p><p title=\"{b}\">{c}</p>"),
        ),
    ];
    for (ct, body) in cases {
        let out = run(&Redactor::standard(), ct, body);
        assert!(!whole(&out), "{ct}: read: {body}");
        assert_eq!(key_piece(&out, &KEY_LINES), None, "{ct}: {body}: {out}");
    }
    // A whole closing line of the label ends the key: what follows is kept.
    let out = html(&format!(
        "<p>{BEGIN}<br>{a}<br>{END}</p><!-- keep me --><p title=\"me too\">x</p>"
    ));
    assert!(
        out.contains("<!-- keep me -->") && out.contains("me too"),
        "{out}"
    );
}

/// Review cr-1pv26f round 2 (th-2ebzv7): a closing line closes only when
/// it is a whole line, in every view: only white space between it and a
/// line break, a part boundary or the end. Anything attached to it closes
/// nothing, and the key runs on. An opening line starts a key whatever is
/// attached to it.
#[test]
fn only_a_whole_closing_line_ends_a_pem_key() {
    let [a, b, _] = KEY_LINES;
    // The reviewer's reproducer, and the same in other spellings and parts.
    for close in [
        format!("{END}x"),
        format!("x{END}"),
        format!("{END}-"),
        format!("-{END}"),
        format!("{END}+"),
        format!("{END}9"),
        format!("{END}'"),
        format!("{END}&quot;"),
        format!("{END} x"),
        format!("{END}&#120;"),
        format!("x {END}"),
    ] {
        for body in [
            format!("<p>{BEGIN}<br>{a}<br>{close}</p><!--{b}-->"),
            format!("<p>{BEGIN}<br>{a}<br>{close}</p><p>{b}</p>"),
            format!("<p>{BEGIN}<br>{a}<br>{close}</p><p title=\"{b}\">t</p>"),
            format!("<p>{BEGIN}<br>{a}<br><span title=\"{close}\"></span>{b}</p>"),
        ] {
            let out = html(&body);
            assert!(!whole(&out), "{body}");
            assert_eq!(key_piece(&out, &KEY_LINES), None, "{body}: {out}");
        }
        for body in [
            format!("<r><p>{BEGIN}</p><p>{a}</p><p>{close}</p><!--{b}--></r>"),
            format!("<r><p>{BEGIN}</p><p>{a}</p><p>{close}</p><?x {b}?></r>"),
            format!("<r><p>{BEGIN}</p><p>{a}</p><p>{close}</p><p>{b}</p></r>"),
        ] {
            let out = xml(&body);
            assert!(!whole(&out), "{body}");
            assert_eq!(key_piece(&out, &KEY_LINES), None, "{body}: {out}");
        }
    }
    // A marker that two parts make is no line: the key runs on.
    let body = format!("<p>{BEGIN}<br>{a}<br>-----END RSA PRI<b>VATE KEY-----</b></p><p>{b}</p>");
    let out = html(&body);
    assert_eq!(key_piece(&out, &KEY_LINES), None, "{body}: {out}");
    // A whole closing line: white space around it, on its own line, alone
    // in its part. The key ends there and what follows is kept, also when
    // a marker that is no closing line shares its dashes.
    for body in [
        format!(
            "<p>{BEGIN}<br>{a}<br><i>-----END RSA PRIVATE KEY</i><b>{END}</b>keep the tail</p>"
        ),
        format!("<p>{BEGIN}<br>{a}<br>  {END} \t</p><p>keep the tail</p>"),
        format!("<p>{BEGIN}<br>{a}\n{END}\nkeep the tail</p>"),
        format!("<p>{BEGIN}<br>{a}&#10;{END}&#13;&#10;keep the tail</p>"),
        format!("<p>{BEGIN}<br>{a}<br><b>{END}</b>keep the tail</p>"),
        format!("<p>{BEGIN}<br>{a}<br><span title=\"{END}\"></span>keep the tail</p>"),
    ] {
        let out = html(&body);
        assert_eq!(key_piece(&out, &KEY_LINES), None, "{body}: {out}");
        assert!(out.contains("keep the tail"), "{body}: {out}");
    }
    let out = xml(&format!(
        "<r><p>{BEGIN}</p><p>{a}</p><p> {END}\n</p><p>keep the tail</p></r>"
    ));
    assert_eq!(key_piece(&out, &KEY_LINES), None, "{out}");
    assert!(out.contains("keep the tail"), "{out}");
    // An opening line with anything attached starts a key.
    for begin in [
        format!("x{BEGIN}"),
        format!("{BEGIN}x"),
        format!("Q9+{BEGIN}=/"),
    ] {
        let body = format!("<p>{begin}<br>{a}<br>{b}<br>{END}</p>");
        let out = html(&body);
        assert_eq!(key_piece(&out, &KEY_LINES), None, "{body}: {out}");
    }
}

mod split_key_any_part {
    use proptest::prelude::*;

    use super::{BEGIN, END, KEY_LINES, key_piece, run};
    use crate::redact::Redactor;

    /// The part a line of the key is written in.
    #[derive(Debug, Clone, Copy)]
    enum Kind {
        Text,
        Comment,
        Attribute,
        /// XML: CDATA; HTML: a `script`.
        Raw,
        /// XML only: a PI (HTML reads text there).
        Pi,
    }

    fn wrap(xml: bool, kind: Kind, line: &str) -> String {
        match (xml, kind) {
            (_, Kind::Text) => format!("<i>{line}</i>"),
            (_, Kind::Comment) => format!("<!--{line}-->"),
            (false, Kind::Attribute) => format!("<i title=\"{line}\"></i>"),
            (true, Kind::Attribute) => format!("<i t=\"{line}\"/>"),
            (false, Kind::Raw) => format!("<script>{line}</script>"),
            (true, Kind::Raw) => format!("<![CDATA[{line}]]>"),
            (false, Kind::Pi) => format!("<b>{line}</b>"),
            (true, Kind::Pi) => format!("<?p {line}?>"),
        }
    }

    fn kind() -> impl Strategy<Value = Kind> {
        prop_oneof![
            Just(Kind::Text),
            Just(Kind::Comment),
            Just(Kind::Attribute),
            Just(Kind::Raw),
            Just(Kind::Pi),
        ]
    }

    /// What may stand between two lines: markup, and closing lines that
    /// close nothing (a part of one, another label's).
    fn gap() -> impl Strategy<Value = String> {
        prop_oneof![
            Just(String::new()),
            Just("<br/>".to_owned()),
            Just("\n".to_owned()),
            Just("<!-- c -->".to_owned()),
            Just("<i a=\"x\"/>".to_owned()),
            Just("<i>-----END incomplete</i>".to_owned()),
            Just("<i>-----END RSA PRIVATE KEY</i>".to_owned()),
            Just("<i>-----END EC PRIVATE KEY-----</i>".to_owned()),
            Just("<!-- -----END RSA PRIVATE -->".to_owned()),
            Just("<i t=\"-----END \"/>".to_owned()),
        ]
    }

    /// What may be attached before or after an opening or closing line:
    /// white space (a closing line still closes), or a byte of a line
    /// (letters, digits, base64, dashes, quotes: it closes nothing).
    fn attached() -> impl Strategy<Value = String> {
        prop_oneof![
            Just(String::new()),
            Just(" ".to_owned()),
            Just("\t ".to_owned()),
            Just("\n".to_owned()),
            Just("\r\n  ".to_owned()),
            Just("x".to_owned()),
            Just("Q9".to_owned()),
            Just("+".to_owned()),
            Just("/".to_owned()),
            Just("=".to_owned()),
            Just("-".to_owned()),
            Just("'".to_owned()),
            Just("&quot;".to_owned()),
            Just(" x".to_owned()),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// Review cr-1pv26f: wherever the opening line, each line and the
        /// closing line stand (text, comment, attribute, CDATA or script,
        /// PI), whatever closing lines that close nothing stand between,
        /// and whatever is attached to the opening and closing lines, no
        /// 4-byte piece of a line survives, in HTML and XML. A closing line
        /// with anything but white space attached closes nothing, so a line
        /// after it is in the key; a clean one, white space around it,
        /// closes it and the text after it is kept.
        #[test]
        fn no_line_of_a_pem_key_in_any_part_survives(
            kinds in prop::collection::vec(kind(), 5),
            gaps in prop::collection::vec(gap(), 4),
            lines in prop::collection::vec(0..KEY_LINES.len(), 1..=3),
            end in any::<bool>(),
            begin_attached in (attached(), attached()),
            end_attached in (attached(), attached()),
            after in kind(),
        ) {
            let lines: Vec<&str> = lines.into_iter().map(|i| KEY_LINES[i]).collect();
            let begin = format!("{}{BEGIN}{}", begin_attached.0, begin_attached.1);
            let close = format!("{}{END}{}", end_attached.0, end_attached.1);
            let clean = end
                && [&end_attached.0, &end_attached.1]
                    .iter()
                    .all(|a| a.bytes().all(|b| b.is_ascii_whitespace()));
            for xml in [false, true] {
                let mut items = vec![begin.as_str()];
                items.extend_from_slice(&lines);
                if end {
                    items.push(&close);
                }
                let mut body = String::new();
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        body.push_str(&gaps[(i - 1) % gaps.len()]);
                    }
                    body.push_str(&wrap(xml, kinds[i % kinds.len()], item));
                }
                // With no whole closing line, a part after the key is in
                // it; after a whole one, the text is kept.
                if clean {
                    body.push_str("<i>keep the tail</i>");
                } else {
                    body.push_str(&wrap(xml, after, KEY_LINES[0]));
                }
                let (ct, body) = if xml {
                    ("text/xml", format!("<r>{body}</r>"))
                } else {
                    ("text/html", format!("<html><body>{body}</body></html>"))
                };
                let out = run(&Redactor::standard(), ct, &body);
                let checked: Vec<&str> = if clean { lines.clone() } else { KEY_LINES.to_vec() };
                prop_assert_eq!(key_piece(&out, &checked), None, "{} {}: {}", ct, body, out);
                if clean && out.as_bytes() != crate::redact::MASK {
                    prop_assert!(out.contains("keep the tail"), "{} {}: {}", ct, body, out);
                }
            }
        }
    }
}

/// A PEM opening line of `label` (`"RSA "`, `"EC "`, `""`).
fn begin_of(label: &str) -> String {
    format!("-----BEGIN {label}PRIVATE KEY-----")
}

/// A PEM closing line of `label`.
fn end_of(label: &str) -> String {
    format!("-----END {label}PRIVATE KEY-----")
}

/// Review cr-1pv26f round 3 (th-1l3vyo): every opening line starts its own
/// key, inside another or not, which runs to the first whole closing line
/// of its own label after it, or to the end; the union is masked. The
/// lines are given one per `<br>`; `a`, `b`, `c` stand for key lines and
/// must be masked, `keep` must be kept.
#[test]
#[allow(clippy::too_many_lines)] // One table of cases.
fn every_pem_opening_line_starts_its_own_key() {
    let [a, b, c] = KEY_LINES;
    let (rsa, ec) = ("RSA ", "EC ");
    let cases: Vec<(&str, Vec<String>)> = vec![
        // The reviewer's reproducer: the EC key never closes.
        (
            "nested, the inner key left open",
            vec![begin_of(rsa), begin_of(ec), a.into(), end_of(rsa), b.into()],
        ),
        (
            "nested, the inner key closing after the outer",
            vec![
                begin_of(rsa),
                begin_of(ec),
                a.into(),
                end_of(rsa),
                b.into(),
                end_of(ec),
                "keep".into(),
            ],
        ),
        // Two keys of one label close at the same closing line.
        (
            "nested, the same label",
            vec![
                begin_of(rsa),
                a.into(),
                begin_of(rsa),
                b.into(),
                end_of(rsa),
                "keep".into(),
            ],
        ),
        (
            "interleaved",
            vec![
                begin_of(rsa),
                a.into(),
                begin_of(ec),
                b.into(),
                end_of(rsa),
                c.into(),
                end_of(ec),
                "keep".into(),
            ],
        ),
        (
            "interleaved, the second left open",
            vec![
                begin_of(rsa),
                a.into(),
                begin_of(ec),
                end_of(rsa),
                b.into(),
                end_of(rsa),
                c.into(),
            ],
        ),
        // An opening line inside a closing marker that closes nothing.
        (
            "an opening line in a rejected closing line",
            vec![
                begin_of(rsa),
                a.into(),
                format!("{}{}", &end_of(rsa)[..end_of(rsa).len() - 5], begin_of(ec)),
                end_of(rsa),
                b.into(),
            ],
        ),
        // Two opening lines sharing their dashes.
        (
            "opening lines sharing dashes",
            vec![
                format!(
                    "{}{}",
                    &begin_of(rsa)[..begin_of(rsa).len() - 5],
                    begin_of(ec)
                ),
                a.into(),
                end_of(rsa),
                b.into(),
            ],
        ),
        // No label and a label are not one label.
        (
            "an unlabelled key and a labelled closing line",
            vec![
                begin_of(""),
                a.into(),
                end_of(rsa),
                b.into(),
                end_of(""),
                "keep".into(),
            ],
        ),
    ];
    for (name, lines) in &cases {
        let keep = lines.last().is_some_and(|l| l == "keep");
        for (ct, body) in [
            ("text/html", format!("<p>{}</p>", lines.join("<br>"))),
            ("text/xml", format!("<r><p>{}</p></r>", lines.join("<br/>"))),
            (
                "text/xml",
                format!(
                    "<r>{}</r>",
                    lines.iter().fold(String::new(), |mut all, l| {
                        all.push_str("<p>");
                        all.push_str(l);
                        all.push_str("</p>");
                        all
                    })
                ),
            ),
        ] {
            let out = run(&Redactor::standard(), ct, &body);
            assert!(!whole(&out), "{name} {ct}: read: {body}");
            assert_eq!(
                key_piece(&out, &KEY_LINES),
                None,
                "{name} {ct}: {body}: {out}"
            );
            if keep {
                assert!(out.contains("keep"), "{name} {ct}: {body}: {out}");
            }
        }
        // Free text, a JSON string: the same rule.
        let text = lines.join("\n");
        let out = String::from_utf8(Redactor::standard().scrub(text.as_bytes())).expect("utf8");
        assert_eq!(key_piece(&out, &KEY_LINES), None, "{name} text: {out:?}");
        if keep {
            assert!(out.ends_with("keep"), "{name} text: {out:?}");
        }
        let json = serde_json::json!({ "note": text, "other": "kept" }).to_string();
        // Not through `run`: the JSON walker masks a string that holds the
        // mask and more whole when read again, so its output is no fixed
        // point (older than this rule).
        let out = Redactor::standard().body_bytes(&typed("application/json"), json.as_bytes());
        let out = String::from_utf8(out).expect("utf8");
        assert_eq!(key_piece(&out, &KEY_LINES), None, "{name} json: {out}");
        assert!(out.contains("kept"), "{name} json: {out}");
    }
}

/// Review cr-1pv26f round 3: many opening lines cost work linear in the
/// body, not in their count squared; more labels than the rule reads mask
/// the body whole.
#[test]
fn many_pem_opening_lines_are_read_in_linear_work() {
    use crate::redact::work;
    let r = Redactor::standard();
    let page = |n: usize| {
        let labels = ["RSA ", "EC ", "", "OPENSSH "];
        let mut body = String::from("<p>");
        for i in 0..n {
            body.push_str(&begin_of(labels[i % labels.len()]));
            body.push_str("<br>");
        }
        body.push_str(KEY_LINES[0]);
        body.push_str("</p>");
        body
    };
    let mut used = Vec::new();
    for n in [500, 4000] {
        let body = page(n);
        let out = r.body_bytes(&typed("text/html"), body.as_bytes());
        let out = String::from_utf8(out).expect("utf8");
        assert_eq!(key_piece(&out, &KEY_LINES), None, "{n}");
        assert!(!whole(&out), "{n}: within the meter");
        used.push(work::take_used());
    }
    // 8 times the opening lines: about 8 times the work, never 64.
    assert!(used[1] < 12 * used[0], "{used:?}");
    // One label more than the rule reads: masked whole.
    let mut body = String::from("<p>");
    for i in 0..=crate::redact::MAX_PEM_LABELS {
        let label: String = std::iter::repeat_n('A', i + 1).collect();
        body.push_str(&begin_of(&format!("{label} ")));
        body.push_str("<br>");
    }
    body.push_str(KEY_LINES[0]);
    body.push_str("</p>");
    assert!(whole(&run(&r, "text/html", &body)));
}

mod pem_keys_model {
    use proptest::prelude::*;

    use super::{KEY_LINES, begin_of, end_of, key_piece, run};
    use crate::redact::Redactor;

    const LABELS: [&str; 4] = ["RSA ", "EC ", "", "OPENSSH "];

    /// One line of a page.
    #[derive(Debug, Clone, Copy)]
    enum Item {
        Begin(usize),
        /// A closing line: its label, and whether it is whole.
        End(usize, bool),
        Line,
    }

    /// The part a line is written in.
    #[derive(Debug, Clone, Copy)]
    enum Kind {
        Text,
        Comment,
        Attribute,
        Raw,
        Pi,
    }

    fn item() -> impl Strategy<Value = Item> {
        prop_oneof![
            2 => (0..LABELS.len()).prop_map(Item::Begin),
            3 => (0..LABELS.len(), any::<bool>()).prop_map(|(l, w)| Item::End(l, w)),
            4 => Just(Item::Line),
        ]
    }

    fn kind() -> impl Strategy<Value = Kind> {
        prop_oneof![
            Just(Kind::Text),
            Just(Kind::Comment),
            Just(Kind::Attribute),
            Just(Kind::Raw),
            Just(Kind::Pi),
        ]
    }

    fn wrap(xml: bool, kind: Kind, line: &str) -> String {
        // An XML comment holds no `--`: a marker there goes in text.
        let kind = match kind {
            Kind::Comment if xml && line.contains("--") => Kind::Text,
            k => k,
        };
        match (xml, kind) {
            (_, Kind::Text) => format!("<i>{line}</i>"),
            (_, Kind::Comment) => format!("<!-- {line} -->"),
            (false, Kind::Attribute) => format!("<i title=\"{line}\"></i>"),
            (true, Kind::Attribute) => format!("<i t=\"{line}\"/>"),
            (false, Kind::Raw) => format!("<script>{line}</script>"),
            (true, Kind::Raw) => format!("<![CDATA[{line}]]>"),
            (false, Kind::Pi) => format!("<b>{line}</b>"),
            (true, Kind::Pi) => format!("<?p {line}?>"),
        }
    }

    /// Which items the rule masks: every opening line to the first whole
    /// closing line of its own label after it, or to the end.
    fn covered(items: &[Item]) -> Vec<bool> {
        let mut inside = vec![false; items.len()];
        for (i, item) in items.iter().enumerate() {
            let Item::Begin(label) = *item else {
                continue;
            };
            let close = items[i + 1..]
                .iter()
                .position(|x| matches!(*x, Item::End(l, true) if l == label))
                .map_or(items.len(), |p| i + 1 + p + 1);
            for c in &mut inside[i..close] {
                *c = true;
            }
        }
        inside
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// Review cr-1pv26f round 3: several keys of random labels, nested
        /// and interleaved, with whole, dirty and missing closing lines,
        /// each line in a part of any kind. Every line the model puts in a
        /// key is masked; every line outside every key is kept.
        #[test]
        fn pem_keys_are_masked_as_the_model_says(
            items in prop::collection::vec(item(), 1..14),
            kinds in prop::collection::vec(kind(), 14),
        ) {
            let inside = covered(&items);
            for xml in [false, true] {
                let mut body = String::new();
                let mut kept = Vec::new();
                for (i, item) in items.iter().enumerate() {
                    let line = match *item {
                        Item::Begin(l) => begin_of(LABELS[l]),
                        Item::End(l, true) => end_of(LABELS[l]),
                        Item::End(l, false) => format!("{}x", end_of(LABELS[l])),
                        Item::Line if inside[i] => KEY_LINES[i % KEY_LINES.len()].to_owned(),
                        Item::Line => {
                            let word = format!("bodhi{i}bodhi");
                            kept.push(word.clone());
                            word
                        }
                    };
                    body.push_str(&wrap(xml, kinds[i], &line));
                }
                let (ct, body) = if xml {
                    ("text/xml", format!("<r>{body}</r>"))
                } else {
                    ("text/html", format!("<html><body>{body}</body></html>"))
                };
                let out = run(&Redactor::standard(), ct, &body);
                prop_assert_ne!(out.as_bytes(), crate::redact::MASK, "{} {}", ct, body);
                prop_assert_eq!(key_piece(&out, &KEY_LINES), None, "{} {}: {}", ct, body, out);
                for word in &kept {
                    prop_assert!(out.contains(word.as_str()), "{} {}: {} lost: {}", ct, body, word, out);
                }
            }
        }
    }
}

/// bn-1lrko: a PGP, SSH2 or `PuTTY` key whose lines markup splits into
/// separate nodes is masked from its opening line to its closing line (to
/// the end of the text with none), in HTML and in XML, and the text after
/// a closing line is kept.
#[test]
fn a_pgp_ssh2_or_putty_key_split_into_nodes_keeps_no_line() {
    let [a, b, c] = KEY_LINES;
    let keys: Vec<(&str, Vec<String>, &str)> = vec![
        (
            "pgp",
            vec![
                "-----BEGIN PGP PRIVATE KEY BLOCK-----".into(),
                "Version: x".into(),
                a.into(),
                b.into(),
                c.into(),
            ],
            "-----END PGP PRIVATE KEY BLOCK-----",
        ),
        (
            "ssh2",
            vec![
                "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----".into(),
                "Comment: \"k\"".into(),
                a.into(),
                b.into(),
                c.into(),
            ],
            "---- END SSH2 ENCRYPTED PRIVATE KEY ----",
        ),
        (
            "putty",
            vec![
                "PuTTY-User-Key-File-3: ssh-ed25519".into(),
                "Encryption: none".into(),
                a.into(),
                "Private-Lines: 2".into(),
                b.into(),
                c.into(),
            ],
            "Private-MAC: 0123abcd",
        ),
    ];
    for (ct, sep, before, after) in [
        (
            "text/html",
            "<br>",
            "<html><body><p>",
            "</p><p>keep</p></body></html>",
        ),
        (
            "text/html",
            "</p>\n<p>",
            "<html><body><p>",
            "</p><p>keep</p></body></html>",
        ),
        (
            "text/html",
            "<!-- x -->",
            "<html><body><p>",
            "</p><p>keep</p></body></html>",
        ),
        ("text/xml", "</l><l>", "<doc><l>", "</l><t>keep</t></doc>"),
        (
            "text/xml",
            "<![CDATA[\n]]>",
            "<doc><l>",
            "</l><t>keep</t></doc>",
        ),
    ] {
        for (name, lines, close) in &keys {
            for end in [true, false] {
                let mut all = lines.clone();
                if end {
                    all.push((*close).to_owned());
                }
                let body = format!("{before}{}{after}", all.join(sep));
                let out = run(&Redactor::standard(), ct, &body);
                assert!(!whole(&out), "{ct} {name} {sep:?} {end}: read: {out}");
                assert_eq!(
                    key_piece(&out, &KEY_LINES),
                    None,
                    "{ct} {name} {sep:?}, closing line {end}: {out}"
                );
                assert!(!out.contains("0123abcd") || !end, "{ct} {name}: {out}");
                if end {
                    assert!(out.contains("keep"), "{ct} {name} {sep:?}: {out}");
                }
            }
        }
    }
}

/// bn-1lrko, review th-3u8gwg: the value of a `PuTTY` `Private-MAC:` or
/// `Private-Hash:` line is masked with the key when markup puts it in the
/// next node: a span, a comment, CDATA, an element of its own.
#[test]
fn a_putty_mac_value_in_the_next_node_is_masked() {
    let [a, b, _] = KEY_LINES;
    for marker in ["Private-MAC:", "Private-Hash:"] {
        let head = |br: &str| {
            format!("PuTTY-User-Key-File-3: ssh-rsa{br}Private-Lines: 1{br}{a}{br}{b}{br}")
        };
        let (h, x) = (head("<br>"), head("<br/>"));
        for (ct, body) in [
            (
                "text/html",
                format!(
                    "<html><body><p>{h}{marker} <span>0123abcd</span></p><p>keep</p></body></html>"
                ),
            ),
            (
                "text/html",
                format!("<p>{h}{marker} <!--0123abcd--><b>4567</b></p><p>keep</p>"),
            ),
            (
                "text/html",
                format!("<p>{h}{marker}<i> 01</i><i>23ab</i><i>cd</i></p><p>keep</p>"),
            ),
            (
                "text/xml",
                format!("<doc><l>{x}{marker} <s>0123abcd</s></l><t>keep</t></doc>"),
            ),
            (
                "text/xml",
                format!("<doc><l>{x}{marker} <![CDATA[0123abcd]]></l><t>keep</t></doc>"),
            ),
        ] {
            let out = run(&Redactor::standard(), ct, &body);
            assert!(!whole(&out), "{ct} {marker}: read: {out}");
            assert_eq!(key_piece(&out, &KEY_LINES), None, "{ct} {marker}: {out}");
            for piece in ["0123", "abcd", "4567", "23ab"] {
                assert!(!out.contains(piece), "{ct} {marker} {piece}: {out}");
            }
            assert!(out.contains("keep"), "{ct} {marker}: {out}");
        }
    }
}

/// bn-1lrko, review th-3u8gwg rounds 2 and 3: the value is the whole run of
/// spaces, tabs and hex digits after the marker, whatever its length, across
/// nodes; the first other byte ends it.
#[test]
fn a_putty_mac_value_of_any_length_after_any_space_run_is_masked() {
    let [a, b, _] = KEY_LINES;
    for marker in ["Private-MAC:", "Private-Hash:"] {
        for (spaces, digits) in [(0, 64), (1, 100), (128, 64), (129, 100), (1000, 300)] {
            let sp = " ".repeat(spaces);
            let f = "f".repeat(digits);
            for (ct, body) in [
                (
                    "text/html",
                    format!(
                        "<p>PuTTY-User-Key-File-3: ssh-rsa<br>Private-Lines: 1<br>{a}<br>{b}<br>{marker}<span>{sp}{f}</span></p><p>zz keep</p>"
                    ),
                ),
                (
                    "text/xml",
                    format!(
                        "<doc><l>PuTTY-User-Key-File-3: ssh-rsa<br/>Private-Lines: 1<br/>{a}<br/>{b}<br/>{marker}<s>{sp}</s><s>{f}</s></l><t>zz keep</t></doc>"
                    ),
                ),
            ] {
                let out = run(&Redactor::standard(), ct, &body);
                let what = format!("{ct} {marker} {spaces} {digits}");
                assert!(!whole(&out), "{what}: read");
                assert!(!out.contains("ff"), "{what}: {out}");
                assert_eq!(key_piece(&out, &KEY_LINES), None, "{what}");
                // A byte that is not hex ends the value: the text is kept.
                assert!(out.contains("zz keep"), "{what}: {out}");
            }
        }
    }
}

/// bn-1lrko, review th-36btc5: a `PuTTY` opening followed by very many
/// adjacent `Private-MAC:` nodes (no line break between them) costs work
/// linear in the body: eight times the nodes, about eight times the work,
/// counted by the meter, not by the clock.
#[test]
fn many_putty_closing_markers_are_read_in_linear_work() {
    use crate::redact::work;
    const MASK_STR: &str = "[REDACTED]";
    let r = Redactor::standard();
    for (ct, open, close, node) in [
        (
            "text/html",
            "<p>PuTTY-User-Key-File-3: ssh-rsa",
            "</p>",
            "<span>Private-MAC: 00</span>",
        ),
        (
            "text/xml",
            "<doc>PuTTY-User-Key-File-3: ssh-rsa",
            "</doc>",
            "<s>Private-Hash: 00</s>",
        ),
        // Each marker followed by a long run of spaces and a long hex run.
        (
            "text/html",
            "<p>PuTTY-User-Key-File-3: ssh-rsa",
            "</p>",
            "<span>Private-MAC:                                                                                                                                                                                                                                                                   ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff</span>",
        ),
    ] {
        let mut used = Vec::new();
        for n in [2000, 16000] {
            let body = format!("{open}{}{close}", node.repeat(n));
            let out = r.body_bytes(&typed(ct), body.as_bytes());
            let out = String::from_utf8(out).expect("utf8");
            // The key closes at its first marker; the first node is masked.
            assert!(out.contains(MASK_STR), "{ct} {n}");
            used.push(work::take_used());
        }
        assert!(used[1] < 12 * used[0], "{ct}: {used:?}");
    }
}
