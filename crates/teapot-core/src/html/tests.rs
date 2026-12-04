//! Tests for the HTML wrapper: link fixtures, forms and the dummy plan,
//! the caps on hostile pages (measured by node and byte counts, never by a
//! clock), the attribute pre-scan, selectors, and property tests of URL
//! joining.

use std::fmt::Write as _;

use proptest::prelude::*;

use super::scan::scan;
use super::*;

/// The first `<` the pre-scan would neutralise (no neutralisation cap).
fn first_attribute_bomb(text: &[u8], max_attrs: usize) -> Option<usize> {
    scan(text, max_attrs, usize::MAX)
        .neutralize
        .first()
        .copied()
}

/// Asserts a list is empty and shows it when not.
fn assert_none<T: fmt::Debug>(list: &[T]) {
    assert_eq!(list.len(), 0, "{list:?}");
}

fn is_send<T: Send>(_: &T) {}

fn url(s: &str) -> Url {
    Url::parse(s).expect("test URL")
}

fn page(html: &str) -> Document {
    Document::parse(
        html.as_bytes(),
        &url("https://ex.test/dir/page.html?x=1"),
        &Limits::default(),
    )
}

fn urls(doc: &Document) -> Vec<String> {
    doc.links()
        .links
        .iter()
        .map(|l| l.url.to_string())
        .collect()
}

fn plan_pairs(form: &Form) -> Vec<(String, String)> {
    form.dummy_plan()
        .into_iter()
        .map(|p| (p.name, p.value))
        .collect()
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

// ---------------------------------------------------------------- links

#[test]
fn relative_links_resolve_against_the_page() {
    let doc = page(
        r##"<a href="next.html">a</a><a href="../up">b</a><a href="/abs">c</a>
            <a href="?q=2">d</a><a href="#top">e</a><a href="sub/x#frag">f</a><a href="">g</a>"##,
    );
    assert_eq!(
        urls(&doc),
        [
            "https://ex.test/dir/next.html",
            "https://ex.test/up",
            "https://ex.test/abs",
            "https://ex.test/dir/page.html?q=2",
            // A fragment is never sent: `#top` and `""` are the page itself.
            "https://ex.test/dir/page.html?x=1",
            "https://ex.test/dir/sub/x",
        ]
    );
}

#[test]
fn protocol_relative_links_take_the_base_scheme() {
    let html = r#"<script src="//cdn.ex.test/app.js"></script><a href="//other.test">o</a>"#;
    let https = page(html);
    assert_eq!(
        urls(&https),
        ["https://cdn.ex.test/app.js", "https://other.test/"]
    );
    let http = Document::parse(html.as_bytes(), &url("http://ex.test/"), &Limits::default());
    assert_eq!(
        urls(&http),
        ["http://cdn.ex.test/app.js", "http://other.test/"]
    );
}

#[test]
fn javascript_mailto_data_and_other_schemes_are_dropped_and_counted() {
    let doc = page(
        "<a href=\"javascript:alert(1)\">1</a>
         <a href=\"JavaScript:void(0)\">2</a>
         <a href=\"  javascript:x\">3</a>
         <a href=\"java&#9;script:x\">4</a>
         <a href=\"java\nscript:x\">5</a>
         <a href=\"mailto:a@ex.test\">6</a>
         <a href=\"data:text/html,<b>x</b>\">7</a>
         <a href=\"tel:+15555550100\">8</a>
         <iframe src=\"vbscript:x\"></iframe>
         <a href=\"ftp://ex.test/f\">9</a>
         <a href=\"https://ok.test/\">ok</a>",
    );
    let links = doc.links();
    assert_eq!(urls(&doc), ["https://ok.test/"]);
    assert_eq!(links.dropped_scheme, 10);
    assert_eq!(links.invalid, 0);
}

#[test]
fn base_href_changes_resolution_but_not_an_empty_form_action() {
    let doc = page(
        r#"<head><base href="https://cdn.ex.test/root/"><base href="https://ignored.test/"></head>
           <a href="a/b">x</a><a href="/c">y</a><a href="//h.test/d">z</a>
           <form id="empty"><input name="q"></form><form action="post.php"></form>"#,
    );
    assert_eq!(doc.base_url().as_str(), "https://cdn.ex.test/root/");
    assert_eq!(
        urls(&doc),
        [
            "https://cdn.ex.test/root/a/b",
            "https://cdn.ex.test/c",
            "https://h.test/d",
            "https://cdn.ex.test/root/post.php",
        ]
    );
    let forms = doc.forms().forms;
    // WHATWG: an empty action is the document's URL, not the base.
    assert_eq!(
        forms[0].action.as_ref().map(Url::as_str),
        Some("https://ex.test/dir/page.html?x=1")
    );
    assert_eq!(
        forms[1].action.as_ref().map(Url::as_str),
        Some("https://cdn.ex.test/root/post.php")
    );
}

#[test]
fn a_base_href_that_is_not_http_is_ignored() {
    for base in [
        "ftp://files.test/pub/",
        "mailto:a@b.test",
        "data:text/html,x",
        "//cdn.test/",
    ] {
        let doc = page(&format!(r#"<base href="{base}"><a href="x">x</a>"#));
        let want = if base.starts_with("//") {
            "https://cdn.test/x"
        } else {
            "https://ex.test/dir/x"
        };
        assert_eq!(urls(&doc), [want], "{base}");
    }
    // The first <base> that has an href counts; a later one does not.
    let doc =
        page(r#"<base target="_top"><base href="/one/"><base href="/two/"><a href="x">x</a>"#);
    assert_eq!(urls(&doc), ["https://ex.test/one/x"]);
}

#[test]
fn a_relative_base_href_is_resolved_and_a_javascript_base_is_ignored() {
    let relative = page(r#"<base href="/other/"><a href="x">x</a>"#);
    assert_eq!(urls(&relative), ["https://ex.test/other/x"]);
    let script = page(r#"<base href="javascript:alert(1)//"><a href="x">x</a>"#);
    assert_eq!(
        script.base_url().as_str(),
        "https://ex.test/dir/page.html?x=1"
    );
    assert_eq!(urls(&script), ["https://ex.test/dir/x"]);
}

#[test]
fn entities_in_urls_are_decoded_before_joining() {
    let doc = page(
        r#"<a href="/s?a=1&amp;b=2">1</a><a href="/s?c=&#x2F;&#47;&lt;">2</a>
           <a href="/caf&eacute;?q=a b">3</a><a href="/t?x=1&copy=2">4</a>"#,
    );
    assert_eq!(
        urls(&doc),
        [
            "https://ex.test/s?a=1&b=2",
            "https://ex.test/s?c=//%3C",
            "https://ex.test/caf%C3%A9?q=a%20b",
            // `&copy=` in an attribute is not a reference (followed by `=`).
            "https://ex.test/t?x=1&copy=2",
        ]
    );
}

#[test]
fn every_link_element_and_its_rel() {
    let doc = page(
        r#"<head><link rel="Stylesheet  PRELOAD" href="/s.css"><link rel=canonical href="https://ex.test/c">
           <meta http-equiv="Refresh" content="5; URL='/later'"><script src="/app.js"></script></head>
           <body><a rel="nofollow" href="/n">n</a><map><area href="/area" rel=help></map>
           <iframe src="/frame"></iframe><frameset><frame src="/old"></frameset>
           <form action="/submit" method=post></form><img src="/not-a-link.png"></body>"#,
    );
    let links = doc.links().links;
    let got: Vec<(LinkSource, &str, Vec<String>)> = links
        .iter()
        .map(|l| (l.source, l.url.path(), l.rel.clone()))
        .collect();
    let rel = |r: &[&str]| r.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert_eq!(
        got,
        [
            (
                LinkSource::LinkTag,
                "/s.css",
                rel(&["stylesheet", "preload"])
            ),
            (LinkSource::LinkTag, "/c", rel(&["canonical"])),
            (LinkSource::MetaRefresh, "/later", rel(&[])),
            (LinkSource::Script, "/app.js", rel(&[])),
            (LinkSource::Anchor, "/n", rel(&["nofollow"])),
            (LinkSource::Area, "/area", rel(&["help"])),
            (LinkSource::Frame, "/frame", rel(&[])),
            (LinkSource::FormAction, "/submit", rel(&[])),
        ]
    );
}

#[test]
fn a_frameset_page_gives_its_frames() {
    let doc = page(r#"<frameset><frame src="/left"><frame src="/right"></frameset>"#);
    assert_eq!(
        urls(&doc),
        ["https://ex.test/left", "https://ex.test/right"]
    );
}

#[test]
fn meta_refresh_forms() {
    for (content, want) in [
        ("0;url=/a", Some("/a")),
        ("0; URL = \"/b\" ", Some("/b")),
        ("3,/c", Some("/c")),
        ("1.5 ; /d", Some("/d")),
        ("10", None),
        ("", None),
        ("url=/no-time", None),
        ("0; url='/unterminated", Some("/unterminated")),
    ] {
        assert_eq!(links::refresh_url(content), want, "{content:?}");
    }
}

#[test]
fn duplicate_links_are_listed_once_per_source() {
    let doc = page(r#"<a href="/x">1</a><a href="/x#y">2</a><a href="x">3</a><link href="/x">"#);
    let links = doc.links().links;
    let got: Vec<(LinkSource, String)> = links
        .iter()
        .map(|l| (l.source, l.url.to_string()))
        .collect();
    assert_eq!(
        got,
        [
            (LinkSource::Anchor, "https://ex.test/x".to_owned()),
            (LinkSource::Anchor, "https://ex.test/dir/x".to_owned()),
            (LinkSource::LinkTag, "https://ex.test/x".to_owned()),
        ]
    );
}

#[test]
fn broken_markup_still_gives_links_and_forms() {
    let doc = page(concat!(
        "<html><body><div><p>unclosed <b>bold <i>both</b> italic</p>",
        "<a href=/unquoted>u</a>",
        "<a href='/single'>s</a>",
        "<table><tr><a href=\"/fostered\">f</a><td><a href=\"/cell\">c</td></table>",
        "</div></div></span>",
        "<a href=\"/outer\">o<a href=\"/nested\">n</a></a>",
        "<div><form id=f action=/misnested></div><input name=late value=1></form>",
        "<a href=\"/unterminated>never closed",
    ));
    assert_eq!(
        urls(&doc),
        [
            "https://ex.test/unquoted",
            "https://ex.test/single",
            "https://ex.test/fostered",
            "https://ex.test/cell",
            "https://ex.test/outer",
            "https://ex.test/nested",
            "https://ex.test/misnested",
        ]
    );
    let forms = doc.forms().forms;
    assert_eq!(forms.len(), 1);
    // The input is outside the form in the tree; the parser's form pointer
    // still owns it, as a browser does.
    assert_eq!(plan_pairs(&forms[0]), pairs(&[("late", "1")]));
    assert!(doc.stats().parse_errors > 0);
    assert_eq!(doc.cut(), None);
}

#[test]
fn noscript_content_is_parsed_as_markup() {
    let doc = page(r#"<noscript><a href="/fallback">no js</a></noscript>"#);
    assert_eq!(urls(&doc), ["https://ex.test/fallback"]);
}

#[test]
fn links_inside_scripts_and_comments_are_not_links() {
    let doc = page(
        r#"<script>var s = '<a href="/in-script">';</script><!-- <a href="/in-comment"> --><textarea><a href="/in-textarea"></textarea>"#,
    );
    assert_none(&urls(&doc));
}

#[test]
fn invalid_and_overlong_urls_are_counted() {
    let long = format!("/{}", "a".repeat(MAX_URL_BYTES));
    let doc = page(&format!(
        r#"<a href="http://[::1">1</a><a href="{long}">2</a><a href="https://ok.test/">3</a>"#
    ));
    let links = doc.links();
    assert_eq!(links.invalid, 2);
    assert_eq!(links.links.len(), 1);
}

// ---------------------------------------------------------------- forms

const EVERY_TYPE: &str = r#"
<form action="/search" method="GET" id="all">
  <input type="hidden" name="csrf" value="tok-123">
  <input name="plain">
  <input type="text" name="prefilled" value="kept">
  <input type="search" name="q" required>
  <input type="email" name="mail">
  <input type="url" name="site">
  <input type="tel" name="phone">
  <input type="password" name="pw">
  <input type="number" name="n1">
  <input type="number" name="n2" min="5" max="10">
  <input type="number" name="n3" max="-2">
  <input type="range" name="r1">
  <input type="range" name="r2" min="10" max="20">
  <input type="date" name="d1">
  <input type="date" name="d2" min="2030-05-06">
  <input type="time" name="t">
  <input type="datetime-local" name="dt">
  <input type="month" name="m">
  <input type="week" name="w">
  <input type="color" name="c">
  <input type="checkbox" name="cb1">
  <input type="checkbox" name="cb2" value="yes" checked>
  <input type="radio" name="size" value="s">
  <input type="radio" name="size" value="m" checked>
  <input type="radio" name="color" value="red">
  <input type="radio" name="color" value="blue">
  <input type="file" name="upload">
  <input type="FUTURE-TYPE" name="future">
  <input type="text" name="short" maxlength="3">
  <input type="text" name="off" disabled>
  <fieldset disabled><input name="fs-off"><legend><input name="in-legend"></legend></fieldset>
  <fieldset disabled><legend><input name="legend-ok"></legend></fieldset>
  <input type="text">
  <select name="sel"><option disabled>pick</option><option value="1">One</option><option>  Two  words </option></select>
  <select name="pre"><option>a</option><option selected>b</option></select>
  <select name="multi" multiple><option>x</option><option selected>y</option><option selected>z</option></select>
  <select name="empty"></select>
  <select name="grp"><optgroup disabled><option>g1</option></optgroup><optgroup><option>g2</option></optgroup></select>
  <textarea name="body"></textarea>
  <textarea name="body2">
default text</textarea>
  <input type="reset" name="reset">
  <button type="button" name="b">b</button>
  <button name="go" value="search">Go</button>
  <input type="submit" name="second" value="no">
</form>"#;

#[test]
fn every_input_type_gets_a_typed_dummy_value() {
    let doc = page(EVERY_TYPE);
    let forms = doc.forms();
    assert!(!forms.truncated);
    let form = &forms.forms[0];
    assert_eq!(form.method, FormMethod::Get);
    assert_eq!(form.id.as_deref(), Some("all"));
    let expected = pairs(&[
        ("csrf", "tok-123"),
        ("plain", "teapot"),
        ("prefilled", "kept"),
        ("q", "teapot"),
        ("mail", "teapot@example.com"),
        ("site", "https://example.com/"),
        ("phone", "5555550100"),
        ("pw", "Teapot-dummy-1"),
        ("n1", "1"),
        ("n2", "5"),
        ("n3", "-2"),
        ("r1", "50"),
        ("r2", "15"),
        ("d1", "2024-01-01"),
        ("d2", "2030-05-06"),
        ("t", "12:00"),
        ("dt", "2024-01-01T12:00"),
        ("m", "2024-01"),
        ("w", "2024-W01"),
        ("c", "#000000"),
        ("cb1", "on"),
        ("cb2", "yes"),
        ("size", "m"),
        ("color", "red"),
        ("future", "teapot"),
        ("short", "tea"),
        ("in-legend", "teapot"),
        ("legend-ok", "teapot"),
        ("sel", "1"),
        ("pre", "b"),
        ("multi", "y"),
        ("multi", "z"),
        ("grp", "g2"),
        ("body", "teapot"),
        // The parser drops the newline right after `<textarea>`.
        ("body2", "default text"),
        ("go", "search"),
    ]);
    assert_eq!(plan_pairs(form), expected);

    let kinds: Vec<&str> = form.fields.iter().map(|f| f.kind.as_str()).collect();
    assert!(kinds.contains(&"datetime-local") && kinds.contains(&"file"));
    let future = form
        .fields
        .iter()
        .find(|f| f.name == "future")
        .expect("future");
    assert_eq!(future.kind, FieldKind::Text);
    let q = form.fields.iter().find(|f| f.name == "q").expect("q");
    assert!(q.required);
    let csrf = form.fields.iter().find(|f| f.name == "csrf").expect("csrf");
    assert!(csrf.hidden);
    let sel = form.fields.iter().find(|f| f.name == "sel").expect("sel");
    assert_eq!(
        sel.options
            .iter()
            .map(|o| o.label.as_str())
            .collect::<Vec<_>>(),
        ["pick", "One", "Two words"]
    );
    assert_eq!(sel.options[2].value, "Two words");
    let in_legend = form
        .fields
        .iter()
        .find(|f| f.name == "in-legend")
        .expect("legend");
    // Not the first legend of its fieldset? It is: the legend comes after an
    // input, but it is the fieldset's first legend child, so it is enabled.
    assert!(!in_legend.disabled);
    assert!(
        form.fields
            .iter()
            .find(|f| f.name == "fs-off")
            .expect("fs")
            .disabled
    );

    let plan = form.dummy_plan();
    let origin = |name: &str| plan.iter().find(|p| p.name == name).map(|p| p.origin);
    assert_eq!(origin("csrf"), Some(ValueOrigin::Page));
    assert_eq!(origin("mail"), Some(ValueOrigin::Dummy));
    assert_eq!(origin("sel"), Some(ValueOrigin::Page));
}

#[test]
fn a_get_form_becomes_a_url_and_a_post_form_does_not() {
    let doc = page(
        r#"<form action="/search?old=1#f"><input name="q" value="a b&c"><input type=checkbox name=x></form>
           <form action="/login" method="POST" enctype="multipart/form-data"><input name=u></form>
           <form action="mailto:x@ex.test"><input name=m></form>"#,
    );
    let forms = doc.forms().forms;
    let plan = forms[0].dummy_plan();
    assert_eq!(urlencode(&plan), "q=a+b%26c&x=on");
    assert_eq!(
        forms[0].get_url(&plan).map(|u| u.to_string()).as_deref(),
        Some("https://ex.test/search?q=a+b%26c&x=on")
    );
    assert_eq!(forms[1].method, FormMethod::Post);
    assert_eq!(forms[1].enctype, Enctype::Multipart);
    assert_eq!(forms[1].get_url(&forms[1].dummy_plan()), None);
    assert_eq!(forms[2].action, None);
    assert_eq!(forms[2].get_url(&forms[2].dummy_plan()), None);
}

#[test]
fn form_attribute_and_image_submitters() {
    let doc = page(
        r#"<form id="a" action="/a"><input type=image name=pic></form>
           <form id="b" action="/b" method=dialog enctype=text/plain><input type=image></form>
           <input name="outside" form="a" value="1"><input name="nowhere" form="missing">
           <form id="c" action="/c"><input name="claimed" form="b"></form>"#,
    );
    let forms = doc.forms().forms;
    assert_eq!(
        plan_pairs(&forms[0]),
        pairs(&[("pic.x", "1"), ("pic.y", "1"), ("outside", "1")])
    );
    assert_eq!(forms[1].method, FormMethod::Dialog);
    assert_eq!(forms[1].enctype, Enctype::TextPlain);
    assert_eq!(
        plan_pairs(&forms[1]),
        pairs(&[("x", "1"), ("y", "1"), ("claimed", "teapot")])
    );
    assert_none(&forms[2].fields);
}

#[test]
fn secret_values_are_not_in_debug_output() {
    let doc = page(
        r#"<form><input type=hidden name=csrf value="SECRET-TOKEN-1"><input type=password name=p value="SECRET-PW-2"><input name=u value="visible"></form>"#,
    );
    let form = &doc.forms().forms[0];
    let shown = format!("{form:?} {:?}", form.dummy_plan());
    assert!(
        !shown.contains("SECRET-TOKEN-1") && !shown.contains("SECRET-PW-2"),
        "{shown}"
    );
    assert!(shown.contains("<14 bytes>") && shown.contains("visible"));
    // The values themselves are intact for the caller.
    assert_eq!(form.fields[0].value, "SECRET-TOKEN-1");
    assert!(!format!("{doc:?}").contains("SECRET"));
}

// ---------------------------------------------------------- lookups

#[test]
fn hidden_field_lookup_by_name_and_selector() {
    let doc = page(
        r#"<head><meta name="csrf-token" content="meta-tok"></head>
           <form><input type="hidden" name="_token" value="t1"></form>
           <div><input type="hidden" name="_token" value="t2"><input name="other" value="o"></div>"#,
    );
    assert_eq!(doc.field_values("_token"), ["t1", "t2"]);
    assert_none(&doc.field_values("missing"));
    let sel = doc.select("input[name=_token]").expect("selector");
    assert_eq!(
        sel.items
            .iter()
            .filter_map(|s| s.attr("value"))
            .collect::<Vec<_>>(),
        ["t1", "t2"]
    );
    let meta = doc.select(r#"meta[name="csrf-token"]"#).expect("selector");
    assert_eq!(meta.items[0].attr("content"), Some("meta-tok"));
    assert_eq!(meta.items[0].tag, "meta");
}

#[test]
fn bad_selectors_are_typed_errors() {
    let doc = page("<p>x</p>");
    assert!(matches!(
        doc.select("input[name="),
        Err(SelectError::Invalid(_))
    ));
    assert!(matches!(doc.select(":::"), Err(SelectError::Invalid(_))));
    let long = "a ".repeat(MAX_SELECTOR_BYTES);
    assert!(matches!(
        doc.select(&long),
        Err(SelectError::TooLong { .. })
    ));
}

#[test]
fn selection_and_text_are_capped() {
    let limits = Limits {
        max_selected: 3,
        ..Limits::default()
    };
    let html = format!(
        "{}<p>{}</p>",
        "<i>x</i>".repeat(10),
        "y".repeat(MAX_TEXT_BYTES + 10)
    );
    let doc = Document::parse(html.as_bytes(), &url("https://ex.test/"), &limits);
    let sel = doc.select("i").expect("selector");
    assert_eq!(sel.items.len(), 3);
    assert!(sel.truncated);
    let p = doc.select("p").expect("selector");
    assert_eq!(p.items[0].text.len(), MAX_TEXT_BYTES);
    assert!(p.items[0].text_truncated);
    assert_eq!(doc.field_values("x").len(), 0);
}

// ---------------------------------------------------------- output caps

#[test]
fn links_forms_fields_and_options_are_capped() {
    let limits = Limits {
        max_links: 5,
        max_forms: 2,
        max_fields_per_form: 3,
        max_options_per_select: 2,
        ..Limits::default()
    };
    let mut html = String::new();
    for i in 0..20 {
        let _ = write!(html, "<a href=\"/l{i}\">x</a>");
    }
    html.push_str("<form><input name=a><input name=b><select name=s><option>1<option>2<option>3</select><input name=d></form>");
    html.push_str("<form></form><form></form>");
    let doc = Document::parse(html.as_bytes(), &url("https://ex.test/"), &limits);
    let links = doc.links();
    assert_eq!(links.links.len(), 5);
    assert!(links.truncated);
    let forms = doc.forms();
    assert_eq!(forms.forms.len(), 2);
    assert!(forms.truncated);
    let first = &forms.forms[0];
    assert_eq!(first.fields.len(), 3);
    assert!(first.fields_truncated);
    assert_eq!(first.fields[2].options.len(), 2);
    assert!(first.fields[2].options_truncated);
}

// ---------------------------------------------------------- parse caps

const TWENTY_MB: usize = 20 * 1024 * 1024;

fn repeat_to(unit: &str, len: usize) -> String {
    unit.repeat(len / unit.len())
}

/// Depth of every node in the tree, by walking parents (test only).
fn tree_depth(doc: &Document) -> usize {
    doc.html
        .tree
        .root()
        .descendants()
        .map(|n| n.ancestors().count())
        .max()
        .unwrap_or(0)
}

#[test]
fn a_twenty_megabyte_page_is_parsed_up_to_the_byte_cap() {
    let mut html = String::from("<a href=\"/first\">first</a>");
    // About 110 bytes per three nodes: the byte cap comes before the node cap.
    let filler = format!("<p>{}</p>\n", "filler text, nothing to see. ".repeat(4));
    html.push_str(&repeat_to(&filler, TWENTY_MB));
    let doc = Document::parse(
        html.as_bytes(),
        &url("https://ex.test/"),
        &Limits::default(),
    );
    assert_eq!(
        doc.cut(),
        Some(Cut {
            reason: CutReason::Bytes,
            at_byte: DEFAULT_MAX_BYTES
        })
    );
    let stats = doc.stats();
    assert_eq!(stats.bytes_total, html.len());
    assert_eq!(stats.bytes_parsed, DEFAULT_MAX_BYTES);
    assert!(stats.nodes_created <= DEFAULT_MAX_NODES, "{stats:?}");
    assert_eq!(urls(&doc), ["https://ex.test/first"]);
}

#[test]
fn a_deeply_nested_page_is_cut_at_the_depth_cap() {
    let html = format!("<a href=\"/top\">t</a>{}", repeat_to("<div>", TWENTY_MB));
    let doc = Document::parse(
        html.as_bytes(),
        &url("https://ex.test/"),
        &Limits::default(),
    );
    let cut = doc.cut().expect("cut");
    assert_eq!(cut.reason, CutReason::Depth);
    let stats = doc.stats();
    // The parser stopped in the chunk where the cap was passed: the work
    // done is a few hundred nodes, not four million.
    assert!(
        cut.at_byte <= 6 * DEFAULT_MAX_DEPTH + CHUNK_BYTES,
        "{cut:?}"
    );
    assert!(
        stats.nodes_created <= DEFAULT_MAX_DEPTH + CHUNK_BYTES / 5 + 8,
        "{stats:?}"
    );
    // html, head, body, the link and its text, then the divs.
    assert!(stats.nodes_in_tree <= DEFAULT_MAX_DEPTH + 3, "{stats:?}");
    assert!(tree_depth(&doc) <= DEFAULT_MAX_DEPTH);
    assert_eq!(stats.max_depth, DEFAULT_MAX_DEPTH);
    assert_eq!(urls(&doc), ["https://ex.test/top"]);
}

#[test]
fn a_very_wide_page_is_cut_at_the_node_cap() {
    let html = repeat_to("<a href=\"/w\">x</a><br>", TWENTY_MB);
    let doc = Document::parse(
        html.as_bytes(),
        &url("https://ex.test/"),
        &Limits::default(),
    );
    let cut = doc.cut().expect("cut");
    assert_eq!(cut.reason, CutReason::Nodes);
    let stats = doc.stats();
    assert!(stats.nodes_in_tree <= DEFAULT_MAX_NODES, "{stats:?}");
    // At most one chunk of work after the cap.
    assert!(
        stats.nodes_created <= DEFAULT_MAX_NODES + CHUNK_BYTES,
        "{stats:?}"
    );
    assert!(stats.bytes_parsed < 3 * 1024 * 1024, "{stats:?}");
    assert!(stats.max_depth <= 4, "{stats:?}");
    assert_eq!(doc.links().links.len(), 1);
}

#[test]
fn unclosed_formatting_elements_cannot_grow_without_bound() {
    // Each `</p>` leaves the `<b>` in the list of active formatting
    // elements; the next `<p>` reconstructs all of them, nested. Without a
    // depth cap that is quadratic.
    let mut html = String::new();
    let mut i = 0;
    while html.len() < 2 * 1024 * 1024 {
        let _ = write!(html, "<p><b id={i}>x</p>");
        i += 1;
    }
    let doc = Document::parse(
        html.as_bytes(),
        &url("https://ex.test/"),
        &Limits::default(),
    );
    let cut = doc.cut().expect("cut");
    assert!(
        matches!(cut.reason, CutReason::Depth | CutReason::Nodes),
        "{cut:?}"
    );
    let stats = doc.stats();
    assert!(
        stats.nodes_created <= DEFAULT_MAX_NODES + post_cap_nodes(DEFAULT_MAX_DEPTH),
        "{stats:?}"
    );
    assert!(stats.nodes_in_tree <= DEFAULT_MAX_NODES, "{stats:?}");
    assert!(cut.at_byte < html.len());
}

#[test]
fn scope_scans_stay_shallow_under_many_end_tags() {
    // Deep divs then many `</p>`: each `</p>` scans the open-element stack.
    let html = format!(
        "{}{}",
        "<div>".repeat(DEFAULT_MAX_DEPTH - 3),
        repeat_to("</p>", 4 * 1024 * 1024)
    );
    let doc = Document::parse(
        html.as_bytes(),
        &url("https://ex.test/"),
        &Limits::default(),
    );
    // Every `</p>` is an error (and makes an empty `<p>`): the error cap
    // ends it, and the stack never passes the depth cap.
    let stats = doc.stats();
    assert_eq!(doc.cut().map(|c| c.reason), Some(CutReason::Errors));
    assert!(stats.max_depth <= DEFAULT_MAX_DEPTH, "{stats:?}");
    assert!(stats.nodes_created <= DEFAULT_MAX_NODES, "{stats:?}");
    assert!(
        stats.parse_errors <= DEFAULT_MAX_PARSE_ERRORS + CHUNK_BYTES,
        "{stats:?}"
    );

    // `</li>` with no list item open is ignored: no node at all, but a
    // scan of the whole stack. Only the error cap can stop it.
    let html = format!(
        "{}{}",
        "<span>".repeat(DEFAULT_MAX_DEPTH - 4),
        repeat_to("</li>", 4 * 1024 * 1024)
    );
    let doc = Document::parse(
        html.as_bytes(),
        &url("https://ex.test/"),
        &Limits::default(),
    );
    let stats = doc.stats();
    assert_eq!(doc.cut().map(|c| c.reason), Some(CutReason::Errors));
    assert!(stats.nodes_created <= DEFAULT_MAX_DEPTH, "{stats:?}");
    // About one error per `</li>`: the scans done are bounded by the cap.
    assert!(
        stats.bytes_parsed <= 6 * DEFAULT_MAX_DEPTH + 5 * DEFAULT_MAX_PARSE_ERRORS + CHUNK_BYTES,
        "{stats:?}"
    );
}

#[test]
fn an_attribute_bomb_is_neutralised_and_the_page_goes_on() {
    // One tag with 600,000 distinct attributes: html5ever alone would do
    // about 1.8e11 comparisons on it.
    let mut html = String::from("<a href=\"/before\">b</a><div ");
    for i in 0..600_000 {
        let _ = write!(html, "a{i} ");
    }
    html.push_str("><a href=\"/after\">a</a><form action=\"/f\"><input name=q></form>");
    let limits = Limits {
        max_bytes: 16 * 1024 * 1024,
        ..Limits::default()
    };
    let doc = Document::parse(html.as_bytes(), &url("https://ex.test/"), &limits);
    assert_eq!(doc.cut(), None);
    let stats = doc.stats();
    assert_eq!(stats.neutralized_tags, 1);
    assert_eq!(stats.bytes_parsed, html.len());
    // The tag became one text node: the tree stays a handful of nodes.
    assert!(stats.nodes_created < 20, "{stats:?}");
    assert!(stats.max_attributes <= DEFAULT_MAX_ATTRIBUTES_PER_TAG);
    assert_eq!(
        urls(&doc),
        [
            "https://ex.test/before",
            "https://ex.test/after",
            "https://ex.test/f"
        ]
    );
    assert_eq!(plan_pairs(&doc.forms().forms[0]), pairs(&[("q", "teapot")]));
}

#[test]
fn a_long_unminified_script_loses_nothing_after_it() {
    // `i<n` starts a "tag" that never meets a `>` for 400 tokens: the scan
    // must treat it as a possible bomb, and that must not cost the page.
    let mut tokens = String::new();
    for k in 0..400 {
        let _ = writeln!(tokens, "total = total + value{k} ;");
    }
    let mut html = format!("<html><body><script>for (i = 0; i<n; i++) {{ {tokens} }}</script>");
    for k in 0..20 {
        let _ = write!(html, "<a href=\"/l{k}\">l{k}</a>");
    }
    html.push_str("<form action=\"/search\"><input name=q><input type=hidden name=t value=v></form></body></html>");
    let doc = Document::parse(
        html.as_bytes(),
        &url("https://ex.test/"),
        &Limits::default(),
    );
    assert_eq!(doc.cut(), None);
    assert_eq!(doc.stats().neutralized_tags, 1);
    let links = doc.links().links;
    assert_eq!(links.len(), 21, "{links:?}");
    for (k, link) in links.iter().take(20).enumerate() {
        assert_eq!(link.url.path(), format!("/l{k}"));
    }
    let forms = doc.forms().forms;
    assert_eq!(forms.len(), 1);
    assert_eq!(plan_pairs(&forms[0]), pairs(&[("q", "teapot"), ("t", "v")]));
    // Script is raw text: the neutralised `<` reads `&lt;` there, the one
    // change to the page.
    let script = doc.select("script").expect("selector");
    assert!(script.items[0].text.contains("i&lt;n"));
    assert!(!script.items[0].text.contains("i<n"));
}

#[test]
fn too_many_bombs_hit_the_neutralisation_cap_and_cut() {
    let limits = Limits {
        max_attributes_per_tag: 4,
        ..Limits::default()
    };
    let bomb = "<b a b c d e>";
    let html = format!("<a href=\"/first\">f</a>{}", bomb.repeat(100_000));
    let doc = Document::parse(html.as_bytes(), &url("https://ex.test/"), &limits);
    let cut = doc.cut().expect("cut");
    assert_eq!(cut.reason, CutReason::Attributes);
    let first = "<a href=\"/first\">f</a>".len();
    // Cut at the `<` of bomb number 1,001.
    assert_eq!(
        cut.at_byte,
        first + DEFAULT_MAX_NEUTRALIZED_TAGS * bomb.len()
    );
    let stats = doc.stats();
    assert_eq!(stats.neutralized_tags, DEFAULT_MAX_NEUTRALIZED_TAGS);
    assert_eq!(stats.bytes_parsed, cut.at_byte);
    assert!(stats.max_attributes <= 4, "{stats:?}");
    assert_eq!(urls(&doc), ["https://ex.test/first"]);
}

#[test]
fn repeated_html_tags_cannot_pile_attributes_on_one_element() {
    let limits = Limits {
        max_attributes_per_tag: 4,
        ..Limits::default()
    };
    let mut html = String::new();
    for k in 0..50 {
        let _ = write!(html, "<html a{k} b{k}><body c{k}>");
    }
    let doc = Document::parse(html.as_bytes(), &url("https://ex.test/"), &limits);
    assert_eq!(doc.stats().neutralized_tags, 0);
    assert!(doc.stats().max_attributes <= 4, "{:?}", doc.stats());
}

#[test]
fn a_page_of_nul_bytes_is_cut_at_the_error_cap_and_invalid_utf8_is_read() {
    let html = vec![0_u8; 3 * 1024 * 1024];
    let doc = Document::parse(&html, &url("https://ex.test/"), &Limits::default());
    assert_eq!(doc.cut().map(|c| c.reason), Some(CutReason::Errors));
    let stats = doc.stats();
    assert!(
        stats.bytes_parsed <= DEFAULT_MAX_PARSE_ERRORS + CHUNK_BYTES,
        "{stats:?}"
    );
    let invalid = [
        0xff_u8, 0xfe, b'<', b'a', b' ', b'h', b'r', b'e', b'f', b'=', b'/', b'x', b'>',
    ];
    let doc = Document::parse(&invalid, &url("https://ex.test/"), &Limits::default());
    assert_eq!(urls(&doc), ["https://ex.test/x"]);
}

#[test]
fn zero_limits_give_an_empty_result_without_panicking() {
    let limits = Limits {
        max_bytes: 0,
        max_depth: 0,
        max_nodes: 0,
        max_attributes_per_tag: 0,
        max_parse_errors: 0,
        max_neutralized_tags: 0,
        max_links: 0,
        max_forms: 0,
        max_fields_per_form: 0,
        max_options_per_select: 0,
        max_selected: 0,
    };
    let doc = Document::parse(EVERY_TYPE.as_bytes(), &url("https://ex.test/"), &limits);
    assert_eq!(doc.cut().map(|c| c.reason), Some(CutReason::Bytes));
    assert_none(&doc.links().links);
    assert_none(&doc.forms().forms);
    assert_none(&doc.select("input").expect("selector").items);
    let tiny = Limits {
        max_nodes: 0,
        ..Limits::default()
    };
    let doc = Document::parse(EVERY_TYPE.as_bytes(), &url("https://ex.test/"), &tiny);
    assert_eq!(doc.cut().map(|c| c.reason), Some(CutReason::Nodes));
    assert_eq!(doc.stats().nodes_in_tree, 0);
    assert_none(&doc.select("input").expect("selector").items);
}

#[test]
fn extract_matches_the_document() {
    let target = url("https://ex.test/dir/page.html?x=1");
    let got = extract(EVERY_TYPE.as_bytes(), &target, &Limits::default());
    let doc = page(EVERY_TYPE);
    assert_eq!(got.links, doc.links());
    assert_eq!(got.forms, doc.forms());
    assert_eq!(&got.base, doc.base_url());
    assert_eq!(got.cut, None);
    is_send(&got);
}

// ---------------------------------------------------------- pre-scan

#[test]
fn the_pre_scan_counts_attributes_like_the_tokenizer() {
    // (input, attributes the tokenizer sees in the worst tag)
    for (text, count) in [
        ("<a>", 0),
        ("<a b>", 1),
        ("<a b c=1 d='2' e=\"3\">", 4),
        ("<a b=\"x>y z w\" c>", 2),
        ("<a b=\"1\"c=\"2\"d>", 3),
        ("<a/b/c>", 2),
        ("<a =b>", 1),
        ("</a b c>", 2),
        ("< a b c>", 0),
        ("<a b\nc\td\x0Ce>", 4),
        ("text <b> more <i x y>", 2),
    ] {
        assert_eq!(
            first_attribute_bomb(text.as_bytes(), count),
            None,
            "{text:?} at {count}"
        );
        if count > 0 {
            assert!(
                first_attribute_bomb(text.as_bytes(), count - 1).is_some(),
                "{text:?} at {}",
                count - 1
            );
        }
    }
}

#[test]
fn the_pre_scan_counts_tags_hidden_in_any_context() {
    // A comment, a script string or a quoted value cannot hide a tag from
    // the scan: every `<letter` starts a run.
    for hide in [
        "<!-- <x y=\" -->",
        "<script>var s = \"<x y='</script>",
        "<a title=\"",
        "<svg><style>",
    ] {
        let text = format!("{hide}<b c d e f>");
        let at = first_attribute_bomb(text.as_bytes(), 3).expect("cut");
        assert!(at <= hide.len(), "{text:?}: {at}");
    }
}

#[test]
fn the_pre_scan_leaves_ordinary_pages_and_scripts_alone() {
    let script = "<script>for(var i=0;i<n;i++){if(a<b&&c>d){f(x=>x+1)}}</script>".repeat(100);
    let text = format!(
        "<html><body>{script}<p class=\"a b c\" id=x data-x='{{\"k\":1}}'>t</p>{EVERY_TYPE}</body></html>"
    );
    assert_eq!(
        first_attribute_bomb(text.as_bytes(), DEFAULT_MAX_ATTRIBUTES_PER_TAG),
        None
    );
}

// ---------------------------------------------------------- properties

/// Text safe inside a double-quoted attribute: `&` and `"` escaped, NUL
/// and CR (rewritten by the input stream) left out.
fn attr_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('"', "&quot;")
}

fn href_doc(base: Option<&str>, href: &str) -> Document {
    let base_tag = base.map_or_else(String::new, |b| {
        format!("<base href=\"{}\">", attr_escape(b))
    });
    let html = format!("{base_tag}<a href=\"{}\">x</a>", attr_escape(href));
    Document::parse(
        html.as_bytes(),
        &url("https://ex.test/a/b/c?q"),
        &Limits::default(),
    )
}

fn url_text() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9:/?#&=%. \t\n@\\[\\]!$'()*+,;_~<>\"{}|^`-]{0,40}"
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn every_link_is_http_without_fragment(href in url_text(), base in proptest::option::of(url_text())) {
        let doc = href_doc(base.as_deref(), &href);
        for link in doc.links().links {
            prop_assert!(matches!(link.url.scheme(), "http" | "https"), "{}", link.url);
            prop_assert!(link.url.fragment().is_none());
        }
    }

    #[test]
    fn a_link_is_the_url_crate_join_against_the_base(href in url_text(), base in proptest::option::of(url_text())) {
        let page_url = url("https://ex.test/a/b/c?q");
        let doc = href_doc(base.as_deref(), &href);
        let effective = base
            .as_deref()
            .and_then(|b| page_url.join(b).ok())
            .filter(|b| matches!(b.scheme(), "http" | "https"))
            .unwrap_or_else(|| page_url.clone());
        prop_assert_eq!(doc.base_url(), &effective);
        let expected = effective.join(&href).ok().filter(|u| matches!(u.scheme(), "http" | "https")).map(|mut u| {
            u.set_fragment(None);
            u
        });
        let got = doc.links().links.first().map(|l| l.url.clone());
        prop_assert_eq!(got, expected);
    }

    #[test]
    fn javascript_data_and_mailto_are_never_links(
        scheme in prop::sample::select(vec!["javascript", "data", "mailto", "vbscript", "tel"]),
        upper in proptest::collection::vec(any::<bool>(), 10),
        lead in "[ \t\n\x0C]{0,3}",
        tab_at in 0_usize..12,
        rest in url_text(),
    ) {
        let mut s: String = scheme
            .chars()
            .zip(upper.iter().cycle())
            .map(|(c, u)| if *u { c.to_ascii_uppercase() } else { c })
            .collect();
        // Browsers (and the url crate) drop tabs and newlines inside a URL.
        let at = tab_at.min(s.len());
        s.insert(at, '\t');
        let href = format!("{lead}{s}:{rest}");
        let doc = href_doc(None, &href);
        let links = doc.links();
        prop_assert!(links.links.is_empty(), "{:?}", links.links);
        prop_assert_eq!(links.dropped_scheme, 1);
    }

    #[test]
    fn scheme_relative_links_keep_the_base_scheme(host in "[a-z]{1,10}\\.test", path in "[a-z/]{0,10}", http in any::<bool>()) {
        let base = if http { "http://ex.test/x" } else { "https://ex.test/x" };
        let html = format!("<a href=\"//{host}/{path}\">x</a>");
        let doc = Document::parse(html.as_bytes(), &url(base), &Limits::default());
        let links = doc.links().links;
        prop_assert_eq!(links.len(), 1);
        prop_assert_eq!(links[0].url.scheme(), if http { "http" } else { "https" });
        prop_assert_eq!(links[0].url.host_str(), Some(host.as_str()));
    }

    #[test]
    fn any_bytes_parse_within_the_caps(bytes in proptest::collection::vec(any::<u8>(), 0..2048), small in any::<bool>()) {
        let limits = if small {
            Limits { max_bytes: 512, max_depth: 8, max_nodes: 64, max_attributes_per_tag: 4, max_parse_errors: 16, max_neutralized_tags: 3, max_links: 4, max_forms: 2, max_fields_per_form: 3, max_options_per_select: 2, max_selected: 3 }
        } else {
            Limits::default()
        };
        let doc = Document::parse(&bytes, &url("https://ex.test/"), &limits);
        let stats = doc.stats();
        prop_assert!(stats.bytes_parsed <= limits.max_bytes.min(bytes.len()));
        prop_assert!(stats.nodes_in_tree <= limits.max_nodes);
        prop_assert!(stats.max_depth <= limits.max_depth);
        prop_assert!(stats.max_attributes <= limits.max_attributes_per_tag);
        prop_assert!(stats.neutralized_tags <= limits.max_neutralized_tags);
        let links = doc.links();
        prop_assert!(links.links.len() <= limits.max_links);
        let forms = doc.forms();
        prop_assert!(forms.forms.len() <= limits.max_forms);
        for form in &forms.forms {
            prop_assert!(form.fields.len() <= limits.max_fields_per_form);
            let plan = form.dummy_plan();
            let _ = form.get_url(&plan);
        }
        let _ = doc.select("input[name=x], a > b");
    }

    #[test]
    fn generated_tags_are_counted_exactly(names in proptest::collection::vec("[a-z]{1,4}", 0..12), quoted in proptest::collection::vec(any::<bool>(), 12)) {
        let mut tag = String::from("<p");
        for (name, q) in names.iter().zip(quoted.iter()) {
            if *q {
                let _ = write!(tag, " {name}=\"v > w\"");
            } else {
                let _ = write!(tag, " {name}=v");
            }
        }
        tag.push('>');
        let k = names.len();
        prop_assert_eq!(first_attribute_bomb(tag.as_bytes(), k), None);
        if k > 0 {
            prop_assert_eq!(first_attribute_bomb(tag.as_bytes(), k - 1), Some(0));
        }
    }
}

// ---------------------------------------------------------- bench

/// Throughput on hostile shapes (wall clock; `#[ignore]`d per the worker
/// rules). Run with `cargo test -p teapot-core --release html::tests::bench
/// -- --ignored --nocapture`.
#[test]
#[ignore = "bench: prints timings"]
fn bench_hostile_shapes() {
    let target = url("https://ex.test/");
    let mut fmt_b = String::new();
    let mut i = 0;
    while fmt_b.len() < TWENTY_MB {
        let _ = write!(fmt_b, "<p><b id={i}>x</p>");
        i += 1;
    }
    let mut attrs = String::from("<div ");
    let mut j = 0;
    while attrs.len() < TWENTY_MB {
        let _ = write!(attrs, "a{j} ");
        j += 1;
    }
    let shapes = [
        ("nested divs", repeat_to("<div>", TWENTY_MB)),
        ("wide links", repeat_to("<a href=\"/w\">x</a>", TWENTY_MB)),
        ("formatting", fmt_b),
        ("attribute bomb", attrs),
        (
            "end tags",
            format!("{}{}", "<div>".repeat(250), repeat_to("</p>", TWENTY_MB)),
        ),
        (
            "ignored end tags",
            format!("{}{}", "<div>".repeat(250), repeat_to("</li>", TWENTY_MB)),
        ),
        (
            "ignored end tags 2",
            format!("{}{}", "<span>".repeat(250), repeat_to("</td>", TWENTY_MB)),
        ),
        ("entities", repeat_to("a&amp;", TWENTY_MB)),
        ("text", repeat_to("lorem ipsum ", TWENTY_MB)),
        ("table soup", repeat_to("<table><tr><td>x<div>", TWENTY_MB)),
        (
            "max_bytes of attrs",
            repeat_to("<i a b c d e f g h>", TWENTY_MB),
        ),
        (
            "many bombs",
            repeat_to(&format!("<b{}>", " x".repeat(300)), TWENTY_MB),
        ),
    ];
    for (name, html) in shapes {
        let start = std::time::Instant::now();
        let doc = Document::parse(html.as_bytes(), &target, &Limits::default());
        let links = doc.links();
        let forms = doc.forms();
        println!(
            "{name:>20}: {:>8.1} ms  cut={:?} stats={:?} links={} forms={}",
            start.elapsed().as_secs_f64() * 1000.0,
            doc.cut(),
            doc.stats(),
            links.links.len(),
            forms.forms.len()
        );
    }
}

/// bn-2ixs: an offset in the decoded text maps back to the input exactly (or
/// to the start of the invalid run it falls in), never later.
#[test]
fn offsets_map_back_through_invalid_bytes() {
    // "ab", 0xFF, 0xFF, "cd", a cut three-byte sequence.
    let input = b"ab\xFF\xFFcd\xE2\x82";
    let (text, replaced) = super::decode(input);
    assert_eq!(text, String::from_utf8_lossy(input));
    assert_eq!(text.len(), 13);
    let map = |p| super::input_offset(&replaced, p);
    assert_eq!(map(0), 0);
    assert_eq!(map(2), 2);
    // Inside the first U+FFFD: the start of its bytes.
    assert_eq!(map(3), 2);
    assert_eq!(map(4), 2);
    assert_eq!(map(5), 3);
    assert_eq!(map(6), 3);
    assert_eq!(map(8), 4);
    assert_eq!(map(10), 6);
    assert_eq!(map(13), 8);
    // Never past the input, and never later than an exact count.
    for pos in 0..=text.len() {
        assert!(map(pos) <= pos.min(input.len()), "{pos}");
    }
}

/// bn-2ixs: with many invalid bytes before it, a parser cap is reported at
/// the original offset or before it, never after, so the tail starts early
/// enough; `<` neutralising on top changes nothing.
#[test]
fn a_parser_cut_after_invalid_bytes_is_not_overstated() {
    let url = Url::parse("http://in.test/").expect("a url");
    let limits = Limits::DEFAULT;
    for neutral in [false, true] {
        let mut body = Vec::new();
        body.extend_from_slice(&[0xFF; 1500]);
        for _ in 0..1500 {
            body.extend_from_slice(b"\xFFa");
        }
        let divs = 300;
        if neutral {
            // A tag with more attributes than allowed is turned into text.
            body.extend_from_slice(b"<i");
            for i in 0..300 {
                body.extend_from_slice(format!(" a{i}").as_bytes());
            }
            body.extend_from_slice(b"></i>");
        }
        let divs_at = body.len();
        for _ in 0..divs {
            body.extend_from_slice(b"<div>");
        }
        body.extend_from_slice(&b" text".repeat(2000));
        let doc = Document::parse(&body, &url, &limits);
        let cut = doc.cut.expect("the nesting cap cuts the parse");
        // 256 levels of 5 bytes, then at most a chunk of text.
        assert!(
            cut.at_byte <= divs_at + 256 * 5 + super::CHUNK_BYTES,
            "{} {neutral}",
            cut.at_byte
        );
        assert!(
            cut.at_byte < body.len() - 100,
            "overstated: {} of {} ({neutral})",
            cut.at_byte,
            body.len()
        );
    }
}

/// The process's peak resident memory in bytes, from `/proc` (Linux only;
/// the workspace forbids `unsafe`, so no counting allocator).
#[cfg(target_os = "linux")]
fn peak_rss() -> usize {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|l| l.strip_prefix("VmHWM:"))
                .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<usize>().ok())
        })
        .map_or(0, |kib| kib * 1024)
}

/// bn-2ixs: forms past the cap are judged without being held: 100,000 forms
/// with no action (each would hold a copy of a long document URL) and 50,000
/// refused ones leave the kept forms and the refusals at their caps, and
/// the process's peak memory does not grow by the gigabyte they would hold.
#[cfg(target_os = "linux")]
#[test]
fn forms_past_the_cap_are_judged_without_being_held() {
    let long = format!("http://in.test/{}", "p".repeat(8_000));
    let url = Url::parse(&long).expect("a url");
    let mut body = String::new();
    for _ in 0..100_000 {
        body.push_str("<form></form>");
    }
    for _ in 0..50_000 {
        body.push_str("<form action=\"/delete\"></form>");
    }
    let limits = Limits::DEFAULT;
    let doc = Document::parse(body.as_bytes(), &url, &limits);
    assert!(doc.cut.is_none(), "{:?}", doc.cut);
    let avoid = crate::crawl::Avoid::default();
    // Every form is refused by its action's address.
    let refuse = |form: &Form| {
        form.action
            .iter()
            .map(|action| Refusal {
                method: crate::crawl::Method::Get,
                url: action.clone(),
                body: None,
                rule: "delete".to_owned(),
                form: true,
            })
            .collect::<Vec<_>>()
    };
    let judge = Judge {
        avoid: &avoid,
        form: &refuse,
    };
    let before = peak_rss();
    let forms = doc.forms_judged(Some(&judge));
    let grew = peak_rss().saturating_sub(before);
    assert_eq!(forms.forms.len(), limits.max_forms);
    assert!(forms.truncated);
    // Two destinations (the document's and `/delete`), each once.
    assert_eq!(forms.refusals.len(), 2, "{}", forms.refusals.len());
    assert!(!forms.refusals_cut);
    assert!(grew < 128 << 20, "peak memory grew by {grew} bytes");
}

/// bn-2ixs: the work per occurrence is constant, however many repeat a
/// destination (their text is held up to a cap) or are refused past the cap.
#[test]
fn aggregating_repeats_and_refusals_does_constant_work_per_occurrence() {
    let url = Url::parse("http://in.test/").expect("a url");
    // 110,000 one-byte labels to one destination.
    let mut body = String::new();
    for _ in 0..110_000 {
        body.push_str("<a href=\"/x\">a</a>");
    }
    let doc = Document::parse(body.as_bytes(), &url, &Limits::DEFAULT);
    assert!(doc.cut.is_none(), "{:?}", doc.cut);
    super::WORK.with(|w| w.set(0));
    let links = doc.links();
    let repeats = super::WORK.with(std::cell::Cell::get);
    assert_eq!(links.links.len(), 1);
    assert!(links.links[0].text_cut, "the cap on held text was reached");
    assert!(
        repeats <= 4 * 110_000,
        "{repeats} steps for 110,000 repeats"
    );

    // 100,000 distinct refused links, past the cap on kept links.
    let mut body = String::new();
    for i in 0..100_000 {
        let _ = write!(body, "<a href=\"/d{i}\">Delete account</a>");
    }
    let doc = Document::parse(body.as_bytes(), &url, &Limits::DEFAULT);
    assert!(doc.cut.is_none(), "{:?}", doc.cut);
    let avoid = crate::crawl::Avoid::default();
    super::WORK.with(|w| w.set(0));
    let links = doc.links_judged(Some(&avoid));
    let steps = super::WORK.with(std::cell::Cell::get);
    assert!(links.truncated);
    assert!(links.refusals_cut, "{} refusals", links.refusals.len());
    assert_eq!(links.refusals.len(), MAX_LINK_REFUSALS);
    assert!(steps <= 4 * 100_000, "{steps} steps for 100,000 refusals");
}
