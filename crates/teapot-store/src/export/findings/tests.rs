//! Unit tests of the findings export: the structure writer, the Markdown
//! escapes and the SARIF URI. The formats over a real project are tested at
//! the CLI (`crates/teapot/tests/cli/findings_export.rs`).

use proptest::prelude::*;

use super::sarif::uri_encode_for_tests as uri_encode;
use super::{JsonOut, markdown};

/// `text` with its escapes removed and the characters Markdown reads left
/// bare: what is left must hold none of them.
fn bare(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            // An escaped character is a literal one.
            let _ = chars.next();
        } else {
            out.push(c);
        }
    }
    out.replace("&lt;", "")
        .replace("&gt;", "")
        .replace("&amp;", "")
}

proptest! {
    #[test]
    fn markdown_text_is_one_safe_line(raw in "\\PC{0,80}|[\\x00-\\x7f]{0,80}") {
        let text = markdown::text(&raw);
        prop_assert!(!text.contains('\n') && !text.contains('\r'));
        let bare = bare(&text);
        for c in bare.chars() {
            prop_assert!(
                !"`*_[]<>|~&@$!^".contains(c) && !c.is_control(),
                "{c:?} left bare in {text:?} from {raw:?}"
            );
        }
        // A line never starts as a heading, a list, a quote or a rule.
        let first = text.chars().next();
        prop_assert!(!matches!(first, Some('#' | '+' | '-' | '=' | '>')), "{text:?}");
    }

    #[test]
    fn markdown_block_never_starts_a_line_with_markup(raw in "[ -~\\n]{0,120}") {
        let block = markdown::block(&raw);
        for line in block.lines() {
            let bare = bare(line);
            prop_assert!(!matches!(line.chars().next(), Some('#' | '+' | '-' | '=' | '>')), "{line:?}");
            for c in bare.chars() {
                prop_assert!(!"`*_[]<>|~&@$!^".contains(c), "{c:?} in {line:?}");
            }
        }
        prop_assert!(!block.contains("\n\n\n"));
    }

    #[test]
    fn a_code_span_never_closes_early(raw in "[ -~\\n\\t`]{0,60}") {
        let span = markdown::code(&raw);
        prop_assert!(!span.contains('\n'));
        // The fence is the leading run of backticks; the same run does not
        // occur inside.
        let fence: String = span.chars().take_while(|c| *c == '`').collect();
        let inner = &span[fence.len()..span.len() - fence.len()];
        prop_assert!(!inner.contains(&fence), "{span:?}");
        prop_assert!(span.ends_with(&fence));
    }

    #[test]
    fn the_structure_writer_makes_valid_json(
        keys in proptest::collection::vec("\\PC{0,8}", 0..6),
        values in proptest::collection::vec("\\PC{0,12}", 0..6),
    ) {
        let mut sink = Vec::new();
        let mut out = JsonOut::new(&mut sink);
        out.begin_object().expect("object");
        out.member("n", &keys.len()).expect("member");
        out.key("items").expect("key");
        out.begin_array().expect("array");
        for v in &values {
            out.value(v).expect("item");
        }
        out.begin_object().expect("nested");
        for (k, v) in keys.iter().zip(&values) {
            out.member(k, v).expect("pair");
        }
        out.end().expect("nested end");
        out.end().expect("array end");
        out.end().expect("object end");
        let parsed: serde_json::Value = serde_json::from_slice(&sink).expect("valid JSON");
        prop_assert_eq!(parsed["n"].as_u64(), Some(keys.len() as u64));
        let items = parsed["items"].as_array().expect("items");
        prop_assert_eq!(items.len(), values.len() + 1);
    }

    #[test]
    fn a_uri_holds_only_uri_characters(raw in "\\PC{0,40}") {
        let uri = uri_encode(&raw);
        prop_assert!(uri.bytes().all(|b| b.is_ascii_alphanumeric()
            || b"-._~:/@!$&'()*+,;=%".contains(&b)), "{uri:?}");
    }
}

#[test]
fn the_structure_writer_lays_out_one_item_per_line() {
    let mut sink = Vec::new();
    let mut out = JsonOut::new(&mut sink);
    out.begin_object().expect("object");
    out.member("a", &1).expect("a");
    out.key("list").expect("key");
    out.begin_array().expect("array");
    out.value(&"x").expect("x");
    out.value(&serde_json::json!({"k": "v"}))
        .expect("object item");
    out.end().expect("end array");
    out.key("empty").expect("key");
    out.begin_array().expect("array");
    out.end().expect("end empty");
    out.end().expect("end");
    assert_eq!(
        String::from_utf8(sink).expect("utf-8"),
        "{\n\"a\": 1,\n\"list\": [\n\"x\",\n{\"k\":\"v\"}\n],\n\"empty\": []\n}\n"
    );
}

#[test]
fn markdown_names_the_hostile_cases() {
    assert_eq!(markdown::text("a\nb\t c"), "a b c");
    assert_eq!(markdown::text("<b>&"), "&lt;b&gt;&amp;");
    assert_eq!(markdown::text("[x](http://y)"), "\\[x\\](http\\://y)");
    assert_eq!(markdown::text("# h"), "\\# h");
    assert_eq!(markdown::text("1. a"), "1\\. a");
    assert_eq!(markdown::text("12) a"), "12\\) a");
    assert_eq!(markdown::text("see www.x"), "see www\\.x");
    assert_eq!(
        markdown::text("a\u{202e}b\u{200b}c\u{1b}d"),
        "a\u{fffd}b\u{fffd}c\u{fffd}d"
    );
    assert_eq!(
        markdown::text("Header: value (missing)"),
        "Header: value (missing)"
    );
    assert_eq!(
        markdown::text("https://example.test"),
        r"https\://example.test"
    );
    assert_eq!(markdown::code("a`b"), "``a`b``");
    assert_eq!(markdown::code("`a`"), "`` `a` ``");
    assert_eq!(markdown::code("a\nb"), "`a b`");
    assert_eq!(markdown::block("a\n\n\n\nb\n  # c"), "a\n\nb\n\\# c");
}
