//! Fuzz target: the HTML wrapper `teapot_core::html` (bn-4914).
//!
//! Any bytes as a document under a fixed base URL must give links and forms
//! within the size, depth, node and output caps, without panicking: every
//! link is `http`/`https` without a fragment, the tree stays inside the
//! node cap, and building a dummy plan, a `GET` URL and a selection never
//! panics either.
//!
//! Control byte: bit 0 picks small limits (so the caps are hit on short
//! inputs), bit 1 a `http:` page URL instead of `https:`. The rest is the
//! body.

#![no_main]

use teapot_core::html::{Document, Limits, Url};

const SMALL: Limits = Limits {
    max_bytes: 2048,
    max_depth: 12,
    max_nodes: 200,
    max_attributes_per_tag: 8,
    max_parse_errors: 64,
    max_neutralized_tags: 4,
    max_links: 8,
    max_forms: 3,
    max_fields_per_form: 6,
    max_options_per_select: 3,
    max_selected: 4,
};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&control, body)) = data.split_first() else {
        return;
    };
    let limits = if control & 1 == 1 {
        SMALL
    } else {
        Limits::default()
    };
    let page = if control & 2 == 2 {
        "http://fuzz.example/dir/page?q=1"
    } else {
        "https://fuzz.example/dir/page?q=1"
    };
    let Ok(page) = Url::parse(page) else {
        return;
    };
    let doc = Document::parse(body, &page, &limits);

    let stats = doc.stats();
    assert!(stats.bytes_parsed <= body.len().min(limits.max_bytes));
    assert!(stats.nodes_in_tree <= limits.max_nodes);
    assert!(stats.max_depth <= limits.max_depth);
    // No element in the tree has more attributes than the cap (the pre-scan
    // neutralised every tag that might, and repeated `<html>`/`<body>`
    // attributes are capped in the sink).
    assert!(stats.max_attributes <= limits.max_attributes_per_tag);
    assert!(stats.neutralized_tags <= limits.max_neutralized_tags);
    if let Some(cut) = doc.cut() {
        assert!(cut.at_byte <= body.len());
    }

    let links = doc.links();
    assert!(links.links.len() <= limits.max_links);
    for link in &links.links {
        assert!(
            matches!(link.url.scheme(), "http" | "https"),
            "{}",
            link.url
        );
        assert!(link.url.fragment().is_none());
    }

    let forms = doc.forms();
    assert!(forms.forms.len() <= limits.max_forms);
    for form in &forms.forms {
        assert!(form.fields.len() <= limits.max_fields_per_form);
        if let Some(action) = &form.action {
            assert!(matches!(action.scheme(), "http" | "https"));
        }
        let plan = form.dummy_plan();
        let _ = teapot_core::html::urlencode(&plan);
        let _ = form.get_url(&plan);
        let _ = format!("{form:?}");
    }

    if let Ok(selection) = doc.select("input[type=hidden], meta[name=csrf-token], a > b") {
        assert!(selection.items.len() <= limits.max_selected);
    }
    assert!(doc.field_values("csrf").len() <= limits.max_selected);
});
