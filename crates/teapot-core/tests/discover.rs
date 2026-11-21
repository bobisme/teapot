//! Boundary tests for URL discovery (bn-1fvj): fixtures, the negative
//! lists, hostile inputs and properties.

use std::collections::BTreeSet;

use proptest::prelude::*;
use teapot_core::discover::{
    self, At, Discovery, DocKind, MAX_FOUND, MAX_SITEMAP_FOUND, Via, from_json, from_json_str,
    from_script, from_source_map, robots, sitemap_xml,
};
use url::Url;

const BUNDLE: &str = include_str!("discover_fixtures/bundle.min.js");
const ROUTER: &str = include_str!("discover_fixtures/router.js");
const MAP: &str = include_str!("discover_fixtures/webpack.js.map");
const SPA: &str = include_str!("discover_fixtures/spa-testbed.js");

fn url(s: &str) -> Url {
    Url::parse(s).expect("test url")
}

fn set(d: &Discovery) -> BTreeSet<String> {
    d.found.iter().map(|f| f.url.clone()).collect()
}

fn expect(urls: &[&str]) -> BTreeSet<String> {
    urls.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn minified_bundle() {
    let d = from_script(&url("https://app.test/static/main.js"), BUNDLE);
    assert_eq!(
        set(&d),
        expect(&[
            "https://app.test/static/",
            "https://app.test/api/v2",
            "https://app.test/api/v2/users",
            "https://app.test/api/v2/orders?limit=20",
            "https://status.example.test/healthz",
            "https://app.test/legacy/export.csv",
            "https://app.test/api/v2/users/",
            "https://app.test/profile",
            "https://app.test/api/v2/search/",
            "https://app.test/api/v2/session",
            "https://app.test/static/account/preferences",
            "https://app.test/xhr/poll",
        ]),
        "found: {:#?}",
        d.found
    );
    assert!(!d.truncated);
    let search = d
        .found
        .iter()
        .find(|f| f.url.ends_with("/search/"))
        .expect("search prefix");
    // A template literal that is a `fetch(` argument: the call is the better reason.
    assert_eq!(search.via, Via::CallArg);
    assert_eq!(search.doc, DocKind::Script);
    assert!(matches!(search.at, At::Offset(o) if BUNDLE[o..].starts_with("/api/v2/search/")));
}

#[test]
fn react_router_table() {
    let d = from_script(&url("https://app.test/app.js"), ROUTER);
    assert_eq!(
        set(&d),
        expect(&[
            "https://app.test/dashboard",
            "https://app.test/reports",
            "https://app.test/reports/:reportId",
            "https://app.test/admin/users/:id/edit",
            "https://app.test/login",
            "https://app.test/settings",
            "https://app.test/blog/:slug",
        ]),
        "found: {:#?}",
        d.found
    );
    assert!(d.found.iter().all(|f| f.via == Via::RoutePath));
    assert_eq!(d.found.iter().filter(|f| f.templated).count(), 3);
}

#[test]
fn webpack_source_map() {
    let d = from_source_map(&url("https://app.test/static/main.js.map"), MAP).expect("map");
    assert_eq!(
        set(&d),
        expect(&[
            "https://app.test/src/routes.js",
            "https://app.test/api/v3/users/",
            "https://app.test/api/v3/items",
            "https://cdn.example.test/lib/x.js",
            "https://app.test/inbox",
            "https://app.test/inbox/:threadId",
        ]),
        "found: {:#?}",
        d.found
    );
    assert!(d.found.iter().all(|f| f.doc == DocKind::SourceMap));
}

/// The testbed SPA builds its API paths at run time: a pattern reader must
/// not find them. This is a fixture copy; bn-1lww's real bundle is checked by
/// the lab crawl tests (bn-32p3).
#[test]
fn browser_only_endpoints_are_not_found() {
    let d = from_script(&url("https://app.test/spa/app.js"), SPA);
    assert!(d.found.is_empty(), "found: {:#?}", d.found);
}

#[test]
fn json_from_text() {
    let d = from_json_str(
        &url("https://api.test/"),
        r#"{"data":[{"links":{"self":"/v1/a","next":"/v1/a?page=2"}}],"x":"a b"}"#,
    )
    .expect("json");
    assert_eq!(
        set(&d),
        expect(&["https://api.test/v1/a", "https://api.test/v1/a?page=2"])
    );
    assert_eq!(d.found[0].via, Via::JsonLeaf);
    // serde_json objects iterate in key order: `next` before `self`.
    assert_eq!(d.found[0].at, At::Key("$.data[0].links.next".into()));
}

#[test]
fn sitemap_billion_laughs_fixture() {
    let mut x = String::from("<?xml version=\"1.0\"?>\n<!DOCTYPE lolz [<!ENTITY lol \"lol\">");
    x.push_str("<!ENTITY lol1 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">");
    for i in 2..=9 {
        let p = i - 1;
        let body = format!("&lol{p};").repeat(10);
        x.push_str("<!ENTITY lol");
        x.push_str(&i.to_string());
        x.push_str(" \"");
        x.push_str(&body);
        x.push_str("\">");
    }
    x.push_str("]>\n<urlset><url><loc>https://s.test/&lol9;</loc></url></urlset>");
    let d = sitemap_xml(&url("https://s.test/sitemap.xml"), &x);
    for f in &d.found {
        assert!(f.url.len() < 64, "expanded: {}", f.url.len());
    }
}

#[test]
fn pathological_inputs_finish() {
    // No wall-clock bound: each input is a pattern that would be slow for a
    // backtracking or restart-on-failure scanner. They only need to finish.
    let base = url("https://p.test/");
    let big = 2 * 1024 * 1024;
    for unit in [
        "(/", "'", "\"\\", "`${", "`", "}", "/[", "=/", "\\\n\"", "<a>", "/*", "//",
    ] {
        let s = unit.repeat(big / unit.len());
        let _ = from_script(&base, &s);
        let _ = sitemap_xml(&base, &s);
        let _ = robots(&base, &s);
        let _ = from_json_str(&base, &s);
        let _ = from_source_map(&base, &s);
    }
}

#[test]
fn sitemap_index_naming_itself_is_just_a_candidate() {
    let d = sitemap_xml(
        &url("https://s.test/sitemap.xml"),
        "<sitemapindex><sitemap><loc>https://s.test/sitemap.xml</loc></sitemap></sitemapindex>",
    );
    assert_eq!(d.found.len(), 1);
    assert_eq!(d.found[0].via, Via::SitemapIndexEntry);
}

fn check(d: &Discovery, cap: usize, len: usize, offsets: bool) {
    assert!(d.found.len() <= cap);
    let mut seen = BTreeSet::new();
    for f in &d.found {
        let u = Url::parse(&f.url).expect("found url parses");
        assert!(matches!(u.scheme(), "http" | "https"));
        assert!(u.fragment().is_none());
        assert!(f.url.len() <= discover::MAX_URL_LEN);
        assert!(seen.insert(f.url.clone()), "duplicate {}", f.url);
        if offsets && let At::Offset(o) = f.at {
            assert!(o <= len);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn script_total(s in "\\PC{0,600}") {
        check(&from_script(&url("https://x.test/a/b.js"), &s), MAX_FOUND, s.len(), true);
    }

    #[test]
    fn script_jsish(s in "([a-z(){}\\[\\];=+,.:/*\\\\ \n`$'\"/]|/api/x|fetch\\(|path:|\\$\\{){0,200}") {
        check(&from_script(&url("https://x.test/"), &s), MAX_FOUND, s.len(), true);
    }

    #[test]
    fn robots_total(s in "\\PC{0,400}") {
        check(&robots(&url("https://x.test/robots.txt"), &s), MAX_FOUND, s.len(), true);
    }

    #[test]
    fn sitemap_total(s in "([<>/a-z!?\\[\\]&;#\"' -]|<loc>|</loc>|<sitemap>|<!DOCTYPE|https://h.test/p){0,200}") {
        check(&sitemap_xml(&url("https://x.test/sitemap.xml"), &s), MAX_SITEMAP_FOUND, s.len(), true);
    }

    #[test]
    fn json_total(s in "\\PC{0,300}") {
        if let Ok(d) = from_json_str(&url("https://x.test/j"), &s) {
            check(&d, MAX_FOUND, s.len(), false);
        }
        if let Ok(d) = from_source_map(&url("https://x.test/m.map"), &s) {
            check(&d, MAX_FOUND, s.len(), false);
        }
    }

    #[test]
    fn json_values_total(v in arb_json()) {
        check(&from_json(&url("https://x.test/j"), &v), MAX_FOUND, 0, false);
    }

    /// A path literal in a call is found wherever it sits among other code.
    #[test]
    fn script_literal_is_found_wherever_it_sits(pad in "[a-z ;=(){}\n]{0,80}", tail in "[a-z ;=(){}\n]{0,80}", seg in "[a-z]{2,10}") {
        let js = format!("{pad}x(\"/api/{seg}\");{tail}");
        let d = from_script(&url("https://x.test/"), &js);
        let want = format!("https://x.test/api/{seg}");
        prop_assert!(d.found.iter().any(|f| f.url == want), "{:?} in {js:?}", d.found);
    }
}

fn arb_json() -> impl Strategy<Value = serde_json::Value> {
    let leaf = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        "\\PC{0,30}".prop_map(serde_json::Value::String),
        "/[a-z/]{1,20}".prop_map(serde_json::Value::String),
    ];
    leaf.prop_recursive(6, 64, 8, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..8).prop_map(serde_json::Value::Array),
            prop::collection::hash_map("[a-z]{1,6}", inner, 0..8)
                .prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
        ]
    })
}
