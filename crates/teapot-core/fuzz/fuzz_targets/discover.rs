//! Fuzz target: URL discovery `teapot_core::discover` (bn-1fvj).
//!
//! Any script, JSON, source map, robots.txt or sitemap.xml text must give
//! candidates within the caps, without panicking. The first byte picks the
//! reader (script, JSON text, source map, robots, sitemap) and the rest is
//! the document, read as lossy UTF-8 (readers take text; callers decode
//! bodies the same way).

#![no_main]

use teapot_core::discover::{
    self, Discovery, from_json_str, from_script, from_source_map, robots, sitemap_xml,
};

fn check(d: &Discovery, cap: usize) {
    assert!(d.found.len() <= cap);
    for f in &d.found {
        assert!(f.url.len() <= discover::MAX_URL_LEN);
        assert!(f.url.starts_with("http://") || f.url.starts_with("https://"));
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&kind, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    let base = discover::Url::parse("https://fuzz.test/a/b").expect("constant url");
    match kind % 5 {
        0 => check(&from_script(&base, &text), discover::MAX_FOUND),
        1 => {
            if let Ok(d) = from_json_str(&base, &text) {
                check(&d, discover::MAX_FOUND);
            }
        }
        2 => {
            if let Ok(d) = from_source_map(&base, &text) {
                check(&d, discover::MAX_FOUND);
            }
        }
        3 => check(&robots(&base, &text), discover::MAX_FOUND),
        _ => check(&sitemap_xml(&base, &text), discover::MAX_SITEMAP_FOUND),
    }
});
