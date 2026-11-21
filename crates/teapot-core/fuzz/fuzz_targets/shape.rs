//! Fuzz target: endpoint shapes and parameter locations `teapot_core::shape`
//! (bn-2s3i).
//!
//! The input is split at `0xFF` bytes into a request target, a content
//! type, a `Cookie` value and a body (missing pieces are empty); the first
//! byte picks the method. Checked: no panic; the analysis is deterministic;
//! the key has its format; every limit holds (parameters, key names, name
//! and value lengths); the template is ASCII; every value range lies inside
//! its part.
//!
//! Build: `cargo fuzz build -s none shape` in `crates/teapot-core`.
//! Run: `cargo fuzz run -s none shape -- -max_total_time=120 -rss_limit_mb=512`.

#![no_main]

use teapot_core::flow::Headers;
use teapot_core::shape::{
    Input, MAX_KEY_NAMES, MAX_NAME, MAX_PARAMS, MAX_VALUE, Part, ShapeKey, analyze,
};

const METHODS: [&[u8]; 4] = [b"GET", b"POST", b"PUT", b"x y"];

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&control, rest)) = data.split_first() else {
        return;
    };
    let mut pieces = rest.splitn(4, |&b| b == 0xFF);
    let target = pieces.next().unwrap_or_default();
    let content_type = pieces.next().unwrap_or_default();
    let cookie = pieces.next().unwrap_or_default();
    let body = pieces.next().unwrap_or_default();
    let mut headers = Headers::new();
    headers.push(b"Content-Type".to_vec(), content_type.to_vec());
    headers.push(b"Cookie".to_vec(), cookie.to_vec());
    let method = METHODS[usize::from(control & 3)];
    let input = Input::new(method, "https", "example.com", 443, target)
        .with_headers(&headers)
        .with_body(body);
    let a = analyze(&input);
    assert_eq!(analyze(&input), a, "not deterministic");
    assert!(a.shape.key().as_str().parse::<ShapeKey>().is_ok());
    assert!(a.params.len() <= MAX_PARAMS);
    assert!(a.shape.names().len() <= MAX_KEY_NAMES);
    assert!(a.shape.template().is_ascii());
    for p in &a.params {
        assert!(p.name.len() <= MAX_NAME && p.shape_name.len() <= MAX_NAME);
        assert!(p.value.len() <= MAX_VALUE);
        if let Some(r) = p.value_range {
            let part = match r.part {
                Part::Path => input.path,
                Part::Query => input.query.unwrap_or_default(),
                Part::Body => input.body,
                _ => continue,
            };
            assert!(r.start <= r.end && r.end <= part.len());
        }
    }
});
