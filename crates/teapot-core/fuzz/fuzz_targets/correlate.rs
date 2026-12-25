//! Fuzz target: correlation `teapot_core::correlate` (bn-2wyh).
//!
//! The input is split at `0xFF` bytes into pieces, four per exchange: a
//! request target, a request body, a response header block (`name: value`
//! lines; the first byte of each line picks a well-known name when it is
//! below 8) and a response body. Each request also gets the response's
//! header block as its own headers, so values flow between them. Checked:
//! no panic; the result is deterministic; every emitted rule reads back,
//! from the response it names, exactly the value of the request parameter
//! it explains; every substitution uses its variable.
//!
//! Build: `cargo fuzz build -s none correlate` in `crates/teapot-core`.
//! Run: `cargo fuzz run -s none correlate -- -max_total_time=120 -rss_limit_mb=1024`.

#![no_main]

use teapot_core::correlate::{Exchange, Reply, correlate, extract_value, headers};
use teapot_core::flow::Headers;
use teapot_core::macros::Reference;
use teapot_core::shape::{Input, params};

const NAMES: [&[u8]; 8] = [
    b"Set-Cookie",
    b"Cookie",
    b"Content-Type",
    b"X-CSRF-Token",
    b"Authorization",
    b"Location",
    b"X-Api-Key",
    b"Content-Type",
];

fn header_block(raw: &[u8]) -> Headers {
    let mut h = Headers::new();
    for line in raw.split(|&b| b == b'\n').take(32) {
        let Some((&first, rest)) = line.split_first() else {
            continue;
        };
        if usize::from(first) < NAMES.len() {
            h.push(NAMES[usize::from(first)].to_vec(), rest.to_vec());
        } else if let Some(colon) = line.iter().position(|&b| b == b':') {
            h.push(line[..colon].to_vec(), line[colon + 1..].to_vec());
        }
    }
    h
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let pieces: Vec<&[u8]> = data.split(|&b| b == 0xFF).collect();
    let owned: Vec<(&[u8], &[u8], Headers, &[u8])> = pieces
        .chunks(4)
        .take(16)
        .map(|c| {
            let get = |i: usize| c.get(i).copied().unwrap_or_default();
            (get(0), get(1), header_block(get(2)), get(3))
        })
        .collect();
    let exchanges: Vec<Exchange<'_>> = owned
        .iter()
        .map(|(target, body, headers, resp)| Exchange {
            request: Input::new(b"POST", "http", "h.test", 80, target)
                .with_headers(headers)
                .with_body(body),
            response: Some(Reply {
                headers,
                body: resp,
            }),
        })
        .collect();
    let c = correlate(&exchanges);
    assert_eq!(correlate(&exchanges), c, "not deterministic");
    assert_eq!(c.steps.len(), exchanges.len());
    for e in &c.explained {
        assert!(e.source_step < e.step);
        let rule = &c.steps[e.source_step].extract[e.rule];
        let reply = exchanges[e.source_step].response.expect("a response");
        let got = extract_value(rule, &reply).expect("the rule reads a value");
        // A header `core::shape` does not list is read by correlation's own
        // reader (bn-3k6uw); no header is in both.
        let request = &exchanges[e.step].request;
        let wide = request.headers.map(|h| headers::params(h).0);
        let p = params(request)
            .into_iter()
            .chain(wide.unwrap_or_default())
            .find(|p| p.location == e.location && p.name == e.name && p.occurrence == e.occurrence)
            .expect("the parameter");
        assert!(p.value == got || p.value.ends_with(&format!(" {got}")));
        let sub = &c.steps[e.step].substitute[e.substitute];
        assert!(sub.value.references().any(|r| *r == Reference::Var(e.variable.clone())));
    }
});
