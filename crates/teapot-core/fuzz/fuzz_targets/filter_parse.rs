//! Fuzz target: filter parser (bn-ely).
//!
//! Any text must parse or fail without panicking, errors must point inside the
//! text, and the error renderers must not panic either.

#![no_main]

use teapot_core::filter::parse;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    match parse(&text) {
        Ok(filter) => {
            if let Some(root) = &filter.root {
                assert!(root.span.start <= root.span.end && root.span.end <= text.len());
            }
        }
        Err(err) => {
            assert!(err.span.start <= err.span.end && err.span.end <= text.len());
            let _ = err.render(&text);
            let _ = report_len(&err, &text);
        }
    }
});

/// The structured report is plain data; building it must not panic.
fn report_len(err: &teapot_core::filter::ParseError, text: &str) -> usize {
    let report = err.report(text);
    report.message.len() + report.text.len()
}
