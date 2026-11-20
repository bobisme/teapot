//! Fuzz target: body decoders and content sniffing (bn-3tf; plan 14 names
//! the body decoders).
//!
//! The first byte picks the chain (up to three codings, two bits each, with
//! 0 meaning "none") and whether the limits are small or the defaults. The
//! rest is the body. Checked: no panic, output within the allowance and the
//! output cap, and sniffing plus pretty-printing the output stays bounded.
//!
//! Build: `cargo fuzz build -s none decode` in `crates/teapot-core`.
//! Run: `cargo fuzz run -s none decode -- -max_total_time=120 -rss_limit_mb=512`.

#![no_main]

use teapot_core::decode::{Coding, Limits, decode_chain};
use teapot_core::sniff::{pretty::pretty, sniff};

const CODINGS: [Coding; 4] = [Coding::Gzip, Coding::Deflate, Coding::Brotli, Coding::Zstd];

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&control, input)) = data.split_first() else {
        return;
    };
    let mut codings = Vec::new();
    for slot in 0..3 {
        let pick = (control >> (slot * 2)) & 3;
        if pick != 0 || slot == 0 {
            codings.push(CODINGS[usize::from(pick)]);
        }
    }
    let limits = if control & 0x80 == 0 {
        Limits::default()
    } else {
        Limits {
            max_output: 1 << 16,
            max_input: 1 << 14,
            max_ratio: 10,
            ratio_floor: 1024,
            max_depth: 3,
            zstd_window_log_max: 20,
        }
    };
    let Ok(out) = decode_chain(&codings, input, &limits) else {
        panic!("a chain of at most three codings was refused");
    };
    let used = input.len().min(limits.max_input);
    let (allowed, _) = limits.allowance(used);
    assert!(out.data.len() <= allowed);
    assert!(out.data.len() <= limits.max_output);

    let verdict = sniff(Some(b"text/html; charset=utf-8"), &out.data);
    if let Some(text) = verdict.text(&out.data, 1 << 16) {
        assert!(text.text.len() <= 1 << 16);
        let shown = pretty(&verdict.kind, &text.text, 1 << 17);
        assert!(shown.text.len() <= 1 << 17);
    }
});
