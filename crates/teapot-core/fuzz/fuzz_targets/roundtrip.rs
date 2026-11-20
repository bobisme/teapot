//! Fuzz target: parse, forward, parse again (bn-24k).
//!
//! The cross-module properties of the codec on arbitrary bytes: the first
//! message of the input, if the framing decision lets it be forwarded, is
//! written by the next-hop serializer, and the written bytes read back as the
//! same message with one unambiguous framing, the same body, and exactly the
//! bytes written consumed (the smuggling invariant). The checks are in
//! `tests/codec_props/cross.rs` (also run by `cargo test`), listed in its
//! module docs.
//!
//! Input: one control byte (request or the response to one of four methods,
//! default or small limits, origin or proxy next hop, keep-alive or close),
//! one byte for where the body writer cuts, then the stream.
//!
//! Build: `cargo fuzz build -s none roundtrip` in `crates/teapot-core`.
//! Seeds: `tests/corpus/{heads,bodies}/` through `fuzz/seed-corpus.sh`.
//! A crash goes in `tests/corpus/regress/`: see `fuzz/README.md`.

#![no_main]

#[path = "../../tests/codec_props/cross.rs"]
mod cross;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&control, rest)) = data.split_first() else {
        return;
    };
    let Some((&cut, input)) = rest.split_first() else {
        return;
    };
    let setup = cross::Setup::from_control(control, usize::from(cut));
    let _ = cross::check_roundtrip(&setup, input);
});
