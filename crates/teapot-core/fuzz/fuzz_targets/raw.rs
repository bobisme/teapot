//! Fuzz target: the raw writer is exact or refuses (bn-24k).
//!
//! The first message of the input is built as a captured flow `Request` or
//! `Response`; `exact_request` / `exact_response` are asked for its bytes with
//! the right body, a wrong one, a shortened one, and an edited head. Whatever
//! comes back must be the bytes that arrived (head and body, odd as they
//! were) or a typed `NotExact`, never other bytes. See `check_raw` in
//! `tests/codec_props/cross.rs`.
//!
//! Input: the control byte of the `roundtrip` target, a spare byte, the stream.
//!
//! Build: `cargo fuzz build -s none raw` in `crates/teapot-core`.
//! Crashes go in `tests/corpus/regress/` (see `fuzz/README.md`).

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
    cross::check_raw(&setup, input);
});
