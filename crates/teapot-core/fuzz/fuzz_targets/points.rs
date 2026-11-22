//! Fuzz target: insertion points `teapot_core::points` (bn-2iui).
//!
//! Any request must give its points (extraction, nesting) without panicking,
//! within the 512-point cap, with unique bounded ids that `--at` chooses
//! one by one; writing a payload at a spread of points never panics, gives a
//! request the codec reads back, keeps the other points' ids and, for the
//! point's own value, gives back the same points and values. `--at` text and
//! raw `§` templates are parsed and applied on the same input. The checks are
//! in `tests/points_props/check.rs` (also run by `cargo test`), listed in its
//! module docs.
//!
//! Input: one control byte (bit 0: write inside JWTs; bit 1: a session
//! cookie `sid`; bit 2: hostile names in the configured header list; bits
//! 3-5: marker weave, 0 none, 1-5 alone, prefix, suffix, surround,
//! placeholder; bit 6: drop the request line), then pieces split at `0xFF`:
//! the request bytes (head, then body), the `--at` text (specs split at
//! `0x1F`), the payload, and a raw template.
//!
//! Build: `cargo fuzz build -s none points` in `crates/teapot-core`.
//! Seeds: `tests/corpus/{heads,points}/` through `fuzz/seed-corpus.sh`.
//! A crash goes in `tests/corpus/points/<what>.bin` (the whole input; not in
//! `regress/`, which the codec tests read with another control byte): see
//! `fuzz/README.md`.

#![no_main]

#[path = "../../tests/points_props/check.rs"]
mod check;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    check::check_input(data);
});
