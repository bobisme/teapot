//! Fuzz target: correlation `teapot_core::correlate` (bn-2wyh).
//!
//! Stub from bn-1d7b (M4, notes/m4-layout.md): bn-2wyh fills it in. Any
//! steps must give rules and unexplained values without panicking, within
//! the size caps.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = data.len();
});
