//! Fuzz target: the HTML wrapper `teapot_core::html` (bn-4914).
//!
//! Stub from bn-1d7b (M4, notes/m4-layout.md): bn-4914 fills it in. Any
//! bytes as a document under a fixed base URL must give links and forms
//! within the size and depth caps, without panicking.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = data.len();
});
