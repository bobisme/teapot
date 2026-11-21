//! Fuzz target: endpoint shapes and parameter locations `teapot_core::shape`
//! (bn-2s3i).
//!
//! Stub from bn-1d7b (M4, notes/m4-layout.md): bn-2s3i fills it in. Any
//! path, query and body must give a key and parameters without panicking,
//! and the key must not contain a parameter value.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = data.len();
});
