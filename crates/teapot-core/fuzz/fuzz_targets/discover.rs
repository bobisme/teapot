//! Fuzz target: URL discovery `teapot_core::discover` (bn-1fvj).
//!
//! Stub from bn-1d7b (M4, notes/m4-layout.md): bn-1fvj fills it in. Any
//! script, JSON, source map, robots.txt or sitemap.xml text must give
//! candidates within the caps, without panicking.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = data.len();
});
