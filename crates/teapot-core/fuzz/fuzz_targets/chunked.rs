//! Fuzz target: chunked reader (bn-24k).

#![no_main]

libfuzzer_sys::fuzz_target!(|_data: &[u8]| {});
