//! Fuzz target: insertion points `teapot_core::points` (bn-2iui).
//!
//! Stub from bn-2qw2 (M5, notes/m5-layout.md): bn-2iui fills it in. Any
//! request must give its points (extraction, nesting) without panicking,
//! within the 512-point cap, with ids that do not contain a value; writing
//! a payload with `Point::with` and extracting again finds the payload at
//! the same id (round trip). A corpus seeded from the testbed's requests.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = data.len();
});
