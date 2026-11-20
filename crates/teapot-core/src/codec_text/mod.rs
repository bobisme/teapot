//! Decoder and encoder (plan 3.2 Decoder, 7.1, 8.2): pure functions for `teapot
//! decode|encode`, Lua's utilities (M3) and the TUI.
//!
//! Auto-detect returns a ranked list of plausible decodings with a confidence;
//! nested decodings up to three levels; output size capped (plan 6.2 limits).
//!
//! Owner: bn-3g0. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.

pub mod b64;
pub mod detect;
pub mod hex;
pub mod html;
pub mod jwt;
pub mod percent;
