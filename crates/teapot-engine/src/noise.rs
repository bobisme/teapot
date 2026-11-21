//! Noise classification at capture in the engine (plan 4, 6.6; bn-272e).
//!
//! Applies `teapot_core::noise` with the `[noise]` config (`extra`,
//! `never`) and the confirmed scope to each flow as it is recorded, so the
//! store's indexed noise column is filled for every new flow. bn-272e adds
//! what capture needs under its slots in `engine.rs` (start-up and the
//! connection context).
//!
//! Owner: bn-272e.
