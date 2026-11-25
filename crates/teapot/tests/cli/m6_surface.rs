//! bn-28pg: CLI surface registrations and guide-walk tests for M6.
//!
//! Each command owner registers its own surface under its slot. The shared
//! CLI snapshot checks consume these rows alongside the M5 surfaces.

pub use crate::m5_surface::Surface;

/// The M6 additions to the command surface checks.
pub const SURFACES: &[&Surface] = &[
    // M6 (notes/m6-layout.md): one surface per owning bone.
    // bn-2je8: WebSocket commands (`m6_websocket.rs`).
    // bn-3pxi: Demo (`m6_demo.rs`).
    &crate::m6_demo::SURFACE,
    // bn-lc16: SOCKS tool options (`m6_socks.rs`).
    &crate::m6_socks::SURFACE,
    // bn-hty8: HTTP protocol selectors (`m6_http2_replay.rs`).
    // bn-2ytv: Protocol output (`m6_http2_protocol.rs`).
    &crate::m6_http2_protocol::SURFACE,
    // bn-sp8v: Race command protocol (`m6_http2_race.rs`).
    // bn-yzb1: Doctor target option (`m6_doctor_target.rs`).
    &crate::m6_doctor_target::SURFACE,
];
