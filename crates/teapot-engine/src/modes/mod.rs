//! Listener modes in the engine.
//!
//! Plan 3.1, 6.3: the parsed
//! `teapot_core::mode::Mode` from `--mode` or `proxy.mode`, carried into the
//! connection context, shown in `proxy status`, the TUI header and
//! `doctor`. Regular mode is today's behaviour.
//!
//! Owner: bn-ouw4. `reverse.rs` is bn-arg6's; upstream mode's dial is
//! `crate::upstream::proxy` (bn-24i0). M4, notes/m4-layout.md.

pub mod reverse;
