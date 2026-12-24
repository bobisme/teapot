//! WebSocket relay and capture after a `101` (plan 3.1, 6.3).
//!
//! M1 records WebSocket messages and relays them; intercept, edit and inject
//! are M6 (bn-qap leaves the seam in [`relay`]).
//!
//! - [`handshake`]: a `permessage-deflate` offer goes upstream as the client
//!   sent it, any other extension offer is removed (bn-3s5la, [`deflate`]);
//!   after the `101` the handshake is checked
//!   (key and accept). A `101` that is not a valid WebSocket handshake is
//!   relayed as a raw tunnel and the flow tagged, never parsed as frames.
//! - [`frames`]: the sans-I/O observer, one per direction, which turns the
//!   relayed bytes into captured messages: fragments joined, masking removed
//!   from the captured copy, control frames, close code and reason, the
//!   capture cap, and tolerance of protocol violations.
//! - [`relay`]: the byte relay. **The bytes are relayed unchanged** in both
//!   directions: teapot never re-frames or re-masks; the observers only read
//!   a copy. Half-close, the idle timeout on the `Cx` timer (virtual in the
//!   lab) and backpressure follow `crate::tunnel`; each captured message is
//!   recorded through the flow's `FlowCapture`, in order, by the pipeline's
//!   rule (wait for room in the store's queue until the capture give-up
//!   time, then relay the rest uncaptured).
//!
//! Why not asupersync's `FrameCodec`: it holds a whole frame in memory before
//! yielding it and fails a frame over its size limit, while the relay must
//! pass a frame of any size through whole, keep at most the capture cap of
//! it, and never stop relaying because of what it observes. Its
//! `compute_accept_key` is used for the handshake.
//!
//! Owner: bn-qap.

use std::time::Duration;

pub mod deflate;
pub mod frames;
pub mod handshake;
pub mod relay;

pub use relay::{Early, WsCapture, WsEnd, WsReport, relay};

/// The default per-message capture cap: the HTTP body cap (plan 6.6).
pub const DEFAULT_MESSAGE_CAP: u64 = crate::pipeline::headers_phase::DEFAULT_CAPTURE_CAP;
/// The default idle timeout of a WebSocket relay: nothing moved either way
/// for this long ends it. Longer than the keep-alive timeout, because
/// applications leave sockets quiet for minutes between pings.
pub const DEFAULT_IDLE: Duration = Duration::from_secs(600);

/// Bounds of a WebSocket relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsLimits {
    /// The most payload bytes captured of one message; the rest is relayed
    /// and the message stored as truncated.
    pub message_cap: u64,
    /// Nothing moved either way for this long ends the relay.
    pub idle: Duration,
}

impl Default for WsLimits {
    fn default() -> Self {
        Self {
            message_cap: DEFAULT_MESSAGE_CAP,
            idle: DEFAULT_IDLE,
        }
    }
}

// M6 (notes/m6-layout.md): ownership in each module.
pub mod inject;
pub mod intercept;
