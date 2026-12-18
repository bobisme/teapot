//! Flow pipeline (plan 6.5): the ordered phases every flow passes through,
//! the same code for relayed traffic now and originated traffic later
//! (replay, scan).
//!
//! request headers phase → request body phase (buffered when a stage needs
//! the body, streamed otherwise) → gate → send → response headers phase →
//! response body phase → finish.
//!
//! - [`driver`]: the sans-I/O state machine that runs one exchange through
//!   those phases and yields actions (write upstream, write to the client,
//!   dial, capture). The proxy loop (bn-2g9) performs the I/O.
//! - [`headers_phase`]: destination, header stages, buffer-or-stream.
//! - [`body_phase`]: the bounded buffer, body stages, edit detection.
//! - [`stage`]: the hook points (no-op defaults) for rules, sessions,
//!   intercept (M2) and Lua (M3).
//! - [`provenance`]: relayed or originated, fixed by the constructor, never
//!   upgraded; content versus destination edits (decision D1).
//! - [`gate`]: the trait the pipeline asks before sending, and the default
//!   with no pass attached.
//! - [`capture`]: store records from the pipeline's events, a sender per
//!   flow, bounded backpressure, uncaptured flows counted.
//!
//! Owner: bn-3ad.

pub mod body_phase;
pub mod capture;
pub mod client_cookies;
pub mod driver;
pub mod gate;
pub mod headers_phase;
pub mod installed;
pub mod provenance;
pub mod stage;

#[cfg(test)]
mod tests;
