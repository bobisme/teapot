//! The flow model: one request and its response with everything needed to
//! reproduce it (plan 6.1, 6.5, 6.6).
//!
//! serde for the store and the JSON API; `schemars::JsonSchema` for `teapot
//! schema`.
//!
//! Owner: bn-2at (Flow model types). Read by nearly every other bone; the codec
//! (bn-136, bn-3gj, bn-2u3), names (bn-2mk), filter (bn-3nu), store and engine.

pub mod annotations;
pub mod anomaly;
pub mod body;
pub mod connection;
pub mod headers;
pub mod id;
pub mod message;
pub mod state;
pub mod websocket;
