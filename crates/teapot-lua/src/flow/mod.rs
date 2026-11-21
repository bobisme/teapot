//! Flow objects in Lua (plan 8.2): `flow`, `flow.request`, `flow.response`.
//!
//! A hook gets a [`crate::handoff::FlowSnapshot`] (owned) turned into
//! userdata. `read` is read access (bn-1px3); `edit` records writes as an
//! ordered edit list and turns it into a [`crate::handoff::FlowChange`]
//! (bn-1plx).
//!
//! `message` is `flow.message` of a `websocket_message` hook (bn-2nel).
//!
//! Owner: bn-1px3 (this file and `read.rs`); bn-1plx (`edit.rs`); bn-2nel
//! (`message.rs`).

pub mod edit;
pub mod message;
pub mod read;

pub use read::{FlowObject, HeadersObject, MessageObject, Side, flow_object};
