//! HTTP-mode crawl.
//!
//! Plan 9.1: each request through `SessionSend` with
//! origin `crawl`, the job's id and the linking page as parent; responses
//! parsed (`teapot_core::{html, discover}`) into the frontier; challenge and
//! `egress-blocked` count as blocked; a logged-out event after the one
//! retry ends the job with `session-logged-out` and the evidence.
//!
//! Owner: bn-32p3 (M4, notes/m4-layout.md).
