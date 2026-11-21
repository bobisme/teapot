//! Logged-out detection in the engine.
//!
//! Plan 9.3: the session stage
//! evaluates the session's rule (`teapot_core::session::logged_out`) on
//! every response sent with the session and raises a logged-out event (the
//! retry rules and the crawler's stop read it); `sessions check` sends the
//! probe and proposes a rule. A challenged response is never logged-out.
//!
//! Owner: bn-2pcb (M4, notes/m4-layout.md).
