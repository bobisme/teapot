//! CSRF tokens per session.
//!
//! Plan 4, 6.5, 9.3: responses sent with a session
//! update its latest value per token name (`teapot_core::session::csrf`);
//! an outgoing request that carries an older value gets the latest,
//! recorded as an edit of the flow. A tracked token with no value seen yet:
//! GET the source page once (one unit, same session) before sending.
//!
//! Owner: bn-1143 (M4, notes/m4-layout.md).
