//! One login at a time per session.
//!
//! Concurrent senders that see logged-out
//! wait on the same login (the `login_generation` counter) instead of each
//! logging in. The login runs the session's login macro through the macro
//! runner (`crate::macros::run`); `teapot stop` during it cuts it and the
//! original request is not retried.
//!
//! Owner: bn-k64x (M4, notes/m4-layout.md).
