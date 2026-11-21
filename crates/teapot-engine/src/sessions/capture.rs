//! Waiting for a login to capture.
//!
//! `sessions capture` with no `--from`: watch the main listener's flows (the
//! event bus) until a login is recognised (`teapot_core::session::login`),
//! then create the session and its one-step login macro with references
//! instead of credential values. Relayed traffic is only read here, never
//! edited.
//!
//! Owner: bn-17hn (M4, notes/m4-layout.md).
