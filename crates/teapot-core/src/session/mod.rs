//! The session model (plan 9.3): a named identity.
//!
//! `Session { name, jar, headers, login: Option<MacroName>, logged_out:
//! Option<LoggedOutRule>, csrf: CsrfState, state: Active | Paused { reason,
//! evidence: Vec<FlowId> } }`. `anon` is a reserved name: no cookies and no
//! `Authorization` (bn-wef0 applies it). Sans-io: storage is
//! `teapot_store::sessions`, the declared part `teapot_store::config::sessions`.
//!
//! Owner: bn-39r3 (this file and the types the files below fill in). The
//! files beside it, each with its own owner:
//!
//! | File | What | Bone |
//! |---|---|---|
//! | `logged_out.rs` | `LoggedOutRule` (a filter expression over the response) and rule inference from an authenticated and an `anon` response | bn-2pcb |
//! | `csrf.rs` | token discovery in responses and substitution into requests | bn-1143 |
//! | `login.rs` | login recognition (a login request; a response that sets a session cookie or returns a bearer token) | bn-17hn |
//!
//! M4, notes/m4-layout.md.

pub mod csrf;
pub mod logged_out;
pub mod login;
