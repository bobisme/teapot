//! The hooks that are not flow stages (plan 8.2; bn-2nel).
//!
//! `websocket_message` (may edit or drop a text or binary message; a
//! content edit: scope and pass, no unit), `flow_error` and `tls_connect`
//! (read-only notifications; `tls_connect` may tag but cannot change the
//! connection in M3), `start` and `stop` (once per load and unload, in both
//! states, with `role = "hook" | "check"`; `stop` bounded to 1 s).
//!
//! The call sites are one line each in `crate::websocket` (messages),
//! where a flow ends in error, and in `crate::connect` (TLS set-up), named
//! in bn-2nel's report.
//!
//! Owner: bn-2nel.
