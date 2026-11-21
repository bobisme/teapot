//! `sessions capture <name> [--from <flow>] [--wait --timeout]`: types (plan
//! 4, 9.3, 13).
//!
//! Creates the session from the next login seen on the main listener, or
//! from a given flow, with the resulting cookies or bearer token, and a
//! one-step login macro whose credential fields are references
//! (`{{secret:<name>.password}}`). Handlers:
//! `teapot-engine::commands::sessions_capture`.
//!
//! Owner: bn-17hn (M4, notes/m4-layout.md).
