//! `findings export`: types.
//!
//! `findings export --as json|sarif|markdown [<filter>] [-o <file>]
//! [--bodies] [--no-redact]`: types (plan 9.5). Redacted by default
//! (`teapot_store::export::redact`); the approval header names the pass,
//! scope and `[report] operator`. `-o` writes 0600.
//!
//! Owner: bn-2zjr (M5, notes/m5-layout.md).
