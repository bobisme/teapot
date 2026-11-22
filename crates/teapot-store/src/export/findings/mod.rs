//! Findings export (plan 9.5, 9.15).
//!
//! `findings export --as
//! json|sarif|markdown [filter] [-o file] [--bodies] [--no-redact]`.
//! Every evidence request goes through `super::redact`; the approval header
//! (pass id and digest, scope, operator from `[report] operator`, dates)
//! heads every format.
//!
//! | Module | What |
//! |---|---|
//! | `json.rs` | the JSON document (the command's schema) |
//! | `sarif.rs` | SARIF 2.1.0: one rule per check id, the fingerprint as `partialFingerprints` (the schema vendored for the test only) |
//! | `markdown.rs` | grouped by severity, with the approval header |
//!
//! Owner: bn-2zjr (M5, notes/m5-layout.md; bn-2qw2 wrote this list).

pub mod json;
pub mod markdown;
pub mod sarif;
