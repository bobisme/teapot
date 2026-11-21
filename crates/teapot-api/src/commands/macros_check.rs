//! `macros check <name>`: types (plan 7, 9.8, 12).
//!
//! Re-runs correlation on the stored steps and their recorded responses,
//! compares with the file's rules, lists unexplained values (step,
//! location, preview) and state-changing steps. Sends nothing. Exit 3 when
//! anything is unexplained. Handlers:
//! `teapot-engine::commands::macros_check`.
//!
//! Owner: bn-211n (M4, notes/m4-layout.md).
