//! Noise hidden by default in the flow table (plan 4; bn-2dne).
//!
//! `noise:none` applied beneath the user's filter (off when the user's own filter names
//! `noise:`), one key toggles, the choice kept per project, and "N hidden
//! (noise)" with the key in the status bar.
//!
//! Owner: bn-2dne. One line in `views/flows/table.rs` where the table's
//! filter is built, and the count in the shell's status line, named in its
//! report.
