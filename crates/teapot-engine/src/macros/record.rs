//! Macro recording.
//!
//! `macros record` marks the engine as recording (status and the TUI show
//! it); `macros stop` takes the main-listener flows since the mark, drops
//! noise classes (bn-272e) and non-document assets, correlates
//! (`teapot_core::correlate`) and writes the file (`teapot_store::macros`).
//!
//! Owner: bn-1752 (M4, notes/m4-layout.md).
