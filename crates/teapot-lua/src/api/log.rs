//! `t.log.debug/info/warn/error` (plan 8.2; bn-1gbx).
//!
//! Both roles. Writes to the engine's log through `tracing`, with the
//! script's name as a field; the text is escaped like captured data in the
//! log and in the TUI log view.
//!
//! Owner: bn-1gbx. Installed from `api/mod.rs` under its slot.
