//! Per-script health (plan 8; bn-30oe).
//!
//! Counts every hook outcome per script (calls, errors, timeouts, busy,
//! limit hits, p95 round trip) for `proxy status --json` and `scripts
//! list`. A script with 20 consecutive failures is disabled until reload,
//! with one log line and one `EngineEvent::ScriptDisabled`.
//!
//! Owner: bn-30oe.
