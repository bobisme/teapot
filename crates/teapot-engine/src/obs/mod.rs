//! Logging and health counters (plan 5.3, 10.3, 13).
//!
//! * [`mask`]: what a log line may carry and the escaping of hostile bytes;
//!   the helpers every bone that logs uses.
//! * [`log`]: the tracing subscriber (file, and stderr in the foreground).
//! * [`log_file`]: the size-capped rotating file, mode 0600.
//! * [`counters`]: the engine's lock-free counters.
//! * [`status`]: the health snapshot `proxy status --json` prints.
//!
//! Owner: bn-1du.

pub mod counters;
pub mod log;
pub mod log_file;
pub mod mask;
pub mod status;
