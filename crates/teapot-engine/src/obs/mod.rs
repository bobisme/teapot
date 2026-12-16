//! Logging and health counters (plan 5.3, 10.3, 13).
//!
//! * [`mask`]: what a log line may carry and the escaping of hostile bytes;
//!   the helpers every bone that logs uses.
//! * [`log`]: the tracing subscriber (file, and stderr in the foreground).
//! * [`log_file`]: the size-capped rotating file, mode 0600.
//! * [`engine_logs`]: the files of a detached engine and the removal of dead
//!   ones (bn-mnt4).
//! * [`counters`]: the engine's lock-free counters.
//! * [`status`]: the health snapshot `proxy status --json` prints.
//! * [`stderr_mask`]: a detached engine masks its own standard output and
//!   error before the text leaves the process (bn-4u95v).
//!
//! Owner: bn-1du.

pub mod counters;
pub mod engine_logs;
pub mod log;
pub mod log_file;
pub mod mask;
pub mod status;
pub mod stderr_mask;
