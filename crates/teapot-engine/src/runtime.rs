//! Runtime bootstrap.
//!
//! Multi-thread asupersync runtime with an explicit worker count; start-up fails
//! if the reactor is the timer fallback
//! (`io_reactor_capability_snapshot().backend()`).
//!
//! Owner: bn-1kw. The reactor check is reused by bn-2sw (doctor) and bn-1du
//! (status).
