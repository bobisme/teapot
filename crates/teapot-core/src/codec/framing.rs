//! The one place that decides framing.
//!
//! `Empty`, `FixedLength(n)`, `Chunked`, `UntilClose` or `Ambiguous(reason)`,
//! from headers, request method and status.
//!
//! Owner: bn-3gj.
