//! Configurable limits: 64 KB of headers, 256 header lines, bounded read-ahead
//! for pipelining.
//!
//! A head over a limit is an error event, never a panic or an unbounded buffer.
//!
//! Owner: bn-136. bn-3gj adds the read-ahead limit.
