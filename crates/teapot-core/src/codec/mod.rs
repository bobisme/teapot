//! HTTP/1 codec, sans-io: fed bytes, yields events (plan 6.2). Capture is
//! tolerant, forwarding needs one unambiguous framing, raw send is exact.
//!
//! Owners: bn-136 (head), bn-3gj (framing and bodies), bn-2u3 (writers).
//! Fuzzed by bn-24k (`crates/teapot-core/fuzz`).

pub mod body;
pub mod chunked;
pub mod event;
pub mod framing;
pub mod head;
pub mod limits;
pub mod raw;
pub mod reader;
pub mod scan;
pub mod serialize;
