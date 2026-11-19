//! Streaming path and mid-body cutover: forward as it arrives, record up to the
//! cap, backpressure from the store slows reading, body state recorded.
//!
//! Owner: bn-25s.
