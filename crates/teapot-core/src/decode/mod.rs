//! Body decoders for inspection, with limits (plan 6.2): stored and forwarded
//! bytes are never changed here.
//!
//! Owner: bn-3tf.

pub mod br;
pub mod chain;
pub mod flate;
pub mod limits;
pub mod zstd_coding;
