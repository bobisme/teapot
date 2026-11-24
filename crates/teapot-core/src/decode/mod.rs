//! Body decoders for inspection, with limits (plan 6.2): stored and forwarded
//! bytes are never changed here.
//!
//! Entry points: [`decode_body`] for a message (all its `Content-Encoding`
//! lines), [`decode_content_encoding`] for one header value, [`decode_chain`]
//! for parsed codings. Hostile-input rules: streaming, a hard output cap, a
//! ratio cap against the original input, an input cap, a depth cap, window
//! caps for brotli and zstd, and no panics. A limit or a fault returns the
//! bytes decoded so far with a typed [`Status`]; an unknown coding is a typed
//! [`ChainError`], never a guess.
//!
//! Owner: bn-3tf.

pub mod br;
pub mod chain;
pub mod flate;
pub mod limits;
pub mod zstd_coding;

pub use chain::{
    ChainError, decode_chain, decode_chain_preview, decode_content_encoding, parse_codings,
    parse_header_values,
};
pub use limits::{Coding, DEFAULT_MAX_OUTPUT, Decoded, Fault, Limits, Status, TruncationReason};

use crate::flow::Headers;

/// Decode a message body per the message's `Content-Encoding` field lines.
/// A body without the header comes back as it is, capped at
/// `limits.max_output`.
///
/// # Errors
/// [`ChainError`] when a coding is unknown or the chain is too deep.
pub fn decode_body(headers: &Headers, body: &[u8], limits: &Limits) -> Result<Decoded, ChainError> {
    let codings = parse_header_values(headers.get_all(b"content-encoding"), limits.max_depth)?;
    decode_chain(&codings, body, limits)
}

#[cfg(test)]
mod tests;
