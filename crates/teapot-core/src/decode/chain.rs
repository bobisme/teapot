//! Chained `Content-Encoding` values, up to depth 3, under one shared limit.
//!
//! Codings are listed in the order they were applied, so they are undone from
//! the right. The output allowance is fixed once, from the original input
//! length, and applies to every stage: a chain cannot launder a bomb through a
//! middle stage, and memory stays within two allowances (one stage's input and
//! its output) plus the decoders' bounded state.
//!
//! A stage that stops early (a limit, a fault) does not end the chain: the
//! prefix it produced is fed to the remaining stages, so the caller gets
//! decoded bytes rather than a prefix of an inner compressed stream. The
//! status reported is the first stage's that did not complete.
//!
//! Owner: bn-3tf.

use super::br::decode_brotli_prefix;
use super::flate::{decode_deflate, decode_gzip_prefix};
use super::limits::{Coding, Decoded, Limits, Status, TruncationReason};
use super::zstd_coding::decode_zstd_prefix;

/// Why a `Content-Encoding` value cannot be decoded at all. The body is then
/// shown as received; nothing is guessed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// A token that is not a supported coding (`compress`, a typo, a private
    /// coding), or a value that is not text. Kept to 32 characters.
    #[error("unsupported content coding {0:?}")]
    UnknownCoding(String),
    /// More codings than the limit allows.
    #[error("{found} content codings chained, the limit is {max}")]
    TooDeep {
        /// Codings in the header (identity not counted).
        found: usize,
        /// The limit.
        max: usize,
    },
}

/// Parse a `Content-Encoding` value into codings in applied order. `identity`
/// and empty tokens (from `gzip,,br`) are dropped.
///
/// # Errors
/// [`ChainError::UnknownCoding`] for an unsupported token, and
/// [`ChainError::TooDeep`] when more than `max_depth` codings remain.
pub fn parse_codings(header: &str, max_depth: usize) -> Result<Vec<Coding>, ChainError> {
    let mut out = Vec::new();
    let mut found = 0usize;
    for token in header.split(',').map(str::trim) {
        if token.is_empty() || token.eq_ignore_ascii_case("identity") {
            continue;
        }
        let Some(coding) = Coding::from_token(token) else {
            return Err(ChainError::UnknownCoding(crate::redact::cut_for_message(
                token, 32,
            )));
        };
        found += 1;
        // Keep at most the limit, so a hostile header costs no memory.
        if found <= max_depth {
            out.push(coding);
        }
    }
    if found > max_depth {
        return Err(ChainError::TooDeep {
            found,
            max: max_depth,
        });
    }
    Ok(out)
}

/// Parse every `Content-Encoding` field value of a message, in order, as one
/// list (RFC 9110 5.3: several field lines are one comma-joined value).
///
/// # Errors
/// As [`parse_codings`]; a value that is not UTF-8 is
/// [`ChainError::UnknownCoding`].
pub fn parse_header_values<'a>(
    values: impl IntoIterator<Item = &'a [u8]>,
    max_depth: usize,
) -> Result<Vec<Coding>, ChainError> {
    let mut joined = String::new();
    for value in values {
        let Ok(text) = std::str::from_utf8(value) else {
            let shown = crate::redact::cut_for_message(&String::from_utf8_lossy(value), 32);
            return Err(ChainError::UnknownCoding(shown));
        };
        // Headers are capped at 64 KB by the codec, so this is bounded.
        joined.push(',');
        joined.push_str(text);
    }
    parse_codings(&joined, max_depth)
}

/// Decode `input` per a `Content-Encoding` header value.
///
/// # Errors
/// See [`parse_codings`]. Corrupt data and limits are not errors: they come
/// back in [`Decoded::status`] with the partial output.
pub fn decode_content_encoding(
    header: &str,
    input: &[u8],
    limits: &Limits,
) -> Result<Decoded, ChainError> {
    let codings = parse_codings(header, limits.max_depth)?;
    decode_chain(&codings, input, limits)
}

/// Decode `input` through `codings` (applied order; undone from the right).
/// An empty list returns the input as it is (still subject to the input and
/// output caps).
///
/// # Errors
/// [`ChainError::TooDeep`] when `codings` is longer than `limits.max_depth`.
pub fn decode_chain(
    codings: &[Coding],
    input: &[u8],
    limits: &Limits,
) -> Result<Decoded, ChainError> {
    decode_chain_preview(codings, input, limits, usize::MAX)
}

/// Decode a preview through the first read that supplies more than `prefix`.
///
/// The preview applies to single gzip, Brotli and zstd codings. It returns
/// up to one read beyond the prefix so the caller can tell whether more
/// bytes follow. Nested codings and deflate decode to the ordinary limits.
/// # Errors
/// [`ChainError::TooDeep`] when `codings` is longer than `limits.max_depth`.
pub fn decode_chain_preview(
    codings: &[Coding],
    input: &[u8],
    limits: &Limits,
    prefix: usize,
) -> Result<Decoded, ChainError> {
    if codings.len() > limits.max_depth {
        return Err(ChainError::TooDeep {
            found: codings.len(),
            max: limits.max_depth,
        });
    }
    let mut first_stop: Option<Status> = None;
    let input = match input.get(..limits.max_input) {
        Some(prefix) if prefix.len() < input.len() => {
            first_stop = Some(Status::Truncated {
                reason: TruncationReason::InputLimit,
            });
            prefix
        }
        _ => input,
    };
    let (allowed, reason) = limits.allowance(input.len());
    let prefix = if codings.len() == 1 {
        prefix.min(allowed)
    } else {
        allowed
    };
    let prefix_reason = if prefix < allowed {
        TruncationReason::OutputLimit
    } else {
        reason
    };
    let mut order = Vec::with_capacity(codings.len());
    let mut data: Option<Vec<u8>> = None;
    for &coding in codings.iter().rev() {
        let stage_input = data.as_deref().unwrap_or(input);
        let (out, status) = match coding {
            Coding::Gzip => decode_gzip_prefix(stage_input, allowed, prefix_reason, prefix),
            Coding::Deflate => decode_deflate(stage_input, allowed, reason),
            Coding::Brotli => decode_brotli_prefix(stage_input, allowed, prefix_reason, prefix),
            Coding::Zstd => decode_zstd_prefix(
                stage_input,
                allowed,
                prefix_reason,
                limits.zstd_window_log_max,
                prefix,
            ),
        };
        order.push(coding);
        if status != Status::Complete && first_stop.is_none() {
            first_stop = Some(status);
        }
        data = Some(out);
    }
    let data = data.unwrap_or_else(|| {
        // Identity: nothing expands, so only the output cap applies.
        let cut = input.get(..limits.max_output).unwrap_or(input);
        if cut.len() < input.len() && first_stop.is_none() {
            first_stop = Some(Status::Truncated {
                reason: TruncationReason::OutputLimit,
            });
        }
        cut.to_vec()
    });
    Ok(Decoded {
        data,
        status: first_stop.unwrap_or(Status::Complete),
        codings: order,
    })
}
