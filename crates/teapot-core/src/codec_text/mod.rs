//! Decoder and encoder (plan 3.2 Decoder, 7.1, 8.2): pure functions for `teapot
//! decode|encode`, Lua's utilities (M3) and the TUI.
//!
//! Auto-detect ([`detect::detect`]) returns a ranked list of plausible
//! decodings with a confidence; nested decodings go up to three levels; output
//! size is capped (plan 6.2 limits: 20 MB of output, an expansion ratio of 100,
//! three nested encodings). Every function takes its input as given by a
//! hostile source: none panics, and none allocates more than [`Limits`] allows.
//!
//! Owner: bn-3g0.
//!
//! Formats: base64 (standard and URL-safe, padded or not), URL percent-encoding,
//! hex, HTML entities, and JWT (decode only: this module never verifies or
//! signs; the token workbench is 1.1).

use thiserror::Error;

pub mod b64;
pub mod detect;
pub mod hex;
pub mod html;
pub mod jwt;
pub mod percent;

/// Largest output of one decoding or encoding: 20 MB (plan 6.2).
pub const MAX_OUTPUT: usize = 20 * 1024 * 1024;
/// Largest expansion of the input, as a ratio (plan 6.2).
pub const MAX_RATIO: usize = 100;
/// Most nested decodings that auto-detection follows (plan 6.2).
pub const MAX_DEPTH: usize = 3;

/// The limits that bound a decoding. The default is the plan's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Most bytes of output.
    pub max_output: usize,
    /// Most output bytes per input byte (the input is at least one byte).
    pub max_ratio: usize,
    /// Most nested decodings.
    pub max_depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_output: MAX_OUTPUT,
            max_ratio: MAX_RATIO,
            max_depth: MAX_DEPTH,
        }
    }
}

impl Limits {
    /// The most output bytes allowed for an input of `input_len` bytes.
    #[must_use]
    pub fn bound(&self, input_len: usize) -> usize {
        self.max_output
            .min(self.max_ratio.saturating_mul(input_len.max(1)))
    }
}

/// A format `decode` and `encode` handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Format {
    /// Base64, standard alphabet, padded.
    Base64,
    /// Base64, URL-safe alphabet; encoded without padding as JWTs are.
    Base64Url,
    /// URL percent-encoding.
    Url,
    /// Hexadecimal.
    Hex,
    /// HTML entities, named and numeric.
    Html,
    /// JSON Web Token (decode only).
    Jwt,
}

impl Format {
    /// Every format, in the order auto-detection breaks ties.
    pub const ALL: [Self; 6] = [
        Self::Jwt,
        Self::Base64,
        Self::Base64Url,
        Self::Url,
        Self::Hex,
        Self::Html,
    ];

    /// The name used on the command line and in JSON.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Base64 => "base64",
            Self::Base64Url => "base64url",
            Self::Url => "url",
            Self::Hex => "hex",
            Self::Html => "html",
            Self::Jwt => "jwt",
        }
    }
}

/// What decoded bytes look like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// UTF-8 text that is a JSON object or array.
    Json,
    /// UTF-8 text, few control characters.
    Text,
    /// Anything else.
    Binary,
}

impl Kind {
    /// Classifies decoded bytes. Never allocates for the JSON check.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Self::Binary;
        };
        let controls = text
            .chars()
            .filter(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
            .count();
        // At most 1 in 20 characters, the rule of `filter::eval::is_binary_body`.
        if text.is_empty() || controls * 20 > text.chars().count() {
            return Self::Binary;
        }
        let trimmed = text.trim_start();
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok()
        {
            return Self::Json;
        }
        Self::Text
    }

    /// The name used in JSON.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Text => "text",
            Self::Binary => "binary",
        }
    }
}

/// Why a decoding or encoding failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CodecError {
    /// The input is not valid in the format.
    #[error("not valid {}: {reason}", .format.name())]
    Invalid {
        /// The format asked for.
        format: Format,
        /// What is wrong.
        reason: &'static str,
    },
    /// The output would be larger than the limits allow.
    #[error("the output would be larger than the limit of {limit} bytes")]
    TooLarge {
        /// The limit in force, in bytes.
        limit: usize,
    },
    /// The format cannot do this (a JWT is never encoded or signed here).
    #[error("{} cannot be {action}: {reason}", .format.name())]
    Unsupported {
        /// The format asked for.
        format: Format,
        /// `encoded`.
        action: &'static str,
        /// Why.
        reason: &'static str,
    },
    /// A JWT whose header or claims the token workbench's JSON reader
    /// refuses (a key twice, nesting too deep), in the words `token decode`
    /// uses (`jwt` module doc, "One JSON reader").
    #[error("{0}")]
    Refused(jwt::Refusal),
}

/// One decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// The decoded bytes (for a JWT, its header and payload as JSON).
    pub output: Vec<u8>,
    /// What they look like.
    pub kind: Kind,
    /// The token's parts, for a JWT.
    pub jwt: Option<jwt::Jwt>,
}

/// Decodes `input` as `format`.
///
/// # Errors
///
/// [`CodecError::Invalid`] when the input is not valid in the format;
/// [`CodecError::TooLarge`] when the output would pass the limits.
pub fn decode(format: Format, input: &str, limits: &Limits) -> Result<Decoded, CodecError> {
    decode_bounded(format, input, limits.bound(input.len()))
}

/// [`decode`] with the output bound given: nested decodings are bounded by the
/// size of the original input, not of their own.
pub(crate) fn decode_bounded(
    format: Format,
    input: &str,
    bound: usize,
) -> Result<Decoded, CodecError> {
    let (output, token) = match format {
        Format::Base64 | Format::Base64Url => (b64::decode(input, bound)?.0, None),
        Format::Url => (percent::decode(input, bound)?, None),
        Format::Hex => (hex::decode(input, bound)?, None),
        Format::Html => (html::decode(input, bound)?.0.into_bytes(), None),
        Format::Jwt => {
            let token = jwt::parse(input, bound)?;
            (token.render().into_bytes(), Some(token))
        }
    };
    Ok(Decoded {
        kind: if token.is_some() {
            Kind::Json
        } else {
            Kind::of(&output)
        },
        output,
        jwt: token,
    })
}

/// Encodes `input` as `format`. Base64 and hex take any bytes; `url` encodes
/// bytes; `html` needs UTF-8 text.
///
/// # Errors
///
/// [`CodecError::TooLarge`] when the output would pass `limits.max_output`;
/// [`CodecError::Invalid`] for HTML of non-UTF-8 bytes;
/// [`CodecError::Unsupported`] for a JWT, which is never made here.
pub fn encode(format: Format, input: &[u8], limits: &Limits) -> Result<String, CodecError> {
    let max = limits.max_output;
    match format {
        Format::Base64 => b64::encode(input, false, max),
        Format::Base64Url => b64::encode(input, true, max),
        Format::Url => percent::encode(input, max),
        Format::Hex => hex::encode(input, max),
        Format::Html => html::encode(input, max),
        Format::Jwt => Err(CodecError::Unsupported {
            format,
            action: "encoded",
            reason: "this tool never signs a token; the token workbench is planned for 1.1",
        }),
    }
}

/// Fails with [`CodecError::TooLarge`] when `len` passes `max`.
pub(crate) const fn check(len: usize, max: usize) -> Result<(), CodecError> {
    if len > max {
        Err(CodecError::TooLarge { limit: max })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        /// Every format that can be made, through the public pair.
        #[test]
        fn encode_then_decode_is_the_identity(text in ".{0,200}") {
            let limits = Limits::default();
            for format in [Format::Base64, Format::Base64Url, Format::Url, Format::Hex, Format::Html] {
                let enc = encode(format, text.as_bytes(), &limits).expect("small");
                let dec = decode(format, &enc, &limits).expect("valid");
                prop_assert_eq!(dec.output, text.as_bytes().to_vec(), "{:?}", format);
            }
        }
    }

    #[test]
    fn encoding_is_bounded_and_a_jwt_is_never_made() {
        let tight = Limits {
            max_output: 100,
            ..Limits::default()
        };
        for format in [Format::Base64, Format::Url, Format::Hex, Format::Html] {
            let r = encode(format, &[b'<'; 100], &tight);
            assert!(
                matches!(r, Err(CodecError::TooLarge { limit: 100 })),
                "{format:?}: {r:?}"
            );
        }
        assert!(matches!(
            encode(Format::Jwt, b"x", &Limits::default()),
            Err(CodecError::Unsupported { .. })
        ));
    }
}
