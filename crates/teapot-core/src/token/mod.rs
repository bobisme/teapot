//! Token workbench (plan 9.14): decode a JWT given as text or taken from a
//! stored flow ([`select`]). Pure functions over hostile input: none panics,
//! and every size is bounded.
//!
//! Owner: bn-1645. Later bones add to this module, in this order
//! (notes/m6-5-layout.md): [`sign`] (bn-2znx), [`crack`] (bn-1r3d) and
//! [`attack`] (bn-1hvi).
//!
//! # Unverified
//!
//! Decoding checks no signature. Any party can write any header or claim,
//! so a decoded token says nothing about who made it.
//!
//! # A token is a credential
//!
//! The text of a token (and its signature) is never part of an error, a
//! log line or a record. Errors here name the segment and what is wrong,
//! never its bytes; [`select::Occurrence`] keeps the text out of `Debug`.
//!
//! # Limits
//!
//! A token is at most [`MAX_TOKEN_TEXT`] bytes of text, has exactly three
//! segments (an encrypted token, five segments, is refused with its own
//! error), and each segment decodes to at most [`MAX_SEGMENT`] bytes (the
//! cap of `codec_text::jwt` for tokens found in headers).

pub mod attack;
pub mod crack;
pub mod select;
pub mod sign;

use thiserror::Error;

use crate::codec_text::CodecError;
use crate::codec_text::jwt::{self, Jwt};

/// Longest token text decoded: 64 KiB.
pub const MAX_TOKEN_TEXT: usize = 64 * 1024;
/// Most bytes one segment decodes to (shared with `codec_text::jwt`).
pub const MAX_SEGMENT: usize = jwt::MAX_SEGMENT;
/// The segments of a signed token (JWS compact form).
pub const SEGMENTS: usize = 3;
/// The segments of an encrypted token (JWE compact form).
const ENCRYPTED_SEGMENTS: usize = 5;

/// A segment of a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The first segment, a JSON object.
    Header,
    /// The second segment, the claims, a JSON object.
    Payload,
    /// The third segment: bytes, never shown.
    Signature,
}

impl Part {
    /// The name used in messages.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Payload => "payload",
            Self::Signature => "signature",
        }
    }
}

/// Why a text is not a token this workbench decodes. No variant carries a
/// byte of the token.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TokenError {
    /// Nothing but white space.
    #[error("the token is empty")]
    Empty,
    /// Longer than [`MAX_TOKEN_TEXT`].
    #[error("the token is {len} bytes, more than the limit of {max} bytes")]
    TooLarge {
        /// Its size in bytes.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// White space or a control character inside the token.
    #[error(
        "the token holds white space or a control character; give the token alone, without a scheme such as `Bearer`"
    )]
    Space,
    /// Not three segments.
    #[error("the token has {found} segments separated by dots; a signed JWT has 3")]
    Segments {
        /// How many it has.
        found: usize,
    },
    /// Five segments: an encrypted token.
    #[error(
        "the token has 5 segments: an encrypted JWT (JWE), whose claims cannot be read without its key"
    )]
    Encrypted,
    /// A segment that is not base64url.
    #[error("the {} segment is not base64url: {reason}", .part.name())]
    Base64 {
        /// Which segment.
        part: Part,
        /// What is wrong (fixed text).
        reason: &'static str,
    },
    /// A segment that decodes to more than [`MAX_SEGMENT`] bytes.
    #[error("the {} segment decodes to more than {max} bytes", .part.name())]
    SegmentTooLarge {
        /// Which segment.
        part: Part,
        /// The limit.
        max: usize,
    },
    /// The header or payload is not a JSON object (or not JSON at all).
    #[error("the {} is not a JSON object", .part.name())]
    NotObject {
        /// Which segment.
        part: Part,
    },
}

impl TokenError {
    /// A stable kebab-case name for the error.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::TooLarge { .. } => "too-large",
            Self::Space => "white-space",
            Self::Segments { .. } => "segments",
            Self::Encrypted => "encrypted",
            Self::Base64 { .. } => "base64",
            Self::SegmentTooLarge { .. } => "segment-too-large",
            Self::NotObject { .. } => "not-json",
        }
    }
}

fn segment(part: Part, text: &str) -> Result<Vec<u8>, TokenError> {
    jwt::segment(text, MAX_SEGMENT).map_err(|e| match e {
        CodecError::TooLarge { .. } => TokenError::SegmentTooLarge {
            part,
            max: MAX_SEGMENT,
        },
        CodecError::Invalid { reason, .. } | CodecError::Unsupported { reason, .. } => {
            TokenError::Base64 { part, reason }
        }
    })
}

fn object(
    part: Part,
    text: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, TokenError> {
    let bytes = segment(part, text)?;
    jwt::object(&bytes, "not an object").map_err(|_| TokenError::NotObject { part })
}

/// Why a token whose header uses a JWS extension is refused
/// ([`unsupported_header`]).
pub const UNSUPPORTED_HEADER: &str = "the header has crit, or b64 other than true: a JWS extension (RFC 7515 critical headers, RFC 7797 unencoded payload) this workbench does not implement, so its claims would be misread; it is not decoded, edited or signed";

/// Whether a header uses a JWS extension this workbench does not implement.
///
/// That is a header with `crit`, or with `b64` set to anything but `true`.
/// Such a token is refused, not misread: with `b64` false the payload
/// segment is not base64url, and a `crit` entry changes how the token is
/// processed.
#[must_use]
pub fn unsupported_header(header: &serde_json::Map<String, serde_json::Value>) -> bool {
    header.contains_key("crit")
        || header
            .get("b64")
            .is_some_and(|b64| *b64 != serde_json::Value::Bool(true))
}

/// Decodes a signed JWT (three base64url segments, the first two JSON
/// objects). Surrounding white space is ignored. Nothing is verified.
///
/// # Errors
///
/// [`TokenError`], which never holds a byte of `text`.
pub fn decode(text: &str) -> Result<Jwt, TokenError> {
    if text.len() > MAX_TOKEN_TEXT {
        return Err(TokenError::TooLarge {
            len: text.len(),
            max: MAX_TOKEN_TEXT,
        });
    }
    let text = text.trim();
    if text.is_empty() {
        return Err(TokenError::Empty);
    }
    if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(TokenError::Space);
    }
    let found = text.bytes().filter(|&b| b == b'.').count() + 1;
    match found {
        SEGMENTS => {}
        ENCRYPTED_SEGMENTS => return Err(TokenError::Encrypted),
        _ => return Err(TokenError::Segments { found }),
    }
    let mut parts = text.split('.');
    let (Some(header), Some(payload), Some(signature)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(TokenError::Segments { found });
    };
    let header = object(Part::Header, header)?;
    let payload = object(Part::Payload, payload)?;
    let signature_len = segment(Part::Signature, signature)?.len();
    Ok(Jwt {
        header,
        payload,
        signature_len,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::codec_text::b64;

    pub(super) fn token(header: &str, payload: &str, sig: &[u8]) -> String {
        let e = |b: &[u8]| b64::encode(b, true, 1 << 20).expect("small");
        format!(
            "{}.{}.{}",
            e(header.as_bytes()),
            e(payload.as_bytes()),
            e(sig)
        )
    }

    #[test]
    fn decodes_header_claims_and_signature_size() {
        let t = token(r#"{"alg":"HS256"}"#, r#"{"sub":"a","exp":5}"#, b"sig!");
        let jwt = decode(&format!("  {t}\n")).expect("valid");
        assert_eq!(jwt.alg(), Some("HS256"));
        assert_eq!(jwt.payload["sub"], "a");
        assert_eq!(jwt.signature_len, 4);
        // alg none: an empty signature.
        let none = token(r#"{"alg":"none"}"#, "{}", b"");
        assert_eq!(decode(&none).expect("valid").signature_len, 0);
    }

    #[test]
    fn each_error_names_the_part_and_never_the_bytes() {
        let marker = "TESTMARKER1645";
        let good = token(r#"{"alg":"HS256"}"#, r#"{"a":1}"#, b"s");
        let (h, rest) = good.split_once('.').expect("dots");
        let (p, s) = rest.split_once('.').expect("dots");
        let cases: Vec<(String, TokenError)> = vec![
            (String::new(), TokenError::Empty),
            (
                "a".repeat(MAX_TOKEN_TEXT + 1),
                TokenError::TooLarge {
                    len: MAX_TOKEN_TEXT + 1,
                    max: MAX_TOKEN_TEXT,
                },
            ),
            (format!("Bearer {good}"), TokenError::Space),
            (format!("{h}.{p}"), TokenError::Segments { found: 2 }),
            (
                format!("{good}.{marker}"),
                TokenError::Segments { found: 4 },
            ),
            (format!("{h}.{p}.{s}.x.y"), TokenError::Encrypted),
            (
                format!("{h}.{p}.{marker}+/"),
                TokenError::Base64 {
                    part: Part::Signature,
                    reason: "a segment uses the standard base64 alphabet",
                },
            ),
            (
                format!("{h}.{marker}.{s}"),
                TokenError::NotObject {
                    part: Part::Payload,
                },
            ),
            (
                format!("{marker}!.{p}.{s}"),
                TokenError::Base64 {
                    part: Part::Header,
                    reason: "a character outside the alphabet",
                },
            ),
            (
                format!("{}.{p}.{s}", "A".repeat(MAX_SEGMENT * 2)),
                TokenError::SegmentTooLarge {
                    part: Part::Header,
                    max: MAX_SEGMENT,
                },
            ),
        ];
        for (text, want) in cases {
            let got = decode(&text).expect_err("bad");
            assert_eq!(got, want, "{}", &text[..text.len().min(80)]);
            assert!(!got.to_string().contains(marker), "{got}");
        }
    }

    proptest! {
        #[test]
        fn never_panics(text in ".{0,300}") {
            let _ = decode(&text);
        }

        #[test]
        fn claims_round_trip(
            claims in proptest::collection::btree_map("[a-z]{1,8}", any::<i32>(), 0..6),
            sig in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let payload = serde_json::to_string(&claims).expect("map");
            let jwt = decode(&token(r#"{"alg":"HS256"}"#, &payload, &sig)).expect("valid");
            prop_assert_eq!(jwt.payload.len(), claims.len());
            prop_assert_eq!(jwt.signature_len, sig.len());
        }
    }
}
