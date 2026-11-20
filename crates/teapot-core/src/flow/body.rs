//! Body reference and completeness: complete, truncated or interrupted, with
//! captured and observed lengths (plan 6.6).
//!
//! An empty body and a missing body are different values: a message without a
//! body section (a `GET` with no framing headers, a response to `HEAD`, a
//! `204`) has `body: null`; a message whose framing gave a body of zero bytes
//! (`Content-Length: 0`, a chunked body with only the last chunk) has a
//! [`Body`] with `captured_len` 0.
//!
//! What the body bytes are: the message body with the transfer coding removed
//! (chunk framing and trailers taken out; trailers are kept on the message) and
//! the content coding kept (a gzip body stays gzip). Decoded views are computed
//! on demand (bn-3tf). The exact bytes of an odd chunked body are not kept in
//! M1; see the note at `Body`.
//!
//! Owner: bn-2at. Read by bn-2qj (blob store) and bn-25s (streaming).

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::bytes::WireBytes;

name_enum! {
    /// Whether the captured bytes are the whole body. Recorded, never implied.
    pub enum Completeness {
        /// Every byte of the body was captured.
        Complete = "complete",
        /// Capture stopped at the cap (20 MB by default); the rest was relayed
        /// but not kept.
        Truncated = "truncated",
        /// The body ended early: the peer closed or reset, or teapot stopped.
        Interrupted = "interrupted",
        /// The body is still arriving: the bytes are what the store had
        /// committed when it was read (bn-2xer). Only ever read back, never
        /// stored: when the body ends it is one of the others.
        Partial = "partial",
    }
}

/// A body's BLAKE3 hash, the key of the store's body table and blob files.
///
/// Plain bytes here; the store computes it. JSON: 64 lower-case hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BodyHash(pub [u8; 32]);

impl BodyHash {
    /// Lower-case hex.
    #[must_use]
    pub fn to_hex(&self) -> String {
        use fmt::Write as _;
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

impl fmt::Debug for BodyHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BodyHash({})", self.to_hex())
    }
}

impl fmt::Display for BodyHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Text that is not a 64-digit hex hash.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a body hash is 64 hex digits")]
pub struct BadBodyHash;

impl FromStr for BodyHash {
    type Err = BadBodyHash;

    fn from_str(text: &str) -> Result<Self, BadBodyHash> {
        let digits = text.as_bytes();
        if digits.len() != 64 {
            return Err(BadBodyHash);
        }
        let (pairs, _) = digits.as_chunks::<2>();
        let mut out = [0u8; 32];
        for (byte, &[high, low]) in out.iter_mut().zip(pairs) {
            let high = nibble(high).ok_or(BadBodyHash)?;
            let low = nibble(low).ok_or(BadBodyHash)?;
            *byte = high << 4 | low;
        }
        Ok(Self(out))
    }
}

/// One lower-case hex digit. Lower case only, so one hash has one spelling
/// (`u8::from_str_radix` would also take upper case and a leading `+`).
const fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

impl Serialize for BodyHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for BodyHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let text = Cow::<'de, str>::deserialize(deserializer)?;
            text.parse().map_err(serde::de::Error::custom)
        } else {
            let bytes = super::bytes::deserialize_bytes(deserializer)?;
            <[u8; 32]>::try_from(bytes.as_slice())
                .map(Self)
                .map_err(|_| serde::de::Error::invalid_length(bytes.len(), &"32 bytes"))
        }
    }
}

impl JsonSchema for BodyHash {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("BodyHash")
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut map = serde_json::Map::new();
        map.insert("type".to_owned(), "string".into());
        map.insert("pattern".to_owned(), "^[0-9a-f]{64}$".into());
        map.insert(
            "description".to_owned(),
            "BLAKE3 hash of the captured body bytes, lower-case hex.".into(),
        );
        schemars::Schema::from(map)
    }
}

/// Where a body's captured bytes are.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum BodyRef {
    /// In the store, by hash (inline row or blob file; the store decides by
    /// size). `{"hash": "<hex>"}`.
    Hash(BodyHash),
    /// Held in memory: a flow not yet written, or one built by a command. The
    /// store replaces it with `hash` on write. `{"bytes": <WireBytes>}`.
    Bytes(WireBytes),
}

/// How the body travelled through the pipeline (plan 6.5).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum Delivery {
    /// Held whole; body stages ran.
    #[default]
    Buffered,
    /// Forwarded as it arrived; body rules, body hooks and intercept did not
    /// run. `from` is the body offset where streaming began: 0 when decided in
    /// the headers phase, larger when a chunked body passed the buffer limit
    /// part-way (bn-25s).
    Streamed {
        /// Body offset at which the switch to streaming happened.
        from: u64,
    },
}

/// A message body: where its bytes are, how many were captured and seen, and
/// whether that is all of it.
///
/// Note (bn-3gj, bn-2u3): a chunked body is kept de-chunked. Raw send and the
/// smuggling tools take their bytes from the command, not from here; if exact
/// chunk framing must be kept for a captured flow, add an optional raw-body
/// reference beside `content`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Body {
    /// The captured bytes.
    pub content: BodyRef,
    /// Bytes captured (the length of `content`).
    pub captured_len: u64,
    /// Bytes seen on the wire, when known: equal to `captured_len` when
    /// complete; larger when truncated; for an interrupted body, the bytes seen
    /// before it ended (the declared length is in the headers).
    pub observed_len: Option<u64>,
    /// Whether `content` is the whole body.
    pub completeness: Completeness,
    /// Buffered or streamed.
    pub delivery: Delivery,
}

impl Body {
    /// A complete, buffered body held in memory.
    #[must_use]
    pub const fn complete_bytes(bytes: Vec<u8>) -> Self {
        let len = bytes.len() as u64;
        Self {
            content: BodyRef::Bytes(WireBytes(bytes)),
            captured_len: len,
            observed_len: Some(len),
            completeness: Completeness::Complete,
            delivery: Delivery::Buffered,
        }
    }

    /// True when the captured bytes are the whole body.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self.completeness, Completeness::Complete)
    }

    /// For operations that need the whole body (replay, diff, minimise): `Ok`
    /// when complete, otherwise the reason to give the user (plan 6.6).
    ///
    /// # Errors
    ///
    /// [`IncompleteBody`] when the body is truncated or interrupted.
    pub const fn require_complete(&self) -> Result<(), IncompleteBody> {
        match self.completeness {
            Completeness::Complete => Ok(()),
            completeness => Err(IncompleteBody {
                completeness,
                captured_len: self.captured_len,
                observed_len: self.observed_len,
            }),
        }
    }
}

/// Only part of a body was captured, so an operation that needs all of it
/// refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the body is {completeness}: {captured_len} bytes captured{}",
    observed_len.map_or_else(String::new, |seen| format!(" of {seen} seen")))]
pub struct IncompleteBody {
    /// Truncated or interrupted.
    pub completeness: Completeness,
    /// Bytes captured.
    pub captured_len: u64,
    /// Bytes seen, when known.
    pub observed_len: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_hex_round_trip() {
        let hash = BodyHash([0xab; 32]);
        let json = serde_json::to_string(&hash).unwrap_or_default();
        assert_eq!(json, format!("\"{}\"", "ab".repeat(32)));
        assert_eq!(serde_json::from_str::<BodyHash>(&json).ok(), Some(hash));
        assert!("ab".parse::<BodyHash>().is_err());
        assert!("zz".repeat(32).parse::<BodyHash>().is_err());
        assert!("+a".repeat(32).parse::<BodyHash>().is_err());
    }

    #[test]
    fn empty_and_missing_are_different() {
        let empty: Option<Body> = Some(Body::complete_bytes(Vec::new()));
        let missing: Option<Body> = None;
        assert_ne!(empty, missing);
        assert_ne!(
            serde_json::to_value(&empty).ok(),
            serde_json::to_value(&missing).ok()
        );
    }

    #[test]
    fn incomplete_bodies_are_refused_with_a_reason() {
        let mut body = Body::complete_bytes(vec![1, 2, 3]);
        assert_eq!(body.require_complete(), Ok(()));
        body.completeness = Completeness::Truncated;
        body.observed_len = Some(10);
        let err = body.require_complete().err();
        assert_eq!(
            err.map(|e| e.to_string()).as_deref(),
            Some("the body is truncated: 3 bytes captured of 10 seen")
        );
    }

    #[test]
    fn json_shape() {
        let mut body = Body::complete_bytes(b"hi".to_vec());
        body.content = BodyRef::Hash(BodyHash([0; 32]));
        body.delivery = Delivery::Streamed { from: 0 };
        assert_eq!(
            serde_json::to_value(&body).ok(),
            Some(serde_json::json!({
                "content": {"hash": "0".repeat(64)},
                "captured_len": 2,
                "observed_len": 2,
                "completeness": "complete",
                "delivery": {"mode": "streamed", "from": 0},
            }))
        );
    }
}
