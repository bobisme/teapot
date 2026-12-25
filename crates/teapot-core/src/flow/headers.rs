//! Headers as an ordered list of raw name and value bytes: order, casing and
//! duplicates kept.
//!
//! Shared by the codec, the serializer, the store's header blob and the filter.
//!
//! # What a header holds
//!
//! The name is the bytes before the colon and the value the bytes after it, as
//! the codec (bn-136) split them. Which whitespace the codec trims, and how it
//! records a folded line, is the codec's decision, recorded as anomalies; the
//! exact head as received is kept separately (`raw_head` on the message). This
//! list keeps whatever it is given: nothing here lower-cases, trims, merges or
//! validates.
//!
//! # Lookups
//!
//! Lookups compare names ASCII case-insensitively and scan the list. A head has
//! at most 256 lines (plan 6.2), so a scan is a few hundred byte comparisons
//! with no allocation and no index to keep in step with edits.
//!
//! # Store blob
//!
//! [`Headers::to_blob`] and [`Headers::from_blob`] are the one-column encoding
//! the store writes on `messages` (plan 6.6: headers are not rows). Format,
//! version 1:
//!
//! ```text
//! blob   = 0x01 count entry*        count entries follow
//! entry  = len name len value
//! count, len = unsigned LEB128, minimal length, at most 10 bytes
//! ```
//!
//! The encoding is canonical: decoding refuses non-minimal integers and
//! trailing bytes, so one header list has exactly one blob and equal blobs mean
//! equal lists. Decoding never allocates more than the blob's own length.
//!
//! # JSON
//!
//! An array of `[name, value]` pairs in order, each element in the
//! [`WireBytes`] form (a string when valid UTF-8, else `{"base64": ...}`):
//! `[["Host","example.com"],["X-Raw",{"base64":"/w=="}]]`.

use std::borrow::Cow;
use std::fmt;

use schemars::JsonSchema;
use serde::de::{SeqAccess, Visitor};
use serde::ser::SerializeTuple as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::bytes::{WireBytes, deserialize_bytes, serialize_bytes};

/// Version byte at the start of every header blob.
pub const BLOB_VERSION: u8 = 1;

/// One header line: raw name and value bytes.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Header {
    name: Vec<u8>,
    value: Vec<u8>,
}

impl Header {
    /// A header from its raw name and value.
    #[must_use]
    pub fn new(name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }

    /// The name, with the casing it arrived in.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    /// The value bytes.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// The value as text, when it is valid UTF-8.
    #[must_use]
    pub fn value_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.value).ok()
    }

    /// True when the name equals `name`, ignoring ASCII case.
    #[must_use]
    pub fn is(&self, name: &[u8]) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    /// Replaces the value, keeping the name and the position.
    pub fn set_value(&mut self, value: impl Into<Vec<u8>>) {
        self.value = value.into();
    }

    /// Splits into name and value.
    #[must_use]
    pub fn into_parts(self) -> (Vec<u8>, Vec<u8>) {
        (self.name, self.value)
    }
}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {}",
            self.name.escape_ascii(),
            self.value.escape_ascii()
        )
    }
}

impl Serialize for Header {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        struct Part<'a>(&'a [u8]);
        impl Serialize for Part<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serialize_bytes(self.0, serializer)
            }
        }
        let mut tuple = serializer.serialize_tuple(2)?;
        tuple.serialize_element(&Part(&self.name))?;
        tuple.serialize_element(&Part(&self.value))?;
        tuple.end()
    }
}

impl<'de> Deserialize<'de> for Header {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Part(Vec<u8>);
        impl<'de> Deserialize<'de> for Part {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                deserialize_bytes(deserializer).map(Part)
            }
        }
        struct PairVisitor;
        impl<'de> Visitor<'de> for PairVisitor {
            type Value = Header;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a [name, value] pair")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Header, A::Error> {
                use serde::de::Error as _;
                let name = seq
                    .next_element::<Part>()?
                    .ok_or_else(|| A::Error::invalid_length(0, &self))?;
                let value = seq
                    .next_element::<Part>()?
                    .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(A::Error::invalid_length(3, &self));
                }
                Ok(Header::new(name.0, value.0))
            }
        }
        deserializer.deserialize_tuple(2, PairVisitor)
    }
}

impl JsonSchema for Header {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("Header")
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut schema = <(WireBytes, WireBytes)>::json_schema(generator);
        schema.insert(
            "description".to_owned(),
            "One header line as a [name, value] pair, raw bytes, casing kept.".into(),
        );
        schema
    }
}

/// An ordered header list. Order, casing and duplicates are kept exactly.
#[derive(Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct Headers {
    entries: Vec<Header>,
}

impl Headers {
    /// Whether they say a body follows: a `Transfer-Encoding`, or a
    /// `Content-Length` that is not 0 in any of its fields or list members
    /// (an imported head may disagree with itself).
    #[must_use]
    pub fn announce_body(&self) -> bool {
        self.contains(b"transfer-encoding") || self.announce_length()
    }

    /// Whether they give the body a length that is not 0. A
    /// `Transfer-Encoding` gives none: its body may end empty.
    #[must_use]
    pub fn announce_length(&self) -> bool {
        (self.get_all(b"content-length"))
            .flat_map(|field| field.split(|&b| b == b','))
            .any(|n| n.trim_ascii() != b"0")
    }

    /// An empty list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// An empty list with room for `capacity` headers.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
        }
    }

    /// Number of header lines, duplicates counted.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when there are no headers.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The headers in order.
    #[must_use]
    pub fn as_slice(&self) -> &[Header] {
        &self.entries
    }

    /// Iterates in order.
    pub fn iter(&self) -> std::slice::Iter<'_, Header> {
        self.entries.iter()
    }

    /// Appends a header at the end. Never merges with an existing one.
    pub fn push(&mut self, name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) {
        self.entries.push(Header::new(name, value));
    }

    /// The value of the first header named `name` (ASCII case-insensitive).
    #[must_use]
    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.entries.iter().find(|h| h.is(name)).map(Header::value)
    }

    /// The values of every header named `name`, in order. Lazy; no allocation.
    pub fn get_all<'a>(&'a self, name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.entries
            .iter()
            .filter(move |h| h.is(name))
            .map(Header::value)
    }

    /// True when at least one header is named `name`.
    #[must_use]
    pub fn contains(&self, name: &[u8]) -> bool {
        self.entries.iter().any(|h| h.is(name))
    }

    /// How many headers are named `name`.
    #[must_use]
    pub fn count(&self, name: &[u8]) -> usize {
        self.entries.iter().filter(|h| h.is(name)).count()
    }

    /// Index of the first header named `name`.
    #[must_use]
    pub fn position(&self, name: &[u8]) -> Option<usize> {
        self.entries.iter().position(|h| h.is(name))
    }

    /// Mutable access to header `index`, for edits that keep the position.
    pub fn get_mut(&mut self, index: usize) -> Option<&mut Header> {
        self.entries.get_mut(index)
    }

    /// Sets `name` to one value: the first match keeps its position and
    /// casing and takes `value`; later matches are removed. Appended when
    /// absent. For the serializer's `Content-Length` correction (bn-2u3).
    pub fn set(&mut self, name: &[u8], value: impl Into<Vec<u8>>) {
        let value = value.into();
        match self.position(name) {
            Some(first) => {
                self.entries[first].set_value(value);
                let mut index = 0;
                self.entries.retain(|h| {
                    let keep = index <= first || !h.is(name);
                    index += 1;
                    keep
                });
            }
            None => self.push(name, value),
        }
    }

    /// Removes every header named `name`; returns how many were removed.
    pub fn remove_all(&mut self, name: &[u8]) -> usize {
        let before = self.entries.len();
        self.entries.retain(|h| !h.is(name));
        before - self.entries.len()
    }

    /// Keeps only the headers for which `keep` returns true, in order.
    pub fn retain(&mut self, keep: impl FnMut(&Header) -> bool) {
        self.entries.retain(keep);
    }

    /// Length of [`Headers::to_blob`]'s output, without building it.
    #[must_use]
    pub fn blob_len(&self) -> usize {
        1 + varint_len(self.entries.len() as u64)
            + self
                .entries
                .iter()
                .map(|h| {
                    varint_len(h.name.len() as u64)
                        + h.name.len()
                        + varint_len(h.value.len() as u64)
                        + h.value.len()
                })
                .sum::<usize>()
    }

    /// Encodes the list as one store blob (format in the module docs).
    #[must_use]
    pub fn to_blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.blob_len());
        self.write_blob(&mut out);
        out
    }

    /// Appends the blob encoding to `out`.
    pub fn write_blob(&self, out: &mut Vec<u8>) {
        out.push(BLOB_VERSION);
        write_varint(out, self.entries.len() as u64);
        for header in &self.entries {
            write_varint(out, header.name.len() as u64);
            out.extend_from_slice(&header.name);
            write_varint(out, header.value.len() as u64);
            out.extend_from_slice(&header.value);
        }
    }

    /// Decodes a blob written by [`Headers::to_blob`].
    ///
    /// Never panics, and allocates no more than the blob's length, whatever
    /// the bytes claim.
    ///
    /// # Errors
    ///
    /// [`HeaderBlobError`] when the blob is empty, has an unknown version, is
    /// cut short, has a malformed or non-minimal integer, or has bytes left
    /// over after the last entry.
    pub fn from_blob(blob: &[u8]) -> Result<Self, HeaderBlobError> {
        let (&version, rest) = blob.split_first().ok_or(HeaderBlobError::Empty)?;
        if version != BLOB_VERSION {
            return Err(HeaderBlobError::UnknownVersion(version));
        }
        let mut reader = Reader { rest };
        let count = reader.varint()?;
        // Each entry takes at least two bytes (two zero lengths), so a count
        // the remaining bytes cannot hold is refused before allocating.
        if count > (reader.rest.len() / 2) as u64 {
            return Err(HeaderBlobError::Truncated);
        }
        let count = usize::try_from(count).map_err(|_| HeaderBlobError::Truncated)?;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let name = reader.bytes()?;
            let value = reader.bytes()?;
            entries.push(Header::new(name, value));
        }
        if !reader.rest.is_empty() {
            return Err(HeaderBlobError::TrailingBytes(reader.rest.len()));
        }
        Ok(Self { entries })
    }
}

impl fmt::Debug for Headers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(&self.entries).finish()
    }
}

impl<'a> IntoIterator for &'a Headers {
    type Item = &'a Header;
    type IntoIter = std::slice::Iter<'a, Header>;
    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

impl IntoIterator for Headers {
    type Item = Header;
    type IntoIter = std::vec::IntoIter<Header>;
    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

impl<N: Into<Vec<u8>>, V: Into<Vec<u8>>> FromIterator<(N, V)> for Headers {
    fn from_iter<I: IntoIterator<Item = (N, V)>>(iter: I) -> Self {
        Self {
            entries: iter
                .into_iter()
                .map(|(name, value)| Header::new(name, value))
                .collect(),
        }
    }
}

impl FromIterator<Header> for Headers {
    fn from_iter<I: IntoIterator<Item = Header>>(iter: I) -> Self {
        Self {
            entries: iter.into_iter().collect(),
        }
    }
}

impl From<Vec<Header>> for Headers {
    fn from(entries: Vec<Header>) -> Self {
        Self { entries }
    }
}

/// Why a header blob could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HeaderBlobError {
    /// The blob has no bytes, not even the version.
    #[error("header blob is empty")]
    Empty,
    /// The version byte is not one this build reads.
    #[error("header blob has unknown version {0}")]
    UnknownVersion(u8),
    /// The blob ends before the entries it declares.
    #[error("header blob is cut short")]
    Truncated,
    /// A length is longer than ten bytes or does not fit 64 bits.
    #[error("header blob has a malformed length")]
    BadInteger,
    /// A length uses more bytes than it needs; the encoding is canonical.
    #[error("header blob has a non-minimal length")]
    NonMinimalInteger,
    /// Bytes remain after the declared entries.
    #[error("header blob has {0} bytes after the last entry")]
    TrailingBytes(usize),
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn varint(&mut self) -> Result<u64, HeaderBlobError> {
        let mut value: u64 = 0;
        for (index, &byte) in self.rest.iter().enumerate().take(10) {
            let bits = u64::from(byte & 0x7f);
            let shift = 7 * index;
            if index == 9 && bits > 1 {
                return Err(HeaderBlobError::BadInteger);
            }
            value |= bits << shift;
            if byte & 0x80 == 0 {
                if index > 0 && byte == 0 {
                    return Err(HeaderBlobError::NonMinimalInteger);
                }
                self.rest = &self.rest[index + 1..];
                return Ok(value);
            }
        }
        if self.rest.len() >= 10 {
            Err(HeaderBlobError::BadInteger)
        } else {
            Err(HeaderBlobError::Truncated)
        }
    }

    fn bytes(&mut self) -> Result<&'a [u8], HeaderBlobError> {
        let len = self.varint()?;
        let len = usize::try_from(len).map_err(|_| HeaderBlobError::Truncated)?;
        if len > self.rest.len() {
            return Err(HeaderBlobError::Truncated);
        }
        let (taken, rest) = self.rest.split_at(len);
        self.rest = rest;
        Ok(taken)
    }
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value & 0x7f) as u8 | 0x80);
        value >>= 7;
    }
    #[expect(clippy::cast_possible_truncation, reason = "value is below 0x80 here")]
    out.push(value as u8);
}

const fn varint_len(value: u64) -> usize {
    let bits = 64 - value.leading_zeros() as usize;
    if bits == 0 { 1 } else { bits.div_ceil(7) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn sample() -> Headers {
        [
            ("Host", &b"example.com"[..]),
            ("set-cookie", b"a=1"),
            ("X-Raw", b"\xff\x00\r\n"),
            ("Set-Cookie", b"b=2"),
            ("SET-COOKIE", b""),
        ]
        .into_iter()
        .collect()
    }

    #[test]
    fn lookups_ignore_case_and_keep_order() {
        let h = sample();
        assert_eq!(h.get(b"SET-cookie"), Some(&b"a=1"[..]));
        assert_eq!(
            h.get_all(b"set-cookie").collect::<Vec<_>>(),
            vec![&b"a=1"[..], b"b=2", b""]
        );
        assert_eq!(h.count(b"Set-Cookie"), 3);
        assert!(h.contains(b"x-raw"));
        assert!(!h.contains(b"x-ra"));
        assert_eq!(h.get(b"missing"), None);
    }

    #[test]
    fn set_keeps_first_position_and_casing_and_drops_the_rest() {
        let mut h = sample();
        h.set(b"set-cookie", "c=3");
        let names: Vec<&[u8]> = h.iter().map(Header::name).collect();
        assert_eq!(names, vec![&b"Host"[..], b"set-cookie", b"X-Raw"]);
        assert_eq!(h.get(b"Set-Cookie"), Some(&b"c=3"[..]));
        h.set(b"Content-Length", "0");
        assert_eq!(
            h.as_slice().last().map(Header::name),
            Some(&b"Content-Length"[..])
        );
        assert_eq!(h.remove_all(b"HOST"), 1);
    }

    #[test]
    fn blob_layout_is_as_documented() {
        let h: Headers = std::iter::once(("A", "bc")).collect();
        assert_eq!(h.to_blob(), vec![1, 1, 1, b'A', 2, b'b', b'c']);
        assert_eq!(Headers::new().to_blob(), vec![1, 0]);
        let long: Headers = std::iter::once(("n", vec![b'x'; 300])).collect();
        assert_eq!(&long.to_blob()[..6], &[1, 1, 1, b'n', 0xac, 0x02]);
    }

    #[test]
    fn bad_blobs_are_typed_errors() {
        use HeaderBlobError as E;
        let cases: [(&[u8], E); 9] = [
            (&[], E::Empty),
            (&[2, 0], E::UnknownVersion(2)),
            (&[1], E::Truncated),
            (&[1, 1, 5, b'a'], E::Truncated),
            (&[1, 0x80], E::Truncated),
            (&[1, 0x80, 0x00], E::NonMinimalInteger),
            (&[1, 0, 0], E::TrailingBytes(1)),
            (
                &[
                    1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
                ],
                E::BadInteger,
            ),
            // A huge count with few bytes is refused before allocating.
            (&[1, 0xff, 0xff, 0xff, 0xff, 0x0f], E::Truncated),
        ];
        for (blob, expected) in cases {
            assert_eq!(Headers::from_blob(blob), Err(expected), "{blob:?}");
        }
    }

    #[test]
    fn json_is_ordered_pairs_with_tagged_base64() {
        let value = serde_json::to_value(sample()).ok();
        assert_eq!(
            value,
            Some(serde_json::json!([
                ["Host", "example.com"],
                ["set-cookie", "a=1"],
                ["X-Raw", {"base64": "/wANCg=="}],
                ["Set-Cookie", "b=2"],
                ["SET-COOKIE", ""],
            ]))
        );
        assert!(serde_json::from_str::<Headers>(r#"[["a","b","c"]]"#).is_err());
        assert!(serde_json::from_str::<Headers>(r#"[["a"]]"#).is_err());
    }

    /// Names drawn from a small pool with random casing, so duplicates and
    /// case variants are common; plus arbitrary bytes.
    fn header_strategy() -> impl Strategy<Value = (Vec<u8>, Vec<u8>)> {
        let pooled = (
            prop::sample::select(vec!["host", "set-cookie", "content-length", "x-a"]),
            prop::collection::vec(any::<bool>(), 16),
        )
            .prop_map(|(name, upper)| {
                name.bytes()
                    .zip(upper)
                    .map(|(b, up)| if up { b.to_ascii_uppercase() } else { b })
                    .collect::<Vec<u8>>()
            });
        let name = prop_oneof![
            3 => pooled,
            1 => prop::collection::vec(any::<u8>(), 0..20),
        ];
        let value = prop_oneof![
            prop::collection::vec(any::<u8>(), 0..40),
            // Lengths that need a two- and three-byte integer.
            prop::collection::vec(any::<u8>(), 120..140),
            Just(vec![b'v'; 16_400]),
        ];
        (name, value)
    }

    fn headers_strategy() -> impl Strategy<Value = Vec<(Vec<u8>, Vec<u8>)>> {
        prop::collection::vec(header_strategy(), 0..24)
    }

    proptest! {
        #[test]
        fn blob_round_trip_keeps_bytes_order_casing_and_duplicates(pairs in headers_strategy()) {
            let headers: Headers = pairs.clone().into_iter().collect();
            let blob = headers.to_blob();
            prop_assert_eq!(blob.len(), headers.blob_len());
            let back = Headers::from_blob(&blob).map_err(|e| TestCaseError::fail(e.to_string()))?;
            let back_pairs: Vec<(Vec<u8>, Vec<u8>)> = back.into_iter().map(Header::into_parts).collect();
            prop_assert_eq!(back_pairs, pairs);
        }

        #[test]
        fn json_round_trip_keeps_bytes_order_casing_and_duplicates(pairs in headers_strategy()) {
            let headers: Headers = pairs.into_iter().collect();
            let json = serde_json::to_string(&headers).map_err(|e| TestCaseError::fail(e.to_string()))?;
            let back: Headers = serde_json::from_str(&json).map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(back, headers);
        }

        #[test]
        fn lookup_matches_a_case_insensitive_scan(pairs in headers_strategy(), probe in "[a-zA-Z-]{1,14}") {
            let headers: Headers = pairs.iter().cloned().collect();
            let probe = probe.as_bytes();
            let expected: Vec<&[u8]> = pairs
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case(probe))
                .map(|(_, v)| v.as_slice())
                .collect();
            prop_assert_eq!(headers.get_all(probe).collect::<Vec<_>>(), expected.clone());
            prop_assert_eq!(headers.get(probe), expected.first().copied());
        }

        /// Hostile blobs never panic, and anything accepted re-encodes to the
        /// same bytes (the encoding is canonical).
        #[test]
        fn arbitrary_blobs_decode_safely_and_canonically(blob in prop::collection::vec(any::<u8>(), 0..64)) {
            let mut blob = blob;
            if let Some(first) = blob.first_mut() {
                *first = BLOB_VERSION;
            }
            if let Ok(headers) = Headers::from_blob(&blob) {
                prop_assert_eq!(headers.to_blob(), blob);
            }
        }

        #[test]
        fn varint_len_matches_encoding(value in any::<u64>()) {
            let mut out = Vec::new();
            write_varint(&mut out, value);
            prop_assert_eq!(out.len(), varint_len(value));
            let mut reader = Reader { rest: &out };
            prop_assert_eq!(reader.varint(), Ok(value));
        }
    }
}
