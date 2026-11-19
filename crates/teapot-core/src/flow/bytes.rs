//! Raw bytes from the wire, and how they appear in JSON.
//!
//! HTTP names, values, targets and reason phrases are bytes, not text: a
//! hostile peer can send anything. [`WireBytes`] keeps them exact and gives
//! them a lossless JSON form:
//!
//! - bytes that are valid UTF-8 are a JSON string: `"text/html"`;
//! - anything else is an object with one key, standard padded base64:
//!   `{"base64":"/w=="}`.
//!
//! The two forms differ in JSON type, so a reader can always tell them apart,
//! and a string never needs unescaping beyond JSON's own. Deserializing accepts
//! either form for any bytes (a writer may base64 valid UTF-8 too). Control
//! characters stay in the string, escaped by JSON; escaping for a terminal is
//! the output formatter's job (plan 7.2), not the model's.
//!
//! Formats that are not human-readable (`Serializer::is_human_readable` is
//! false) get plain serde bytes instead.

use std::borrow::Cow;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use schemars::JsonSchema;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Bytes exactly as they appeared on the wire.
///
/// A thin owner of `Vec<u8>` whose serde form is lossless and readable (see
/// the module docs). Equality is byte equality.
#[derive(Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WireBytes(pub Vec<u8>);

impl WireBytes {
    /// Wraps bytes.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes as text, when they are valid UTF-8.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }

    /// Unwraps the bytes.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }

    /// Number of bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// True when there are no bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for WireBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "b\"{}\"", self.0.escape_ascii())
    }
}

impl From<Vec<u8>> for WireBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl From<&[u8]> for WireBytes {
    fn from(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
}

impl From<&str> for WireBytes {
    fn from(text: &str) -> Self {
        Self(text.as_bytes().to_vec())
    }
}

impl AsRef<[u8]> for WireBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Serialize for WireBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_bytes(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for WireBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_bytes(deserializer).map(Self)
    }
}

/// The schema of the JSON form, used only to describe it.
#[derive(JsonSchema)]
#[serde(untagged)]
#[expect(dead_code, reason = "exists only to derive the JSON schema")]
enum WireBytesJson {
    /// The bytes, when they are valid UTF-8.
    Text(String),
    /// Bytes that are not valid UTF-8, as standard padded base64.
    Base64 {
        /// Standard alphabet, with padding.
        base64: String,
    },
}

impl JsonSchema for WireBytes {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("WireBytes")
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut schema = WireBytesJson::json_schema(generator);
        schema.insert(
            "description".to_owned(),
            "Raw bytes: a string when they are valid UTF-8, otherwise {\"base64\": <standard padded base64>}."
                .into(),
        );
        schema
    }
}

/// Serializes borrowed bytes in the [`WireBytes`] form, so callers holding a
/// `&[u8]` need not copy into a `WireBytes` first.
///
/// # Errors
///
/// Whatever the serializer returns.
pub fn serialize_bytes<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    if !serializer.is_human_readable() {
        return serializer.serialize_bytes(bytes);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        serializer.serialize_str(text)
    } else {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("base64", &BASE64.encode(bytes))?;
        map.end()
    }
}

/// Deserializes bytes written by [`serialize_bytes`].
///
/// # Errors
///
/// When the input is neither form, or the base64 is invalid.
pub fn deserialize_bytes<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    if deserializer.is_human_readable() {
        deserializer.deserialize_any(BytesVisitor)
    } else {
        deserializer.deserialize_byte_buf(BytesVisitor)
    }
}

struct BytesVisitor;

impl<'de> Visitor<'de> for BytesVisitor {
    type Value = Vec<u8>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string, or an object {\"base64\": string}")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Vec<u8>, E> {
        Ok(v.as_bytes().to_vec())
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Vec<u8>, E> {
        Ok(v.into_bytes())
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
        Ok(v.to_vec())
    }

    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
        Ok(v)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
        // Bound the pre-allocation: the size hint comes from the input.
        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
        while let Some(byte) = seq.next_element::<u8>()? {
            out.push(byte);
        }
        Ok(out)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Vec<u8>, A::Error> {
        let mut decoded = None;
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            if key != "base64" {
                return Err(de::Error::unknown_field(&key, &["base64"]));
            }
            if decoded.is_some() {
                return Err(de::Error::duplicate_field("base64"));
            }
            let text = map.next_value::<Cow<'de, str>>()?;
            decoded = Some(BASE64.decode(text.as_bytes()).map_err(de::Error::custom)?);
        }
        decoded.ok_or_else(|| de::Error::missing_field("base64"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn utf8_is_a_string_and_other_bytes_are_tagged_base64() {
        let text = WireBytes::from("text/html; charset=\u{e9}");
        assert_eq!(
            serde_json::to_value(&text).ok(),
            Some(serde_json::json!("text/html; charset=\u{e9}"))
        );
        let raw = WireBytes::from(&[0xff, b'a', 0x00][..]);
        assert_eq!(
            serde_json::to_value(&raw).ok(),
            Some(serde_json::json!({"base64": "/2EA"}))
        );
    }

    #[test]
    fn base64_form_is_accepted_for_valid_utf8_too() {
        let parsed: Result<WireBytes, _> = serde_json::from_str(r#"{"base64":"aGk="}"#);
        assert_eq!(parsed.ok(), Some(WireBytes::from("hi")));
    }

    #[test]
    fn bad_json_forms_are_errors() {
        for bad in [
            r#"{"base64":"!!"}"#,
            r#"{"hex":"00"}"#,
            "{}",
            r#"{"base64":"aGk=","base64":"aGk="}"#,
            "12",
        ] {
            assert!(serde_json::from_str::<WireBytes>(bad).is_err(), "{bad}");
        }
    }

    proptest! {
        #[test]
        fn json_round_trip_is_lossless(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let original = WireBytes(bytes);
            let json = serde_json::to_string(&original).map_err(|e| TestCaseError::fail(e.to_string()))?;
            let back: WireBytes = serde_json::from_str(&json).map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(back, original);
        }
    }
}
