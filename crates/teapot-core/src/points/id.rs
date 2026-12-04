//! The point id text: grammar and rules in the module doc of [`super`]
//! ("The point id").

use std::fmt::{self, Write as _};
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Address, Location};

/// The version of the id format; an id starts `p<version>:`.
pub const ID_VERSION: u32 = 1;

/// Longest id, in bytes. A longer text is cut and ends in `~` and a hash
/// of the whole (module doc).
pub const MAX_ID_LEN: usize = 512;

/// `~` and 32 hex digits.
const HASH_TAIL: usize = 33;

/// The prefix of every version 1 id.
const PREFIX: &str = "p1:";

/// A stable insertion point id (module doc of [`super`], "The point id").
/// JSON form: the text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PointId(String);

/// Text that is not a point id.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "not a point id: {0:?} (expected `p1:<location>:<address>`, printable ASCII, at most 512 bytes)"
)]
pub struct BadPointId(pub String);

impl PointId {
    /// The id of a point at `address` in `location`. A nested address
    /// writes its own chain, whatever `location` says.
    #[must_use]
    pub fn of(location: Location, address: &Address) -> Self {
        let mut text = String::from(PREFIX);
        write_step(&mut text, location, address);
        Self(bound(text))
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One `location:address` step, or a nested chain.
fn write_step(out: &mut String, location: Location, address: &Address) {
    match address {
        Address::Nested {
            outer,
            encoding,
            inner,
        } => {
            write_step(out, outer.location, &outer.address);
            out.push('>');
            escape_into(out, encoding);
            out.push('>');
            write_step(out, inner.location, &inner.address);
        }
        Address::Name { name, occurrence } => {
            out.push_str(location.as_str());
            out.push(':');
            escape_into(out, name);
            if *occurrence > 0 {
                let _ = write!(out, "#{occurrence}");
            }
        }
        Address::Json { path } => {
            out.push_str(location.as_str());
            out.push(':');
            escape_into(out, &path.rooted().to_string());
        }
        Address::Xml { path } => {
            out.push_str(location.as_str());
            out.push(':');
            escape_into(out, path);
        }
        Address::Segment { number } => {
            out.push_str(location.as_str());
            let _ = write!(out, ":{number}");
        }
    }
}

/// A byte outside `!`..`~`, and `%`, `#`, `>`, `~`, as `%XX`.
fn escape_into(out: &mut String, text: &str) {
    for &byte in text.as_bytes() {
        if byte.is_ascii_graphic() && !matches!(byte, b'%' | b'#' | b'>' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
}

/// Cuts a text over [`MAX_ID_LEN`] and appends `~` and the hash of the
/// whole. The text is ASCII, so any byte is a character boundary; the cut
/// moves back so it never splits a `%XX`.
fn bound(mut text: String) -> String {
    if text.len() <= MAX_ID_LEN {
        return text;
    }
    let digest = Sha256::digest(text.as_bytes());
    let mut cut = MAX_ID_LEN - HASH_TAIL;
    let bytes = text.as_bytes();
    for back in 1..=2 {
        if bytes.get(cut - back) == Some(&b'%') {
            cut -= back;
            break;
        }
    }
    text.truncate(cut);
    text.push('~');
    for byte in digest.iter().take(16) {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Checks the grammar: the prefix, steps with a known location and a
/// non-empty address, encodings, the hash tail. An id cut by
/// [`MAX_ID_LEN`] is checked up to its cut only.
fn valid(text: &str) -> bool {
    if text.len() > MAX_ID_LEN || !text.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    let Some(rest) = text.strip_prefix(PREFIX) else {
        return false;
    };
    if let Some(tilde) = rest.find('~') {
        let tail = &rest[tilde + 1..];
        return tail.len() == 32
            && tail
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && rest[..tilde].split(':').next().is_some_and(known_location);
    }
    rest.split('>').enumerate().all(|(n, piece)| {
        if n % 2 == 1 {
            (1..=32).contains(&piece.len())
                && piece
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        } else {
            piece
                .split_once(':')
                .is_some_and(|(location, address)| known_location(location) && !address.is_empty())
        }
    }) && rest.split('>').count() % 2 == 1
}

fn known_location(name: &str) -> bool {
    Location::ALL
        .iter()
        .any(|l| *l != Location::Nested && l.as_str() == name)
}

impl FromStr for PointId {
    type Err = BadPointId;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if valid(text) {
            Ok(Self(text.to_owned()))
        } else {
            Err(BadPointId(crate::redact::cut_for_message(text, 80)))
        }
    }
}

impl TryFrom<String> for PointId {
    type Error = BadPointId;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<PointId> for String {
    fn from(id: PointId) -> Self {
        id.0
    }
}

impl fmt::Display for PointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl JsonSchema for PointId {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("PointId")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^p1:[!-~]+$",
            "maxLength": MAX_ID_LEN,
            "description": "A stable insertion point id: `p1:<location>:<address>` (teapot-core points)."
        })
    }
}
