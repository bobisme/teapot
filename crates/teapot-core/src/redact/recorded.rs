//! bn-1nc4: a URL as a record keeps it, and the only way to keep one.
//!
//! Evidence the crawl and its jobs keep (a refused link, a skipped
//! candidate, the page a link was found on, a route, a request the browser
//! crawl's wire boundary refused) is shown in `crawl status`, stored in the
//! job's row and printed by the CLI. A [`RecordedUrl`] is that text: the
//! whole URL went through the one URL recorder ([`url_for_record`]) first,
//! and only then was it cut. A cut made first can split user information
//! from its `@`, or a parameter's name from its value, and the recorder would
//! no longer see them.
//!
//! There is no way to make one from text that was not recorded: the field
//! is private, the constructors record, and a cut keeps a prefix of
//! recorded text.
//!
//! # Reading one back
//!
//! Text read back can only be trusted when it is known to have been written
//! this way (recorded, then cut). An older teapot cut a URL first: a
//! 512-byte prefix that ends inside `http://bob:<credential>` before its `@`
//! leaves the recorder nothing to recognise, so recording it again does not
//! help. Provenance is therefore the reader's to state
//! ([`reading_evidence`]): a value read inside a trusted read (its document
//! says it was written as version [`EVIDENCE_VERSION`] evidence) is kept as
//! it is; any other value read back, in any context, is withheld whole
//! ([`WITHHELD_EVIDENCE`]) and counted. An empty value stays empty.
//!
//! # Display only
//!
//! A recorded URL is not an identity: two URLs that differ only in a secret
//! value record to the same text. It has no `Hash` or `Ord`, so it cannot
//! key a map or a set; what correlates items (a parent page, a redirect
//! chain, deduplication) uses the raw URL or an opaque id.
//!
//! What a crawl judges (the avoid matcher, the refusal keys) reads the raw
//! URL; only the kept text is recorded.

use std::borrow::Cow;
use std::cell::Cell;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{Redactor, strip_userinfo};

/// The recorded form of a URL, the audit log's form.
///
/// `teapot-api`'s `url_for_record` is this one: user information removed whole, the
/// values of sensitive query, fragment and path parameters (`token=`,
/// `#access_token=`, `;jsessionid=`) and secret formats masked; scheme,
/// host, port, path and parameter names kept. Text that is not a URL goes
/// through the same rules. Idempotent.
#[must_use]
pub fn url_for_record(url: &str) -> String {
    let without = String::from_utf8_lossy(&strip_userinfo(url.as_bytes())).into_owned();
    String::from_utf8_lossy(&Redactor::standard().url(without.as_bytes())).into_owned()
}

/// A URL kept as evidence: recorded whole ([`url_for_record`]), then cut
/// (module docs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordedUrl(String);

/// The evidence version this code writes: every URL recorded whole, then
/// cut.
///
/// A document that holds recorded URLs says it (a crawl report's
/// `evidence_version`); a reader that finds it trusts the values
/// ([`reading_evidence`]).
pub const EVIDENCE_VERSION: u32 = 2;

/// What replaces a value read back without that provenance.
pub const WITHHELD_EVIDENCE: &str = "[withheld: evidence from an older teapot]";

thread_local! {
    /// The read in progress: `Some(trusted)` inside [`reading_evidence`].
    static READING: Cell<Option<bool>> = const { Cell::new(None) };
    /// Values withheld in the read in progress.
    static WITHHELD: Cell<u64> = const { Cell::new(0) };
}

/// Runs `read` (a deserialisation) with the provenance of its document.
///
/// `trusted` when the document says it holds version [`EVIDENCE_VERSION`]
/// evidence. Returns what `read` returned and how many values it withheld.
/// Outside such a read every value read back is withheld (fail closed).
pub fn reading_evidence<R>(trusted: bool, read: impl FnOnce() -> R) -> (R, u64) {
    struct Reset(Option<bool>, u64);
    impl Drop for Reset {
        fn drop(&mut self) {
            READING.with(|r| r.set(self.0));
            WITHHELD.with(|w| w.set(self.1));
        }
    }
    let _reset = Reset(
        READING.with(|r| r.replace(Some(trusted))),
        WITHHELD.with(|w| w.replace(0)),
    );
    let out = read();
    (out, WITHHELD.with(Cell::get))
}

/// Whether `version` (a document's `evidence_version`) is one whose values
/// are trusted.
#[must_use]
pub const fn trusted_version(version: u32) -> bool {
    version >= EVIDENCE_VERSION
}

impl RecordedUrl {
    /// `url`, recorded whole.
    #[must_use]
    pub fn record(url: &str) -> Self {
        Self(url_for_record(url))
    }

    /// `url`, recorded whole, then cut to at most `max` bytes on a
    /// character boundary.
    #[must_use]
    pub fn record_cut(url: &str, max: usize) -> Self {
        Self::record(url).cut(max)
    }

    /// The recorded text cut to at most `max` bytes on a character
    /// boundary. A prefix of recorded text holds nothing the whole did not.
    #[must_use]
    pub fn cut(mut self, max: usize) -> Self {
        let end = self.0.floor_char_boundary(max);
        self.0.truncate(end);
        self
    }

    /// A value withheld whole ([`WITHHELD_EVIDENCE`]): evidence whose
    /// provenance is unknown.
    #[must_use]
    pub fn withheld() -> Self {
        Self(WITHHELD_EVIDENCE.to_owned())
    }

    /// Whether this is a withheld value.
    #[must_use]
    pub fn is_withheld(&self) -> bool {
        self.0 == WITHHELD_EVIDENCE
    }

    /// The recorded text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The recorded text, owned.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }

    /// Its length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for RecordedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::ops::Deref for RecordedUrl {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for RecordedUrl {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for RecordedUrl {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for RecordedUrl {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl Serialize for RecordedUrl {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RecordedUrl {
    /// Text read back is kept only inside a trusted read; otherwise it is
    /// withheld whole and counted (module docs, "Reading one back"). It is
    /// never recorded again: a value cut before it was recorded cannot be
    /// repaired.
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        if text.is_empty() || text == WITHHELD_EVIDENCE {
            return Ok(Self(text));
        }
        if READING.with(Cell::get) == Some(true) {
            return Ok(Self(text));
        }
        WITHHELD.with(|w| w.set(w.get().saturating_add(1)));
        Ok(Self::withheld())
    }
}

impl JsonSchema for RecordedUrl {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("RecordedUrl")
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        String::json_schema(generator)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "SECRET1nc4";

    /// Every credential place of a URL, with the secret before the cut and
    /// across it: none survives, and the cut is on a character boundary.
    #[test]
    fn a_recorded_url_holds_no_credential_wherever_the_cut_falls() {
        let urls = [
            format!("http://user:{SECRET}pass@h.test/a/b"),
            format!("http://h.test/a?token={SECRET}&q=1"),
            format!("http://h.test/a;jsessionid={SECRET}?q=1"),
            format!("http://h.test/a#access_token={SECRET}&x=1"),
            format!("http://bob:pass@h.test/é?token={SECRET}"),
        ];
        for url in &urls {
            for max in 0..=url.len() + 16 {
                let kept = RecordedUrl::record_cut(url, max);
                assert!(kept.len() <= max, "{url} at {max}: {kept}");
                assert!(!kept.as_str().contains(SECRET), "{url} at {max}: {kept}");
                assert!(!kept.as_str().contains("pass@"), "{url} at {max}: {kept}");
                assert!(!kept.as_str().contains("SECRET"), "{url} at {max}: {kept}");
            }
            assert!(
                RecordedUrl::record(url).as_str().contains("h.test"),
                "{url}"
            );
        }
    }

    /// A value read back is kept only in a trusted read; anywhere else it
    /// is withheld whole and counted, cut or not.
    #[test]
    fn a_value_read_back_is_kept_only_with_its_provenance() {
        let written = serde_json::to_string(&RecordedUrl::record(&format!(
            "http://bob:pw@h.test/?token={SECRET}"
        )))
        .expect("json");
        assert_eq!(written, "\"http://h.test/?token=[REDACTED]\"");
        let (read, withheld) =
            reading_evidence(true, || serde_json::from_str::<RecordedUrl>(&written));
        assert_eq!(
            read.expect("json").as_str(),
            "http://h.test/?token=[REDACTED]"
        );
        assert_eq!(withheld, 0);
        // A legacy value cut before its `@`: nothing to recognise.
        let legacy = format!("\"http://bob:{}{}\"", "p".repeat(40), &SECRET[..4]);
        {
            let trusted = false;
            let (read, withheld) = reading_evidence(trusted, || {
                serde_json::from_str::<Vec<RecordedUrl>>(&format!("[{legacy},{written},\"\"]"))
            });
            let read = read.expect("json");
            assert!(read[0].is_withheld() && read[1].is_withheld(), "{read:?}");
            assert!(read[2].is_empty());
            assert_eq!(withheld, 2);
        }
        // Outside any read: withheld, fail closed.
        let read: RecordedUrl = serde_json::from_str(&legacy).expect("json");
        assert_eq!(read.as_str(), WITHHELD_EVIDENCE);
    }
}
