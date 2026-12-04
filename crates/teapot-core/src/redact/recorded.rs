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
//!
//! # Page text
//!
//! bn-2sga: text a page wrote that the crawl keeps or shows (a link's text,
//! a button's label, an element's selector, a JSON key path, a refused
//! request's subject, a driver error) is a [`RecordedText`], under the same
//! rules: recorded whole by the one free-text recorder
//! ([`super::message_for_record`]), then cut; private field; no `Hash` or
//! `Ord`; read back, kept only with its provenance. A selector is read
//! with its CSS escapes decoded and each quoted value recorded on its own
//! ([`RecordedText::record_selector`]), so `a[href="http\:..."]` is no
//! hiding place. Text the crawl got already cut (a capped label, a cut
//! address) cannot be recorded: it is withheld whole ([`WITHHELD_CUT`]).
//! The avoid matcher reads the raw text.

use std::borrow::Cow;
use std::cell::Cell;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{Redactor, message_for_record, strip_userinfo};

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
/// cut (2, bn-1nc4), and every page text too (3, bn-2sga: a version 2
/// document kept labels and selectors unrecorded).
///
/// A document that holds recorded URLs says it (a crawl report's
/// `evidence_version`); a reader that finds it trusts the values
/// ([`reading_evidence`]).
pub const EVIDENCE_VERSION: u32 = 3;

/// What replaces a value read back without that provenance.
pub const WITHHELD_EVIDENCE: &str = "[withheld: evidence from an older teapot]";

/// What replaces page text the crawl got already cut (a capped label):
/// a cut can split a credential from what marks it, so it is not recorded
/// and not shown (bn-2sga).
pub const WITHHELD_CUT: &str = "[withheld: cut before it was recorded]";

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
        Ok(Self(read_back(String::deserialize(d)?)))
    }
}

/// A value read back (module docs, "Reading one back"): kept inside a
/// trusted read, or when it is empty or a placeholder; otherwise withheld
/// whole and counted.
fn read_back(text: String) -> String {
    if text.is_empty() || text == WITHHELD_EVIDENCE || text == WITHHELD_CUT {
        return text;
    }
    if READING.with(Cell::get) == Some(true) {
        return text;
    }
    WITHHELD.with(|w| w.set(w.get().saturating_add(1)));
    WITHHELD_EVIDENCE.to_owned()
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

/// Page text kept as evidence: recorded whole by the one free-text
/// recorder, then cut (module docs, "Page text").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordedText(String);

impl RecordedText {
    /// `text`, recorded whole ([`message_for_record`]).
    #[must_use]
    pub fn record(text: &str) -> Self {
        Self(message_for_record(text))
    }

    /// `text`, recorded whole, then cut to at most `max` bytes on a
    /// character boundary.
    #[must_use]
    pub fn record_cut(text: &str, max: usize) -> Self {
        Self::record(text).cut(max)
    }

    /// `text` when it is whole, recorded and cut to `max` bytes; withheld
    /// ([`WITHHELD_CUT`]) when it was cut before it got here: what is left
    /// of a cut text cannot be recorded. An empty text stays empty.
    #[must_use]
    pub fn record_whole(text: &str, whole: bool, max: usize) -> Self {
        if text.is_empty() {
            Self::default()
        } else if whole {
            Self::record_cut(text, max)
        } else {
            Self(WITHHELD_CUT.to_owned())
        }
    }

    /// A CSS selector, recorded whole: its escapes decoded (`#token\=v` is
    /// `#token=v`), each quoted attribute value recorded on its own (a URL
    /// in one by the URL recorder first: `a[href="http://u:p@h/?token=v"]`),
    /// and the text between them recorded. What is kept reads like the
    /// selector; it is never used as one.
    #[must_use]
    pub fn record_selector(selector: &str) -> Self {
        Self(selector_for_record(selector))
    }

    /// [`RecordedText::record_selector`], then cut to at most `max` bytes.
    #[must_use]
    pub fn record_selector_cut(selector: &str, max: usize) -> Self {
        Self::record_selector(selector).cut(max)
    }

    /// The recorded text cut to at most `max` bytes on a character
    /// boundary. A prefix of recorded text holds nothing the whole did not.
    #[must_use]
    pub fn cut(mut self, max: usize) -> Self {
        let end = self.0.floor_char_boundary(max);
        self.0.truncate(end);
        self
    }

    /// The recorded text cut to at most `max` characters.
    #[must_use]
    pub fn cut_chars(mut self, max: usize) -> Self {
        if let Some((end, _)) = self.0.char_indices().nth(max) {
            self.0.truncate(end);
        }
        self
    }

    /// A value withheld whole ([`WITHHELD_EVIDENCE`]): evidence whose
    /// provenance is unknown.
    #[must_use]
    pub fn withheld() -> Self {
        Self(WITHHELD_EVIDENCE.to_owned())
    }

    /// Whether this is a withheld value (either placeholder).
    #[must_use]
    pub fn is_withheld(&self) -> bool {
        self.0 == WITHHELD_EVIDENCE || self.0 == WITHHELD_CUT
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

/// A recorded URL is recorded text (a `boundary` record's label is the
/// refused URL).
impl From<RecordedUrl> for RecordedText {
    fn from(url: RecordedUrl) -> Self {
        Self(url.into_string())
    }
}

impl fmt::Display for RecordedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::ops::Deref for RecordedText {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for RecordedText {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for RecordedText {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for RecordedText {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl Serialize for RecordedText {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RecordedText {
    /// As [`RecordedUrl`]'s: kept only inside a trusted read, else withheld
    /// whole and counted; never recorded again.
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self(read_back(String::deserialize(d)?)))
    }
}

impl JsonSchema for RecordedText {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("RecordedText")
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        String::json_schema(generator)
    }
}

/// The recorded form of a CSS selector ([`RecordedText::record_selector`]).
fn selector_for_record(selector: &str) -> String {
    let mut out = String::with_capacity(selector.len());
    let mut plain = String::new();
    let mut chars = selector.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => plain.extend(css_escape(&mut chars)),
            '"' | '\'' => {
                out.push_str(&message_for_record(&std::mem::take(&mut plain)));
                let mut value = String::new();
                let mut closed = false;
                while let Some(v) = chars.next() {
                    match v {
                        '\\' => value.extend(css_escape(&mut chars)),
                        q if q == c => {
                            closed = true;
                            break;
                        }
                        v => value.push(v),
                    }
                }
                out.push(c);
                out.push_str(&value_for_record(&value));
                if closed {
                    out.push(c);
                }
            }
            c => plain.push(c),
        }
    }
    out.push_str(&message_for_record(&plain));
    out
}

/// A quoted value of a selector: a URL by the URL recorder first, then
/// as text.
fn value_for_record(value: &str) -> String {
    let url_like = value.contains("://") || value.starts_with('/') || value.contains('?');
    if url_like {
        message_for_record(&url_for_record(value))
    } else {
        message_for_record(value)
    }
}

/// The character a CSS escape stands for (after its `\`): up to six hex
/// digits and one white space after them, or the next character as it is.
/// `None` at the end of the text.
fn css_escape(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<char> {
    let mut hex = 0_u32;
    let mut digits = 0;
    while digits < 6 {
        match chars.peek().and_then(|c| c.to_digit(16)) {
            Some(d) => {
                hex = hex * 16 + d;
                digits += 1;
                chars.next();
            }
            None => break,
        }
    }
    if digits == 0 {
        return chars.next();
    }
    if chars.peek().is_some_and(char::is_ascii_whitespace) {
        chars.next();
    }
    Some(
        char::from_u32(hex)
            .filter(|&c| c != '\0')
            .unwrap_or('\u{fffd}'),
    )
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

    const SECRET_TEXT: &str = "SECRET2sga";

    /// Page text with a secret in every shape a page can write it, before
    /// the cut and straddling it: none survives a record-then-cut, a
    /// selector's escapes and quotes hide nothing.
    #[test]
    fn recorded_text_holds_no_credential_wherever_the_cut_falls() {
        let texts = [
            format!("Delete token={SECRET_TEXT} now"),
            format!("see http://user:pass@h.test/a?token={SECRET_TEXT}&q=1 here"),
            format!("{}token={SECRET_TEXT}", "x".repeat(70)),
            format!("{} http://user:pass@h.test/", "y".repeat(75)),
            format!("X-Api-Key: {SECRET_TEXT}"),
        ];
        let selectors = [
            format!("#token\\={SECRET_TEXT}"),
            format!("#token\\3d {SECRET_TEXT}"),
            format!("button[aria-label=\"token={SECRET_TEXT}\"]"),
            format!("a[href=\"http\\:\\/\\/user\\:pass\\@h.test\\/\\?token\\={SECRET_TEXT}\"]"),
            format!("a[href=\"http://user:pass@h.test/?token={SECRET_TEXT}\"]"),
            format!("input[name='token={SECRET_TEXT}']"),
            format!("a[aria-label=\"go http://user:pass@h.test/x?token={SECRET_TEXT}\"]"),
        ];
        let made = texts.iter().map(|t| (t, RecordedText::record(t))).chain(
            selectors
                .iter()
                .map(|t| (t, RecordedText::record_selector(t))),
        );
        for (raw, whole) in made {
            for max in 0..=whole.len() + 8 {
                let kept = whole.clone().cut(max);
                assert!(kept.len() <= max, "{raw} at {max}: {kept}");
                assert!(!kept.contains(SECRET_TEXT), "{raw} at {max}: {kept}");
                assert!(!kept.contains("pass@"), "{raw} at {max}: {kept}");
                let chars = whole.clone().cut_chars(max);
                assert!(!chars.contains(SECRET_TEXT), "{raw} at {max}: {chars}");
            }
        }
        // What does not hold a secret reads as it was written.
        assert_eq!(
            RecordedText::record("Delete account").as_str(),
            "Delete account"
        );
        assert_eq!(
            RecordedText::record_selector("button[aria-label=\"Delete\"]").as_str(),
            "button[aria-label=\"Delete\"]"
        );
        assert_eq!(
            RecordedText::record_selector("#main\\.x").as_str(),
            "#main.x"
        );
    }

    /// Text the crawl got already cut is withheld, never recorded from
    /// what is left: `http://user:pa` has lost its `@`.
    #[test]
    fn text_cut_before_it_was_recorded_is_withheld() {
        let cut = "see http://user:pa";
        let kept = RecordedText::record_whole(cut, false, 80);
        assert_eq!(kept.as_str(), WITHHELD_CUT);
        assert!(kept.is_withheld());
        assert!(RecordedText::record_whole("", false, 80).is_empty());
        assert_eq!(
            RecordedText::record_whole("Delete", true, 3).as_str(),
            "Del"
        );
    }

    /// Recorded text read back keeps the provenance rule of a recorded URL.
    #[test]
    fn recorded_text_read_back_is_kept_only_with_its_provenance() {
        let written = serde_json::to_string(&RecordedText::record(&format!(
            "Delete token={SECRET_TEXT}"
        )))
        .expect("json");
        assert!(!written.contains(SECRET_TEXT), "{written}");
        let (read, withheld) =
            reading_evidence(true, || serde_json::from_str::<RecordedText>(&written));
        assert_eq!(
            serde_json::to_string(&read.expect("json")).expect("json"),
            written
        );
        assert_eq!(withheld, 0);
        let legacy = format!("[\"token={SECRET_TEXT}\",\"\",\"{WITHHELD_CUT}\"]");
        let (read, withheld) =
            reading_evidence(false, || serde_json::from_str::<Vec<RecordedText>>(&legacy));
        let read = read.expect("json");
        assert_eq!(read[0].as_str(), WITHHELD_EVIDENCE);
        assert!(read[1].is_empty());
        assert_eq!(read[2].as_str(), WITHHELD_CUT);
        assert_eq!(withheld, 1);
    }
}
