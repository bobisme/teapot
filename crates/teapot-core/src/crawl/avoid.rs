//! Destructive-word matching: the one list and matcher for links, forms and
//! (browser mode, bn-1gy3) element labels.
//!
//! A text is split into words: runs of letters and digits, also split where
//! lower case turns to upper case (`signOut`, `deleteAccount`) and between
//! letters and digits. An avoid word matches when one or more consecutive
//! words of the text, joined, spell it, compared case-blind after both drop
//! everything that is not a letter or digit. So `logout` matches `Logout`,
//! `log-out`, `Log out`, `logOut` and `/user/logout.php`, and `sign-out`
//! matches `signout` and `Sign Out`; but `delete` does not match `deleted`
//! or `undelete`, and `pay` does not match `payment` or `repay` (words, not
//! substrings).
//!
//! A phrase (`close account`) is matched the same way: `close account`,
//! `close-account` and `closeAccount` all spell `closeaccount`.
//!
//! In a URL the path segments, the query's names and values, and the
//! fragment (a single-page app's `#/logout` route) are read, each
//! percent-decoded (`/wp-login.php?action=logout` is a logout); the host is
//! not.
//!
//! The list is [`DEFAULT_AVOID`], the union of the frontier's list and the
//! one browser exploration (bn-1gy3) started with. `[crawl] avoid` words are
//! added to it ([`Avoid::with_defaults`]), never instead of it.
//!
//! Work is bounded: at most [`MAX_TEXT_BYTES`] of a text and [`MAX_WORDS`]
//! words are read, and each start word tries at most the length of the
//! longest avoid word.

use std::collections::BTreeMap;

use url::Url;

/// The default avoid list (plan 9.1, lead decision): links, buttons and forms
/// whose path, query, text or action holds one of these words are not
/// requested unless the crawl's options say otherwise.
pub const DEFAULT_AVOID: &[&str] = &[
    "logout",
    "log-out",
    "logoff",
    "log-off",
    "signout",
    "sign-out",
    "signoff",
    "sign-off",
    "delete",
    "remove",
    "destroy",
    "erase",
    "purge",
    "wipe",
    "unsubscribe",
    "deactivate",
    "revoke",
    "terminate",
    "cancel",
    "close account",
    "reset",
    "pay",
    "purchase",
    "checkout",
    "buy",
    "confirm order",
    "place order",
    "submit order",
    "transfer",
];

/// Most words in one avoid list.
pub const MAX_AVOID_WORDS: usize = 256;
/// Longest avoid word, in bytes.
pub const MAX_AVOID_WORD_BYTES: usize = 64;
/// Bytes of one text read by the matcher; more is not looked at.
pub const MAX_TEXT_BYTES: usize = 16 * 1024;
/// Words of one text read by the matcher.
pub const MAX_WORDS: usize = 2048;

/// An avoid list could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AvoidError {
    /// More than [`MAX_AVOID_WORDS`] words.
    #[error("the avoid list holds at most {MAX_AVOID_WORDS} words")]
    TooMany,
    /// A word with no letter or digit, or longer than
    /// [`MAX_AVOID_WORD_BYTES`].
    #[error(
        "avoid word {0:?} must have a letter or digit and at most {MAX_AVOID_WORD_BYTES} bytes"
    )]
    BadWord(String),
}

/// A destructive-word list, ready to match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Avoid {
    /// The words as given (for output and the config).
    words: Vec<String>,
    /// Each word lower case, letters and digits only, to the index of its
    /// first spelling in `words`.
    joined: BTreeMap<String, usize>,
    /// Length of the longest joined word.
    longest: usize,
}

impl Default for Avoid {
    fn default() -> Self {
        Self::new(DEFAULT_AVOID).unwrap_or_else(|_| Self::none())
    }
}

impl Avoid {
    /// A list that matches nothing (the crawl option that turns avoidance
    /// off).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            words: Vec::new(),
            joined: BTreeMap::new(),
            longest: 0,
        }
    }

    /// A list of these words.
    ///
    /// # Errors
    ///
    /// [`AvoidError`] for more than [`MAX_AVOID_WORDS`] words or a word that
    /// is empty of letters and digits or too long.
    pub fn new<S: AsRef<str>>(words: &[S]) -> Result<Self, AvoidError> {
        if words.len() > MAX_AVOID_WORDS {
            return Err(AvoidError::TooMany);
        }
        let mut out = Self::none();
        for word in words {
            let word = word.as_ref();
            let joined: String = word
                .chars()
                .filter(|c| c.is_alphanumeric())
                .flat_map(char::to_lowercase)
                .collect();
            if joined.is_empty() || word.len() > MAX_AVOID_WORD_BYTES {
                return Err(AvoidError::BadWord(word.to_owned()));
            }
            out.longest = out.longest.max(joined.len());
            out.joined.entry(joined).or_insert(out.words.len());
            out.words.push(word.to_owned());
        }
        Ok(out)
    }

    /// [`DEFAULT_AVOID`] and then `extra` (`[crawl] avoid` adds words; it
    /// never replaces the built-in list).
    ///
    /// # Errors
    ///
    /// As [`Avoid::new`], counting the defaults towards [`MAX_AVOID_WORDS`].
    pub fn with_defaults<S: AsRef<str>>(extra: &[S]) -> Result<Self, AvoidError> {
        let all: Vec<&str> = DEFAULT_AVOID
            .iter()
            .copied()
            .chain(extra.iter().map(AsRef::as_ref))
            .collect();
        Self::new(&all)
    }

    /// The words as given.
    #[must_use]
    pub fn words(&self) -> &[String] {
        &self.words
    }

    /// Matches nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.joined.is_empty()
    }

    /// The first avoid word (as given) that `text` holds, in text order:
    /// a link's text, a button label, a form's name. `None` when none.
    #[must_use]
    pub fn match_text(&self, text: &str) -> Option<&str> {
        if self.is_empty() {
            return None;
        }
        let words = split_words(text);
        for start in 0..words.len() {
            let mut joined = String::new();
            for word in &words[start..] {
                joined.push_str(word);
                if joined.len() > self.longest {
                    break;
                }
                if let Some(&index) = self.joined.get(&joined) {
                    return self.words.get(index).map(String::as_str);
                }
            }
        }
        None
    }

    /// The first avoid word in a URL's path segments, its query names and
    /// values, or its fragment's parts (each percent-decoded). Each part is
    /// matched alone, so words never join across a `/`.
    #[must_use]
    pub fn match_url(&self, url: &Url) -> Option<&str> {
        if self.is_empty() {
            return None;
        }
        let path = url.path();
        let path = &path[..path.floor_char_boundary(MAX_TEXT_BYTES)];
        for segment in path.split('/') {
            if let Some(word) = self.match_text(&percent_decode(segment)) {
                return Some(word);
            }
        }
        let query = url.query().unwrap_or_default();
        let query = &query[..query.floor_char_boundary(MAX_TEXT_BYTES)];
        for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
            if let Some(word) = self.match_text(&name).or_else(|| self.match_text(&value)) {
                return Some(word);
            }
        }
        let fragment = url.fragment().unwrap_or_default();
        let fragment = &fragment[..fragment.floor_char_boundary(MAX_TEXT_BYTES)];
        fragment
            .split(['/', '?', '&', '='])
            .find_map(|part| self.match_text(&percent_decode(part)))
    }
}

/// The words of `text` (module docs), lower case, at most [`MAX_WORDS`].
fn split_words(text: &str) -> Vec<String> {
    let text = &text[..text.floor_char_boundary(MAX_TEXT_BYTES)];
    let mut words = Vec::new();
    let mut current = String::new();
    let mut prev: Option<char> = None;
    for c in text.chars() {
        if c.is_alphanumeric() {
            let split = prev.is_some_and(|p| {
                (p.is_lowercase() && c.is_uppercase())
                    || (p.is_alphabetic() && c.is_numeric())
                    || (p.is_numeric() && c.is_alphabetic())
            });
            if split && !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            current.extend(c.to_lowercase());
            prev = Some(c);
        } else {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            prev = None;
        }
        if words.len() >= MAX_WORDS {
            return words;
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// `%XX` decoded, UTF-8 read lossily.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(h), Some(l)) = (
                bytes.get(i + 1).and_then(|b| (*b as char).to_digit(16)),
                bytes.get(i + 2).and_then(|b| (*b as char).to_digit(16)),
            )
        {
            #[allow(
                clippy::cast_possible_truncation,
                reason = "two hex digits are at most 255"
            )]
            out.push((h * 16 + l) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
