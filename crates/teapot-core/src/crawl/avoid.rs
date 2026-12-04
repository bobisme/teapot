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
//! # State rules (bn-2ixs)
//!
//! Besides the words, a URL is read for three signs of a state change, each
//! a small fixed rule (turned off together with the words by
//! [`Avoid::none`], the `--include-destructive` crawl flag):
//!
//! * `action-verb`: a query pair whose name is `action`, `do`, `cmd`,
//!   `command`, `op`, `operation` or `task` and whose value is a verb of
//!   [`STATE_VERBS`] (`?action=disable`); the destructive verbs (`delete`,
//!   `reset`, ...) are already words of [`DEFAULT_AVOID`].
//! * `setting`: a query name of [`SETTING_NAMES`], which set an
//!   application's mode or security level (`security.php?phpids=on`,
//!   `?security=high`).
//! * `flag-value`: a query value of `on`, `off`, `enable`, `disable`,
//!   `enabled` or `disabled` (`?debug=on`).
//!
//! A form is read the same way by its field names ([`Avoid::match_field`]);
//! a `GET` form with a password field is skipped by the frontier as
//! `password-form`.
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

/// Query names that say which action a request asks for (`?action=...`).
const ACTION_NAMES: &[&str] = &["action", "do", "cmd", "command", "op", "operation", "task"];

/// Verbs that change state when an action name carries them, beyond the
/// words of [`DEFAULT_AVOID`].
pub const STATE_VERBS: &[&str] = &[
    "enable", "disable", "activate", "clear", "drop", "kill", "ban", "lock", "unlock", "approve",
    "reject", "grant",
];

/// Query and field names that set an application's mode or security level
/// (joined, lower case; DVWA's `security.php?phpids=on` and its level
/// setter).
pub const SETTING_NAMES: &[&str] = &[
    "security",
    "securitylevel",
    "seclev",
    "seclevsubmit",
    "phpids",
];

/// Query values that switch something on or off.
const FLAG_VALUES: &[&str] = &["on", "off", "enable", "disable", "enabled", "disabled"];

/// Most words in one avoid list.
pub const MAX_AVOID_WORDS: usize = 256;
/// Longest avoid word, in bytes.
pub const MAX_AVOID_WORD_BYTES: usize = 64;
/// Bytes of one text read by the matcher; more is not looked at.
pub const MAX_TEXT_BYTES: usize = 16 * 1024;
/// Bytes of a query the state rules read.
const MAX_STATE_QUERY_BYTES: usize = 256 * 1024;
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
    /// The state rules (module docs) are on.
    state_rules: bool,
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
            state_rules: false,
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
        out.state_rules = true;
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
        self.joined.is_empty() && !self.state_rules
    }

    /// The state rules (module docs) are on.
    #[must_use]
    pub const fn state_rules(&self) -> bool {
        self.state_rules
    }

    /// `password-form` when `name` is one a password control carries
    /// (`password`, `passwd`, `pwd`, `pass`, joined and lower case, or any
    /// name holding `password`): the wire check of a request whose form
    /// gained a password control while it was submitted.
    #[must_use]
    pub fn match_password_name(&self, name: &str) -> Option<&'static str> {
        if !self.state_rules {
            return None;
        }
        let name = joined(name);
        (name.contains("password") || name.contains("passwd") || name == "pwd" || name == "pass")
            .then_some("password-form")
    }

    /// The state rule a form field name trips (`setting`), if any.
    #[must_use]
    pub fn match_field(&self, name: &str) -> Option<&'static str> {
        (self.state_rules && is_setting(name)).then_some("setting")
    }

    /// The first avoid word (as given) that `text` holds, in text order:
    /// a link's text, a button label, a form's name. `None` when it is clean.
    ///
    /// The matcher reads a bounded part of a text ([`MAX_TEXT_BYTES`] bytes,
    /// [`MAX_WORDS`] words). A text it would cut with no word found is not
    /// clean: the answer is `url-too-long` or `url-too-complex`, a rule that
    /// refuses like any hit. `None` is the only answer that lets a request
    /// or an action through.
    #[must_use]
    pub fn match_text(&self, text: &str) -> Option<&str> {
        if self.is_empty() {
            return None;
        }
        let (words, cut) = split_words(text);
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
        if cut {
            return Some(if text.len() > MAX_TEXT_BYTES {
                "url-too-long"
            } else {
                "url-too-complex"
            });
        }
        None
    }

    /// The avoid rule a form's `name=value` pairs trip, if any: the same
    /// matcher as [`Avoid::match_url`] (avoid words, action verbs, flag
    /// values, setting names, and the cuts of the caps) over each name and
    /// value, and over the urlencoded view of all pairs, which is what a
    /// `GET` submit puts in the URL and a `POST` puts in its body. Every
    /// form submission (`GET` and `POST`) goes through here before it is
    /// queued or approved.
    #[must_use]
    pub fn form_pairs_hit<'a, I>(&self, pairs: I) -> Option<&str>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        if self.is_empty() {
            return None;
        }
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in pairs {
            if let Some(word) = self.match_text(name).or_else(|| self.match_text(value)) {
                return Some(word);
            }
            query.append_pair(name, value);
        }
        let mut view = Url::parse("http://form.invalid/").ok()?;
        view.set_query(Some(&query.finish()));
        self.match_url(&view)
    }

    /// The first avoid word in a URL's path segments, its query names and
    /// values, or its fragment's parts (each percent-decoded). Each part is
    /// matched alone, so words never join across a `/`.
    #[must_use]
    pub fn match_url(&self, url: &Url) -> Option<&str> {
        if self.is_empty() {
            return None;
        }
        self.match_url_words(url)
            .or_else(|| self.match_state(url))
            .or_else(|| self.incomplete(url))
    }

    /// Whether the matchers would read less than the whole URL: `Some` with
    /// the rule to refuse it by, `None` when every part is read in full.
    /// [`Avoid::match_url`] and [`Avoid::match_state_url`] include it, so no
    /// caller can forget it.
    ///
    /// The caps are: a path, query or fragment longer than
    /// [`MAX_TEXT_BYTES`] (`url-too-long`); a text of more than
    /// [`MAX_WORDS`] words, which the word split stops at silently
    /// (`url-too-complex`); the state rules' own cut of the query at
    /// [`MAX_STATE_QUERY_BYTES`] is past the first cap, so it is covered. A
    /// URL for which this is `Some` cannot be called clean.
    fn incomplete(&self, url: &Url) -> Option<&'static str> {
        if self.is_empty() {
            return None;
        }
        let path = url.path();
        let query = url.query().unwrap_or_default();
        let fragment = url.fragment().unwrap_or_default();
        if path.len() > MAX_TEXT_BYTES
            || query.len() > MAX_TEXT_BYTES
            || fragment.len() > MAX_TEXT_BYTES
        {
            return Some("url-too-long");
        }
        let cut = |text: &str| split_words(text).1;
        let mut complex = path.split('/').any(|seg| cut(&percent_decode(seg)));
        complex = complex
            || url::form_urlencoded::parse(query.as_bytes())
                .any(|(name, value)| cut(&name) || cut(&value));
        complex = complex
            || fragment
                .split(['/', '?', '&', '='])
                .any(|part| cut(&percent_decode(part)));
        complex.then_some("url-too-complex")
    }

    /// The state rule (module docs) a URL's query trips, if any; the words
    /// of the list are not read.
    #[must_use]
    pub fn match_state_url(&self, url: &Url) -> Option<&str> {
        if self.is_empty() {
            return None;
        }
        self.match_state(url).or_else(|| self.incomplete(url))
    }

    /// The state rule (module docs) a URL's query trips, if any.
    fn match_state(&self, url: &Url) -> Option<&'static str> {
        if !self.state_rules {
            return None;
        }
        let query = url.query().unwrap_or_default();
        // A form's query can be longer than a text (64 controls of 256
        // bytes, percent-encoded): padding must not hide a pair behind the
        // cut, so the state rules read much more.
        let query = &query[..query.floor_char_boundary(MAX_STATE_QUERY_BYTES)];
        for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
            let name = joined(&name);
            let value = joined(&value);
            if ACTION_NAMES.contains(&name.as_str())
                && let Some(verb) = STATE_VERBS.iter().find(|v| **v == value)
            {
                return Some(verb);
            }
            if SETTING_NAMES.contains(&name.as_str()) {
                return Some("setting");
            }
            if FLAG_VALUES.contains(&value.as_str()) {
                return Some("flag-value");
            }
        }
        None
    }

    fn match_url_words(&self, url: &Url) -> Option<&str> {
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

/// `text` lower case with everything but letters and digits dropped.
fn joined(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn is_setting(name: &str) -> bool {
    SETTING_NAMES.contains(&joined(name).as_str())
}

/// The words of `text` (module docs), lower case, at most [`MAX_WORDS`], and
/// whether the text was cut (past [`MAX_TEXT_BYTES`] or [`MAX_WORDS`]).
fn split_words(text: &str) -> (Vec<String>, bool) {
    let cut_bytes = text.len() > MAX_TEXT_BYTES;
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
                if words.len() >= MAX_WORDS {
                    return (words, true);
                }
                words.push(std::mem::take(&mut current));
            }
            current.extend(c.to_lowercase());
            prev = Some(c);
        } else {
            if !current.is_empty() {
                if words.len() >= MAX_WORDS {
                    return (words, true);
                }
                words.push(std::mem::take(&mut current));
            }
            prev = None;
        }
    }
    if !current.is_empty() {
        if words.len() >= MAX_WORDS {
            return (words, true);
        }
        words.push(current);
    }
    (words, cut_bytes)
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
impl Avoid {
    /// The rule a link trips, judged on its address and its whole text
    /// (`text_cut`: the text was cut before it got here, `unresolved`: a
    /// label reference names nothing): the frontier's rule for a link, for
    /// the occurrences the reader does not keep. A word found stands.
    #[must_use]
    pub fn link_hit(
        &self,
        url: &Url,
        text: &str,
        text_cut: bool,
        unresolved: bool,
    ) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let hit = self
            .match_url(url)
            .or_else(|| self.match_text(text))
            .map(str::to_owned);
        match hit.as_deref() {
            Some("url-too-long" | "url-too-complex") | None if text_cut => {
                Some("label-too-long".to_owned())
            }
            None if unresolved => Some("label-unresolved".to_owned()),
            _ => hit,
        }
    }
}
