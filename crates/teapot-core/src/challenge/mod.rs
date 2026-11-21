//! Challenge detection (plan 9.4, bn-p1a5).
//!
//! A bot-protection interstitial is not content: a crawl, a scan or an
//! `authz compare` that treated it as a response would report false
//! findings. [`classify`] decides, from a status, the headers and the first
//! bytes of the decoded body, whether a response is a challenge and which
//! vendor served it.
//!
//! # Signatures are data
//!
//! A [`Signature`] is plain serde data: a config file (`[challenge]
//! signatures`, bn-1jao) or Lua (`t.challenge.signature{...}`, bn-1jao) can
//! produce one. A [`Matcher`] compiles a list of signatures once; after that
//! no signature text is parsed and no Lua runs per flow. The bundled table
//! ([`bundled_signatures`]) covers Cloudflare, Akamai, `DataDome`,
//! `PerimeterX` and Imperva. [`Matcher::bundled_with`] adds user signatures
//! and lets one replace a bundled signature of the same id.
//!
//! A bundled signature never keys on a header or cookie that a protected
//! site also sends on ordinary pages (`cf-mitigated: challenge` passes: it
//! is sent only when Cloudflare itself served a challenge).
//!
//! A signature matches when every condition it sets holds: the status is in
//! its set, a header named `name` has a value matching the glob, and its
//! pattern matches the first `prefix_bytes` of the body. At least one of
//! header and body pattern is required: a status alone would tag every
//! ordinary 403 as blocked, which hides real findings.
//!
//! # Why the work is bounded and linear
//!
//! - Body patterns and header globs are compiled with the `regex` crate,
//!   which matches with finite automata (a lazy DFA, falling back to a
//!   Pike VM). It has no backtracking and no look-around, so a match costs
//!   `O(pattern size * input size)` whatever the input or the pattern.
//!   Compilation has a size limit, and a pattern that matches the empty
//!   input is refused (it would match every response).
//! - A signature reads at most `prefix_bytes` (never more than
//!   [`MAX_BODY_PREFIX`], 16 KiB) of the body, so a 20 MB body costs what a
//!   16 KiB one does: the slice is cut before any matching.
//! - At most [`MAX_HEADERS`] headers are looked at and each value is cut to
//!   [`MAX_HEADER_VALUE`] bytes.
//! - A matcher holds at most [`MAX_SIGNATURES`] signatures.
//!
//! Matching is ASCII case-insensitive over bytes, so a body in any
//! encoding, or not valid UTF-8, never panics and never fails.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::flow::Headers;

/// The most body bytes any signature may look at: the first 16 KiB of the
/// decoded body. A caller never needs to hand over more.
pub const MAX_BODY_PREFIX: usize = 16 * 1024;
/// The default `prefix_bytes`: Cloudflare's own marker is in the first
/// 2000 characters, as in interloper.
pub const DEFAULT_PREFIX_BYTES: usize = 2048;
/// The most signatures one [`Matcher`] holds.
pub const MAX_SIGNATURES: usize = 256;
/// The most headers looked at in one response.
pub const MAX_HEADERS: usize = 256;
/// Header values are cut to this many bytes before matching.
pub const MAX_HEADER_VALUE: usize = 1024;
/// The longest body pattern, in bytes of pattern text.
pub const MAX_PATTERN_LEN: usize = 1024;
/// The longest header glob, in bytes.
pub const MAX_GLOB_LEN: usize = 256;

/// Compiled-size ceiling for one regex (bytes), so a hostile pattern such
/// as a huge bounded repetition is refused at load time.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

const fn default_prefix_bytes() -> usize {
    DEFAULT_PREFIX_BYTES
}

/// A header condition: a header called `name` (any case) whose value
/// matches `value`, a glob where `*` is any run of bytes and `?` is one
/// byte. Matching is case-insensitive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderMatch {
    /// The header name.
    pub name: String,
    /// The value glob (`*` for "any value").
    pub value: String,
}

/// One challenge signature, as data. See the module doc for how the
/// conditions combine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    /// Unique id, `[a-z0-9._-]`, at most 64 bytes. Reported with a match
    /// and used in the `challenge:<vendor>` style tags.
    pub id: String,
    /// Vendor slug, same alphabet (`cloudflare`, `akamai`, ...).
    pub vendor: String,
    /// Statuses the signature applies to. `None` means any status.
    #[serde(default)]
    pub status: Option<BTreeSet<u16>>,
    /// A header condition.
    #[serde(default)]
    pub header: Option<HeaderMatch>,
    /// A regex over the first `prefix_bytes` of the body, ASCII
    /// case-insensitive, `regex`-crate syntax (no look-around, no
    /// backreferences). `(?s)` makes `.` match a newline.
    #[serde(default)]
    pub body_prefix: Option<String>,
    /// How many body bytes `body_prefix` may see, 1 to [`MAX_BODY_PREFIX`].
    #[serde(default = "default_prefix_bytes")]
    pub prefix_bytes: usize,
}

/// A response classed as a challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// The vendor slug of the matching signature.
    pub vendor: String,
    /// The id of the matching signature.
    pub signature_id: String,
}

/// Why a signature or a signature list was refused. The text names the
/// signature, so a config or Lua error points at it.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SignatureError {
    /// More than [`MAX_SIGNATURES`] signatures.
    #[error("too many challenge signatures: {count} (at most {MAX_SIGNATURES})")]
    TooMany {
        /// How many were given.
        count: usize,
    },
    /// Two signatures with one id.
    #[error("challenge signature id `{0}` is used twice")]
    DuplicateId(String),
    /// An id or vendor outside `[a-z0-9._-]{1,64}`.
    #[error(
        "challenge signature {field} `{value}` must be 1 to 64 bytes of a-z, 0-9, `.`, `_`, `-`"
    )]
    BadName {
        /// `id` or `vendor`.
        field: &'static str,
        /// The offending text.
        value: String,
    },
    /// Neither a header nor a body pattern: it would match on status alone.
    #[error(
        "challenge signature `{0}` needs a header or a body_prefix, a status alone would tag every ordinary error page"
    )]
    NoMarker(String),
    /// An empty or out of range status set.
    #[error("challenge signature `{0}`: status must be a non-empty set of codes 100 to 599")]
    BadStatus(String),
    /// `prefix_bytes` outside 1 to [`MAX_BODY_PREFIX`].
    #[error("challenge signature `{id}`: prefix_bytes {got} is outside 1 to {MAX_BODY_PREFIX}")]
    BadPrefixBytes {
        /// The signature id.
        id: String,
        /// The value given.
        got: usize,
    },
    /// A header name that is empty, too long or not a token.
    #[error("challenge signature `{0}`: bad header name")]
    BadHeaderName(String),
    /// A glob or pattern over its length limit.
    #[error("challenge signature `{0}`: pattern is too long")]
    TooLong(String),
    /// The pattern does not compile (or is over the size limit).
    #[error("challenge signature `{id}`: pattern does not compile: {reason}")]
    BadPattern {
        /// The signature id.
        id: String,
        /// The regex crate's message.
        reason: String,
    },
    /// The pattern matches the empty input, so it matches every body.
    #[error(
        "challenge signature `{0}`: pattern matches the empty input, so it would match every response"
    )]
    MatchesEmpty(String),
}

#[derive(Debug, Clone)]
struct Compiled {
    id: String,
    vendor: String,
    status: Option<BTreeSet<u16>>,
    header: Option<(Vec<u8>, Regex)>,
    body: Option<(Regex, usize)>,
}

/// A compiled signature list. Build once with [`Matcher::compile`], share by
/// reference; classifying never allocates except for the returned
/// [`Challenge`].
#[derive(Debug, Clone, Default)]
pub struct Matcher {
    sigs: Vec<Compiled>,
}

fn valid_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn build(id: &str, pattern: &str) -> Result<Regex, SignatureError> {
    let re = RegexBuilder::new(pattern)
        .case_insensitive(true)
        .unicode(false)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .nest_limit(32)
        .build()
        .map_err(|e| SignatureError::BadPattern {
            id: id.to_owned(),
            reason: e.to_string(),
        })?;
    if re.is_match(b"") {
        return Err(SignatureError::MatchesEmpty(id.to_owned()));
    }
    Ok(re)
}

/// Turns a glob (`*`, `?`) into an anchored regex source.
fn glob_to_regex(glob: &str) -> String {
    let mut out = String::with_capacity(glob.len() + 8);
    out.push_str("(?s)^");
    for c in glob.chars() {
        match c {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            // A non-ASCII literal may be refused by the builder: that is
            // reported as a bad pattern, not a panic.
            c => out.push_str(&regex::escape(c.encode_utf8(&mut [0; 4]))),
        }
    }
    out.push('$');
    out
}

impl Compiled {
    fn new(sig: &Signature) -> Result<Self, SignatureError> {
        for (field, value) in [("id", &sig.id), ("vendor", &sig.vendor)] {
            if !valid_slug(value) {
                return Err(SignatureError::BadName {
                    field,
                    value: value.clone(),
                });
            }
        }
        if sig.header.is_none() && sig.body_prefix.is_none() {
            return Err(SignatureError::NoMarker(sig.id.clone()));
        }
        if let Some(status) = &sig.status
            && (status.is_empty() || status.iter().any(|s| !(100..=599).contains(s)))
        {
            return Err(SignatureError::BadStatus(sig.id.clone()));
        }
        if sig.prefix_bytes == 0 || sig.prefix_bytes > MAX_BODY_PREFIX {
            return Err(SignatureError::BadPrefixBytes {
                id: sig.id.clone(),
                got: sig.prefix_bytes,
            });
        }
        let header = match &sig.header {
            None => None,
            Some(h) => {
                if !is_token(&h.name) {
                    return Err(SignatureError::BadHeaderName(sig.id.clone()));
                }
                if h.value.len() > MAX_GLOB_LEN {
                    return Err(SignatureError::TooLong(sig.id.clone()));
                }
                // A glob such as `*` matches the empty value on purpose
                // ("the header is present"), so the empty-match refusal
                // applies to body patterns only.
                let re = RegexBuilder::new(&glob_to_regex(&h.value))
                    .case_insensitive(true)
                    .unicode(false)
                    .size_limit(REGEX_SIZE_LIMIT)
                    .build()
                    .map_err(|e| SignatureError::BadPattern {
                        id: sig.id.clone(),
                        reason: e.to_string(),
                    })?;
                Some((h.name.to_ascii_lowercase().into_bytes(), re))
            }
        };
        let body = match &sig.body_prefix {
            None => None,
            Some(p) => {
                if p.len() > MAX_PATTERN_LEN {
                    return Err(SignatureError::TooLong(sig.id.clone()));
                }
                Some((build(&sig.id, p)?, sig.prefix_bytes))
            }
        };
        Ok(Self {
            id: sig.id.clone(),
            vendor: sig.vendor.clone(),
            status: sig.status.clone(),
            header,
            body,
        })
    }

    fn status_holds(&self, status: u16) -> bool {
        self.status.as_ref().is_none_or(|set| set.contains(&status))
    }

    fn header_holds(&self, headers: &Headers) -> bool {
        self.header.as_ref().is_none_or(|(name, glob)| {
            headers
                .iter()
                .take(MAX_HEADERS)
                .filter(|h| h.name().eq_ignore_ascii_case(name))
                .any(|h| {
                    let v = h.value();
                    glob.is_match(v.get(..MAX_HEADER_VALUE).unwrap_or(v).trim_ascii())
                })
        })
    }

    fn matches(&self, status: u16, headers: &Headers, body: &[u8]) -> bool {
        if !self.status_holds(status) || !self.header_holds(headers) {
            return false;
        }
        if let Some((re, n)) = &self.body {
            let window = body_window(body, *n);
            if !re.is_match(window) {
                return false;
            }
        }
        true
    }
}

/// The part of `body` a signature that reads `prefix_bytes` may see.
fn body_window(body: &[u8], prefix_bytes: usize) -> &[u8] {
    let n = prefix_bytes.min(MAX_BODY_PREFIX);
    body.get(..n).unwrap_or(body)
}

impl Matcher {
    /// Compiles `signatures`. Fails on the first bad signature (see
    /// [`SignatureError`]), on more than [`MAX_SIGNATURES`], and on a
    /// duplicate id. Order is kept: the first matching signature wins.
    ///
    /// # Errors
    ///
    /// The first [`SignatureError`] found.
    pub fn compile(signatures: &[Signature]) -> Result<Self, SignatureError> {
        if signatures.len() > MAX_SIGNATURES {
            return Err(SignatureError::TooMany {
                count: signatures.len(),
            });
        }
        let mut seen = BTreeSet::new();
        let mut sigs = Vec::with_capacity(signatures.len());
        for s in signatures {
            if !seen.insert(s.id.as_str()) {
                return Err(SignatureError::DuplicateId(s.id.clone()));
            }
            sigs.push(Compiled::new(s)?);
        }
        Ok(Self { sigs })
    }

    /// The bundled signatures plus `extra`. An `extra` signature with the id
    /// of a bundled one replaces it in place; the others are appended, so
    /// the bundled table stays first.
    ///
    /// # Errors
    ///
    /// As [`Matcher::compile`].
    pub fn bundled_with(extra: &[Signature]) -> Result<Self, SignatureError> {
        let mut all = bundled_signatures();
        let mut seen = BTreeSet::new();
        for e in extra {
            if !seen.insert(e.id.as_str()) {
                return Err(SignatureError::DuplicateId(e.id.clone()));
            }
            if let Some(slot) = all.iter_mut().find(|b| b.id == e.id) {
                slot.clone_from(e);
            } else {
                all.push(e.clone());
            }
        }
        Self::compile(&all)
    }

    /// The bundled matcher, compiled on first use.
    #[must_use]
    pub fn bundled() -> &'static Self {
        static BUNDLED: OnceLock<Matcher> = OnceLock::new();
        BUNDLED.get_or_init(|| Self::compile(&bundled_signatures()).unwrap_or_default())
    }

    /// How many signatures are compiled in.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.sigs.len()
    }

    /// True when no signature is compiled in (nothing is ever a challenge).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.sigs.is_empty()
    }

    /// The ids of the compiled signatures, in match order.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.sigs.iter().map(|s| s.id.as_str())
    }

    /// True when some signature could match a response with `status`
    /// (bn-175c): a response with any other status is never a challenge, so
    /// the engine neither holds nor reads its body.
    #[must_use]
    pub fn may_match_status(&self, status: u16) -> bool {
        self.sigs.iter().any(|s| s.status_holds(status))
    }

    /// How many bytes of the decoded body [`Matcher::classify`] could read
    /// for a response with `status` and `headers` (bn-175c): the largest
    /// `prefix_bytes` of a signature with a body pattern whose status and
    /// header conditions hold, at most [`MAX_BODY_PREFIX`]. 0 when no body
    /// pattern could match, so status and headers alone decide. Costs what a
    /// classify without a body does.
    #[must_use]
    pub fn body_prefix_wanted(&self, status: u16, headers: &Headers) -> usize {
        self.sigs
            .iter()
            .filter_map(|s| s.body.as_ref().map(|(_, n)| (s, *n)))
            .filter(|(s, _)| s.status_holds(status) && s.header_holds(headers))
            .map(|(_, n)| n.min(MAX_BODY_PREFIX))
            .max()
            .unwrap_or(0)
    }

    /// Classifies a response. `body_prefix` is the start of the decoded body:
    /// pass at most the first [`MAX_BODY_PREFIX`] bytes (more is allowed and
    /// ignored, at no cost). Returns the first matching signature.
    #[must_use]
    pub fn classify(
        &self,
        status: u16,
        headers: &Headers,
        body_prefix: &[u8],
    ) -> Option<Challenge> {
        let body = body_window(body_prefix, MAX_BODY_PREFIX);
        self.sigs
            .iter()
            .find(|s| s.matches(status, headers, body))
            .map(|s| Challenge {
                vendor: s.vendor.clone(),
                signature_id: s.id.clone(),
            })
    }
}

/// The tag on a flow classed as a challenge (plan 9.4, bn-175c); the filter
/// term `is:challenge` matches it.
pub const CHALLENGE_TAG: &str = "challenge";

/// The vendor tag of a challenge: `challenge:<vendor>` (bn-175c).
#[must_use]
pub fn vendor_tag(vendor: &str) -> String {
    format!("{CHALLENGE_TAG}:{vendor}")
}

/// Classifies a response with the bundled signatures only. See
/// [`Matcher::classify`].
#[must_use]
pub fn classify(status: u16, headers: &Headers, body_prefix: &[u8]) -> Option<Challenge> {
    Matcher::bundled().classify(status, headers, body_prefix)
}

fn sig(
    id: &str,
    vendor: &str,
    status: &[u16],
    header: Option<(&str, &str)>,
    body: Option<&str>,
    prefix_bytes: usize,
) -> Signature {
    Signature {
        id: id.to_owned(),
        vendor: vendor.to_owned(),
        status: Some(status.iter().copied().collect()),
        header: header.map(|(n, v)| HeaderMatch {
            name: n.to_owned(),
            value: v.to_owned(),
        }),
        body_prefix: body.map(str::to_owned),
        prefix_bytes,
    }
}

/// The bundled signature table, as data.
///
/// Each signature is limited to the statuses vendors serve a block or
/// interstitial with, because most of the markers also occur in the ordinary
/// (200) pages of a protected site.
///
/// What each keys on (every one has a positive fixture in
/// `tests/challenge.rs`):
///
/// - `cloudflare-mitigated`: status 403 or 503 and a `cf-mitigated:
///   challenge` header (interloper's header marker).
/// - `cloudflare-interstitial`: status 403 or 503 and, in the first 2 KiB, a
///   title that starts "Just a moment", `cf-browser-verification`,
///   `__cf_chl` or `/cdn-cgi/challenge-platform/` (interloper's body markers;
///   "just a moment" is required in the title, not anywhere).
/// - `akamai-reference`: status 403 and, in the first 1 KiB, "Access
///   Denied" followed by a `Reference #18.xxxx.xxxx.xxxx` id, or a link to
///   `errors.edgesuite.net`.
/// - `datadome-captcha`: status 403 and `captcha-delivery.com` or the
///   `var dd={` bootstrap in the first 4 KiB.
/// - `perimeterx-captcha`: status 403 or 429 and the `px-captcha` element
///   id, `window._pxAppId` or `_pxUuid` in the first 4 KiB.
/// - `imperva-incident`: status 403 or 503 and "Incapsula incident ID" or an
///   `/_Incapsula_Resource` script in the first 2 KiB.
///
/// Not covered: Imperva interstitials served with 200, and header-only
/// signals without a body marker for Akamai and `PerimeterX`. A site can add
/// them as signatures (bn-1jao).
#[must_use]
pub fn bundled_signatures() -> Vec<Signature> {
    vec![
        sig(
            "cloudflare-mitigated",
            "cloudflare",
            &[403, 503],
            Some(("cf-mitigated", "challenge")),
            None,
            DEFAULT_PREFIX_BYTES,
        ),
        sig(
            "cloudflare-interstitial",
            "cloudflare",
            &[403, 503],
            None,
            Some(
                r"<title[^>]{0,64}>\s*just a moment|cf-browser-verification|__cf_chl|/cdn-cgi/challenge-platform/",
            ),
            2048,
        ),
        sig(
            "akamai-reference",
            "akamai",
            &[403],
            None,
            Some(
                r"(?s)access denied.{0,512}reference\s*#\s*[0-9]+\.[0-9a-f]+\.[0-9]+\.[0-9a-f]+|errors\.edgesuite\.net",
            ),
            1024,
        ),
        sig(
            "datadome-captcha",
            "datadome",
            &[403],
            None,
            Some(r"captcha-delivery\.com|var\s+dd\s*=\s*\{"),
            4096,
        ),
        sig(
            "perimeterx-captcha",
            "perimeterx",
            &[403, 429],
            None,
            Some(r#"id\s*=\s*["']px-captcha["']|window\._pxAppId|_pxUuid\s*="#),
            4096,
        ),
        sig(
            "imperva-incident",
            "imperva",
            &[403, 503],
            None,
            Some(r"incapsula incident id|/_incapsula_resource\?"),
            2048,
        ),
    ]
}

/// The most signatures one source (the config file, or one script) adds
/// (bn-1jao).
pub const MAX_USER_PER_SOURCE: usize = 64;
/// The longest id or vendor a user signature may have, in bytes: the vendor
/// becomes the tag text `challenge:<vendor>` (bn-1jao).
pub const MAX_USER_NAME: usize = 32;

/// How many signatures all user sources together may add: what a
/// [`Matcher`] holds beside the bundled table.
#[must_use]
pub fn max_user_total() -> usize {
    MAX_SIGNATURES.saturating_sub(bundled_signatures().len())
}

/// Whether `id` is the id of a bundled signature.
#[must_use]
pub fn is_bundled_id(id: &str) -> bool {
    bundled_signatures().iter().any(|s| s.id == id)
}

/// Why a signature from the config file or a script is refused. These are
/// stricter than [`SignatureError`], because such signatures come from files
/// people share (bn-1jao).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UserSignatureError {
    /// An id or vendor that is empty, over [`MAX_USER_NAME`] bytes, or has a
    /// character outside lower-case letters, digits and `-`.
    #[error(
        "challenge signature {field} `{value}` must be 1 to {MAX_USER_NAME} bytes of a-z, 0-9 and `-` (it becomes the tag text `challenge:<vendor>`)"
    )]
    BadName {
        /// `id` or `vendor`.
        field: &'static str,
        /// The offending text, escaped.
        value: String,
    },
    /// A body pattern without a status set: every response of every status
    /// would be held to read its body.
    #[error(
        "challenge signature `{0}` reads the body, so it needs `status`: without one every response would wait for its body, whatever its status"
    )]
    BodyNeedsStatus(String),
    /// The core matcher refuses it (bad regex, size limit, header name,
    /// `prefix_bytes`, a signature that matches everything...).
    #[error(transparent)]
    Core(#[from] SignatureError),
}

impl Signature {
    /// The checks for a signature from a config file or a script, on top of
    /// what [`Matcher::compile`] checks: names in the tag alphabet, a status
    /// set for a body pattern, and the pattern compiled with the size limit.
    ///
    /// # Errors
    ///
    /// The first [`UserSignatureError`].
    pub fn check_user(&self) -> Result<(), UserSignatureError> {
        for (field, value) in [("id", &self.id), ("vendor", &self.vendor)] {
            let ok = !value.is_empty()
                && value.len() <= MAX_USER_NAME
                && value
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !ok {
                return Err(UserSignatureError::BadName {
                    field,
                    value: value.escape_default().take(80).collect(),
                });
            }
        }
        if self.body_prefix.is_some() && self.status.is_none() {
            return Err(UserSignatureError::BodyNeedsStatus(self.id.clone()));
        }
        Matcher::compile(std::slice::from_ref(self))?;
        Ok(())
    }

    /// True when this signature reads the body of every `200` response: it
    /// is legal, but each such response is held up to `prefix-wait-ms`.
    #[must_use]
    pub fn holds_every_200(&self) -> bool {
        self.body_prefix.is_some() && self.status.as_ref().is_some_and(|s| s.contains(&200))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_signatures_are_checked_harder_than_core_ones() {
        let mut s = Signature {
            id: "mine".into(),
            vendor: "acme".into(),
            status: Some([403].into()),
            header: None,
            body_prefix: Some("needle".into()),
            prefix_bytes: 64,
        };
        assert_eq!(s.check_user(), Ok(()));
        assert!(!s.holds_every_200());
        s.status = Some([200, 403].into());
        assert!(s.holds_every_200());
        s.status = None;
        assert!(matches!(
            s.check_user(),
            Err(UserSignatureError::BodyNeedsStatus(_))
        ));
        s.status = Some([403].into());
        for bad in ["", "Upper", "a_b", "a.b", &"x".repeat(33)] {
            s.vendor = bad.into();
            assert!(
                matches!(s.check_user(), Err(UserSignatureError::BadName { .. })),
                "{bad}"
            );
        }
        s.vendor = "acme".into();
        s.body_prefix = Some("(".into());
        assert!(matches!(s.check_user(), Err(UserSignatureError::Core(_))));
        s.body_prefix = Some("a{1000}{1000}".into());
        assert!(matches!(s.check_user(), Err(UserSignatureError::Core(_))));
        assert!(is_bundled_id("cloudflare-mitigated"));
        assert!(!is_bundled_id("mine"));
        assert!(max_user_total() > MAX_USER_PER_SOURCE);
    }

    fn base() -> Signature {
        Signature {
            id: "x".into(),
            vendor: "v".into(),
            status: None,
            header: None,
            body_prefix: Some("needle".into()),
            prefix_bytes: 64,
        }
    }

    #[test]
    fn bundled_compiles_and_has_every_vendor() {
        let m = Matcher::bundled();
        assert_eq!(m.len(), bundled_signatures().len());
        assert!(Matcher::compile(&bundled_signatures()).is_ok());
        let vendors: BTreeSet<_> = bundled_signatures().into_iter().map(|s| s.vendor).collect();
        for v in ["cloudflare", "akamai", "datadome", "perimeterx", "imperva"] {
            assert!(vendors.contains(v), "{v}");
        }
    }

    #[test]
    fn refuses_bad_signatures() {
        let mut s = base();
        s.body_prefix = None;
        assert!(matches!(
            Matcher::compile(&[s]),
            Err(SignatureError::NoMarker(_))
        ));

        let mut s = base();
        s.id = "Bad Id".into();
        assert!(matches!(
            Matcher::compile(&[s]),
            Err(SignatureError::BadName { .. })
        ));

        let mut s = base();
        s.prefix_bytes = MAX_BODY_PREFIX + 1;
        assert!(matches!(
            Matcher::compile(&[s]),
            Err(SignatureError::BadPrefixBytes { .. })
        ));

        let mut s = base();
        s.status = Some(BTreeSet::new());
        assert!(matches!(
            Matcher::compile(&[s]),
            Err(SignatureError::BadStatus(_))
        ));

        let mut s = base();
        s.body_prefix = Some("a*".into());
        assert!(matches!(
            Matcher::compile(&[s]),
            Err(SignatureError::MatchesEmpty(_))
        ));

        let mut s = base();
        s.body_prefix = Some("(unclosed".into());
        assert!(matches!(
            Matcher::compile(&[s]),
            Err(SignatureError::BadPattern { .. })
        ));

        let mut s = base();
        s.body_prefix = Some("(a{1000}){1000}".into());
        assert!(matches!(
            Matcher::compile(&[s]),
            Err(SignatureError::BadPattern { .. })
        ));

        let mut s = base();
        s.body_prefix = Some("x".repeat(MAX_PATTERN_LEN + 1));
        assert!(matches!(
            Matcher::compile(&[s]),
            Err(SignatureError::TooLong(_))
        ));

        assert!(matches!(
            Matcher::compile(&[base(), base()]),
            Err(SignatureError::DuplicateId(_))
        ));

        let many: Vec<Signature> = (0..=MAX_SIGNATURES)
            .map(|i| Signature {
                id: format!("s{i}"),
                ..base()
            })
            .collect();
        assert!(matches!(
            Matcher::compile(&many),
            Err(SignatureError::TooMany { .. })
        ));
    }

    #[test]
    fn header_glob_and_user_signature() {
        let mut s = base();
        s.body_prefix = None;
        s.status = Some([403].into());
        s.header = Some(HeaderMatch {
            name: "X-Block".into(),
            value: "re??on*".into(),
        });
        let m = Matcher::compile(&[s]).expect("compiles");
        let h: Headers = std::iter::once(("x-BLOCK", " REASON: bots ")).collect();
        assert!(m.classify(403, &h, b"").is_some());
        assert!(m.classify(200, &h, b"").is_none());
        let h: Headers = std::iter::once(("x-block", "other")).collect();
        assert!(m.classify(403, &h, b"").is_none());
    }

    #[test]
    fn user_signature_replaces_bundled_by_id() {
        let mut s = base();
        s.id = "akamai-reference".into();
        s.vendor = "akamai".into();
        let m = Matcher::bundled_with(&[s]).expect("compiles");
        assert_eq!(m.len(), bundled_signatures().len());
        let h = Headers::default();
        assert!(m.classify(200, &h, b"a needle").is_some());
        assert!(
            m.classify(403, &h, b"Access Denied Reference #18.1.2.3")
                .is_none()
        );
    }

    #[test]
    fn body_window_is_capped() {
        let big = vec![b'a'; 20 * 1024 * 1024];
        assert_eq!(body_window(&big, usize::MAX).len(), MAX_BODY_PREFIX);
        assert_eq!(body_window(&big, 10).len(), 10);
        assert_eq!(body_window(b"abc", 10).len(), 3);
    }

    #[test]
    fn statuses_and_prefix_wanted_follow_the_signatures() {
        let m = Matcher::bundled();
        assert!(m.may_match_status(403));
        assert!(m.may_match_status(503));
        assert!(m.may_match_status(429));
        for ordinary in [200, 204, 301, 304, 404, 500] {
            assert!(!m.may_match_status(ordinary), "{ordinary}");
            assert_eq!(m.body_prefix_wanted(ordinary, &Headers::default()), 0);
        }
        // DataDome and PerimeterX read 4 KiB on a 403.
        assert_eq!(m.body_prefix_wanted(403, &Headers::default()), 4096);
        assert_eq!(m.body_prefix_wanted(503, &Headers::default()), 2048);

        let mut header_only = base();
        header_only.body_prefix = None;
        header_only.header = Some(HeaderMatch {
            name: "x-block".into(),
            value: "*".into(),
        });
        let mut both = base();
        both.id = "y".into();
        both.status = Some([418].into());
        both.header = Some(HeaderMatch {
            name: "x-gate".into(),
            value: "on".into(),
        });
        both.prefix_bytes = 100;
        let m = Matcher::compile(&[header_only, both]).expect("compiles");
        assert!(m.may_match_status(200));
        assert_eq!(m.body_prefix_wanted(418, &Headers::default()), 0);
        let gated: Headers = std::iter::once(("X-Gate", "on")).collect();
        assert_eq!(m.body_prefix_wanted(418, &gated), 100);
        assert!(Matcher::default().is_empty());
        assert!(!Matcher::default().may_match_status(403));
        assert_eq!(vendor_tag("akamai"), "challenge:akamai");
    }

    #[test]
    fn signature_round_trips_as_data() {
        let json = r#"{"id":"s","vendor":"v","status":[403],"body_prefix":"x"}"#;
        let s: Signature = serde_json::from_str(json).expect("parses");
        assert_eq!(s.prefix_bytes, DEFAULT_PREFIX_BYTES);
        assert!(serde_json::from_str::<Signature>(r#"{"id":"s","vendor":"v","bogus":1}"#).is_err());
    }
}
