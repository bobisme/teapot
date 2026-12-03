//! Each session's own identity values, masked before a comparison
//! (bn-28z2).
//!
//! A page that names the user who asks for it (a profile, a "signed in as"
//! header) differs between two users in that name and nothing else. That
//! is what correct access control looks like, so it must not read as
//! `same` (the reference's answer seen by the candidate) nor be hidden as
//! a plain `different`. [`Identity`] holds what is known of one session's
//! identity: user names, e-mail addresses, user ids. The caller derives
//! them (`teapot-engine::authz::identity`); this module only masks and
//! classifies.
//!
//! # Masking
//!
//! [`Masker`] replaces every occurrence of either session's values, in
//! every answer (the references and the candidate), with one sentinel
//! chosen per comparison ([`free_sentinel`]: [`SENTINEL_PREFIX`] and a
//! counter) that occurs in none of the compared bodies (in any case), for text and
//! numbers alike, so the target's own bytes never pass for a masked value.
//! When the answers hold every one of [`MAX_SENTINELS`], the comparison
//! decides no identity class. Both users' values take the same sentinel,
//! so a page that differs only in whose name it shows masks to the same
//! text for both. Matching ignores ASCII case and needs a word
//! boundary on each side of the value where the value starts or ends with a
//! letter or digit (`jim` is masked in `jim@example.test`, not in
//! `jimmy`); the longest value is taken first and matches do not overlap. An
//! e-mail address is also matched with `@` written `%40`.
//!
//! Each match is counted by whose value it was: the reference's only, the
//! candidate's only, or both sessions' (a value both share proves nothing
//! either way). [`Hits`] carries the counts as flags. A byte form that
//! stands for values of both sessions without being one value both have
//! (one session's e-mail `a@b.test`, whose `%40` form is the other's
//! literal value `a%40b.test`) is ambiguous (review cr-2htawl of bn-28z2):
//! never first-wins, its match is neither side's ([`Hits::ambiguous`]), so
//! it gives no leak on its own and the comparison is partial, never
//! clean.
//!
//! # Bounds
//!
//! At most [`MAX_VALUES`] values per session (declared ones first: they
//! always fit). A usable new value past the cap is [`Added::Capped`] and
//! leaves the identity [`Identity::truncated`], as does a source dropped
//! at a size bound ([`Identity::mark_truncated`]); a duplicate or an
//! unusable value is [`Added::Skipped`] and does not. A comparison with a
//! truncated identity on either side is `identity-partial` (review
//! cr-2htawl of bn-28z2, bn-cp2b): the dropped value may be the one that
//! names the user. Each value is [`MIN_VALUE`] to
//! [`MAX_VALUE`] bytes ([`MIN_NUMBER`] digits for an all-digit value), and
//! at most [`MAX_HITS`] matches per body; the rest of a body is left as it
//! is and [`Hits::partial`] says so. The work is one pass over each body
//! (review cr-2htawl of bn-28z2): one automaton holds every value, its
//! `%40` form and the sentinels, ASCII case ignored, and the [`Scan`] of a
//! body (its match spans and the sentinels it holds) serves every mask of
//! it ([`Masker::mask`], [`Masker::mask_own`], [`Masker::mask_own_any`])
//! and the choice of the sentinel ([`free_sentinel`]); nothing searches a
//! body again. A scan reads at most [`MAX_RAW_MATCHES`] raw matches and
//! costs [`scan_steps`] of the comparison's `crate::diff::Budget`
//! ([`SCAN_BYTES_PER_STEP`] bytes a step), charged before it runs; when the
//! budget cannot cover it, the body is not read and the scan is partial,
//! never clean.
//!
//! # No value leaves
//!
//! An identity value is never shown: [`Identity`]'s `Debug` prints the
//! number of values only, and nothing here returns a value or a masked
//! body to the caller of `classify`.

use aho_corasick::{AhoCorasick, MatchKind};

use crate::diff::Budget;

/// The most values kept per session.
pub const MAX_VALUES: usize = 16;
/// The shortest value kept, in bytes.
pub const MIN_VALUE: usize = 3;
/// The fewest digits an all-digit value needs (a short number is too
/// common to mean a user).
pub const MIN_NUMBER: usize = 5;
/// The longest value kept, in bytes.
pub const MAX_VALUE: usize = 256;
/// The most matches masked in one body.
pub const MAX_HITS: usize = 4096;
/// The start of every sentinel ([`sentinel`]).
pub const SENTINEL_PREFIX: &str = "teapot_identity_";
/// The most sentinels tried for one comparison; when every one is in a
/// compared body, the identity pass decides nothing.
pub const MAX_SENTINELS: usize = 8;

/// Sentinel number `n`: [`SENTINEL_PREFIX`], `n`, `_`.
///
/// It is one token to the similarity (letters, digits and `_` only: `crate::diff::similarity`),
/// and no proper suffix of it is a prefix of it, so its occurrences in a
/// masked body never overlap and are exactly the masked values.
#[must_use]
pub fn sentinel(n: usize) -> Vec<u8> {
    format!("{SENTINEL_PREFIX}{n}_").into_bytes()
}

/// Words that are never anyone's identity.
const NOT_IDENTITY: &[&str] = &["null", "true", "false", "none", "undefined", "nil"];

/// What is known of one session's identity: its values, lowercased, each
/// with where it came from.
///
/// A *declared* value is one the operator asserted for the session (its
/// declared identity list: the caller decides,
/// `teapot-engine::authz::identity`). Any other value is *derived* (a
/// token's claims, a "who am I" answer, a login macro's literal): the
/// target can put it there, so it feeds the leak signal and never proves
/// `own-data` (review cr-uxh733 of bn-28z2).
///
/// It is *truncated* when a usable value was refused because the identity
/// was full ([`Added::Capped`]), or the caller dropped a source at a size
/// bound ([`Identity::mark_truncated`]): a value it does not hold may be
/// the one that names the user, so a comparison with it is partial, never
/// clean (review cr-2htawl of bn-28z2).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Identity {
    values: Vec<String>,
    /// Parallel to `values`: declared by the operator.
    declared: Vec<bool>,
    truncated: bool,
}

/// What adding one value did ([`Identity::push`], [`Identity::declare`]).
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    /// The value is now held (new, or a derived value now declared).
    New,
    /// Nothing changed: the value is held already, or is not usable.
    Skipped,
    /// A usable, new value was refused: the identity is full
    /// ([`MAX_VALUES`]) and is now truncated.
    Capped,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never a value (module doc).
        f.debug_struct("Identity")
            .field("values", &self.values.len())
            .field("declared", &self.declared())
            .field("truncated", &self.truncated)
            .finish()
    }
}

impl Identity {
    /// The usable values of `values` (see [`Identity::usable`]), at most
    /// [`MAX_VALUES`], duplicates (ignoring case) dropped.
    #[must_use]
    pub fn new<I, S>(values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut out = Self::default();
        for v in values {
            if out.push(v.as_ref()) == Added::Capped {
                break;
            }
        }
        out
    }

    /// The usable `declared` values as declared, then the usable `derived`
    /// ones; at most [`MAX_VALUES`] in all.
    #[must_use]
    pub fn of<I, J, S, T>(declared: I, derived: J) -> Self
    where
        I: IntoIterator<Item = S>,
        J: IntoIterator<Item = T>,
        S: AsRef<str>,
        T: AsRef<str>,
    {
        let mut out = Self::default();
        for v in declared {
            if out.declare(v.as_ref()) == Added::Capped {
                break;
            }
        }
        for v in derived {
            if out.push(v.as_ref()) == Added::Capped {
                break;
            }
        }
        out
    }

    /// Adds a derived `value` when it is usable, new and there is room. A
    /// usable new value past [`MAX_VALUES`] is [`Added::Capped`] and makes
    /// the identity truncated.
    pub fn push(&mut self, value: &str) -> Added {
        self.add(value, false)
    }

    /// Adds a declared `value` (the operator asserted it) when it is usable
    /// and there is room; a value already there as derived becomes
    /// declared ([`Added::New`]). Declare first: a full identity takes
    /// nothing more ([`Added::Capped`], truncated).
    pub fn declare(&mut self, value: &str) -> Added {
        self.add(value, true)
    }

    /// Adds `other`'s values as derived (a declared value of `other` too:
    /// the caller decides what `self` was told), and its truncation.
    /// [`Added::Capped`] when one of them was refused.
    pub fn extend_derived(&mut self, other: &Self) -> Added {
        self.truncated |= other.truncated;
        let mut out = Added::Skipped;
        for v in &other.values {
            match self.push(v) {
                Added::Capped => return Added::Capped,
                Added::New => out = Added::New,
                Added::Skipped => {}
            }
        }
        out
    }

    /// Marks the identity truncated: the caller dropped a source of values
    /// at a size bound (a token past its decode limit, an answer cut at its
    /// read limit), so a value it would have given may be missing.
    pub const fn mark_truncated(&mut self) {
        self.truncated = true;
    }

    /// Whether a value may be missing ([`Added::Capped`],
    /// [`Identity::mark_truncated`]): a comparison with this identity is
    /// partial.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }

    fn add(&mut self, value: &str, declared: bool) -> Added {
        let value = value.trim();
        if !Self::usable(value) {
            return Added::Skipped;
        }
        let lower = value.to_ascii_lowercase();
        if let Some(i) = self.values.iter().position(|v| *v == lower) {
            let Some(flag) = self.declared.get_mut(i) else {
                return Added::Skipped;
            };
            let upgraded = declared && !*flag;
            *flag |= declared;
            return if upgraded { Added::New } else { Added::Skipped };
        }
        if self.values.len() >= MAX_VALUES {
            self.truncated = true;
            return Added::Capped;
        }
        self.values.push(lower);
        self.declared.push(declared);
        Added::New
    }

    /// Whether `value` can be an identity value: [`MIN_VALUE`] to
    /// [`MAX_VALUE`] bytes, no control character, at least one letter or
    /// digit, [`MIN_NUMBER`] digits when it is all digits, and not a word
    /// like `null`.
    #[must_use]
    pub fn usable(value: &str) -> bool {
        let len = value.len();
        if !(MIN_VALUE..=MAX_VALUE).contains(&len)
            || value.chars().any(char::is_control)
            || !value.chars().any(char::is_alphanumeric)
            || NOT_IDENTITY.iter().any(|w| w.eq_ignore_ascii_case(value))
        {
            return false;
        }
        !value.bytes().all(|b| b.is_ascii_digit()) || len >= MIN_NUMBER
    }

    /// The number of values.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.values.len()
    }

    /// True with no value.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// The number of declared values.
    #[must_use]
    pub fn declared(&self) -> usize {
        self.declared.iter().filter(|d| **d).count()
    }

    /// True when `value` is usable and one of the values (either kind,
    /// ignoring case).
    #[must_use]
    pub fn holds(&self, value: &str) -> bool {
        let value = value.trim();
        Self::usable(value) && self.has(&value.to_ascii_lowercase())
    }

    /// Whether `value` is a usable value this identity does not hold: one
    /// a source left unread would have added (review cr-2htawl of
    /// bn-28z2: a bound that drops such a value makes the identity
    /// truncated; a duplicate or an unusable value does not).
    #[must_use]
    pub fn lacks(&self, value: &str) -> bool {
        let value = value.trim();
        Self::usable(value) && !self.has(&value.to_ascii_lowercase())
    }

    fn has(&self, lower: &str) -> bool {
        self.values.iter().any(|v| v == lower)
    }

    fn is_declared(&self, lower: &str) -> bool {
        self.values
            .iter()
            .zip(&self.declared)
            .any(|(v, d)| *d && v == lower)
    }
}

/// One session of a comparison ([`Masker::mask_own`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The reference session.
    Reference,
    /// The candidate session.
    Candidate,
}

/// Whose value a match was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owner {
    Reference,
    Candidate,
    Shared,
    /// One byte form of values of both sessions that is not one value both
    /// have (module doc): whose it is cannot be told.
    Ambiguous,
}

/// No `Debug`: the needle is a value (module doc).
#[derive(Clone)]
struct Pattern {
    /// Lowercase.
    needle: Vec<u8>,
    owner: Owner,
    /// The owner declared it (never for a shared value).
    declared: bool,
}

/// What masking one body found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "four independent findings of one pass, not a state"
)]
pub struct Hits {
    /// A value only the reference session has.
    pub reference: bool,
    /// A value only the candidate session has.
    pub candidate: bool,
    /// A value both sessions have.
    pub shared: bool,
    /// A byte form whose owner cannot be told (module doc): the
    /// comparison is partial, and it is no leak on its own.
    pub ambiguous: bool,
    /// [`MAX_HITS`] was reached: the rest of the body was not masked.
    pub partial: bool,
}

impl Hits {
    /// Any match.
    #[must_use]
    pub const fn any(self) -> bool {
        self.reference || self.candidate || self.shared || self.ambiguous
    }

    /// Both bodies' findings together.
    #[must_use]
    pub const fn or(self, other: Self) -> Self {
        Self {
            reference: self.reference || other.reference,
            candidate: self.candidate || other.candidate,
            shared: self.shared || other.shared,
            ambiguous: self.ambiguous || other.ambiguous,
            partial: self.partial || other.partial,
        }
    }

    const fn note(&mut self, owner: Owner) {
        match owner {
            Owner::Reference => self.reference = true,
            Owner::Candidate => self.candidate = true,
            Owner::Shared => self.shared = true,
            Owner::Ambiguous => self.ambiguous = true,
        }
    }
}

/// Body bytes per step charged to the comparison's [`Budget`] for one
/// identity scan (review cr-2htawl of bn-28z2).
///
/// The budget counts a step
/// per token the similarity hashes (a word of a few bytes); one pass of the
/// single automaton over 64 bytes costs less than that, so a body at
/// `MAX_COMPARE_BODY` (1 MiB) costs 16,385 steps, far inside the default
/// `DiffLimits::max_steps` (20,000,000).
pub const SCAN_BYTES_PER_STEP: usize = 64;

/// The most raw matches (overlapping, boundary-rejected ones included) one
/// scan reads; past it the scan stops and is partial.
pub const MAX_RAW_MATCHES: usize = 4 * MAX_HITS;

/// The steps one scan of `len` bytes costs ([`SCAN_BYTES_PER_STEP`]).
#[must_use]
pub const fn scan_steps(len: usize) -> u64 {
    (len / SCAN_BYTES_PER_STEP) as u64 + 1
}

#[cfg(test)]
thread_local! {
    /// Scans run on this thread (tests count them: each body once).
    static SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The scans run on this thread so far (tests only).
#[cfg(test)]
pub(crate) fn scans_on_this_thread() -> usize {
    SCANS.with(std::cell::Cell::get)
}

/// Masks the values of two sessions (module doc).
///
/// One automaton holds every pattern (each value, its `%40` form, and the
/// sentinels), ASCII case ignored, so a body is read once
/// ([`Masker::scan`]) and every mask of it reuses that [`Scan`] (review
/// cr-2htawl of bn-28z2: no body is searched once per pattern or per mask).
#[derive(Clone)]
pub struct Masker {
    /// Longest first; pattern `i` is the automaton's pattern `i`, and the
    /// sentinels follow them.
    patterns: Vec<Pattern>,
    matcher: AhoCorasick,
}

impl std::fmt::Debug for Masker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never a value (module doc).
        f.debug_struct("Masker")
            .field("patterns", &self.patterns.len())
            .finish_non_exhaustive()
    }
}

/// What one scan of one body found: the matches taken and the sentinels
/// seen. Offsets only, never a value.
#[derive(Debug, Clone, Default)]
pub struct Scan {
    /// (start, end, pattern) of each match taken, by start.
    taken: Vec<(usize, usize, usize)>,
    hits: Hits,
    /// Bit `n`: sentinel `n` is in the body (ASCII case ignored: a free
    /// sentinel is free in every case).
    sentinels: u32,
}

impl Scan {
    /// What the scan found.
    #[must_use]
    pub const fn hits(&self) -> Hits {
        self.hits
    }

    /// A scan that did not run: the budget could not cover it. Partial,
    /// and every sentinel counts as seen, so nothing is decided from it.
    const fn cut() -> Self {
        Self {
            taken: Vec::new(),
            hits: Hits {
                reference: false,
                candidate: false,
                shared: false,
                ambiguous: false,
                partial: true,
            },
            sentinels: u32::MAX,
        }
    }
}

/// The first of [`MAX_SENTINELS`] sentinels in none of the scanned bodies;
/// `None` when the target's answers hold every one.
#[must_use]
pub fn free_sentinel(scans: &[&Scan]) -> Option<Vec<u8>> {
    let seen = scans.iter().fold(0_u32, |all, s| all | s.sentinels);
    (0..MAX_SENTINELS)
        .find(|n| seen & (1_u32 << n) == 0)
        .map(sentinel)
}

const fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

impl Masker {
    /// A masker for the reference's and the candidate's values; `None`
    /// when neither has one.
    #[must_use]
    pub fn new(reference: &Identity, candidate: &Identity) -> Option<Self> {
        let mut patterns: Vec<Pattern> = Vec::new();
        let mut add = |value: &str, owner: Owner, declared: bool| {
            let mut forms = vec![value.to_owned()];
            if value.contains('@') {
                forms.push(value.replace('@', "%40"));
            }
            for form in forms {
                // One byte form of two owners' values: whose a match is
                // cannot be told (module doc; never first-wins).
                if let Some(p) = patterns.iter_mut().find(|p| p.needle == form.as_bytes()) {
                    if p.owner != owner {
                        p.owner = Owner::Ambiguous;
                        p.declared = false;
                    }
                    continue;
                }
                patterns.push(Pattern {
                    needle: form.into_bytes(),
                    owner,
                    declared,
                });
            }
        };
        // A value both have is shared, unless one session declared it and
        // the other only derived it (from a token or an answer the target
        // controls): then it is the declaring session's, so the other's
        // answers holding it still read as a leak.
        for v in &reference.values {
            let owner = if candidate.has(v) {
                match (reference.is_declared(v), candidate.is_declared(v)) {
                    (true, false) => Owner::Reference,
                    (false, true) => Owner::Candidate,
                    _ => Owner::Shared,
                }
            } else {
                Owner::Reference
            };
            let declared = match owner {
                Owner::Reference => reference.is_declared(v),
                Owner::Candidate => candidate.is_declared(v),
                Owner::Shared | Owner::Ambiguous => false,
            };
            add(v, owner, declared);
        }
        for v in &candidate.values {
            if !reference.has(v) {
                add(v, Owner::Candidate, candidate.is_declared(v));
            }
        }
        if patterns.is_empty() {
            return None;
        }
        patterns.sort_by_key(|p| std::cmp::Reverse(p.needle.len()));
        let needles: Vec<Vec<u8>> = patterns
            .iter()
            .map(|p| p.needle.clone())
            .chain((0..MAX_SENTINELS).map(sentinel))
            .collect();
        // Every match, overlapping ones too (`Standard`): a longer value
        // the boundary rule rejects never hides a shorter one inside it.
        // At most 2 x 2 x MAX_VALUES patterns of at most MAX_VALUE bytes,
        // plus the sentinels: far under the automaton's limits, so the
        // build cannot fail on these inputs.
        let matcher = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(&needles)
            .ok()?;
        Some(Self { patterns, matcher })
    }

    /// Reads `body` once for every pattern, charging [`scan_steps`] of its
    /// length to `budget` first. When the budget
    /// cannot cover it, nothing is read and the scan is partial (never
    /// clean). A match must stand at a word boundary where the value does;
    /// the longest values are taken first, matches never overlap, and at
    /// most [`MAX_HITS`] are taken (partial past it).
    pub fn scan(&self, body: &[u8], budget: &mut Budget) -> Scan {
        if !budget.spend(scan_steps(body.len())) {
            return Scan::cut();
        }
        #[cfg(test)]
        SCANS.with(|c| c.set(c.get() + 1));
        let mut out = Scan::default();
        // (pattern, start, end) of each match at a word boundary.
        let mut valid: Vec<(usize, usize, usize)> = Vec::new();
        let mut raw = 0_usize;
        for m in self.matcher.find_overlapping_iter(body) {
            let id = m.pattern().as_usize();
            let Some(p) = self.patterns.get(id) else {
                if let Some(bit) = id
                    .checked_sub(self.patterns.len())
                    .and_then(|n| u32::try_from(n).ok())
                    .and_then(|n| 1_u32.checked_shl(n))
                {
                    out.sentinels |= bit;
                }
                continue;
            };
            raw += 1;
            if raw > MAX_RAW_MATCHES {
                // Stop reading: what follows was not looked at.
                out.hits.partial = true;
                out.sentinels = u32::MAX;
                break;
            }
            let (at, end) = (m.start(), m.end());
            let first = p.needle.first().copied().is_some_and(is_word);
            let last = p.needle.last().copied().is_some_and(is_word);
            let before = at
                .checked_sub(1)
                .and_then(|b| body.get(b))
                .copied()
                .is_some_and(is_word);
            let after = body.get(end).copied().is_some_and(is_word);
            if (first && before) || (last && after) {
                continue;
            }
            valid.push((id, at, end));
        }
        // Longest values first (the pattern order), each at its earliest
        // place first.
        valid.sort_unstable_by_key(|&(id, at, _)| (id, at));
        let mut covered: Vec<bool> = Vec::new();
        for (id, at, end) in valid {
            if out.taken.len() >= MAX_HITS {
                out.hits.partial = true;
                break;
            }
            if covered.is_empty() {
                covered = vec![false; body.len()];
            }
            let Some(span) = covered.get_mut(at..end) else {
                continue;
            };
            if span.iter().any(|c| *c) {
                continue;
            }
            span.fill(true);
            out.taken.push((at, end, id));
            if let Some(p) = self.patterns.get(id) {
                out.hits.note(p.owner);
            }
        }
        out.taken.sort_unstable_by_key(|t| t.0);
        out
    }

    /// `body` (the one `scan` read) with every value replaced by
    /// `sentinel`. The caller chooses a sentinel that is in no compared
    /// body ([`free_sentinel`]), so every sentinel in the result is a
    /// value.
    #[must_use]
    pub fn mask(&self, body: &[u8], scan: &Scan, sentinel: &[u8]) -> Vec<u8> {
        self.mask_where(body, scan, sentinel, |_| true).0
    }

    /// `body` (the one `scan` read) with only `side`'s own declared values
    /// (those the other session does not have, and the operator asserted)
    /// replaced by `sentinel`; a shared value, a derived one and the other
    /// side's stay as they are. The matches are the ones [`Masker::mask`]
    /// takes, so a shared value still hides a shorter value inside it.
    ///
    /// The own-data proof (bn-28z2, review cr-uxh733): when the reference
    /// masked for [`Side::Reference`] and the candidate masked for
    /// [`Side::Candidate`] are the same bytes, every sentinel stands for a
    /// declared reference-only value on one side and a declared
    /// candidate-only value at the same place on the other, and every other
    /// value is at the same place on both. With the masked body, the
    /// number of values replaced.
    #[must_use]
    pub fn mask_own(
        &self,
        body: &[u8],
        scan: &Scan,
        sentinel: &[u8],
        side: Side,
    ) -> (Vec<u8>, usize) {
        let owner = Self::owner(side);
        self.mask_where(body, scan, sentinel, |p| p.owner == owner && p.declared)
    }

    /// As [`Masker::mask_own`], with derived values too. Never a proof:
    /// it only tells that the answers would be own data had the operator
    /// declared the identities (the `identity-undeclared` reason).
    #[must_use]
    pub fn mask_own_any(
        &self,
        body: &[u8],
        scan: &Scan,
        sentinel: &[u8],
        side: Side,
    ) -> (Vec<u8>, usize) {
        let owner = Self::owner(side);
        self.mask_where(body, scan, sentinel, |p| p.owner == owner)
    }

    const fn owner(side: Side) -> Owner {
        match side {
            Side::Reference => Owner::Reference,
            Side::Candidate => Owner::Candidate,
        }
    }

    /// `body` with the scan's matches whose pattern `replace` picks
    /// replaced by `sentinel`, and how many: one copy, no search.
    fn mask_where(
        &self,
        body: &[u8],
        scan: &Scan,
        sentinel: &[u8],
        replace: impl Fn(&Pattern) -> bool,
    ) -> (Vec<u8>, usize) {
        let mut out = Vec::with_capacity(body.len());
        let mut from = 0;
        let mut replaced = 0;
        for &(at, end, id) in &scan.taken {
            if !self.patterns.get(id).is_some_and(&replace) || at < from {
                continue;
            }
            out.extend_from_slice(body.get(from..at).unwrap_or_default());
            out.extend_from_slice(sentinel);
            from = end;
            replaced += 1;
        }
        out.extend_from_slice(body.get(from..).unwrap_or_default());
        (out, replaced)
    }

    /// One short text of a structured answer (a JSON key or a leaf value,
    /// bn-2xgm) read once, as [`Masker::scan`] reads a body (the same
    /// budget, the same matches): the text with every value replaced by
    /// `sentinel`, what it holds, and whose value the whole text is when it
    /// is exactly one value (ASCII case ignored) and nothing else. Never a
    /// value.
    pub fn field(&self, text: &[u8], sentinel: &[u8], budget: &mut Budget) -> Field {
        let scan = self.scan(text, budget);
        let pattern = match scan.taken.as_slice() {
            [(0, end, id)] if *end == text.len() => self.patterns.get(*id),
            _ => None,
        };
        let whole = pattern.map(|p| match p.owner {
            Owner::Reference => Whose::Reference,
            Owner::Candidate => Whose::Candidate,
            Owner::Shared => Whose::Shared,
            Owner::Ambiguous => Whose::Ambiguous,
        });
        Field {
            masked: self.mask(text, &scan, sentinel),
            hits: scan.hits(),
            whole,
            // Review cr-2jh1ud of bn-2xgm: whether the operator declared
            // the whole value (a derived one is the target's word).
            declared: pattern.is_some_and(|p| p.declared),
        }
    }
}

/// Whose value a whole field is ([`Masker::field`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whose {
    /// A value only the reference session has.
    Reference,
    /// A value only the candidate session has.
    Candidate,
    /// A value both sessions have.
    Shared,
    /// A byte form of values of both sessions (module doc).
    Ambiguous,
}

/// One field read by [`Masker::field`]. No `Debug` of a value: the masked
/// text holds none.
#[derive(Debug, Clone)]
pub struct Field {
    /// The text with every value replaced by the sentinel.
    pub masked: Vec<u8>,
    /// What the text holds.
    pub hits: Hits,
    /// Whose value the whole text is, when it is exactly one value.
    pub whole: Option<Whose>,
    /// The whole value was declared by the operator for its session
    /// (review cr-2jh1ud of bn-2xgm): `false` for a derived value (a
    /// token's claims, a login macro's literal, a "who am I" answer: what
    /// the target can set), a shared or an ambiguous one, and when
    /// `whole` is `None`.
    pub declared: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget() -> Budget {
        Budget::new(u64::MAX)
    }

    fn masked(m: &Masker, body: &str) -> (String, Hits) {
        let scan = m.scan(body.as_bytes(), &mut budget());
        let out = m.mask(body.as_bytes(), &scan, b"<id>");
        (String::from_utf8(out).expect("utf-8"), scan.hits())
    }

    #[test]
    fn only_usable_values_are_kept_and_debug_shows_no_value() {
        let id = Identity::new([
            "jim@juice-sh.op",
            "JIM@juice-sh.op",
            "jo",
            "1234",
            "12345",
            "null",
            "---",
            "bad\nvalue",
            "jim",
        ]);
        assert_eq!(id.len(), 3, "{id:?}");
        let shown = format!("{id:?}");
        assert!(!shown.contains("jim"), "{shown}");
        let many = Identity::new((0..100).map(|n| format!("user-{n}")));
        assert_eq!(many.len(), MAX_VALUES);
        assert!(Identity::new(Vec::<String>::new()).is_empty());
    }

    #[test]
    fn both_users_values_take_one_placeholder_at_word_boundaries() {
        let jim = Identity::new(["jim", "jim@juice-sh.op"]);
        let bender = Identity::new(["bender", "bender@juice-sh.op"]);
        let m = Masker::new(&jim, &bender).expect("values");
        let (a, ha) = masked(&m, "<p>Jim@juice-sh.op</p> jimmy jim");
        let (b, hb) = masked(&m, "<p>bender@juice-sh.op</p> jimmy bender");
        assert_eq!(a, "<p><id></p> jimmy <id>");
        assert_eq!(a, b);
        assert!(ha.reference && !ha.candidate && !ha.shared, "{ha:?}");
        assert!(hb.candidate && !hb.reference, "{hb:?}");
        // `%40` for `@` in a URL.
        let (c, hc) = masked(&m, "/u?e=jim%40juice-sh.op&x=1");
        assert_eq!(c, "/u?e=<id>&x=1");
        assert!(hc.reference);
    }

    #[test]
    fn a_shared_value_is_masked_and_counted_apart() {
        let a = Identity::new(["acme-corp", "100234"]);
        let b = Identity::new(["acme-corp", "100777"]);
        let m = Masker::new(&a, &b).expect("values");
        let (out, hits) = masked(&m, r#"{"org":"acme-corp","id":100234}"#);
        assert_eq!(out, r#"{"org":"<id>","id":<id>}"#);
        assert!(hits.shared && hits.reference && !hits.candidate, "{hits:?}");
        assert!(Masker::new(&Identity::default(), &Identity::default()).is_none());
    }

    #[test]
    fn matches_are_bounded_and_the_rest_is_left() {
        let a = Identity::new(["alice"]);
        let m = Masker::new(&a, &Identity::default()).expect("values");
        let body = "alice ".repeat(MAX_HITS + 10);
        let (text, hits) = masked(&m, &body);
        assert!(hits.partial);
        assert_eq!(text.matches("<id>").count(), MAX_HITS);
        assert_eq!(text.matches("alice").count(), 10);
    }

    #[test]
    fn mask_own_replaces_only_that_sides_own_declared_values() {
        let a = Identity::of(["alice", "acme"], ["a-token-sub"]);
        let b = Identity::of(["bob", "acme"], Vec::<String>::new());
        let m = Masker::new(&a, &b).expect("values");
        let body = b"acme: alice, bob";
        let scan = m.scan(body, &mut budget());
        let mine =
            |side| String::from_utf8(m.mask_own(body, &scan, b"<id>", side).0).expect("utf-8");
        assert_eq!(mine(Side::Reference), "acme: <id>, bob");
        assert_eq!(mine(Side::Candidate), "acme: alice, <id>");
        assert_eq!(masked(&m, "acme: alice, bob").0, "<id>: <id>, <id>");
        // A derived value is never replaced for the proof, only for the
        // undeclared hint.
        let token = b"a-token-sub";
        let scan = m.scan(token, &mut budget());
        assert_eq!(m.mask_own(token, &scan, b"<id>", Side::Reference).0, token);
        assert_eq!(
            m.mask_own_any(token, &scan, b"<id>", Side::Reference),
            (b"<id>".to_vec(), 1)
        );
    }

    #[test]
    fn a_value_one_side_declared_and_the_other_only_derived_is_the_declarers() {
        // bob's token says alice's id: alice's id in bob's answer is still
        // alice's, and a declared value is kept before derived ones.
        let alice = Identity::of(["victim-90001"], Vec::<String>::new());
        let bob = Identity::of(["bob"], ["victim-90001"]);
        assert_eq!((bob.len(), bob.declared()), (2, 1));
        let m = Masker::new(&alice, &bob).expect("values");
        let (_, hits) = masked(&m, "user: victim-90001");
        assert!(hits.reference && !hits.shared, "{hits:?}");
        let mut both = Identity::new(["victim-90001"]);
        assert_eq!(
            both.declare("VICTIM-90001"),
            Added::New,
            "a derived value becomes declared"
        );
        assert_eq!(both.declared(), 1);
    }

    #[test]
    fn the_sentinel_is_one_no_body_holds() {
        let m = Masker::new(&Identity::new(["alice"]), &Identity::default()).expect("values");
        let free = |bodies: &[&[u8]]| {
            let scans: Vec<Scan> = bodies.iter().map(|b| m.scan(b, &mut budget())).collect();
            free_sentinel(&scans.iter().collect::<Vec<_>>())
        };
        let first = sentinel(0);
        assert_eq!(free(&[b"a", b"b"]), Some(first.clone()));
        let mut held = b"x ".to_vec();
        held.extend_from_slice(&first);
        assert_eq!(free(&[b"a", &held]), Some(sentinel(1)));
        // Any case: a free sentinel is free in every case.
        let upper = held.to_ascii_uppercase();
        assert_eq!(free(&[b"a", &upper]), Some(sentinel(1)));
        let all: Vec<u8> = (0..MAX_SENTINELS).flat_map(sentinel).collect();
        assert_eq!(free(&[&all]), None);
    }

    /// Review cr-2htawl of bn-28z2: one scan per body finds a mixed-case
    /// value and a `%40` e-mail, still rejects a match inside a word, and
    /// a longer value the boundary rejects never hides a shorter one.
    #[test]
    fn one_scan_finds_any_case_and_percent_forms_and_keeps_the_boundaries() {
        let alice = Identity::new(["alice@shop.test", "alice"]);
        let m = Masker::new(&alice, &Identity::default()).expect("values");
        let (out, hits) = masked(&m, "Hi ALICE@Shop.Test, /u?e=Alice%40SHOP.test");
        assert_eq!(out, "Hi <id>, /u?e=<id>");
        assert!(hits.reference, "{hits:?}");
        // Inside a word: no match.
        let (out, hits) = masked(&m, "malice xalice@shop.testy");
        assert_eq!(out, "malice xalice@shop.testy");
        assert!(!hits.any(), "{hits:?}");
        // The e-mail runs into a word, but `alice` stands alone in it.
        let (out, _) = masked(&m, "alice@shop.tests");
        assert_eq!(out, "<id>@shop.tests");
    }

    /// Review cr-2htawl: a scan the budget cannot cover reads nothing and
    /// is partial, never clean; one it covers costs `scan_steps`.
    #[test]
    fn a_scan_the_budget_cannot_cover_is_partial() {
        let m = Masker::new(&Identity::new(["alice"]), &Identity::default()).expect("values");
        let body = b"hello alice";
        let mut tight = Budget::new(0);
        let scan = m.scan(body, &mut tight);
        assert!(scan.hits().partial && !scan.hits().any());
        assert_eq!(tight.steps, 0);
        assert_eq!(free_sentinel(&[&scan]), None);
        let mut enough = Budget::new(scan_steps(body.len()));
        let scan = m.scan(body, &mut enough);
        assert!(scan.hits().reference && !scan.hits().partial);
        assert_eq!(enough.steps, scan_steps(body.len()));
    }

    /// Review cr-2htawl of bn-28z2: a usable new value past the cap is
    /// `Capped` and leaves the identity truncated; a duplicate or an
    /// unusable value at the cap is `Skipped` and does not; declared values
    /// come first and survive the cap.
    #[test]
    fn a_value_past_the_cap_truncates_and_a_duplicate_does_not() {
        let mut id = Identity::default();
        for n in 0..MAX_VALUES {
            assert_eq!(id.push(&format!("user-{n}")), Added::New);
        }
        assert_eq!(id.push("user-3"), Added::Skipped);
        assert_eq!(id.push("USER-3"), Added::Skipped);
        assert_eq!(id.push("null"), Added::Skipped);
        assert_eq!(id.push("x"), Added::Skipped);
        assert!(!id.truncated(), "{id:?}");
        assert_eq!(id.push("user-99"), Added::Capped);
        assert!(id.truncated() && id.len() == MAX_VALUES, "{id:?}");
        // Declared first: all kept, a derived one past the cap truncates.
        let declared: Vec<String> = (0..MAX_VALUES).map(|n| format!("me-{n}")).collect();
        let derived = ["decoy-1", "decoy-2"];
        let both = Identity::of(&declared, derived);
        assert_eq!(both.declared(), MAX_VALUES);
        assert!(both.truncated());
        assert!(declared.iter().all(|d| both.holds(d)));
        // Merging carries the flag and says when it caps.
        let mut into = Identity::of(["me-0"], Vec::<&str>::new());
        let full = Identity::new((0..MAX_VALUES).map(|n| format!("tok-{n}")));
        assert!(!full.truncated());
        assert_eq!(into.extend_derived(&full), Added::Capped);
        assert!(into.truncated() && into.holds("me-0"));
        let mut marked = Identity::default();
        marked.mark_truncated();
        let mut plain = Identity::default();
        assert_eq!(plain.extend_derived(&marked), Added::Skipped);
        assert!(plain.truncated());
    }
}
