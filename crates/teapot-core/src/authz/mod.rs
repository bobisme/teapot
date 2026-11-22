//! Response classes for authorization testing (plan 9.3, 9.4, bn-1tjd).
//!
//! [`classify`] compares a *reference* response (what the identity that owns
//! the resource got) with a *candidate* (what another identity got for the
//! same request) and says what the candidate is: [`Class::Same`] (the
//! candidate can read what the reference can: an IDOR when it should not),
//! [`Class::Different`], [`Class::Denied`] or [`Class::Blocked`]. It is pure:
//! no I/O, no clock, no engine; the same inputs give the same [`Verdict`].
//!
//! # Inputs
//!
//! A [`Reply`] is a status, headers and the start of the DECODED body (the
//! caller undoes content-coding; this module reads at most
//! [`MAX_COMPARE_BODY`] bytes of it). A [`Context`] carries what only the
//! caller knows:
//!
//! - `logged_out`: the engine judged the candidate logged out under the
//!   candidate session's rule and passes the rule text here, as data. The
//!   compiled rule (`session::logged_out::CompiledRule`) is in `teapot-core`
//!   too, but it evaluates over a whole flow `Response` and its decoded body
//!   per hop, which the engine already does for every send; evaluating it a
//!   second time here would need the flow type and would judge the wrong
//!   hop. So the verdict arrives as `Option<&str>`.
//! - `egress_blocked`: the send was refused (`egress-blocked`, a refused
//!   gate), so there is no real candidate answer.
//! - `challenge`: the signature matcher (default: the bundled one).
//! - `second_reference`: the reference session sent the same request twice;
//!   the parts that differ between the two answers vary on their own.
//! - `same_similarity`: the threshold, `[authz] same-similarity` (default
//!   [`DEFAULT_SAME_SIMILARITY`]). The config key is declared by bn-yur1
//!   (`store/config/authz.rs`); `authz compare` passes it in here.
//! - `limits`: the diff limits; the similarity is the diff module's
//!   `token_similarity` under a `Budget`.
//!
//! # Order of decisions
//!
//! The first test that holds decides, and the verdict's reason names it:
//!
//! 1. **Blocked**: `egress-blocked` (the context says so), then
//!    `challenge` (the candidate matches a challenge signature), then
//!    `reference-challenge` (the reference does: nothing can be concluded
//!    from a challenged reference). A challenge is never Denied or Different.
//! 2. **Denied**, in this order:
//!    1. `logged-out`: the context carries a logged-out verdict for the
//!       candidate (any reference).
//!
//!    The rest apply only when the reference is a 2xx, because they say "the
//!    candidate was refused what the reference got":
//!
//!    2. `unauthorized` (candidate 401), `forbidden` (403);
//!    3. `not-found`: candidate 404;
//!    4. `redirect`: candidate 3xx other than 304 with a `Location` that the
//!       reference did not have (a 2xx reference did not redirect);
//!    5. `soft-denial`: candidate 2xx whose body is at most
//!       [`SOFT_DENIAL_MAX_BODY`] bytes while the reference body is at least
//!       [`SOFT_DENIAL_RATIO`] times as long and at least
//!       [`SOFT_DENIAL_MIN_REFERENCE`] bytes, and the bodies are not
//!       [`Class::Same`]-similar (a short body equal to a short reference is
//!       Same, not a denial). This is the "200 with a short not-allowed
//!       body" case; the thresholds are those constants.
//! 3. **Same** or **Different**: the status classes (`status / 100`) must
//!    be equal and the similarity at least `same_similarity` for Same;
//!    anything else is `Different { similarity }`. A candidate 304 against a
//!    2xx reference is Different (it carries no body, so it proves nothing).
//!
//! A reference that is not 2xx (403, 404, 500, ...) takes no part in the
//! status-based denial tests: a 403 candidate against a 403 reference is
//! `Same` if the bodies match. The caller should skip such references (an
//! authorization comparison against a refusal concludes nothing); this
//! module only guarantees it does not call that a denial.
//!
//! # Masking
//!
//! With a second reference the parts that differ between the two references
//! (a timestamp, a request id, a CSRF token) are removed from the reference
//! and the candidate before the similarity, so a page that rotates a token
//! is `Same`, not `Different`. Bodies are cut into tokens (runs of
//! alphanumerics and `_`, as in the similarity). If both references and the
//! candidate have the same token count, the token *positions* where the
//! references differ are removed from the reference and the candidate (the
//! candidate's own rotating value is not in either reference, so positions
//! are the only way to find it; a real difference at any other position
//! stays). Otherwise the tokens whose count differs between the references
//! are removed wherever they occur. The [`Verdict`] says `masked: true`. Without a second reference nothing is masked and the
//! verdict says `masked: false`: the caller states lower confidence.
//! Binary bodies are compared by their bytes and never masked.
//!
//! # Hostile input
//!
//! Everything compared is attacker-controlled. Bodies are cut at
//! [`MAX_COMPARE_BODY`], challenge matching is bounded by the challenge
//! module, tokens by `DiffLimits::max_tokens` and the work is counted into
//! a `Budget` ([`Verdict::steps`]). No regex is built from response text and
//! no input panics. [`Why`] holds a reason code and sizes, never response
//! text.
//!
//! Owner: bn-1tjd (M4, notes/m4-layout.md).

use std::collections::{HashMap, HashSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::challenge::{Challenge, Matcher};
use crate::diff::similarity::token_similarity;
use crate::diff::{Budget, DiffLimits};
use crate::filter::eval::is_binary_body;
use crate::flow::Headers;

#[cfg(test)]
mod tests;

/// The default `[authz] same-similarity`.
pub const DEFAULT_SAME_SIMILARITY: f64 = 0.95;
/// Most body bytes read from either side; the rest is ignored and the
/// verdict says `partial`.
pub const MAX_COMPARE_BODY: usize = 1024 * 1024;
/// A 2xx candidate body up to this many bytes can be a soft denial.
pub const SOFT_DENIAL_MAX_BODY: usize = 512;
/// The reference body must be at least this many times as long as the
/// candidate's for a soft denial.
pub const SOFT_DENIAL_RATIO: usize = 3;
/// The reference body must be at least this many bytes for a soft denial.
pub const SOFT_DENIAL_MIN_REFERENCE: usize = 64;
/// `Location` values are compared on their first this many bytes.
pub const MAX_LOCATION: usize = 2048;

/// One response, as far as the comparison needs it.
#[derive(Debug, Clone, Copy)]
pub struct Reply<'a> {
    /// The status code; `None` when the status line did not parse.
    pub status: Option<u16>,
    /// The headers.
    pub headers: &'a Headers,
    /// The start of the decoded body (at most [`MAX_COMPARE_BODY`] bytes are
    /// read).
    pub body: &'a [u8],
}

/// What the caller knows beyond the two responses. See the module doc.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    /// The candidate session's logged-out rule text when the engine judged
    /// the candidate answer logged out; `None` otherwise.
    pub logged_out: Option<&'a str>,
    /// The send was refused (`egress-blocked`); the candidate is not a real
    /// answer.
    pub egress_blocked: bool,
    /// The challenge signatures; `None` is the bundled set.
    pub challenge: Option<&'a Matcher>,
    /// The reference request sent a second time (same session), for masking.
    pub second_reference: Option<Reply<'a>>,
    /// `[authz] same-similarity`: the similarity at or above which two
    /// bodies are the same. A value outside 0..=1 (or NaN) is the default.
    pub same_similarity: f64,
    /// Limits on the comparison work.
    pub limits: DiffLimits,
}

impl Default for Context<'_> {
    fn default() -> Self {
        Self {
            logged_out: None,
            egress_blocked: false,
            challenge: None,
            second_reference: None,
            same_similarity: DEFAULT_SAME_SIMILARITY,
            limits: DiffLimits::default(),
        }
    }
}

/// Why a response is Denied or Blocked: a stable kebab-case code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    /// The candidate session's logged-out rule matched the answer.
    LoggedOut,
    /// Candidate status 401.
    Unauthorized,
    /// Candidate status 403.
    Forbidden,
    /// Candidate status 404 where the reference is 2xx.
    NotFound,
    /// Candidate redirected where a 2xx reference did not.
    Redirect,
    /// A 2xx candidate with a short body against a long reference body.
    SoftDenial,
    /// The send was refused by the egress gate.
    EgressBlocked,
    /// The candidate matched a challenge signature.
    Challenge,
    /// The reference matched a challenge signature.
    ReferenceChallenge,
}

impl Reason {
    /// The kebab-case code, as serialized.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LoggedOut => "logged-out",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not-found",
            Self::Redirect => "redirect",
            Self::SoftDenial => "soft-denial",
            Self::EgressBlocked => "egress-blocked",
            Self::Challenge => "challenge",
            Self::ReferenceChallenge => "reference-challenge",
        }
    }
}

/// The reason code and sizes behind a Denied or Blocked class. Never holds
/// response text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Why {
    /// Which test decided.
    pub reason: Reason,
    /// The candidate status, when it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Candidate body size in bytes.
    pub candidate_bytes: u64,
    /// Reference body size in bytes.
    pub reference_bytes: u64,
    /// The logged-out rule text (`logged-out` only; it is the session's own
    /// rule, not response text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// The challenge vendor slug (`challenge`, `reference-challenge`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// The challenge signature id (`challenge`, `reference-challenge`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// What the candidate is, relative to the reference.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "class", rename_all = "kebab-case")]
pub enum Class {
    /// Same status class and a body at or above the threshold.
    Same,
    /// Answered, but not the same.
    Different {
        /// Body similarity, 0..=1 (after masking when `masked`).
        similarity: f64,
    },
    /// Refused: the candidate could not read it.
    Denied {
        /// The deciding test.
        why: Why,
    },
    /// Not judged: a challenge or a refused send.
    Blocked {
        /// The deciding test.
        why: Why,
    },
}

/// A [`Class`] and how it was reached.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Verdict {
    /// The class.
    #[serde(flatten)]
    pub class: Class,
    /// A second reference was used to mask what varies on its own. `false`
    /// means lower confidence: a rotating token may read as Different.
    pub masked: bool,
    /// Some body bytes or tokens were not compared (a cap was hit).
    pub partial: bool,
    /// Steps of counted work (tokens), for tests and for the caller's
    /// budget; at most `DiffLimits::step_bound` of the bytes compared.
    pub steps: u64,
}

impl Verdict {
    const fn early(class: Class) -> Self {
        Self {
            class,
            masked: false,
            partial: false,
            steps: 0,
        }
    }
}

const fn size(body: &[u8]) -> u64 {
    body.len() as u64
}

const fn why(reason: Reason, reference: Reply<'_>, candidate: Reply<'_>) -> Why {
    Why {
        reason,
        status: candidate.status,
        candidate_bytes: size(candidate.body),
        reference_bytes: size(reference.body),
        rule: None,
        vendor: None,
        signature: None,
    }
}

fn challenged(why: Why, found: Challenge) -> Why {
    Why {
        vendor: Some(found.vendor),
        signature: Some(found.signature_id),
        ..why
    }
}

const fn is_success(status: Option<u16>) -> bool {
    matches!(status, Some(200..=299))
}

fn location(headers: &Headers) -> Option<&[u8]> {
    headers
        .get(b"location")
        .map(|v| v.get(..MAX_LOCATION).unwrap_or(v))
}

/// The status-based and size-based denial tests (module doc, 2.ii to 2.v).
fn denial(
    reference: Reply<'_>,
    candidate: Reply<'_>,
    similar: &dyn Fn() -> bool,
) -> Option<Reason> {
    if !is_success(reference.status) {
        return None;
    }
    match candidate.status? {
        401 => Some(Reason::Unauthorized),
        403 => Some(Reason::Forbidden),
        404 => Some(Reason::NotFound),
        300..=399 if candidate.status != Some(304) => {
            let to = location(candidate.headers)?;
            (location(reference.headers) != Some(to)).then_some(Reason::Redirect)
        }
        200..=299 => {
            let short = candidate.body.len() <= SOFT_DENIAL_MAX_BODY;
            let long = reference.body.len() >= SOFT_DENIAL_MIN_REFERENCE
                && reference.body.len() >= candidate.body.len().saturating_mul(SOFT_DENIAL_RATIO);
            (short && long && !similar()).then_some(Reason::SoftDenial)
        }
        _ => None,
    }
}

/// Compares `reference` and `candidate`. See the module doc for the order of
/// decisions, the masking and the bounds.
#[must_use]
pub fn classify(reference: Reply<'_>, candidate: Reply<'_>, ctx: &Context<'_>) -> Verdict {
    if ctx.egress_blocked {
        return Verdict::early(Class::Blocked {
            why: why(Reason::EgressBlocked, reference, candidate),
        });
    }
    let matcher = ctx.challenge.unwrap_or_else(|| Matcher::bundled());
    let challenge_of = |r: Reply<'_>| matcher.classify(r.status.unwrap_or(0), r.headers, r.body);
    if let Some(found) = challenge_of(candidate) {
        return Verdict::early(Class::Blocked {
            why: challenged(why(Reason::Challenge, reference, candidate), found),
        });
    }
    if let Some(found) = challenge_of(reference) {
        return Verdict::early(Class::Blocked {
            why: challenged(why(Reason::ReferenceChallenge, reference, candidate), found),
        });
    }
    if let Some(rule) = ctx.logged_out {
        let mut w = why(Reason::LoggedOut, reference, candidate);
        w.rule = Some(rule.to_owned());
        return Verdict::early(Class::Denied { why: w });
    }

    let threshold = if (0.0..=1.0).contains(&ctx.same_similarity) {
        ctx.same_similarity
    } else {
        DEFAULT_SAME_SIMILARITY
    };
    let mut budget = Budget::new(ctx.limits.max_steps);
    let compared = compare(reference, candidate, ctx, &mut budget);
    let similar = || compared.value >= threshold;

    if let Some(reason) = denial(reference, candidate, &similar) {
        return Verdict {
            class: Class::Denied {
                why: why(reason, reference, candidate),
            },
            masked: compared.masked,
            partial: compared.partial,
            steps: budget.steps,
        };
    }
    let class =
        if reference.status.map(|s| s / 100) == candidate.status.map(|s| s / 100) && similar() {
            Class::Same
        } else {
            Class::Different {
                similarity: compared.value,
            }
        };
    Verdict {
        class,
        masked: compared.masked,
        partial: compared.partial,
        steps: budget.steps,
    }
}

struct Compared {
    value: f64,
    masked: bool,
    partial: bool,
}

fn is_token_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !is_token_char(c))
        .filter(|t| !t.is_empty())
}

/// The first `max` tokens of `text`; true when more were left.
fn collect<'a>(text: &'a str, max: usize, budget: &mut Budget) -> (Vec<&'a str>, bool) {
    let mut out = Vec::new();
    let mut it = tokens(text);
    for token in it.by_ref().take(max) {
        out.push(token);
        budget.count(1);
    }
    (out, it.next().is_some())
}

/// The tokens for which `keep(index, token)` holds, joined by one space.
fn join(tokens: &[&str], keep: impl Fn(usize, &str) -> bool) -> String {
    let mut out = String::new();
    for (i, token) in tokens.iter().enumerate() {
        if keep(i, token) {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(token);
        }
    }
    out
}

/// The reference and the candidate with what varies on its own removed.
///
/// When the two references and the candidate have the same token count, the
/// slots (token positions) where the references differ are removed from the
/// reference and the candidate: a rotating value is removed whatever it
/// holds in the candidate, and a candidate token at any other position is
/// kept, so a real difference is never masked. Otherwise the tokens whose
/// count differs between the references are removed wherever they occur.
fn mask(a: &[&str], other: &[&str], b: &[&str]) -> (String, String) {
    if a.len() == other.len() && a.len() == b.len() {
        let varies = |i: usize| a.get(i) != other.get(i);
        return (join(a, |i, _| !varies(i)), join(b, |i, _| !varies(i)));
    }
    let mut counts: HashMap<&str, (u32, u32)> = HashMap::new();
    for t in a {
        counts.entry(t).or_default().0 += 1;
    }
    for t in other {
        counts.entry(t).or_default().1 += 1;
    }
    let volatile: HashSet<&str> = counts
        .into_iter()
        .filter(|(_, (x, y))| x != y)
        .map(|(t, _)| t)
        .collect();
    (
        join(a, |_, t| !volatile.contains(t)),
        join(b, |_, t| !volatile.contains(t)),
    )
}

fn compare(
    reference: Reply<'_>,
    candidate: Reply<'_>,
    ctx: &Context<'_>,
    budget: &mut Budget,
) -> Compared {
    let cap = |b: &[u8]| b.get(..MAX_COMPARE_BODY).unwrap_or(b).len();
    let a = &reference.body[..cap(reference.body)];
    let b = &candidate.body[..cap(candidate.body)];
    let cut = a.len() < reference.body.len() || b.len() < candidate.body.len();
    let binary =
        |x: &[u8]| is_binary_body(x.get(..crate::challenge::MAX_BODY_PREFIX + 1).unwrap_or(x));
    if binary(a) || binary(b) {
        budget.count(1);
        return Compared {
            value: if a == b { 1.0 } else { 0.0 },
            masked: false,
            partial: cut,
        };
    }
    let text_a = String::from_utf8_lossy(a);
    let text_b = String::from_utf8_lossy(b);
    let max = ctx.limits.max_tokens;
    let second = ctx
        .second_reference
        .filter(|s| !binary(s.body.get(..MAX_COMPARE_BODY).unwrap_or(s.body)));
    let Some(second) = second else {
        let s = token_similarity(&text_a, &text_b, max, budget);
        return Compared {
            value: s.value,
            masked: false,
            partial: cut || s.partial,
        };
    };
    let other = String::from_utf8_lossy(second.body.get(..MAX_COMPARE_BODY).unwrap_or(second.body));
    let cut = cut || other.len() < second.body.len();
    let (ta, more_a) = collect(&text_a, max, budget);
    let (to, more_o) = collect(&other, max, budget);
    let (tb, more_b) = collect(&text_b, max, budget);
    let (ma, mb) = mask(&ta, &to, &tb);
    let s = token_similarity(&ma, &mb, max, budget);
    Compared {
        value: s.value,
        masked: true,
        partial: cut || more_a || more_o || more_b || s.partial,
    }
}

// ---------------------------------------------------------------------------
// Surprising cells (bn-10kq): the one rule `authz compare` (its notes) and
// `authz matrix` (its `surprising` flag) both apply, by the same codes.

/// Why a cell is surprising: a stable kebab-case code.
///
/// Every `same` cell of a session other than the reference is surprising
/// (`authz compare` marks it with this code too: bn-32pm); the code says
/// what makes it so, the first that holds:
///
/// 1. [`Surprise::Public`]: anonymous got the same answer too.
/// 2. [`Surprise::SeenOnlyAs`]: the endpoint was seen only in other named
///    sessions' own traffic (the site map's sessions seen), never in this
///    session's and never anonymously.
/// 3. [`Surprise::Check`]: another session got the same answer as the
///    reference, and nothing more is known (no sessions-seen data, or the
///    session was seen there too).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Surprise {
    /// Anonymous gets the same answer as the reference.
    Public,
    /// The endpoint was seen only in other sessions' traffic, and this
    /// session gets the same answer.
    SeenOnlyAs,
    /// Another session gets the same answer as the reference.
    Check,
}

impl Surprise {
    /// The kebab-case code, as serialized.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::SeenOnlyAs => "seen-only-as",
            Self::Check => "check",
        }
    }

    /// The note `authz compare` prints on such a cell: its code, then what
    /// it means (bn-32pm: the word `authz matrix` shows for the cell, so
    /// one flaw has one name).
    #[must_use]
    pub const fn compare_note(self) -> &'static str {
        match self {
            Self::Public => "public: anonymous got the same answer too",
            Self::SeenOnlyAs => {
                "seen-only-as: the site map saw it only in other sessions' traffic, and this \
                 session got the same answer"
            }
            Self::Check => "check: another session got the same answer",
        }
    }
}

/// One cell, as far as [`surprise`] needs it.
#[derive(Debug, Clone, Copy)]
pub struct CellFacts<'a> {
    /// The cell's session (`anon` for no credentials).
    pub session: &'a str,
    /// The cell's class code (`same`, `different`, `denied`, `blocked`,
    /// `skipped`).
    pub class: &'a str,
    /// The reference session the answer was compared with, when known.
    pub reference: Option<&'a str>,
    /// Anonymous got `same` for the same endpoint (in the same flow for the
    /// compare; its latest result for the matrix).
    pub anon_same: bool,
    /// The sessions the endpoint was seen in (the site map's sessions seen);
    /// `None` when unknown (no site-map node, or the caller has none).
    pub seen_in: Option<&'a [String]>,
}

/// Whether a cell is surprising, and why (see [`Surprise`]); `None` when it
/// is not.
#[must_use]
pub fn surprise(cell: &CellFacts<'_>) -> Option<Surprise> {
    if cell.class != "same" || cell.reference == Some(cell.session) {
        return None;
    }
    if cell.anon_same {
        return Some(Surprise::Public);
    }
    let seen_only_as = cell.seen_in.is_some_and(|seen| {
        !seen.is_empty()
            && !seen.iter().any(|s| s == cell.session)
            && !seen.iter().any(|s| s == crate::session::ANON)
    });
    Some(if seen_only_as {
        Surprise::SeenOnlyAs
    } else {
        Surprise::Check
    })
}
