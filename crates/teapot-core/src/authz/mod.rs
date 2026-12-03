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
//! 4. **Identity** (bn-28z2), when [`Context::identities`] is given: see
//!    "Identity" below. When the status classes are equal it can turn Same
//!    or Different into [`Class::OwnData`] (by masking, or by owner
//!    evidence: [`Verdict::owner`], bn-2xgm), or Different into Same. It sets
//!    [`Verdict::other_identity`] and [`Verdict::identity_partial`]
//!    whatever the status classes: a 500 that names another user is a
//!    leak too (review cr-uxh733). Every earlier return (Blocked, a
//!    logged-out or other Denied) runs the same bounded pass and keeps
//!    its class: it sets [`Verdict::other_identity`] (a 403 that names the
//!    reference user is a leak) and [`Verdict::identity_partial`] (a pass
//!    a cap or a cut body stopped early) as step 4 does. No caller reduces
//!    the pass to one of the two ([`IdentityPass`]).
//!
//! A reference that is not 2xx (403, 404, 500, ...) takes no part in the
//! status-based denial tests: a 403 candidate against a 403 reference is
//! `Same` if the bodies match. The caller should skip such references (an
//! authorization comparison against a refusal concludes nothing); this
//! module only guarantees it does not call that a denial.
//!
//! # Masking
//!
//! With a second reference the similarity is the baseline-aware one of
//! [`crate::baseline`] (bn-bwr2; one implementation for authz and the
//! scanner): a [`Baseline`] of the two references (and of
//! [`Context::more_references`] when the caller took more, bn-3twn), and
//! [`Baseline::similarity`] of the candidate against it. What varies on its
//! own is left out on both sides: regions (JSON leaves by path, HTML tags
//! and text runs, lines) and token positions where the two references
//! differ (a CSRF token, a request id), timestamps by their shape even when
//! both references agreed on them (a minute that rolls over before the
//! candidate is sent is not a difference: the bn-2p5n lead note), and JSON
//! leaves named as ids or clocks (`request_id`, `fetched_at`). A real
//! difference anywhere else stays, so a page that rotates a token is
//! `Same`, and another user's name or amount is not. The [`Verdict`] says
//! `masked: true`. Without a second reference nothing is masked and the
//! verdict says `masked: false`: the caller states lower confidence.
//! Binary bodies are compared by their bytes and never masked.
//!
//! # Identity
//!
//! A page that names who asks (a profile, a "signed in as" header) differs
//! between two users in that name only. With [`Context::identities`] (each
//! session's own values: [`identity`]), both users' values are masked with
//! one sentinel in every answer (one per comparison, found in none of the
//! compared bodies, so the target's own bytes never pass for a masked
//! value) and the bodies compared again under the same threshold:
//!
//! - a value only the reference has is in the candidate's answer, or one
//!   only the candidate has is in a reference answer: one user's identity
//!   in the other's answer. [`Verdict::other_identity`] is set, and the
//!   class is Same when the masked bodies are similar (the answers differ
//!   only in who asks), else as without masking. Never `OwnData`.
//! - else, the reference answers hold the reference's own values, the
//!   candidate's its own, and the reference and the candidate are byte for
//!   byte the same once each side's own values are replaced by the one
//!   sentinel ([`Masker::mask_own`]: in the reference only the values the
//!   candidate does not have, in the candidate only those the reference
//!   does not have; a value both share stays as it is, and nothing else is
//!   normalised), with at least one replaced on each side:
//!   [`Class::OwnData`], with the similarity before masking. A shared
//!   value proves nothing, so it must sit at the same place on both
//!   sides. No similarity of the rest can prove an
//!   identity value stayed in its place (`{"user_id":12345,"slot":0}` and
//!   `{"user_id":0,"slot":67890}` mask to the same bag of tokens), so an
//!   answer with anything else that differs keeps its class.
//! - else the class is the one without masking.
//!
//! A binary answer is never masked: binary bodies are compared by their
//! bytes. A binary optional reference (the second or a further one) is
//! left out of the pass, as the comparison leaves it out; it never turns
//! the pass off (review cr-2htawl). A binary reference or candidate leaves
//! the pass unable to judge: it is partial ([`Verdict::identity_partial`]),
//! and one session's value in the other's text answer still sets
//! [`Verdict::other_identity`]. When a mask reaches
//! [`identity::MAX_HITS`] in any answer, an answer is longer than
//! [`MAX_COMPARE_BODY`] or not whole ([`Context::incomplete`]: the capture
//! or the decoding stopped early), the answers hold every sentinel tried
//! ([`identity::MAX_SENTINELS`]), the comparison's [`Budget`] cannot
//! cover a body's identity scan (each body is read once for every value,
//! [`identity::scan_steps`] of it: review cr-2htawl), or the masked
//! comparison is cut, the pass decides nothing: the class is the one without masking,
//! [`Verdict::identity_partial`] says so, and a cross-identity value found
//! before the cut still sets [`Verdict::other_identity`]. A body that is
//! cut is partial even when no value is in the part read: a value past the
//! cut was never looked for (review cr-uxh733).
//!
//! A session with no known value (anonymous, a cookie-only session nothing
//! is known of) masks nothing of its own, so it is never `OwnData`. A page
//! that shows the candidate's name in a header beside the reference's data
//! without the reference's name reads as `OwnData`: the masking cannot tell
//! whose the rest of the page is (`{"viewer":"alice","secret":"victim"}`
//! and `{"viewer":"bob","secret":"victim"}`, or a "Signed in as" banner
//! around the same payload). So `OwnData` by masking explains a cell, it
//! never clears one: it is surprising ([`Surprise::OwnData`]) and goes to
//! review like Same (lead decision on review cr-uxh733).
//!
//! bn-2xgm: only structured owner evidence ([`owner`]) clears a cell.
//! Where the class would be Same or `OwnData` and the pass was whole, each
//! side named itself and neither the other, [`owner`] looks for one owner
//! object outside a viewer envelope whose fields follow each session's
//! identity, and for protected fields that changed. With it the class is
//! `OwnData` and [`Verdict::owner`] holds the evidence (the cell is
//! cleared: reason [`OWNER_EVIDENCE`]); without it the class stays as
//! above and [`Verdict::owner`] says why ([`OwnerGap`]). A partial pass
//! gives the gap of its cause and never looks.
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

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::baseline::{Baseline, Sample};
use crate::challenge::{Challenge, Matcher};
use crate::diff::similarity::token_similarity;
use crate::diff::{Budget, DiffLimits};
use crate::filter::eval::is_binary_body;
use crate::flow::Headers;

pub mod identity;
pub mod owner;
pub use identity::{Added, Hits, Identity, Masker, Side};
pub use owner::{OWNER_EVIDENCE, OwnerCheck, OwnerEvidence, OwnerGap};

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
    /// More answers of the reference request (bn-3twn: the authorization
    /// check takes `baseline::RECOMMENDED_SAMPLES` and one confirming
    /// sample); used with `second_reference` only, at most
    /// `baseline::MAX_SAMPLES` in all.
    pub more_references: &'a [Reply<'a>],
    /// `[authz] same-similarity`: the similarity at or above which two
    /// bodies are the same. A value outside 0..=1 (or NaN) is the default.
    pub same_similarity: f64,
    /// Limits on the comparison work.
    pub limits: DiffLimits,
    /// bn-28z2: what is known of the reference's and the candidate's own
    /// identity (module doc, "Identity"); `None` masks nothing.
    pub identities: Option<Identities<'a>>,
    /// A body given here is not the whole answer: the capture or the
    /// content decoding stopped early (lead review of bn-28z2). The identity
    /// pass then decides no class (module doc, "Identity").
    pub incomplete: bool,
}

/// The two sessions' identities ([`Context::identities`]).
#[derive(Debug, Clone, Copy)]
pub struct Identities<'a> {
    /// The reference session's.
    pub reference: &'a Identity,
    /// The candidate session's.
    pub candidate: &'a Identity,
}

impl Default for Context<'_> {
    fn default() -> Self {
        Self {
            logged_out: None,
            egress_blocked: false,
            challenge: None,
            second_reference: None,
            more_references: &[],
            same_similarity: DEFAULT_SAME_SIMILARITY,
            limits: DiffLimits::default(),
            identities: None,
            incomplete: false,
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
    /// bn-28z2: the answers differ only in each session's own identity
    /// values (a profile that names who asks): what correct access control
    /// looks like, not the reference's answer.
    OwnData {
        /// Body similarity before the identity values were masked, 0..=1.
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
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about one verdict, each its own JSON field"
)]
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
    /// bn-28z2: the candidate's answer holds a value only the reference
    /// session has, or a reference answer one only the candidate has: one
    /// user's identity in the other's answer (module doc, "Identity"),
    /// whatever the class: a denial or a block too (review cr-uxh733).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub other_identity: bool,
    /// The identity check was incomplete: a mask reached
    /// `identity::MAX_HITS`, an answer was cut or not whole, or the masked
    /// comparison was cut; whatever the class, a denial or a block too
    /// (review cr-uxh733). No class came from it (never `OwnData`); a leak
    /// found before the cut still sets `other_identity`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub identity_partial: bool,
    /// The answers differ only in each session's own values, but some of
    /// those values are derived (a token's claims, a "who am I" answer),
    /// not declared, so nothing proves `OwnData` (review cr-uxh733): the
    /// class is the one without masking.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub identity_undeclared: bool,
    /// bn-2xgm: on a cell the identity pass found each session naming
    /// itself, whose class would be `same` or `own-data`: the structured
    /// owner evidence ([`owner`]), or why there is none. With evidence the
    /// class is [`Class::OwnData`] and the cell is cleared; without it the
    /// class and every review signal stay as they were. `None` when the
    /// question did not arise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<OwnerCheck>,
}

impl Verdict {
    const fn early(class: Class) -> Self {
        Self {
            class,
            masked: false,
            partial: false,
            steps: 0,
            other_identity: false,
            identity_partial: false,
            identity_undeclared: false,
            owner: None,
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
    // Review cr-uxh733 of bn-28z2: every early class still looks for one
    // session's identity in the other's answer (a 403 that names the
    // reference user is a leak); the class is never promoted.
    let early = |class: Class| {
        let mut budget = Budget::new(ctx.limits.max_steps);
        let mut v = Verdict::early(class);
        let pass = pass(reference, candidate, ctx, &mut budget);
        v.other_identity = pass.other;
        v.identity_partial = pass.partial;
        v.steps = budget.steps;
        v
    };
    if ctx.egress_blocked {
        return early(Class::Blocked {
            why: why(Reason::EgressBlocked, reference, candidate),
        });
    }
    let matcher = ctx.challenge.unwrap_or_else(|| Matcher::bundled());
    let challenge_of = |r: Reply<'_>| matcher.classify(r.status.unwrap_or(0), r.headers, r.body);
    if let Some(found) = challenge_of(candidate) {
        return early(Class::Blocked {
            why: challenged(why(Reason::Challenge, reference, candidate), found),
        });
    }
    if let Some(found) = challenge_of(reference) {
        return early(Class::Blocked {
            why: challenged(why(Reason::ReferenceChallenge, reference, candidate), found),
        });
    }
    if let Some(rule) = ctx.logged_out {
        let mut w = why(Reason::LoggedOut, reference, candidate);
        w.rule = Some(rule.to_owned());
        return early(Class::Denied { why: w });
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
        let pass = pass(reference, candidate, ctx, &mut budget);
        return Verdict {
            class: Class::Denied {
                why: why(reason, reference, candidate),
            },
            masked: compared.masked,
            partial: compared.partial,
            steps: budget.steps,
            other_identity: pass.other,
            identity_partial: pass.partial,
            identity_undeclared: false,
            owner: None,
        };
    }
    let one_class = reference.status.map(|s| s / 100) == candidate.status.map(|s| s / 100);
    let same = one_class && similar();
    let class = if same {
        Class::Same
    } else {
        Class::Different {
            similarity: compared.value,
        }
    };
    let mut verdict = Verdict {
        class,
        masked: compared.masked,
        partial: compared.partial,
        steps: 0,
        other_identity: false,
        identity_partial: false,
        identity_undeclared: false,
        owner: None,
    };
    if let Some(ids) = ctx.identities {
        // bn-2xgm: the owner check runs where the class would be `same` (or
        // `own-data`, decided inside the pass).
        let seen = identity(reference, candidate, ctx, ids, &mut budget, same);
        if let Some(seen) = seen {
            apply_identity(
                &mut verdict,
                seen,
                one_class,
                same,
                threshold,
                compared.value,
            );
        }
    }
    verdict.steps = budget.steps;
    verdict
}

/// Step 4 of the module doc: what the identity pass `seen` does to
/// `verdict` (its class from the status and the similarity).
fn apply_identity(
    verdict: &mut Verdict,
    seen: Seen,
    one_class: bool,
    same: bool,
    threshold: f64,
    similarity: f64,
) {
    if !one_class {
        // The status classes differ: no class is promoted, but one user's
        // identity in the other's answer is a leak whatever the status (a
        // 500 that dumps alice's record to bob).
        verdict.other_identity = seen.other;
        verdict.identity_partial = seen.partial;
    } else if seen.partial {
        // An incomplete mask decides no class: the unmasked one stays. A
        // leak found before the cut is still a leak. No owner evidence
        // either (bn-2xgm): the cause says why.
        verdict.identity_partial = true;
        verdict.other_identity = seen.other;
        if seen.own && !seen.other && same {
            verdict.owner = Some(OwnerCheck::Missing {
                reason: seen.cause.unwrap_or(OwnerGap::IdentityPartial),
            });
        }
    } else if seen.other {
        // One user's identity in the other's answer: never own data. Same
        // when only who asks differs.
        verdict.other_identity = true;
        if seen.similarity >= threshold {
            verdict.class = Class::Same;
        }
    } else if seen.own {
        if seen.identical {
            verdict.class = Class::OwnData { similarity };
        } else if seen.undeclared {
            verdict.identity_undeclared = true;
        }
        // bn-2xgm: only structured owner evidence clears the cell.
        if matches!(seen.owner, Some(OwnerCheck::Found(_))) {
            verdict.class = Class::OwnData { similarity };
            verdict.identity_undeclared = false;
        }
        verdict.owner = seen.owner;
    }
}

/// What the bounded identity pass found, both halves together: no caller
/// keeps one and drops the other (review cr-uxh733 of bn-28z2: a pass a
/// cap stopped before it reached a leak must still say so).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IdentityPass {
    /// One session's identity is in the other's answer
    /// ([`Verdict::other_identity`]).
    pub other: bool,
    /// The pass was cut: a mask reached [`identity::MAX_HITS`], an answer
    /// was cut or not whole, or no sentinel was free
    /// ([`Verdict::identity_partial`]).
    pub partial: bool,
}

impl Verdict {
    /// The identity pass's two findings.
    #[must_use]
    pub const fn identity(&self) -> IdentityPass {
        IdentityPass {
            other: self.other_identity,
            partial: self.identity_partial,
        }
    }
}

/// The identity pass of an early return (module doc, step 4), bounded as
/// in [`classify`]; nothing found without [`Context::identities`].
fn pass(
    reference: Reply<'_>,
    candidate: Reply<'_>,
    ctx: &Context<'_>,
    budget: &mut Budget,
) -> IdentityPass {
    ctx.identities
        .and_then(|ids| identity(reference, candidate, ctx, ids, budget, false))
        .map_or_else(IdentityPass::default, |seen| IdentityPass {
            other: seen.other,
            partial: seen.partial,
        })
}

/// The identity pass for an answer the caller decided without
/// [`classify`] (a challenge the pipeline judged): the bounded pass of
/// [`classify`], nothing else, with both of its findings.
#[must_use]
pub fn identity_pass(
    reference: Reply<'_>,
    candidate: Reply<'_>,
    ctx: &Context<'_>,
) -> IdentityPass {
    pass(
        reference,
        candidate,
        ctx,
        &mut Budget::new(ctx.limits.max_steps),
    )
}

/// `r` with `body` in place of its own.
const fn masked_reply<'a>(r: Reply<'a>, body: &'a [u8]) -> Reply<'a> {
    Reply {
        status: r.status,
        headers: r.headers,
        body,
    }
}

/// Whether an answer is binary (compared by its bytes, never masked).
fn binary_answer(body: &[u8]) -> bool {
    is_binary_body(
        body.get(..crate::challenge::MAX_BODY_PREFIX + 1)
            .unwrap_or(body),
    )
}

/// The optional references the identity pass reads: a binary one (the
/// second or a further one) is left out, as `compare` leaves it out; it
/// never turns the pass off (review cr-2htawl of bn-28z2).
fn text_references<'a>(ctx: &Context<'a>) -> (Option<Reply<'a>>, Vec<Reply<'a>>) {
    let second = ctx.second_reference.filter(|s| !binary_answer(s.body));
    let more = ctx
        .more_references
        .iter()
        .filter(|m| !binary_answer(m.body))
        .copied()
        .collect();
    (second, more)
}

/// The identity pass when the reference or the candidate is binary
/// (review cr-2htawl of bn-28z2): never masked, so no class comes from it
/// and it is partial; a value of one session in the other's text answer is
/// still a leak.
fn unjudged(
    masker: &Masker,
    reference: Reply<'_>,
    candidate: Reply<'_>,
    second_reference: Option<Reply<'_>>,
    more_references: &[Reply<'_>],
    budget: &mut Budget,
) -> Seen {
    let binary = binary_answer;
    // Only what was found matters: nothing is masked or compared.
    let mut hits = |r: &Reply<'_>| masker.scan(capped(r.body), budget).hits();
    let refs = [Some(reference), second_reference]
        .into_iter()
        .flatten()
        .chain(more_references.iter().copied())
        .filter(|r| !binary(r.body))
        .fold(identity::Hits::default(), |all, r| all.or(hits(&r)));
    let cand = (!binary(candidate.body)).then(|| hits(&candidate));
    Seen::cut(
        OwnerGap::NotJson,
        false,
        refs.candidate || cand.is_some_and(|c| c.reference),
    )
}

/// What masking the identities found ([`identity`]).
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent findings of one pass, not a state"
)]
struct Seen {
    /// The similarity of the masked bodies.
    similarity: f64,
    /// The reference and candidate are byte for byte the same once each
    /// side's own declared values (not the shared or derived ones) are
    /// masked, with at least one masked on each side ([`Masker::mask_own`]).
    identical: bool,
    /// Not `identical`, but it would be with the derived values too
    /// ([`Masker::mask_own_any`]): own data no declaration proves.
    undeclared: bool,
    /// Each answer names its own session: a reference answer a value only
    /// the reference has, and the candidate's one only the candidate has.
    own: bool,
    /// One session's value in the other's answer.
    other: bool,
    /// A mask reached its cap or the masked comparison was cut.
    partial: bool,
    /// bn-2xgm: why the pass is partial, as an owner gap.
    cause: Option<OwnerGap>,
    /// bn-2xgm: the owner check, when the caller asked for it and the pass
    /// was whole, each side named itself and neither the other.
    owner: Option<OwnerCheck>,
}

impl Seen {
    /// A pass that decides no class, partial for `cause`.
    const fn cut(cause: OwnerGap, own: bool, other: bool) -> Self {
        Self {
            similarity: 0.0,
            identical: false,
            undeclared: false,
            own,
            other,
            partial: true,
            cause: Some(cause),
            owner: None,
        }
    }
}

/// Every answer's one identity scan (review cr-2htawl of bn-28z2): each
/// body is read once, for every value and the sentinels, charged to the
/// comparison's budget; every mask reuses its scan. A scan the budget
/// cannot cover is partial.
struct Scans {
    reference: identity::Scan,
    second: Option<identity::Scan>,
    more: Vec<identity::Scan>,
    candidate: identity::Scan,
}

impl Scans {
    fn of(
        masker: &Masker,
        [reference, candidate]: [Reply<'_>; 2],
        second: Option<Reply<'_>>,
        more: &[Reply<'_>],
        budget: &mut Budget,
    ) -> Self {
        Self {
            reference: masker.scan(capped(reference.body), budget),
            second: second.map(|s| masker.scan(capped(s.body), budget)),
            more: more
                .iter()
                .map(|m| masker.scan(capped(m.body), budget))
                .collect(),
            candidate: masker.scan(capped(candidate.body), budget),
        }
    }

    /// What the reference answers hold together.
    fn references(&self) -> identity::Hits {
        std::iter::once(&self.reference)
            .chain(&self.second)
            .chain(&self.more)
            .fold(identity::Hits::default(), |all, s| all.or(s.hits()))
    }

    fn all(&self) -> Vec<&identity::Scan> {
        std::iter::once(&self.reference)
            .chain(&self.second)
            .chain(&self.more)
            .chain(std::iter::once(&self.candidate))
            .collect()
    }
}

/// The part of a body the identity pass reads.
fn capped(body: &[u8]) -> &[u8] {
    body.get(..MAX_COMPARE_BODY).unwrap_or(body)
}

/// The identity pass ([`masked_identity`]), partial whenever either
/// session's identity is truncated (review cr-2htawl of bn-28z2: a value
/// past a cap or a size bound may be the one that names the user, so the
/// pass is never clean, and a leak it finds is still a leak).
fn identity(
    reference: Reply<'_>,
    candidate: Reply<'_>,
    ctx: &Context<'_>,
    ids: Identities<'_>,
    budget: &mut Budget,
    same: bool,
) -> Option<Seen> {
    let truncated = ids.reference.truncated() || ids.candidate.truncated();
    // A truncated identity gives no owner evidence: do not look for it.
    let seen = masked_identity(reference, candidate, ctx, ids, budget, same && !truncated);
    if !truncated {
        return seen;
    }
    let cause = Some(OwnerGap::IdentityTruncated);
    Some(seen.map_or(
        Seen::cut(OwnerGap::IdentityTruncated, false, false),
        |seen| Seen {
            partial: true,
            cause,
            owner: None,
            ..seen
        },
    ))
}

/// Masks both sessions' identity values in every answer and compares
/// again (module doc, "Identity"); `None` only when no value is known, or
/// none is in any answer read whole. A binary optional reference is left
/// out; a binary reference or candidate gives a partial pass
/// ([`unjudged`]).
fn masked_identity(
    reference: Reply<'_>,
    candidate: Reply<'_>,
    ctx: &Context<'_>,
    ids: Identities<'_>,
    budget: &mut Budget,
    want_owner: bool,
) -> Option<Seen> {
    let masker = Masker::new(ids.reference, ids.candidate)?;
    let (second_reference, more_references) = text_references(ctx);
    // The answers the pass needs: binary ones are compared by their bytes
    // and never masked, so the pass cannot judge; what the text it has
    // shows is still a leak, and the pass says it was cut.
    if binary_answer(reference.body) || binary_answer(candidate.body) {
        return Some(unjudged(
            &masker,
            reference,
            candidate,
            second_reference,
            &more_references,
            budget,
        ));
    }
    let bodies = [Some(reference), second_reference, Some(candidate)];
    let mut bodies = bodies.iter().flatten().chain(&more_references);
    // A body cut here, or by the caller, hides what follows the cut: the
    // pass may still find a leak, but decides no class.
    let cut = ctx.incomplete || bodies.any(|r| r.body.len() > MAX_COMPARE_BODY);
    let scans = Scans::of(
        &masker,
        [reference, candidate],
        second_reference,
        &more_references,
        budget,
    );
    let (reference_scan, candidate_scan) = (&scans.reference, &scans.candidate);
    let refs = scans.references();
    let cand = candidate_scan.hits();
    if !refs.any() && !cand.any() {
        // Nothing in the part read; past a cut (or a scan the budget did
        // not cover) a value was never looked for, so the pass says so
        // (review cr-uxh733).
        let cause = if cut {
            OwnerGap::CutBody
        } else {
            OwnerGap::IdentityPartial
        };
        return (cut || refs.partial || cand.partial).then_some(Seen::cut(cause, false, false));
    }
    // One sentinel no answer holds, for text and numbers alike: a target's
    // own bytes never pass for a masked value. With none free the pass
    // still looks for a leak but decides no class.
    let free = identity::free_sentinel(&scans.all());
    let sentinel = free.clone().unwrap_or_else(|| identity::sentinel(0));
    let first = masker.mask(capped(reference.body), reference_scan, &sentinel);
    let second = second_reference
        .zip(scans.second.as_ref())
        .map(|(s, scan)| (s, masker.mask(capped(s.body), scan, &sentinel)));
    let more: Vec<(Reply<'_>, Vec<u8>)> = more_references
        .iter()
        .zip(&scans.more)
        .map(|(m, scan)| (*m, masker.mask(capped(m.body), scan, &sentinel)))
        .collect();
    let theirs = masker.mask(capped(candidate.body), candidate_scan, &sentinel);
    let other = cand.reference || refs.candidate;
    let own = refs.reference && cand.candidate;
    if free.is_none() {
        return Some(Seen::cut(OwnerGap::IdentityPartial, own, other));
    }
    let more_replies: Vec<Reply<'_>> = more.iter().map(|(r, b)| masked_reply(*r, b)).collect();
    let masked_ctx = Context {
        second_reference: second.as_ref().map(|(s, b)| masked_reply(*s, b)),
        more_references: &more_replies,
        identities: None,
        ..*ctx
    };
    let compared = compare(
        masked_reply(reference, &first),
        masked_reply(candidate, &theirs),
        &masked_ctx,
        budget,
    );
    // `own-data` needs the answers to be the same bytes once each side's
    // own values (never a shared one) are masked: no similarity of the rest
    // proves an identity value stayed in its place, and a shared value
    // proves nothing (lead decisions on review cr-uxh733). The sentinel is
    // in no original body, so equal bytes put a reference-only value and a
    // candidate-only value at each sentinel, and every shared value at the
    // same place on both sides. At least one own value must be replaced.
    // Only declared values prove it: a derived one may be the target's
    // word (a token cookie it set, its own "who am I" answer).
    // The masks reuse the two scans: the count of sentinels in a masked
    // body is the count replaced.
    let same = |(r, nr): (Vec<u8>, usize), (c, nc): (Vec<u8>, usize)| nr > 0 && nr == nc && r == c;
    let (r_body, c_body) = (capped(reference.body), capped(candidate.body));
    let identical = same(
        masker.mask_own(r_body, reference_scan, &sentinel, Side::Reference),
        masker.mask_own(c_body, candidate_scan, &sentinel, Side::Candidate),
    );
    let undeclared = !identical
        && same(
            masker.mask_own_any(r_body, reference_scan, &sentinel, Side::Reference),
            masker.mask_own_any(c_body, candidate_scan, &sentinel, Side::Candidate),
        );
    // Review cr-2htawl of bn-28z2: a byte form of both sessions' values
    // is no leak on its own, and never clean.
    let cause = if cut {
        Some(OwnerGap::CutBody)
    } else if refs.ambiguous || cand.ambiguous {
        Some(OwnerGap::Ambiguous)
    } else if refs.partial || cand.partial || compared.partial {
        Some(OwnerGap::IdentityPartial)
    } else {
        None
    };
    // bn-2xgm: the structured owner evidence, only where it can clear a
    // cell: a whole pass in which each side names itself and neither the
    // other, on answers that are `same` or own data by masking.
    let owner = (cause.is_none() && own && !other && (want_owner || identical)).then(|| {
        let refs = [Some(reference), second_reference].into_iter().flatten();
        let refs: Vec<Reply<'_>> = refs.chain(more_references).collect();
        OwnerCheck::from(owner::check(&masker, &refs, candidate, budget))
    });
    Some(Seen {
        similarity: compared.value,
        identical,
        undeclared,
        own,
        other,
        partial: cause.is_some(),
        cause,
        owner,
    })
}

struct Compared {
    value: f64,
    masked: bool,
    partial: bool,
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
    let other = second.body.get(..MAX_COMPARE_BODY).unwrap_or(second.body);
    let cut = cut || other.len() < second.body.len();
    // One implementation of "what varies on its own": the baseline's
    // (crate::baseline, bn-bwr2). Challenges were decided above, so only its
    // similarity is read.
    let mut samples = vec![
        Sample::new(reference.status, reference.headers, a),
        Sample::new(second.status, second.headers, other),
    ];
    // bn-3twn: more samples of the reference, when the caller took them (a
    // binary one is left out, as the second is above).
    let mut cut = cut;
    for more in ctx
        .more_references
        .iter()
        .take(crate::baseline::MAX_SAMPLES.saturating_sub(2))
    {
        let body = more.body.get(..MAX_COMPARE_BODY).unwrap_or(more.body);
        if binary(body) {
            continue;
        }
        cut = cut || body.len() < more.body.len();
        samples.push(Sample::new(more.status, more.headers, body));
    }
    let Ok(base) = Baseline::of(&samples) else {
        // Two samples always build; keep the unmasked answer if not.
        let s = token_similarity(&text_a, &text_b, max, budget);
        return Compared {
            value: s.value,
            masked: false,
            partial: cut || s.partial,
        };
    };
    budget.count(base.steps());
    let (value, steps) = base.similarity(&Sample::new(candidate.status, candidate.headers, b));
    budget.count(steps);
    Compared {
        value,
        masked: true,
        partial: cut,
    }
}

// ---------------------------------------------------------------------------
// Surprising cells (bn-10kq): the one rule `authz compare` (its notes) and
// `authz matrix` (its `surprising` flag) both apply, by the same codes.

/// Why a cell is surprising: a stable kebab-case code.
///
/// Every `same` or `own-data` cell of a session other than the reference
/// is surprising (`authz compare` marks it with this code too: bn-32pm),
/// and so is every cell whose answer holds the other session's identity,
/// whatever its class or status (bn-28z2: a leak with enough other changes
/// reads `different`), and every cell whose identity pass was cut (the
/// reason `identity-partial`); the code says what makes it so, the first that
/// holds:
///
/// 0. [`Surprise::OtherIdentity`]: the cell's reason is `other-identity`
///    (one session's identity value in the other's answer,
///    [`Verdict::other_identity`]). Else an `own-data` cell is
///    [`Surprise::OwnData`] (masking explains a cell, it never clears one:
///    review cr-uxh733), unless structured owner evidence cleared it
///    (bn-2xgm: its reason is `owner-evidence`, [`owner`]): then it is not
///    surprising. Else a cell that is not `same` and whose reason
///    is `identity-partial` is [`Surprise::IdentityPartial`] (a cut
///    identity pass clears nothing; a `same` one takes the codes below).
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
    /// One session's identity is in the other's answer (a leak, whatever
    /// the class). The cell's reason code is this code too.
    OtherIdentity,
    /// An `own-data` cell: the answers match once each viewer's own
    /// identity is masked, but nothing proves the rest is the viewer's own
    /// (a hint for review, never a pass). An `own-data` cell with
    /// structured owner evidence (reason `owner-evidence`) is not
    /// surprising.
    OwnData,
    /// The identity pass was cut (a cap, a cut or partial body) on a cell
    /// that is not `same`: what it did not read may hold a leak, so the
    /// cell is not cleared (a hint for review, never a leak claim). The
    /// cell's reason code is this code too.
    IdentityPartial,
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
            Self::OtherIdentity => "other-identity",
            Self::OwnData => "own-data",
            Self::IdentityPartial => "identity-partial",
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
            Self::OtherIdentity => {
                "other-identity: one session's identity is in the other's answer (a leak)"
            }
            Self::OwnData => OWN_DATA_NOTE,
            Self::IdentityPartial => IDENTITY_PARTIAL_NOTE,
            Self::Public => "public: anonymous got the same answer too",
            Self::SeenOnlyAs => {
                "seen-only-as: the site map saw it only in other sessions' traffic, and this \
                 session got the same answer"
            }
            Self::Check => "check: another session got the same answer",
        }
    }
}

/// The reason code an `own-data` result is stored with: declared
/// identities explained it (review cr-uxh733 of bn-28z2).
///
/// It explains the cell, it never clears it: every `own-data` row, with
/// this reason or without it (an older run), is surprising
/// ([`Surprise::OwnData`]). Only the reason [`OWNER_EVIDENCE`] (bn-2xgm:
/// structured owner evidence, [`owner`]) clears an `own-data` row.
pub const OWN_DATA_PROOF: &str = "declared-identity";

/// What an `own-data` cell means, as `authz compare` notes it and a
/// finding says it.
pub const OWN_DATA_NOTE: &str = "own-data: the answers match once each viewer's own identity is \
     masked; that the rest is the viewer's own is not proven (review it)";

/// What an `identity-partial` cell means, as `authz compare` notes it and
/// a finding says it.
pub const IDENTITY_PARTIAL_NOTE: &str = "identity-partial: the identity check was cut (a cap, a \
     cut body, or a session identity cut while it was derived), so what it did not read may name \
     another session (review it)";

/// One cell, as far as [`surprise`] needs it.
#[derive(Debug, Clone, Copy)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about one cell, each read on its own"
)]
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
    /// The cell's reason is `other-identity` ([`Surprise::OtherIdentity`]).
    pub other_identity: bool,
    /// The cell's reason is `identity-partial`
    /// ([`Surprise::IdentityPartial`]).
    pub identity_partial: bool,
    /// bn-2xgm: an `own-data` cell cleared by structured owner evidence
    /// (its reason is [`OWNER_EVIDENCE`]).
    pub owner_evidence: bool,
}

/// Whether a cell is surprising, and why (see [`Surprise`]); `None` when it
/// is not.
#[must_use]
pub fn surprise(cell: &CellFacts<'_>) -> Option<Surprise> {
    if cell.reference == Some(cell.session) {
        return None;
    }
    if cell.other_identity {
        return Some(Surprise::OtherIdentity);
    }
    // Masking explains a cell, it never clears one (review cr-uxh733);
    // structured owner evidence does (bn-2xgm), unless the identity pass
    // was cut.
    if cell.class == "own-data" {
        if cell.owner_evidence {
            return cell.identity_partial.then_some(Surprise::IdentityPartial);
        }
        return Some(Surprise::OwnData);
    }
    if cell.class != "same" {
        // A cut identity pass cannot clear a cell (review cr-uxh733).
        return cell.identity_partial.then_some(Surprise::IdentityPartial);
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
