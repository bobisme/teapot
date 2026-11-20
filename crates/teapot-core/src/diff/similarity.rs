//! `body_similarity` (0..1): its definition, and the code that computes it.
//!
//! # Definition
//!
//! Both bodies are decoded to text. A *token* is a maximal run of characters
//! that are Unicode alphanumeric or `_`; everything else separates tokens and
//! is ignored. Each body becomes a multiset of tokens, and the similarity is
//! the Sorensen-Dice coefficient of the two multisets:
//!
//! ```text
//! similarity = 2 * |A intersect B| / (|A| + |B|)
//! ```
//!
//! where the intersection takes the smaller count of each token. Properties:
//!
//! - order does not matter, so JSON bodies that differ only in key order score
//!   1.0, and moving a paragraph costs nothing;
//! - two bodies with no tokens at all (`{}` and `[]`) score 1.0 only when the
//!   text is identical, else 0.0;
//! - the result is rounded to four decimals, and any pair of bodies whose
//!   decoded content differs scores at most 0.9999, so `1.0` always means
//!   "same decoded content" (JSON: equal as values, so key order and
//!   whitespace do not count) and never "close enough".
//!
//! Binary bodies score 1.0 when their bytes are equal and 0.0 otherwise.
//!
//! # Bounds
//!
//! At most [`DiffLimits::max_tokens`](super::DiffLimits::max_tokens) tokens
//! are counted per body (a prefix); the result says so ([`Similarity::partial`]).
//! Memory is one map entry per distinct counted token. Time is linear in the
//! text.
//!
//! Owner: bn-xdq.

use std::collections::HashMap;

use super::Budget;

/// A similarity value and how it was reached.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Similarity {
    /// 0.0 to 1.0, rounded to four decimals.
    pub value: f64,
    /// Some tokens were not counted because a body had more than the cap.
    pub partial: bool,
}

/// The largest value reported for bodies that are not identical.
pub const MAX_WHEN_DIFFERENT: f64 = 0.9999;

/// Round to four decimals, and keep 1.0 for identical content only.
#[must_use]
pub fn finish(raw: f64, identical: bool) -> f64 {
    if identical {
        return 1.0;
    }
    let rounded = (raw.clamp(0.0, 1.0) * 10_000.0).round() / 10_000.0;
    rounded.min(MAX_WHEN_DIFFERENT)
}

fn is_token_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Count tokens of `text` into `counts`, stopping after `max_tokens`.
/// Returns the number counted and whether any were left.
fn count_tokens<'a>(
    text: &'a str,
    max_tokens: usize,
    counts: &mut HashMap<&'a str, u32>,
    budget: &mut Budget,
) -> (u64, bool) {
    let mut total = 0u64;
    for token in text
        .split(|c: char| !is_token_char(c))
        .filter(|t| !t.is_empty())
    {
        if total >= max_tokens as u64 {
            return (total, true);
        }
        *counts.entry(token).or_insert(0) += 1;
        total += 1;
        budget.count(1);
    }
    (total, false)
}

/// Token-multiset Dice similarity of two texts (see the module docs).
pub fn token_similarity(a: &str, b: &str, max_tokens: usize, budget: &mut Budget) -> Similarity {
    if a == b {
        return Similarity {
            value: 1.0,
            partial: false,
        };
    }
    let mut counts_a = HashMap::new();
    let mut counts_b = HashMap::new();
    let (total_a, more_a) = count_tokens(a, max_tokens, &mut counts_a, budget);
    let (total_b, more_b) = count_tokens(b, max_tokens, &mut counts_b, budget);
    let partial = more_a || more_b;
    if total_a + total_b == 0 {
        return Similarity {
            value: 0.0,
            partial,
        };
    }
    let shared: u64 = counts_a
        .iter()
        .map(|(token, &ca)| u64::from(ca.min(counts_b.get(token).copied().unwrap_or(0))))
        .sum();
    // Counts are at most 2 * max_tokens, far below 2^52: exact in f64.
    #[allow(
        clippy::cast_precision_loss,
        reason = "token counts are far below 2^52"
    )]
    let raw = 2.0 * shared as f64 / (total_a + total_b) as f64;
    Similarity {
        value: finish(raw, false),
        partial,
    }
}
