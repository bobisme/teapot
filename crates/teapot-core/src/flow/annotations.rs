//! Tags, note, session name.
//!
//! What a person or agent adds to a flow, as opposed to what was observed,
//! and the noise class teapot gave it at capture (bn-272e: the one field of
//! this struct that teapot writes; it lives here so that adding it did not
//! change every `Flow { .. }` literal, and `Annotations::default()` is
//! `none`).
//! Matched rules and findings (plan 6.1) arrive with the features that make
//! them (M2 and later).
//!
//! Owner: bn-2at.

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::noise::NoiseClass;

/// Annotations on a flow.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Annotations {
    /// Tags, sorted and without repeats (`tag:todo` in the filter language).
    pub tags: BTreeSet<String>,
    /// A free-text note.
    pub note: Option<String>,
    /// The session the request was sent as (`session:admin`), when one applied.
    pub session: Option<String>,
    /// The noise class given at capture (`noise:` and `is:noise` in the filter
    /// language). `none` for a flow captured before noise classification that
    /// was never classified.
    #[serde(default)]
    pub noise: NoiseClass,
}

/// The tag on a request sent in raw payload mode (bn-1iab).
///
/// `points::write::Options::raw` wrote it: its query or body may be
/// deliberately ambiguous to teapot's own readers. Redacted exports mask such a
/// request's doubtful query and body whole, and findings say so of their
/// evidence. It is reserved: `flows tag` and `flows import` neither add nor
/// remove it.
pub const RAW_PAYLOAD_TAG: &str = "raw-payload";

impl Annotations {
    /// The flow carries [`RAW_PAYLOAD_TAG`].
    #[must_use]
    pub fn raw_payload(&self) -> bool {
        self.tags.contains(RAW_PAYLOAD_TAG)
    }
}
