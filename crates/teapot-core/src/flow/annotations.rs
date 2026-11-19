//! Tags, note, session name.
//!
//! What a person or agent adds to a flow, as opposed to what was observed.
//! Matched rules and findings (plan 6.1) arrive with the features that make
//! them (M2 and later).
//!
//! Owner: bn-2at.

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Annotations on a flow.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Annotations {
    /// Tags, sorted and without repeats (`tag:todo` in the filter language).
    pub tags: BTreeSet<String>,
    /// A free-text note.
    pub note: Option<String>,
    /// The session the request was sent as (`session:admin`), when one applied.
    pub session: Option<String>,
}
