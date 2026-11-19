//! Flow id (integer, per project, monotonic) and the ids of related things
//! (connection, parent flow).
//!
//! Owner: bn-2at.

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A flow's id: an integer, unique and increasing within one project.
///
/// The store allocates it (an SQLite rowid), so valid ids are 1 to
/// `i64::MAX`; [`FlowId::from_rowid`] and [`FlowId::to_rowid`] convert.
/// In JSON it is a plain number.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct FlowId(pub u64);

impl FlowId {
    /// The id from an SQLite rowid; `None` for zero or a negative rowid.
    #[must_use]
    pub fn from_rowid(rowid: i64) -> Option<Self> {
        u64::try_from(rowid).ok().filter(|&id| id > 0).map(Self)
    }

    /// The id as an SQLite rowid; `None` above `i64::MAX`.
    #[must_use]
    pub fn to_rowid(self) -> Option<i64> {
        i64::try_from(self.0).ok()
    }
}

impl fmt::Display for FlowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A client connection's id, shared by every flow read from that connection
/// (keep-alive, pipelining). Allocated by the engine; unique within a
/// project. In JSON it is a plain number.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct ConnectionId(pub u64);

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rowid_conversion() {
        assert_eq!(FlowId::from_rowid(7), Some(FlowId(7)));
        assert_eq!(FlowId::from_rowid(0), None);
        assert_eq!(FlowId::from_rowid(-1), None);
        assert_eq!(FlowId(u64::MAX).to_rowid(), None);
        assert_eq!(
            serde_json::to_string(&FlowId(412)).ok().as_deref(),
            Some("412")
        );
    }
}
