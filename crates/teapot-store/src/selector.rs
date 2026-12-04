//! Flow selectors: an id, `@last`, `@-n`, `@sel` (plan 4, 5.1).
//!
//! Owner: bn-55p.
//!
//! `@last` is the newest committed flow and `@-n` the n-th newest, so `@-1`
//! is `@last` and `@-2` the one before it. Flow ids are given out in commit
//! order (`crate::record`), so "newest" is the highest id. A selector is
//! resolved once, when a command is accepted, and the command's reply states
//! the id it resolved to (plan 5.1); [`resolve`] does that against the
//! database. `@sel` is the TUI's selection: only the engine, which knows the
//! attached TUIs, can resolve it, so [`resolve`] refuses it.
//!
//! bn-1nb: `@sel:<client>` is the selection of one attached client
//! (`tui-2`), what the CLI's `--client` and a TUI's own commands send. It
//! parses as [`Selector::Selection`] too; the engine rewrites both forms to
//! a flow id before a handler sees them
//! (`teapot_engine::commands::clients`).

use std::fmt;
use std::str::FromStr;

use rusqlite::{Connection, OptionalExtension as _};
use teapot_core::flow::FlowId;

/// Largest `n` in `@-n`.
pub const MAX_BACK: u32 = 1_000_000;

/// Where a command's flow comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selector {
    /// A flow id.
    Id(FlowId),
    /// The n-th newest flow, from 1 (`@last` is `Back(1)`).
    Back(u32),
    /// `@sel`: the attached TUI's selection.
    Selection,
}

/// A selector that does not parse, or does not resolve.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SelectorError {
    /// Not an id, `@last`, `@-n` or `@sel`.
    #[error("{0:?} is not a flow id, @last, @-n (1 to {MAX_BACK}) or @sel")]
    Invalid(String),
    /// The flow does not exist.
    #[error("flow {0} does not exist")]
    NoSuchFlow(FlowId),
    /// `@-n` with fewer than `n` flows.
    #[error("flow at position {wanted} from newest is unavailable; the project has {have} flows")]
    NotEnoughFlows {
        /// The `n`.
        wanted: u32,
        /// Flows in the project.
        have: u64,
    },
    /// `@sel` needs the engine and an attached TUI.
    #[error("@sel is the TUI's selection; name a flow id when no single TUI is attached")]
    NeedsTui,
    /// SQLite failed.
    #[error("project database: {0}")]
    Sqlite(String),
}

impl From<rusqlite::Error> for SelectorError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e.to_string())
    }
}

impl fmt::Display for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Id(id) => write!(f, "{id}"),
            Self::Back(1) => f.write_str("@last"),
            Self::Back(n) => write!(f, "@-{n}"),
            Self::Selection => f.write_str("@sel"),
        }
    }
}

impl FromStr for Selector {
    type Err = SelectorError;

    fn from_str(text: &str) -> Result<Self, SelectorError> {
        let invalid = || SelectorError::Invalid(teapot_core::redact::cut_for_message(text, 64));
        let digits =
            |s: &str| !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit());
        match text {
            "@last" => Ok(Self::Back(1)),
            "@sel" => Ok(Self::Selection),
            // bn-1nb: `@sel:<client>`, the client as `clients list` names it.
            _ if text.strip_prefix("@sel:").is_some_and(|c| {
                !c.is_empty()
                    && c.len() <= 32
                    && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }) =>
            {
                Ok(Self::Selection)
            }
            _ => {
                if let Some(n) = text.strip_prefix("@-") {
                    if !digits(n) {
                        return Err(invalid());
                    }
                    return n
                        .parse::<u32>()
                        .ok()
                        .filter(|n| (1..=MAX_BACK).contains(n))
                        .map(Self::Back)
                        .ok_or_else(invalid);
                }
                if !digits(text) {
                    return Err(invalid());
                }
                text.parse::<i64>()
                    .ok()
                    .and_then(FlowId::from_rowid)
                    .map(Self::Id)
                    .ok_or_else(invalid)
            }
        }
    }
}

/// The flow id `selector` names now. One short statement, no transaction
/// left open.
///
/// # Errors
///
/// [`SelectorError::NoSuchFlow`], [`SelectorError::NotEnoughFlows`],
/// [`SelectorError::NeedsTui`] for `@sel`, SQLite errors.
pub fn resolve(conn: &Connection, selector: Selector) -> Result<FlowId, SelectorError> {
    match selector {
        Selector::Id(id) => {
            let found: Option<i64> = conn
                .prepare_cached("SELECT id FROM flows WHERE id = ?1")?
                .query_row([id.to_rowid().unwrap_or(-1)], |r| r.get(0))
                .optional()?;
            found
                .and_then(FlowId::from_rowid)
                .ok_or(SelectorError::NoSuchFlow(id))
        }
        Selector::Back(n) => {
            let found: Option<i64> = conn
                .prepare_cached("SELECT id FROM flows ORDER BY id DESC LIMIT 1 OFFSET ?1")?
                .query_row([i64::from(n.max(1) - 1)], |r| r.get(0))
                .optional()?;
            if let Some(id) = found.and_then(FlowId::from_rowid) {
                return Ok(id);
            }
            let have: i64 = conn
                .prepare_cached("SELECT count(*) FROM flows")?
                .query_row([], |r| r.get(0))?;
            Err(SelectorError::NotEnoughFlows {
                wanted: n,
                have: u64::try_from(have).unwrap_or(0),
            })
        }
        Selector::Selection => Err(SelectorError::NeedsTui),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms_parse_and_print_back() {
        for (text, sel) in [
            ("412", Selector::Id(FlowId(412))),
            ("@last", Selector::Back(1)),
            ("@-2", Selector::Back(2)),
            ("@sel", Selector::Selection),
        ] {
            assert_eq!(text.parse::<Selector>(), Ok(sel));
            assert_eq!(sel.to_string(), text);
        }
        assert_eq!("@-1".parse::<Selector>(), Ok(Selector::Back(1)));
        // bn-1nb: one client's selection.
        assert_eq!("@sel:tui-2".parse::<Selector>(), Ok(Selector::Selection));
        for bad in [
            "",
            "0",
            "-1",
            "@-0",
            "@-",
            "@-x",
            "@-1000001",
            "@LAST",
            "1a",
            "+1",
            " 1",
            "@",
            "99999999999999999999999",
            "@sel:",
            "@sel:a b",
        ] {
            assert!(bad.parse::<Selector>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn resolves_against_the_database() {
        let conn = Connection::open_in_memory().expect("db");
        conn.execute_batch(
            "CREATE TABLE flows (id INTEGER PRIMARY KEY); INSERT INTO flows VALUES (3), (7), (9);",
        )
        .expect("setup");
        assert_eq!(resolve(&conn, Selector::Back(1)), Ok(FlowId(9)));
        assert_eq!(resolve(&conn, Selector::Back(3)), Ok(FlowId(3)));
        assert_eq!(
            resolve(&conn, Selector::Back(4)),
            Err(SelectorError::NotEnoughFlows { wanted: 4, have: 3 })
        );
        assert_eq!(resolve(&conn, Selector::Id(FlowId(7))), Ok(FlowId(7)));
        assert_eq!(
            resolve(&conn, Selector::Id(FlowId(8))),
            Err(SelectorError::NoSuchFlow(FlowId(8)))
        );
        assert_eq!(
            resolve(&conn, Selector::Selection),
            Err(SelectorError::NeedsTui)
        );
    }
}
