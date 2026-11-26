//! Caller references of `requests send --ref` (bn-1gah), table `send_refs`
//! of `sql/v8_m5.sql`.
//!
//! A caller that must never send twice when a reply is lost names its send
//! with a reference of its own. The engine writes one row per reference
//! ahead of the send and moves it through its states as they happen, so
//! `requests lookup` can say afterwards, from the store alone, what became
//! of it:
//!
//! ```text
//! recorded ──► dispatching ──► completed
//!    │              │
//!    └──► refused ◄─┘
//! ```
//!
//! - [`record`]: before anything is admitted. The reference is the primary
//!   key, so a second send under it fails here ([`RefError::InUse`]) and is
//!   never admitted.
//! - [`dispatching`]: admitted (one unit reserved), before the dial.
//! - [`refuse`]: nothing was written to the target, with the reason word.
//! - [`complete`]: every hop's flow and outcome, after the flows were
//!   committed (a flow id is never written before its flow is in the
//!   store, so a restart cannot hand the same id to another flow).
//!
//! A row holds no request content: the reference (opaque, the caller's,
//! not a secret), the state and its times, the engine instance that held
//! it, the units, a reason word and the hops' flow ids and outcome words.
//!
//! # Accounting (bn-6e58)
//!
//! [`record_with`] also writes where the send's request units come from
//! ([`Accounting`]): each its own hallpass debit (`dedicated`, with the
//! pass's id and file), or nothing to charge (`no-pass`, `not-metered`).
//! Each dedicated debit is appended with [`charge`] once hallpass has
//! recorded it and before its request is dialled: the hallpass caller
//! reference, the ledger sequence, the digest and the amount
//! ([`RefCharge`]). `requests lookup` checks them against hallpass's
//! receipts.
//!
//! Each flow such a send records also carries the tag `send-ref:REF`
//! ([`tag_of`]), so a send cut short by a crash still names the flows that
//! were committed ([`tagged_flows`]).
//!
//! # Writes
//!
//! Every write runs on the store writer's connection (the engine calls it
//! through `CaptureHandle::run_on_writer`) in autocommit: it is committed
//! when the call returns. A transition is applied only from the state it
//! leaves ([`RefError::WrongState`] otherwise).
//!
//! Owner: bn-1gah.

use rusqlite::{Connection, ErrorCode, OptionalExtension as _, params};
use serde::{Deserialize, Serialize};

/// Longest reference, in bytes.
pub const MAX_REF: usize = 128;

/// The prefix of the tag on every flow a referenced send records.
pub const TAG_PREFIX: &str = "send-ref:";

/// Most flows [`tagged_flows`] returns.
pub const MAX_TAGGED: usize = 64;

/// The tag on the flows of the send with reference `reference`.
#[must_use]
pub fn tag_of(reference: &str) -> String {
    format!("{TAG_PREFIX}{reference}")
}

/// Whether `reference` is a valid reference: 1 to [`MAX_REF`] bytes of
/// `A-Z a-z 0-9 . _ : -`.
#[must_use]
pub fn is_valid(reference: &str) -> bool {
    (1..=MAX_REF).contains(&reference.len())
        && reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// A row's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RefState {
    /// Written before admission; nothing admitted yet.
    Recorded,
    /// Admitted; the dial may have started.
    Dispatching,
    /// No byte of the request was written to the target.
    Refused,
    /// Every hop answered and is recorded.
    Completed,
    /// Admitted and dialled; the exchange did not complete (bytes may have
    /// reached the target). The hops so far are recorded, with a reason.
    Failed,
}

impl RefState {
    /// The word stored.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Recorded => "recorded",
            Self::Dispatching => "dispatching",
            Self::Refused => "refused",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }

    fn parse(word: &str) -> Option<Self> {
        Some(match word {
            "recorded" => Self::Recorded,
            "dispatching" => Self::Dispatching,
            "refused" => Self::Refused,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            _ => return None,
        })
    }
}

/// One hop of a completed send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefHop {
    /// Its flow; `None` when capture recorded none.
    pub flow: Option<u64>,
    /// `complete`, `unknown` or `stopped`.
    pub outcome: String,
}

/// Where a referenced send's request units come from (bn-6e58).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Accounting {
    /// Each unit is its own hallpass debit against this pass.
    Dedicated {
        /// The pass's id.
        pass_id: String,
        /// The pass file (the ledger is beside it).
        pass_path: String,
    },
    /// The project has no pass: nothing is charged.
    NoPass,
    /// The pass sets no `requests` ceiling: nothing is charged.
    NotMetered,
}

impl Accounting {
    /// The word stored.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Dedicated { .. } => "dedicated",
            Self::NoPass => "no-pass",
            Self::NotMetered => "not-metered",
        }
    }

    /// A stored word. Dedicated pass identity is supplied by the row's
    /// separate columns, so this placeholder is replaced by its reader.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "dedicated" => Some(Self::Dedicated {
                pass_id: String::new(),
                pass_path: String::new(),
            }),
            "no-pass" => Some(Self::NoPass),
            "not-metered" => Some(Self::NotMetered),
            _ => None,
        }
    }
}

/// One dedicated hallpass debit of a referenced send (bn-6e58).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefCharge {
    /// Its place among the send's debits: 0 for the first request, then
    /// one more for each request after it (redirect hops, a retry).
    pub n: u32,
    /// The hallpass caller reference it was debited under.
    #[serde(rename = "ref")]
    pub reference: String,
    /// The ledger sequence hallpass returned.
    pub seq: u64,
    /// The pass digest it was decided under (`sha256:...`).
    pub digest: String,
    /// Units debited.
    pub amount: u64,
    /// The target hallpass recorded (`ADDR:PORT/PROTO`), if any.
    pub target: Option<String>,
}

/// One row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendRef {
    /// The reference.
    pub reference: String,
    /// The caller's grouping key, when this send belongs to a run.
    pub run: Option<String>,
    /// The last transition recorded.
    pub state: RefState,
    /// The engine instance that recorded it.
    pub engine: String,
    /// Nanoseconds since the Unix epoch of each transition.
    pub recorded_at: i64,
    /// When it was admitted.
    pub dispatching_at: Option<i64>,
    /// When it was refused or completed.
    pub ended_at: Option<i64>,
    /// Units it was admitted for.
    pub units_admitted: u64,
    /// Units its requests used (one per flow), once completed.
    pub units_used: Option<u64>,
    /// A refusal's reason word.
    pub reason: Option<String>,
    /// A completed send's hops, first first.
    pub hops: Vec<RefHop>,
    /// Where its units come from; `None` for a row written with no
    /// accounting ([`record`]).
    pub accounting: Option<Accounting>,
    /// Its dedicated debits, in the order made.
    pub charges: Vec<RefCharge>,
}

/// A write or read failed.
#[derive(Debug, thiserror::Error)]
pub enum RefError {
    /// The reference is already recorded.
    #[error("reference `{0}` is already recorded")]
    InUse(String),
    /// Not a valid reference.
    #[error("not a valid reference")]
    Invalid,
    /// The row is not in the state the transition leaves (or is missing).
    #[error("reference `{reference}` is not {expected}")]
    WrongState {
        /// The reference.
        reference: String,
        /// The state(s) the transition leaves.
        expected: &'static str,
    },
    /// SQLite failed.
    #[error("send references: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// The hops did not serialize.
    #[error("send references: {0}")]
    Json(#[from] serde_json::Error),
}

/// Records `reference` as `recorded` by `engine` at `at` (ns).
///
/// # Errors
///
/// [`RefError::InUse`] when it is already recorded, [`RefError::Invalid`],
/// or SQLite's error.
pub fn record(conn: &Connection, reference: &str, engine: &str, at: i64) -> Result<(), RefError> {
    insert(conn, reference, engine, at, None, None)
}

/// [`record`] with where the send's units come from (bn-6e58).
///
/// # Errors
///
/// As [`record`].
pub fn record_with(
    conn: &Connection,
    reference: &str,
    engine: &str,
    at: i64,
    accounting: &Accounting,
) -> Result<(), RefError> {
    insert(conn, reference, engine, at, Some(accounting), None)
}

/// [`record_with`] with an optional caller run grouping. The membership is
/// part of the same insert as the reference and is therefore durable before
/// any debit can be attempted.
///
/// # Errors
///
/// As [`record`].
pub fn record_with_run(
    conn: &Connection,
    reference: &str,
    engine: &str,
    at: i64,
    accounting: &Accounting,
    run: Option<&str>,
) -> Result<(), RefError> {
    insert(conn, reference, engine, at, Some(accounting), run)
}

fn insert(
    conn: &Connection,
    reference: &str,
    engine: &str,
    at: i64,
    accounting: Option<&Accounting>,
    run: Option<&str>,
) -> Result<(), RefError> {
    if !is_valid(reference) || run.is_some_and(|run| !is_valid(run)) {
        return Err(RefError::Invalid);
    }
    let (pass_id, pass_path) = match accounting {
        Some(Accounting::Dedicated { pass_id, pass_path }) => {
            (Some(pass_id.as_str()), Some(pass_path.as_str()))
        }
        _ => (None, None),
    };
    match conn.execute(
        "INSERT INTO send_refs (ref, state, engine, recorded_at, accounting, pass_id, pass_path, run) \
         VALUES (?1, 'recorded', ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            reference,
            engine,
            at,
            accounting.map(Accounting::as_str),
            pass_id,
            pass_path,
            run,
        ],
    ) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(e, _))
            if e.code == ErrorCode::ConstraintViolation
                && e.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY =>
        {
            Err(RefError::InUse(reference.to_owned()))
        }
        Err(e) => Err(e.into()),
    }
}

fn changed(n: usize, reference: &str, expected: &'static str) -> Result<(), RefError> {
    if n == 1 {
        Ok(())
    } else {
        Err(RefError::WrongState {
            reference: reference.to_owned(),
            expected,
        })
    }
}

/// Appends one dedicated debit to the row of `reference` (bn-6e58): hallpass
/// recorded it; its request is not dialled yet.
///
/// # Errors
///
/// [`RefError::WrongState`] unless the row is `recorded` or `dispatching`
/// and dedicated; SQLite's or JSON's error.
pub fn charge(conn: &Connection, reference: &str, charge: &RefCharge) -> Result<(), RefError> {
    let charge = serde_json::to_string(charge)?;
    let n = conn.execute(
        "UPDATE send_refs SET charges = json_insert(charges, '$[#]', json(?2)) \
         WHERE ref = ?1 AND state IN ('recorded', 'dispatching') AND accounting = 'dedicated'",
        params![reference, charge],
    )?;
    changed(
        n,
        reference,
        "recorded or dispatching, with dedicated units",
    )
}

/// `recorded` to `dispatching`: admitted for `units` at `at`.
///
/// # Errors
///
/// [`RefError::WrongState`] unless the row is `recorded`; SQLite's error.
pub fn dispatching(
    conn: &Connection,
    reference: &str,
    units: u64,
    at: i64,
) -> Result<(), RefError> {
    let n = conn.execute(
        "UPDATE send_refs SET state = 'dispatching', dispatching_at = ?2, units_admitted = ?3 \
         WHERE ref = ?1 AND state = 'recorded'",
        params![reference, at, i64::try_from(units).unwrap_or(i64::MAX)],
    )?;
    changed(n, reference, "recorded")
}

/// `recorded` or `dispatching` to `refused` with `reason` at `at`.
///
/// # Errors
///
/// [`RefError::WrongState`] unless the row is `recorded` or `dispatching`;
/// SQLite's error (a reason word of 1 to 64 bytes).
pub fn refuse(conn: &Connection, reference: &str, reason: &str, at: i64) -> Result<(), RefError> {
    let n = conn.execute(
        "UPDATE send_refs SET state = 'refused', reason = ?2, ended_at = ?3 \
         WHERE ref = ?1 AND state IN ('recorded', 'dispatching')",
        params![reference, reason, at],
    )?;
    changed(n, reference, "recorded or dispatching")
}

/// `dispatching` to `completed` with `hops` and `units_used` at `at`.
///
/// # Errors
///
/// [`RefError::WrongState`] unless the row is `dispatching`; SQLite's or
/// JSON's error.
pub fn complete(
    conn: &Connection,
    reference: &str,
    hops: &[RefHop],
    units_used: u64,
    at: i64,
) -> Result<(), RefError> {
    end(conn, reference, hops, units_used, None, at)
}

/// `dispatching` to `failed` with the hops so far, `units_used` and
/// `reason` at `at`: the exchange did not complete after the dial, so bytes
/// may have reached the target.
///
/// # Errors
///
/// [`RefError::WrongState`] unless the row is `dispatching`; SQLite's or
/// JSON's error.
pub fn fail(
    conn: &Connection,
    reference: &str,
    hops: &[RefHop],
    units_used: u64,
    reason: &str,
    at: i64,
) -> Result<(), RefError> {
    end(conn, reference, hops, units_used, Some(reason), at)
}

fn end(
    conn: &Connection,
    reference: &str,
    hops: &[RefHop],
    units_used: u64,
    reason: Option<&str>,
    at: i64,
) -> Result<(), RefError> {
    let hops = serde_json::to_string(hops)?;
    let state = if reason.is_some() {
        RefState::Failed
    } else {
        RefState::Completed
    };
    let n = conn.execute(
        "UPDATE send_refs SET state = ?2, hops = ?3, units_used = ?4, reason = ?5, ended_at = ?6 \
         WHERE ref = ?1 AND state = 'dispatching'",
        params![
            reference,
            state.as_str(),
            hops,
            i64::try_from(units_used).unwrap_or(i64::MAX),
            reason,
            at
        ],
    )?;
    changed(n, reference, "dispatching")
}

/// The row of `reference`, if recorded.
///
/// # Errors
///
/// SQLite's error, or a row this module did not write.
pub fn get(conn: &Connection, reference: &str) -> Result<Option<SendRef>, RefError> {
    let row = conn
        .query_row(
            "SELECT state, engine, recorded_at, dispatching_at, ended_at, units_admitted, \
             units_used, reason, hops, accounting, pass_id, pass_path, charges, run \
             FROM send_refs WHERE ref = ?1",
            [reference],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, String>(8)?,
                    (
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, Option<String>>(10)?,
                        r.get::<_, Option<String>>(11)?,
                        r.get::<_, String>(12)?,
                        r.get::<_, Option<String>>(13)?,
                    ),
                ))
            },
        )
        .optional()?;
    let Some((
        state,
        engine,
        recorded_at,
        dispatching_at,
        ended_at,
        admitted,
        used,
        reason,
        hops,
        (accounting, pass_id, pass_path, charges, run),
    )) = row
    else {
        return Ok(None);
    };
    let accounting = match (accounting.as_deref(), pass_id, pass_path) {
        (None, ..) => None,
        (Some("dedicated"), Some(pass_id), Some(pass_path)) => {
            Some(Accounting::Dedicated { pass_id, pass_path })
        }
        (Some("no-pass"), ..) => Some(Accounting::NoPass),
        (Some("not-metered"), ..) => Some(Accounting::NotMetered),
        _ => {
            return Err(RefError::WrongState {
                reference: reference.to_owned(),
                expected: "a known accounting",
            });
        }
    };
    let state = RefState::parse(&state).ok_or_else(|| RefError::WrongState {
        reference: reference.to_owned(),
        expected: "a known state",
    })?;
    Ok(Some(SendRef {
        reference: reference.to_owned(),
        run,
        state,
        engine,
        recorded_at,
        dispatching_at,
        ended_at,
        units_admitted: u64::try_from(admitted).unwrap_or(0),
        units_used: used.map(|u| u64::try_from(u).unwrap_or(0)),
        reason,
        hops: serde_json::from_str(&hops)?,
        accounting,
        charges: serde_json::from_str(&charges)?,
    }))
}

/// A flow of the store as the lookup shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowFacts {
    /// Its id.
    pub id: u64,
    /// Its state (`complete`, `interrupted`, `live`, ...).
    pub state: String,
    /// Its response status, when it has one.
    pub status: Option<u16>,
}

/// The committed flows tagged `send-ref:REF` ([`tag_of`]), lowest id first, at
/// most [`MAX_TAGGED`].
///
/// # Errors
///
/// SQLite's error.
pub fn tagged_flows(conn: &Connection, reference: &str) -> Result<Vec<FlowFacts>, RefError> {
    let mut stmt = conn.prepare(
        "SELECT f.id, f.state, f.status FROM flow_tags t JOIN flows f ON f.id = t.flow_id \
         WHERE t.tag = ?1 ORDER BY f.id LIMIT ?2",
    )?;
    let rows = stmt.query_map(
        params![
            tag_of(reference),
            i64::try_from(MAX_TAGGED).unwrap_or(i64::MAX)
        ],
        facts_of,
    )?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The flow `id`, if it is in the store.
///
/// # Errors
///
/// SQLite's error.
pub fn flow(conn: &Connection, id: u64) -> Result<Option<FlowFacts>, RefError> {
    let id = i64::try_from(id).unwrap_or(i64::MAX);
    Ok(conn
        .query_row(
            "SELECT id, state, status FROM flows WHERE id = ?1",
            [id],
            facts_of,
        )
        .optional()?)
}

fn facts_of(r: &rusqlite::Row<'_>) -> rusqlite::Result<FlowFacts> {
    Ok(FlowFacts {
        id: u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
        state: r.get(1)?,
        status: r
            .get::<_, Option<i64>>(2)?
            .and_then(|s| u16::try_from(s).ok()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> Connection {
        let mut conn = Connection::open_in_memory().expect("open");
        conn.pragma_update(None, "foreign_keys", true).expect("fk");
        crate::schema::migrate(&mut conn).expect("migrate");
        conn
    }

    #[test]
    fn references_are_checked_by_length_and_characters() {
        assert!(is_valid("a"));
        assert!(is_valid("scourge:run-7.step_2"));
        assert!(is_valid(&"x".repeat(MAX_REF)));
        for bad in ["", "a b", "a/b", "ä", "a\n", "a@b", "a#b"] {
            assert!(!is_valid(bad), "{bad:?}");
        }
        assert!(!is_valid(&"x".repeat(MAX_REF + 1)));
        // The table's CHECK says the same: a row the module would refuse
        // cannot be written around it.
        let c = conn();
        for bad in ["a b", "a/b", "", &"x".repeat(MAX_REF + 1)] {
            assert!(
                c.execute(
                    "INSERT INTO send_refs (ref, state, engine, recorded_at) VALUES (?1, 'recorded', 'e', 1)",
                    [bad],
                )
                .is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_reference_moves_through_its_states_once() {
        let c = conn();
        record(&c, "r1", "engine-a", 10).expect("record");
        assert!(matches!(
            record(&c, "r1", "engine-b", 11),
            Err(RefError::InUse(r)) if r == "r1"
        ));
        let row = get(&c, "r1").expect("get").expect("row");
        assert_eq!(row.state, RefState::Recorded);
        assert_eq!(row.engine, "engine-a");
        // Completed only from dispatching.
        assert!(matches!(
            complete(&c, "r1", &[], 0, 12),
            Err(RefError::WrongState { .. })
        ));
        dispatching(&c, "r1", 1, 12).expect("dispatching");
        assert!(matches!(
            dispatching(&c, "r1", 1, 13),
            Err(RefError::WrongState { .. })
        ));
        let hops = vec![
            RefHop {
                flow: Some(4),
                outcome: "complete".to_owned(),
            },
            RefHop {
                flow: Some(5),
                outcome: "complete".to_owned(),
            },
        ];
        complete(&c, "r1", &hops, 2, 14).expect("complete");
        let row = get(&c, "r1").expect("get").expect("row");
        assert_eq!(row.state, RefState::Completed);
        assert_eq!(row.hops, hops);
        assert_eq!(
            (
                row.dispatching_at,
                row.ended_at,
                row.units_admitted,
                row.units_used
            ),
            (Some(12), Some(14), 1, Some(2))
        );
        // A final state is final.
        assert!(matches!(
            refuse(&c, "r1", "out-of-scope", 15),
            Err(RefError::WrongState { .. })
        ));
        assert_eq!(get(&c, "nope").expect("get"), None);
    }

    #[test]
    fn run_membership_is_part_of_the_initial_reference_insert() {
        let c = conn();
        record_with_run(
            &c,
            "send-1",
            "engine-a",
            10,
            &Accounting::NoPass,
            Some("batch-7"),
        )
        .expect("record in run");
        assert_eq!(
            get(&c, "send-1").expect("get").expect("row").run.as_deref(),
            Some("batch-7")
        );
        assert!(matches!(
            record_with_run(
                &c,
                "send-2",
                "engine-a",
                11,
                &Accounting::NoPass,
                Some("bad/run")
            ),
            Err(RefError::Invalid)
        ));
    }

    #[test]
    fn an_exchange_that_did_not_complete_ends_failed_with_its_hops_and_reason() {
        let c = conn();
        record(&c, "r2", "engine-a", 10).expect("record");
        // Failed only from dispatching: a send never admitted was not dialled.
        assert!(matches!(
            fail(&c, "r2", &[], 0, "outcome-unknown", 11),
            Err(RefError::WrongState { .. })
        ));
        dispatching(&c, "r2", 1, 11).expect("dispatching");
        let hops = vec![RefHop {
            flow: Some(9),
            outcome: "unknown".to_owned(),
        }];
        fail(&c, "r2", &hops, 1, "outcome-unknown", 12).expect("fail");
        let row = get(&c, "r2").expect("get").expect("row");
        assert_eq!(
            (
                row.state,
                row.reason.as_deref(),
                row.ended_at,
                row.units_used
            ),
            (RefState::Failed, Some("outcome-unknown"), Some(12), Some(1))
        );
        assert_eq!(row.hops, hops);
        assert!(matches!(
            complete(&c, "r2", &[], 1, 13),
            Err(RefError::WrongState { .. })
        ));
    }

    #[test]
    fn dedicated_debits_are_appended_in_order_before_the_end_only() {
        let c = conn();
        let dedicated = Accounting::Dedicated {
            pass_id: "p-1".to_owned(),
            pass_path: "/x/engagement.pass.toml".to_owned(),
        };
        record_with(&c, "d1", "e", 1, &dedicated).expect("record");
        let one = |n: u32, seq: u64| RefCharge {
            n,
            reference: format!("teapot/{}/d1/{n}", "0".repeat(32)),
            seq,
            digest: "sha256:00".to_owned(),
            amount: 1,
            target: Some("127.0.0.1:80/tcp".to_owned()),
        };
        charge(&c, "d1", &one(0, 7)).expect("charge");
        dispatching(&c, "d1", 1, 2).expect("dispatching");
        charge(&c, "d1", &one(1, 9)).expect("charge");
        complete(&c, "d1", &[], 2, 3).expect("complete");
        // Final: nothing is appended after the end.
        assert!(matches!(
            charge(&c, "d1", &one(2, 11)),
            Err(RefError::WrongState { .. })
        ));
        let row = get(&c, "d1").expect("get").expect("row");
        assert_eq!(row.accounting, Some(dedicated));
        assert_eq!(row.charges, vec![one(0, 7), one(1, 9)]);
        // A send with nothing to charge takes no debit, and a row with no
        // accounting reads as none.
        record_with(&c, "d2", "e", 1, &Accounting::NoPass).expect("record");
        assert!(matches!(
            charge(&c, "d2", &one(0, 1)),
            Err(RefError::WrongState { .. })
        ));
        assert_eq!(
            get(&c, "d2").expect("get").expect("row").accounting,
            Some(Accounting::NoPass)
        );
        record(&c, "d3", "e", 1).expect("record");
        assert_eq!(get(&c, "d3").expect("get").expect("row").accounting, None);
    }

    #[test]
    fn a_refusal_keeps_its_reason_and_no_hop() {
        let c = conn();
        record(&c, "r2", "e", 1).expect("record");
        refuse(&c, "r2", "out-of-scope", 2).expect("refuse");
        let row = get(&c, "r2").expect("get").expect("row");
        assert_eq!(row.state, RefState::Refused);
        assert_eq!(row.reason.as_deref(), Some("out-of-scope"));
        assert_eq!(row.hops, Vec::new());
        assert_eq!(row.dispatching_at, None);
        // After dispatch too (a connect that failed).
        record(&c, "r3", "e", 1).expect("record");
        dispatching(&c, "r3", 1, 2).expect("dispatching");
        refuse(&c, "r3", "connect-failed", 3).expect("refuse");
        let row = get(&c, "r3").expect("get").expect("row");
        assert_eq!(
            (row.state, row.dispatching_at),
            (RefState::Refused, Some(2))
        );
    }
}
