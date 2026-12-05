//! Tags and notes on flows (`flow_tags`, `flows.note`; plan 6.4 `tag:`, 10.1
//! Notes tab): add and remove tags on a set of flows, set or clear a note.
//!
//! Owner: bn-pfv.
//!
//! The functions take the connection that writes: the engine runs them on the
//! store writer's own connection (`CaptureHandle::run_on_writer`), and a CLI
//! with no engine runs them on a connection it opened under the engine lock.
//! Each call is one transaction. It checks every flow first and changes
//! nothing when one is missing, so a command names its flows once and either
//! all of them are annotated or none.
//!
//! What the replies count is what changed, not what was asked: tagging a flow
//! that already has the tag adds nothing, and removing a tag it lacks removes
//! nothing.

pub use rusqlite::Connection;
use rusqlite::TransactionBehavior;
use teapot_core::flow::FlowId;

/// Longest tag, in bytes.
pub const TAG_MAX_BYTES: usize = 64;
/// Most tags one call adds or removes.
pub const TAGS_MAX: usize = 32;
/// Longest note, in bytes.
pub const NOTE_MAX_BYTES: usize = 64 * 1024;
/// Most flows one call changes.
pub const FLOWS_MAX: usize = 100_000;

/// Why an annotation was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum AnnotateError {
    /// The tag cannot be a `tag:` filter value.
    #[error("tag {tag:?} is not valid: {why}")]
    BadTag {
        /// The tag, cut to 64 characters.
        tag: String,
        /// What is wrong with it.
        why: &'static str,
    },
    /// No tag was given.
    #[error("no tag given")]
    NoTags,
    /// More tags than [`TAGS_MAX`].
    #[error("at most {TAGS_MAX} tags per call")]
    TooManyTags,
    /// More flows than [`FLOWS_MAX`].
    #[error("at most {FLOWS_MAX} flows per call")]
    TooManyFlows,
    /// The note is longer than [`NOTE_MAX_BYTES`].
    #[error("a note is at most {NOTE_MAX_BYTES} bytes; this one is {0}")]
    NoteTooLong(usize),
    /// A named flow does not exist.
    #[error("flow {0} does not exist")]
    NoSuchFlow(FlowId),
    /// SQLite failed; nothing was changed.
    #[error("project database: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// What [`tag`] changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TagReport {
    /// Flows checked.
    pub flows: u64,
    /// Tag rows added.
    pub added: u64,
    /// Tag rows removed.
    pub removed: u64,
}

/// What [`set_note`] changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteReport {
    /// The note before; `None` when the flow had none.
    pub previous: Option<String>,
}

/// Checks a tag: 1 to [`TAG_MAX_BYTES`] bytes of letters, digits and
/// `_ - . : / @ + =`, so it is one word in the filter language (`tag:todo`)
/// and in a shell, and cannot hide a control sequence in a terminal.
///
/// # Errors
///
/// [`AnnotateError::BadTag`].
pub fn validate_tag(tag: &str) -> Result<(), AnnotateError> {
    let bad = |why| AnnotateError::BadTag {
        // bn-13yf: never cut before the record: a long tag that could hide
        // a credential is withheld whole.
        tag: teapot_core::redact::cut_for_message(tag, 64),
        why,
    };
    if tag.is_empty() {
        return Err(bad("it is empty"));
    }
    if tag.len() > TAG_MAX_BYTES {
        return Err(bad("it is longer than 64 bytes"));
    }
    if tag.starts_with(teapot_core::session::CLEARANCE_TAG_PREFIX) {
        return Err(bad(
            "the `clearance:` prefix is reserved for immutable flow provenance",
        ));
    }
    // bn-1iab: teapot sets it on a request sent in raw payload mode, and
    // redaction and findings read it, so a person can neither add nor
    // remove it.
    if tag == teapot_core::flow::RAW_PAYLOAD_TAG {
        return Err(bad(
            "it is reserved: teapot sets it on a request sent in raw payload mode",
        ));
    }
    if tag.starts_with('-') {
        return Err(bad(
            "it starts with `-`, which a command line reads as a flag",
        ));
    }
    let word =
        |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/' | '@' | '+' | '=');
    if !tag.chars().all(word) {
        return Err(bad(
            "it may hold letters, digits and `_ - . : / @ + =` only",
        ));
    }
    Ok(())
}

/// Checks a note: at most [`NOTE_MAX_BYTES`] bytes. Any text is allowed; a
/// note is caller-typed and escaped when printed.
const fn validate_note(text: &str) -> Result<(), AnnotateError> {
    if text.len() > NOTE_MAX_BYTES {
        return Err(AnnotateError::NoteTooLong(text.len()));
    }
    Ok(())
}

fn exists(conn: &Connection, id: FlowId) -> Result<bool, AnnotateError> {
    let rowid = i64::try_from(id.0).map_err(|_| AnnotateError::NoSuchFlow(id))?;
    Ok(conn
        .prepare_cached("SELECT 1 FROM flows WHERE id = ?1")?
        .exists([rowid])?)
}

/// Adds the tags `add` to, and removes the tags `remove` from, every flow in
/// `ids`, in one transaction. Duplicate IDs and tags are folded.
///
/// # Errors
///
/// [`AnnotateError`]: a bad or missing tag, too many tags or flows,
/// [`AnnotateError::NoSuchFlow`] for the first flow that does not exist
/// (nothing is changed), SQLite errors.
pub fn tag(
    conn: &mut Connection,
    ids: &[FlowId],
    add: &[String],
    remove: &[String],
) -> Result<TagReport, AnnotateError> {
    if add.is_empty() && remove.is_empty() {
        return Err(AnnotateError::NoTags);
    }
    if add.len() > TAGS_MAX || remove.len() > TAGS_MAX {
        return Err(AnnotateError::TooManyTags);
    }
    if ids.len() > FLOWS_MAX {
        return Err(AnnotateError::TooManyFlows);
    }
    for t in add.iter().chain(remove) {
        validate_tag(t)?;
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut seen = std::collections::BTreeSet::new();
    for id in ids {
        if !exists(&tx, *id)? {
            return Err(AnnotateError::NoSuchFlow(*id));
        }
        seen.insert(id.0);
    }
    let mut report = TagReport::default();
    let add: std::collections::BTreeSet<&String> = add.iter().collect();
    let remove: std::collections::BTreeSet<&String> = remove.iter().collect();
    {
        let mut insert = tx.prepare_cached(
            "INSERT INTO flow_tags (flow_id, tag) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
        )?;
        let mut delete =
            tx.prepare_cached("DELETE FROM flow_tags WHERE flow_id = ?1 AND tag = ?2")?;
        for id in &seen {
            let rowid = i64::try_from(*id).map_err(|_| AnnotateError::NoSuchFlow(FlowId(*id)))?;
            report.flows += 1;
            for t in &add {
                report.added += insert.execute((rowid, t))? as u64;
            }
            for t in &remove {
                report.removed += delete.execute((rowid, t))? as u64;
            }
        }
    }
    tx.commit()?;
    Ok(report)
}

/// Sets the note of `id` to `text`, or clears it with `None`.
///
/// # Errors
///
/// [`AnnotateError::NoteTooLong`], [`AnnotateError::NoSuchFlow`], SQLite
/// errors.
pub fn set_note(
    conn: &mut Connection,
    id: FlowId,
    text: Option<&str>,
) -> Result<NoteReport, AnnotateError> {
    if let Some(text) = text {
        validate_note(text)?;
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let rowid = i64::try_from(id.0).map_err(|_| AnnotateError::NoSuchFlow(id))?;
    let previous: Option<Option<String>> = tx
        .prepare_cached("SELECT note FROM flows WHERE id = ?1")?
        .query_row([rowid], |r| r.get(0))
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            e => Err(e),
        })?;
    let Some(previous) = previous else {
        return Err(AnnotateError::NoSuchFlow(id));
    };
    tx.prepare_cached("UPDATE flows SET note = ?2 WHERE id = ?1")?
        .execute((rowid, text))?;
    tx.commit()?;
    Ok(NoteReport { previous })
}

/// The tags of `id`, sorted. For tests and replies.
///
/// # Errors
///
/// SQLite errors.
pub fn tags_of(conn: &Connection, id: FlowId) -> Result<Vec<String>, AnnotateError> {
    let rowid = i64::try_from(id.0).map_err(|_| AnnotateError::NoSuchFlow(id))?;
    let mut stmt =
        conn.prepare_cached("SELECT tag FROM flow_tags WHERE flow_id = ?1 ORDER BY tag")?;
    let rows = stmt.query_map([rowid], |r| r.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> Connection {
        let conn = Connection::open_in_memory().expect("memory db");
        conn.pragma_update(None, "foreign_keys", true).expect("fk");
        conn.execute_batch(
            "CREATE TABLE flows (id INTEGER PRIMARY KEY, note TEXT);
             CREATE TABLE flow_tags (flow_id INTEGER NOT NULL REFERENCES flows (id) ON DELETE CASCADE,
               tag TEXT NOT NULL, PRIMARY KEY (flow_id, tag)) STRICT, WITHOUT ROWID;
             INSERT INTO flows (id) VALUES (1), (2), (3);",
        )
        .expect("schema");
        conn
    }

    fn strings(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    #[test]
    fn tags_are_added_once_and_removed() {
        let mut c = conn();
        let r = tag(
            &mut c,
            &[FlowId(1), FlowId(2), FlowId(1)],
            &strings(&["todo", "a:b"]),
            &[],
        )
        .expect("tag");
        assert_eq!((r.flows, r.added, r.removed), (2, 4, 0));
        let again = tag(&mut c, &[FlowId(1)], &strings(&["todo"]), &[]).expect("tag");
        assert_eq!(again.added, 0, "an existing tag adds nothing");
        let r = tag(&mut c, &[FlowId(1), FlowId(3)], &[], &strings(&["todo"])).expect("untag");
        assert_eq!(r.removed, 1, "only flow 1 had it");
        assert_eq!(tags_of(&c, FlowId(1)).expect("tags"), ["a:b"]);
    }

    #[test]
    fn a_missing_flow_changes_nothing() {
        let mut c = conn();
        let err = tag(&mut c, &[FlowId(1), FlowId(9)], &strings(&["todo"]), &[]).expect_err("9");
        assert!(matches!(err, AnnotateError::NoSuchFlow(FlowId(9))));
        assert_eq!(tags_of(&c, FlowId(1)).expect("tags").len(), 0);
    }

    #[test]
    fn bad_tags_are_refused() {
        for bad in [
            "",
            "-x",
            "has space",
            "a\u{1b}[2J",
            "a\nb",
            "\"q\"",
            &"x".repeat(65),
        ] {
            assert!(validate_tag(bad).is_err(), "{bad:?}");
        }
        for good in ["todo", "sqli:suspected", "a/b", "v1.2", "über"] {
            assert!(validate_tag(good).is_ok(), "{good:?}");
        }
        for reserved in ["clearance:api.example.test", "clearance:", "raw-payload"] {
            let error = validate_tag(reserved).expect_err("reserved provenance prefix");
            assert!(error.to_string().contains("reserved"), "{error}");
        }
    }

    #[test]
    fn a_note_is_set_replaced_and_cleared() {
        let mut c = conn();
        assert_eq!(
            set_note(&mut c, FlowId(1), Some("first"))
                .expect("set")
                .previous,
            None
        );
        let r = set_note(&mut c, FlowId(1), Some("second")).expect("set");
        assert_eq!(r.previous.as_deref(), Some("first"));
        let r = set_note(&mut c, FlowId(1), None).expect("clear");
        assert_eq!(r.previous.as_deref(), Some("second"));
        assert!(matches!(
            set_note(&mut c, FlowId(7), Some("x")),
            Err(AnnotateError::NoSuchFlow(FlowId(7)))
        ));
        let long = "x".repeat(NOTE_MAX_BYTES + 1);
        assert!(matches!(
            set_note(&mut c, FlowId(1), Some(&long)),
            Err(AnnotateError::NoteTooLong(_))
        ));
    }
}
