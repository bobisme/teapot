//! Shared search entries for the request and response headers as received.

use std::collections::{BTreeMap, HashSet};

use rusqlite::{OptionalExtension as _, Transaction, params};
use teapot_core::flow::Headers;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct HeaderLine {
    name: Vec<u8>,
    value: Vec<u8>,
}

pub(super) type HeaderLinks = Vec<(i64, u8)>;

/// Folds one message's header lines and records the side of each match.
/// Each flow is collected in one pass, so duplicates share its last link.
pub(super) fn collect(
    dictionary: &mut BTreeMap<HeaderLine, HeaderLinks>,
    headers: &Headers,
    flow: i64,
    kind: &str,
) -> usize {
    let side = if kind == "request" { 1 } else { 2 };
    let mut bytes = 0;
    for header in headers {
        let line = HeaderLine {
            name: header.name().to_ascii_lowercase(),
            value: header.value().to_ascii_lowercase(),
        };
        // Charge for every occurrence, even when the dictionary shares it.
        // Count the two boundaries so empty fields still cost batch space.
        bytes += line.name.len() + line.value.len() + 2;
        let links = dictionary.entry(line).or_default();
        if let Some((id, sides)) = links.last_mut()
            && *id == flow
        {
            *sides |= side;
        } else {
            links.push((flow, side));
        }
    }
    bytes
}

/// Inserts each distinct line once and links only flows that survived until
/// apply. The same transaction writes URL coverage and advances the watermark.
pub(super) fn apply(
    tx: &Transaction<'_>,
    lines: &BTreeMap<HeaderLine, HeaderLinks>,
    indexed: &HashSet<i64>,
) -> rusqlite::Result<()> {
    let mut lookup =
        tx.prepare_cached("SELECT id FROM header_lines WHERE name = ?1 AND value = ?2")?;
    let mut insert =
        tx.prepare_cached("INSERT INTO header_lines (name, value) VALUES (?1, ?2) RETURNING id")?;
    let mut text = tx.prepare_cached("INSERT INTO header_text (rowid, text) VALUES (?1, ?2)")?;
    let mut link = tx
        .prepare_cached("INSERT INTO header_links (flow_id, line_id, sides) VALUES (?1, ?2, ?3)")?;
    for (line, links) in lines {
        let mut live = links
            .iter()
            .filter(|(id, _)| indexed.contains(id))
            .peekable();
        if live.peek().is_none() {
            continue;
        }
        let key = params![line.name, line.value];
        let id: Option<i64> = lookup.query_row(key, |row| row.get(0)).optional()?;
        let id = if let Some(id) = id {
            id
        } else {
            let id: i64 = insert.query_row(key, |row| row.get(0))?;
            // A separator cannot hide any occurrence within either field.
            // Replace NUL so the FTS query grammar never treats later text
            // as part of a string that ended early. Exact checks use BLOBs.
            let mut indexed = String::from_utf8_lossy(&line.name).into_owned();
            indexed.push('\n');
            indexed.push_str(&String::from_utf8_lossy(&line.value));
            if indexed.contains('\0') {
                indexed = indexed.replace('\0', "\u{fffd}");
            }
            text.execute(params![id, indexed])?;
            id
        };
        for (flow, sides) in live {
            link.execute(params![flow, id, sides])?;
        }
    }
    Ok(())
}
