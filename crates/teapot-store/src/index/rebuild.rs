//! Schema version 24's Rust step: fill the `detail = full` body text index
//! again from the blobs (bn-3mos, notes/m6-5-fts-design.md).
//!
//! The step runs in the migration's transaction
//! ([`crate::schema::Migration::rebuild`]), under the engine lock, before
//! the engine serves anything: it measures the old index, checks the disk
//! budget, runs `sql/v24_body_text_full.sql` (which drops the old
//! `body_text` table and makes the new one, empty), then fills it. Nothing
//! else changes: `body_index` keeps its rows (one per distinct (hash,
//! coding): the deduplication), `body_links` and the watermark stay, so URL
//! and header text, links and the indexer's resume point are as they were.
//!
//! For every `body_index` row with chunks in the index (`text`, `cut`, and
//! `partial` bodies part-way through), the body is read and extracted with
//! the indexer's own function ([`super::read_body_text`]) and split with its
//! chunking (32 KiB, 1,023 bytes of overlap), so the rows are those the
//! indexer would write:
//!
//! - `text`: the whole text, at the indexer's cap (the evaluator's 20 MiB).
//! - `cut`: the text cut to its recorded `text_len` (a character boundary),
//!   which is what a lower cap gave.
//! - `partial`: the first `chunks` chunks; the indexer writes the rest after
//!   start-up, as it does after any restart.
//!
//! A body that no longer reads as recorded (its blob is gone, damaged or
//! changed) is not guessed at: its row becomes `partial` with no chunks.
//! Such a body is outside what the index covers (`NOT_COVERED_SQL`), so
//! queries evaluate its flows in memory, and the indexer extracts it again
//! from chunk 0 and sets its final state. If the blob is still missing then,
//! that state is `unreadable`, which is not covered either: a blob restored
//! later is found by the evaluator (review cr-3jumwt). A step with no blob
//! store at all (a database migrated without its project) refuses
//! ([`SchemaError::NeedsBlobs`]) rather than empty the index.
//! `binary`, `unavailable` and `unreadable` rows have no chunks and nothing
//! to write.
//!
//! Before writing, the step checks the disk budget. The new index is
//! estimated as the larger of [`FULL_PER_TEXT_BYTE`] times the text it will
//! hold and 3 times the old index's segment bytes
//! ([`FULL_PER_COLUMN_TENTHS`]). Measured (`full_index_size_estimate_holds`
//! and the 100,000-flow benchmark): page-like text needs about 2.8 to 3.3
//! bytes of `detail = full` index a text byte and random text 11.5, but the
//! new index stays within 1.2 to 2.7 times the old one's segments. It is
//! counted
//! twice, once in the WAL and once in the database, as the capture guard
//! counts commits (`crate::budget::WRITE_AMPLIFICATION`); the old index's
//! pages are freed in the same transaction and reused. Should the disk still
//! fill, SQLite's own error rolls the whole migration back.
//!
//! Progress (bodies done of all) goes to [`Context::progress`] at the start,
//! every few seconds and at the end, and to the log; the engine prints it,
//! since it starts its log only once the project is open.

use std::time::{Duration, Instant};

use rusqlite::{Transaction, params};
use teapot_core::flow::BodyHash;

use super::extract::{self, BodyState};
use super::{DEFAULT_MAX_BODY_TEXT, chunk_rowid, read_body_text};
use crate::budget::WRITE_AMPLIFICATION;
use crate::schema::{Context, Progress, SchemaError, Space};

/// The version whose step this is.
const VERSION: u32 = 24;

/// Bytes of `detail = full` index estimated per byte of indexed text
/// (measured: page-like text 2.8, the 100,000-flow benchmark corpus 3.3).
pub const FULL_PER_TEXT_BYTE: u64 = 4;

/// Bytes of `detail = full` index estimated per byte of the old `detail =
/// column` index's segments, in tenths (measured 1.2 for random text, 2.7
/// for page-like text; the bn-1u2z 100,000-flow corpus grew 1.7 times in
/// pages).
pub const FULL_PER_COLUMN_TENTHS: u64 = 30;

/// Rows read from `body_index` at a time.
const PAGE: i64 = 512;

/// How often progress is logged.
const PROGRESS_EVERY: Duration = Duration::from_secs(2);

/// What the rebuild did, for the log and tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rebuilt {
    /// Bodies whose chunks were written again.
    pub bodies: u64,
    /// Chunks written.
    pub chunks: u64,
    /// Text bytes written.
    pub text_bytes: u64,
    /// Bodies set back to `partial` with no chunks for the indexer.
    pub requeued: u64,
}

/// Bytes the rebuild may write for `text_bytes` of indexed text and an old
/// index of `old_index` segment bytes.
pub const fn needed_bytes(text_bytes: u64, old_index: u64) -> u64 {
    let by_text = text_bytes.saturating_mul(FULL_PER_TEXT_BYTE);
    let by_old = old_index.saturating_mul(FULL_PER_COLUMN_TENTHS) / 10;
    let estimate = if by_text > by_old { by_text } else { by_old };
    estimate.saturating_mul(WRITE_AMPLIFICATION)
}

/// Refuses a rebuild of `needed` bytes the budget has no room for.
fn check_space(space: Space, needed: u64) -> Result<(), SchemaError> {
    let above_min = space.free_bytes.saturating_sub(space.min_free);
    let below_max = space.max_store.saturating_sub(space.store_bytes);
    let available = above_min.min(below_max);
    if needed > available {
        return Err(SchemaError::NoSpace {
            version: VERSION,
            needed,
            available,
        });
    }
    Ok(())
}

/// One `body_index` row with chunks.
struct Row {
    id: i64,
    hash: Vec<u8>,
    coding: String,
    state: String,
    text_len: i64,
    chunks: i64,
}

/// [`crate::schema::Rebuild`] of version 24: see the module docs.
pub fn rebuild_body_text(
    tx: &Transaction<'_>,
    context: &Context<'_>,
    sql: &[&'static str],
) -> Result<(), SchemaError> {
    rebuild(tx, context, sql).map(drop)
}

pub fn rebuild(
    tx: &Transaction<'_>,
    context: &Context<'_>,
    sql: &[&'static str],
) -> Result<Rebuilt, SchemaError> {
    let (rows, text): (i64, i64) = tx.query_row(
        "SELECT count(*), coalesce(sum(text_len), 0) FROM body_index WHERE chunks > 0",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if rows > 0 && context.blobs.is_none() {
        // Without the blobs every body would lose its index rows until an
        // indexer repaired them: refuse instead (review cr-3jumwt).
        return Err(SchemaError::NeedsBlobs { version: VERSION });
    }
    if rows > 0
        && let Some(space) = context.space
    {
        // The old index's segments, before the SQL drops them.
        let old: i64 = tx.query_row(
            "SELECT coalesce(sum(length(block)), 0) FROM body_text_data",
            [],
            |r| r.get(0),
        )?;
        let text = u64::try_from(text).unwrap_or(0);
        check_space(space, needed_bytes(text, u64::try_from(old).unwrap_or(0)))?;
    }
    for batch in sql {
        tx.execute_batch(batch)?;
    }
    if rows == 0 {
        return Ok(Rebuilt::default());
    }
    let total = u64::try_from(rows).unwrap_or(0);
    let report = |done: u64| {
        if let Some(progress) = context.progress {
            progress(Progress {
                version: VERSION,
                done,
                total,
            });
        }
    };
    tracing::info!(
        bodies = rows,
        text_bytes = text,
        "schema version {VERSION}: rebuilding the body text index from the blobs"
    );
    report(0);
    let started = Instant::now();
    let done = fill(tx, context, &report)?;
    report(total);
    tracing::info!(
        bodies = done.bodies,
        chunks = done.chunks,
        text_bytes = done.text_bytes,
        requeued = done.requeued,
        took_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "schema version {VERSION}: body text index rebuilt"
    );
    Ok(done)
}

/// Writes every body's chunks into the new, empty table, `PAGE` rows at a
/// time, telling `report` how many bodies are done every few seconds.
fn fill(
    tx: &Transaction<'_>,
    context: &Context<'_>,
    report: &dyn Fn(u64),
) -> Result<Rebuilt, SchemaError> {
    let mut done = Rebuilt::default();
    let mut logged = Instant::now();
    let mut insert = tx.prepare_cached("INSERT INTO body_text (rowid, text) VALUES (?1, ?2)")?;
    let mut requeue =
        tx.prepare_cached("UPDATE body_index SET state = 'partial', chunks = 0 WHERE id = ?1")?;
    let mut page = tx.prepare_cached(
        "SELECT id, hash, coding, state, text_len, chunks FROM body_index \
         WHERE chunks > 0 AND id > ?1 ORDER BY id LIMIT ?2",
    )?;
    let mut after = 0_i64;
    loop {
        let batch: Vec<Row> = page
            .query_map(params![after, PAGE], |r| {
                Ok(Row {
                    id: r.get(0)?,
                    hash: r.get(1)?,
                    coding: r.get(2)?,
                    state: r.get(3)?,
                    text_len: r.get(4)?,
                    chunks: r.get(5)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        let Some(last) = batch.last() else {
            return Ok(done);
        };
        after = last.id;
        for row in &batch {
            if let Some((text, recorded)) = text_of(row, tx, context) {
                for (n, chunk) in extract::chunks(&text)
                    .into_iter()
                    .take(recorded)
                    .enumerate()
                {
                    insert.execute(params![chunk_rowid(row.id, n), chunk])?;
                    done.text_bytes += chunk.len() as u64;
                }
                done.chunks += recorded as u64;
                done.bodies += 1;
            } else {
                tracing::warn!(
                    body = row.id,
                    state = row.state,
                    "schema version {VERSION}: a body no longer reads as indexed; \
                     the indexer will index it again"
                );
                requeue.execute([row.id])?;
                done.requeued += 1;
            }
            if logged.elapsed() >= PROGRESS_EVERY {
                logged = Instant::now();
                report(done.bodies + done.requeued);
                tracing::info!(
                    done = done.bodies + done.requeued,
                    text_bytes = done.text_bytes,
                    "schema version {VERSION}: rebuilding the body text index"
                );
            }
        }
    }
}

/// The text of `row`'s body and how many of its chunks to write, or `None`
/// when the body no longer reads as recorded.
fn text_of(row: &Row, tx: &Transaction<'_>, context: &Context<'_>) -> Option<(String, usize)> {
    let blobs = context.blobs?;
    let hash = BodyHash(<[u8; 32]>::try_from(row.hash.as_slice()).ok()?);
    let recorded = usize::try_from(row.chunks).ok()?;
    let text_len = usize::try_from(row.text_len).ok()?;
    let (cap, want) = match row.state.as_str() {
        "text" => (DEFAULT_MAX_BODY_TEXT, Some(BodyState::Text)),
        "cut" => (
            text_len.clamp(1, DEFAULT_MAX_BODY_TEXT),
            Some(BodyState::Cut),
        ),
        // Written part-way: the indexer finishes it (and decides its state)
        // with the same extraction.
        "partial" => (DEFAULT_MAX_BODY_TEXT, None),
        _ => return None,
    };
    // Read through the migration's transaction: the `blobs` rows it sees.
    let text = read_body_text(blobs, tx, &hash, &row.coding, cap);
    let count = extract::chunks(&text.text).len();
    let whole = match want {
        Some(state) => text.state == state && text.text.len() == text_len,
        None => matches!(text.state, BodyState::Text | BodyState::Cut),
    };
    if !whole || count < recorded || (want.is_some() && count != recorded) {
        return None;
    }
    Some((text.text, recorded))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use rusqlite::Connection;

    use super::*;
    use crate::schema::{MIGRATIONS, Migration};

    fn next(seed: &mut u64) -> u64 {
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *seed >> 33
    }

    /// Text like captured pages and API answers: markup, words, numbers,
    /// tokens.
    fn page_text(seed: &mut u64, len: usize) -> String {
        const WORDS: &[&str] = &[
            "<div class=\"item\">",
            "</div>",
            "\"id\":",
            "\"name\":",
            "invalid",
            "credentials",
            "add",
            "to",
            "basket",
            "lorem",
            "ipsum",
            "dolor",
            "the",
            "login",
            "session",
            "token",
            "<a href=\"/p/",
            "\">",
            "{",
            "}",
            "error",
            "status",
            "true",
            "null",
        ];
        let mut out = String::with_capacity(len + 64);
        while out.len() < len {
            let r = next(seed);
            if r.is_multiple_of(7) {
                write!(out, "{r:x}").expect("write");
            } else {
                out.push_str(WORDS[usize::try_from(r).expect("small") % WORDS.len()]);
            }
            out.push(' ');
        }
        out
    }

    /// Printable ASCII at random: nearly every trigram new, the worst case
    /// per text byte.
    fn random_text(seed: &mut u64, len: usize) -> String {
        (0..len)
            .map(|_| char::from(b' ' + u8::try_from(next(seed) % 95).expect("byte")))
            .collect()
    }

    /// Indexes `texts` at the schema `list` makes: (text bytes, database
    /// growth in bytes, `body_text_data` segment bytes).
    fn index_bytes(texts: &[String], list: &[Migration]) -> (u64, u64, u64) {
        let mut conn = Connection::open_in_memory().expect("open");
        crate::schema::apply(&mut conn, list).expect("migrate");
        let size = |c: &Connection, sql: &str| -> u64 {
            let n: i64 = c.query_row(sql, [], |r| r.get(0)).expect(sql);
            u64::try_from(n).expect("size")
        };
        let pages = "SELECT (SELECT page_count FROM pragma_page_count) * \
                     (SELECT page_size FROM pragma_page_size)";
        let before = size(&conn, pages);
        let tx = conn.transaction().expect("tx");
        let mut text_bytes = 0;
        for (i, text) in texts.iter().enumerate() {
            for (n, chunk) in extract::chunks(text).into_iter().enumerate() {
                tx.execute(
                    "INSERT INTO body_text (rowid, text) VALUES (?1, ?2)",
                    params![chunk_rowid(i64::try_from(i + 1).expect("id"), n), chunk],
                )
                .expect("insert");
                text_bytes += chunk.len() as u64;
            }
        }
        tx.commit().expect("commit");
        let grown = size(&conn, pages) - before;
        let segments = size(
            &conn,
            "SELECT coalesce(sum(length(block)), 0) FROM body_text_data",
        );
        (text_bytes, grown, segments)
    }

    /// The disk guard's estimate covers the new index for page-like text and
    /// for random text (the worst case per text byte), measured as database
    /// growth, from what the step can see before it drops the old index.
    #[test]
    fn full_index_size_estimate_holds() {
        let mut seed = 7;
        let pages: Vec<String> = (0..400)
            .map(|i| page_text(&mut seed, 2_000 + i * 37))
            .collect();
        let random: Vec<String> = (0..100).map(|_| random_text(&mut seed, 8_000)).collect();
        for (name, texts) in [("page-like", &pages), ("random", &random)] {
            let (text, full, _) = index_bytes(texts, MIGRATIONS);
            let (_, column, old) = index_bytes(texts, &MIGRATIONS[..23]);
            let estimate = needed_bytes(text, old) / WRITE_AMPLIFICATION;
            println!(
                "{name}: text {text} B, detail=column {column} B ({old} B of segments), \
                 detail=full {full} B; estimate {estimate} B"
            );
            assert!(full <= estimate, "{name}: {full} > {estimate}");
            // The old-index term alone covers both kinds of text.
            assert!(full * 10 <= old * FULL_PER_COLUMN_TENTHS, "{name}");
            // Not wildly over: within 3 times what it needs.
            assert!(estimate <= full * 3, "{name}: {estimate} vs {full}");
        }
    }

    #[test]
    fn space_is_refused_below_the_free_minimum_or_above_the_store_maximum() {
        let space = Space {
            store_bytes: 1_000,
            free_bytes: 10_000,
            max_store: 5_000,
            min_free: 2_000,
        };
        check_space(space, 4_000).expect("fits both");
        assert!(matches!(
            check_space(space, 4_001),
            Err(SchemaError::NoSpace {
                version: 24,
                needed: 4_001,
                available: 4_000
            })
        ));
        let tight = Space {
            free_bytes: 3_000,
            ..space
        };
        assert!(matches!(
            check_space(tight, 1_001),
            Err(SchemaError::NoSpace {
                available: 1_000,
                ..
            })
        ));
    }
}
