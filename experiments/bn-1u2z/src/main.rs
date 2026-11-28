//! Standalone, disposable search-index probe for bn-1u2z.
//! Usage: cargo run --release -- build|verify <project-root> <tantivy-index-dir>
use std::collections::BTreeSet;
use std::fs;
use std::io::Read as _;
use std::time::Instant;

use rusqlite::Connection;
use tantivy::collector::TopDocs;
use tantivy::query::{BooleanQuery, Query, TermQuery};
use tantivy::schema::{
    INDEXED, IndexRecordOption, STORED, Schema, TextFieldIndexing, TextOptions, Value,
};
use tantivy::tokenizer::NgramTokenizer;
use tantivy::{Index, ReloadPolicy, TantivyDocument, Term, doc};
use teapot_core::flow::BodyHash;
use teapot_store::blob::{BlobConfig, BlobStore, Verify};
use teapot_store::index::{BodyState, bench_body_text, fts_match};
use teapot_store::project::ProjectDir;

type Any = Box<dyn std::error::Error>;

fn sqlite_fingerprint(conn: &Connection) -> Result<String, Any> {
    let mut hasher = blake3::Hasher::new();
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let watermark: i64 = conn.query_row("SELECT watermark FROM index_state", [], |r| r.get(0))?;
    hasher.update(&version.to_le_bytes());
    hasher.update(&watermark.to_le_bytes());
    let mut stmt = conn
        .prepare("SELECT id, hash, coding, state, text_len, chunks FROM body_index ORDER BY id")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let hash: Vec<u8> = row.get(1)?;
        let coding: String = row.get(2)?;
        let state: String = row.get(3)?;
        let text_len: i64 = row.get(4)?;
        let chunks: i64 = row.get(5)?;
        hasher.update(&id.to_le_bytes());
        hasher.update(&hash);
        for bytes in [coding.as_bytes(), state.as_bytes()] {
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }
        hasher.update(&text_len.to_le_bytes());
        hasher.update(&chunks.to_le_bytes());
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn body_text(conn: &Connection, blobs: &BlobStore, id: i64) -> Result<String, Any> {
    let (hash, coding, state): (Vec<u8>, String, String) = conn.query_row(
        "SELECT hash, coding, state FROM body_index WHERE id = ?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    if state != "text" {
        return Ok(String::new());
    }
    let hash: [u8; 32] = hash.try_into().map_err(|_| "invalid body hash")?;
    let mut reader = blobs.open_blob(conn, &BodyHash(hash), Verify::Length)?;
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    let (extracted_state, text) = bench_body_text(&coding, &bytes);
    assert_eq!(extracted_state, BodyState::Text, "body {id}");
    Ok(text)
}

fn flow_ids(conn: &Connection, bodies: &[i64]) -> Result<BTreeSet<i64>, Any> {
    conn.execute_batch("CREATE TEMP TABLE IF NOT EXISTS probe_hits (id INTEGER PRIMARY KEY); DELETE FROM probe_hits;")?;
    {
        let mut stmt = conn.prepare_cached("INSERT INTO probe_hits (id) VALUES (?1)")?;
        for id in bodies {
            stmt.execute([id])?;
        }
    }
    let mut stmt = conn.prepare_cached(
        "SELECT DISTINCT l.flow_id FROM body_links l JOIN probe_hits h ON h.id = l.body_id",
    )?;
    let ids = stmt
        .query_map([], |r| r.get::<_, i64>(0))?
        .collect::<Result<_, _>>()?;
    Ok(ids)
}

fn sqlite_candidates(conn: &Connection, needle: &str) -> Result<Vec<i64>, Any> {
    let phrase = fts_match(needle).ok_or("needle not FTS-eligible")?;
    let mut stmt = conn.prepare_cached(
        "SELECT DISTINCT (t.rowid >> 20) FROM body_text t WHERE body_text MATCH ?1",
    )?;
    Ok(stmt
        .query_map([phrase], |r| r.get::<_, i64>(0))?
        .collect::<Result<_, _>>()?)
}

fn exact_sqlite(
    conn: &Connection,
    blobs: &BlobStore,
    needle: &str,
) -> Result<(usize, usize, BTreeSet<i64>, f64), Any> {
    let start = Instant::now();
    let candidates = sqlite_candidates(conn, needle)?;
    let needle = needle.to_ascii_lowercase();
    let mut confirmed = Vec::new();
    for id in &candidates {
        if body_text(conn, blobs, *id)?.contains(&needle) {
            confirmed.push(*id);
        }
    }
    let flows = flow_ids(conn, &confirmed)?;
    Ok((
        candidates.len(),
        confirmed.len(),
        flows,
        start.elapsed().as_secs_f64() * 1000.0,
    ))
}

fn grams(needle: &str) -> BTreeSet<String> {
    let chars: Vec<char> = needle.to_ascii_lowercase().chars().collect();
    chars.windows(3).map(|x| x.iter().collect()).collect()
}

fn tantivy_candidates(
    index: &Index,
    body_field: tantivy::schema::Field,
    id_field: tantivy::schema::Field,
    needle: &str,
) -> Result<Vec<i64>, Any> {
    let reader = index
        .reader_builder()
        .reload_policy(ReloadPolicy::Manual)
        .try_into()?;
    let searcher = reader.searcher();
    let queries: Vec<Box<dyn Query>> = grams(needle)
        .into_iter()
        .map(|gram| {
            Box::new(TermQuery::new(
                Term::from_field_text(body_field, &gram),
                IndexRecordOption::Basic,
            )) as Box<dyn Query>
        })
        .collect();
    let query = BooleanQuery::intersection(queries);
    let docs = searcher.search(&query, &TopDocs::with_limit(100_000).order_by_score())?;
    let mut ids = Vec::with_capacity(docs.len());
    for (_, addr) in docs {
        let doc: TantivyDocument = searcher.doc(addr)?;
        let id = doc
            .get_first(id_field)
            .and_then(|v| v.as_u64())
            .ok_or("missing body ID")?;
        ids.push(i64::try_from(id)?);
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

fn exact_tantivy(
    conn: &Connection,
    blobs: &BlobStore,
    index: &Index,
    body_field: tantivy::schema::Field,
    id_field: tantivy::schema::Field,
    needle: &str,
) -> Result<(usize, usize, BTreeSet<i64>, f64), Any> {
    let start = Instant::now();
    let candidates = tantivy_candidates(index, body_field, id_field, needle)?;
    let needle = needle.to_ascii_lowercase();
    let mut confirmed = Vec::new();
    for id in &candidates {
        if body_text(conn, blobs, *id)?.contains(&needle) {
            confirmed.push(*id);
        }
    }
    let flows = flow_ids(conn, &confirmed)?;
    Ok((
        candidates.len(),
        confirmed.len(),
        flows,
        start.elapsed().as_secs_f64() * 1000.0,
    ))
}

fn main() -> Result<(), Any> {
    let mut args = std::env::args().skip(1);
    let mode = args.next().ok_or("build or verify required")?;
    let project = ProjectDir::new(args.next().ok_or("project root required")?);
    let index_path = args.next().ok_or("Tantivy index directory required")?;
    if args.next().is_some() {
        return Err("unexpected argument".into());
    }
    let conn = Connection::open(project.db_path())?;
    let blobs = BlobStore::open(&project, BlobConfig::default())?;
    println!("project {}", project.root().display());
    let fingerprint = sqlite_fingerprint(&conn)?;
    println!("sqlite fingerprint {fingerprint}");
    let mut schema = Schema::builder();
    let id_field = schema.add_u64_field("body_id", INDEXED | STORED);
    let body_field = schema.add_text_field(
        "body",
        TextOptions::default().set_indexing_options(
            TextFieldIndexing::default()
                .set_tokenizer("gram")
                .set_index_option(IndexRecordOption::Basic),
        ),
    );
    let schema = schema.build();
    let index = match mode.as_str() {
        "build" => {
            fs::create_dir_all(&index_path)?;
            Index::create_in_dir(&index_path, schema)?
        }
        "verify" => Index::open_in_dir(&index_path)?,
        _ => return Err("mode must be build or verify".into()),
    };
    index
        .tokenizers()
        .register("gram", NgramTokenizer::new(3, 3, false)?);
    let expected_count: i64 = conn.query_row(
        "SELECT count(*) FROM body_index WHERE state = 'text'",
        [],
        |r| r.get(0),
    )?;
    if mode == "build" {
        let start = Instant::now();
        let mut writer = index.writer(50_000_000)?;
        let mut stmt =
            conn.prepare("SELECT id FROM body_index WHERE state = 'text' ORDER BY id")?;
        let ids = stmt
            .query_map([], |r| r.get::<_, i64>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        for id in &ids {
            let text = body_text(&conn, &blobs, *id)?;
            writer.add_document(doc!(id_field => u64::try_from(*id)?, body_field => text))?;
        }
        let mut commit = writer.prepare_commit()?;
        commit.set_payload(&fingerprint);
        commit.commit()?;
        drop(writer);
        println!(
            "tantivy indexed {} distinct text bodies in {:.2}s",
            ids.len(),
            start.elapsed().as_secs_f64()
        );
    }
    let payload = index
        .load_metas()?
        .payload
        .ok_or("missing Tantivy commit payload")?;
    if payload != fingerprint {
        return Err(format!("side index stale: SQLite {fingerprint}, Tantivy {payload}; rebuild or use SQLite fallback").into());
    }
    let reader = index
        .reader_builder()
        .reload_policy(ReloadPolicy::Manual)
        .try_into()?;
    let docs = reader.searcher().num_docs();
    if docs != u64::try_from(expected_count)? {
        return Err(format!("side index has {docs} docs, SQLite has {expected_count}; rebuild or use SQLite fallback").into());
    }
    println!("side index fingerprint and document count match SQLite");
    let disk =
        fs::read_dir(&index_path)?.try_fold(0u64, |sum, entry| -> Result<u64, std::io::Error> {
            let entry = entry?;
            Ok(sum + entry.metadata()?.len())
        })?;
    println!("tantivy side index {:.1} MB", disk as f64 / 1e6);
    for (needle, expected_flows) in [
        ("invalid credentials", 14_467),
        ("add to basket", 5_236),
        ("zxqv-canary", 15),
        ("credentials invalid", 0),
        ("basket add to", 0),
    ] {
        let sql = exact_sqlite(&conn, &blobs, needle)?;
        let tan = exact_tantivy(&conn, &blobs, &index, body_field, id_field, needle)?;
        println!(
            "{needle:?} sqlite candidates/bodies/flows/time_ms ({}, {}, {}, {:.2}); tantivy ({}, {}, {}, {:.2})",
            sql.0,
            sql.1,
            sql.2.len(),
            sql.3,
            tan.0,
            tan.1,
            tan.2.len(),
            tan.3
        );
        assert_eq!(sql.2, tan.2, "flow IDs differ for {needle}");
        assert_eq!(
            sql.2.len(),
            expected_flows,
            "reference count differs for {needle}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpositioned_trigrams_need_exact_confirmation() {
        let mut builder = Schema::builder();
        let id = builder.add_u64_field("body_id", INDEXED | STORED);
        let body = builder.add_text_field(
            "body",
            TextOptions::default().set_indexing_options(
                TextFieldIndexing::default()
                    .set_tokenizer("gram")
                    .set_index_option(IndexRecordOption::Basic),
            ),
        );
        let index = Index::create_in_ram(builder.build());
        index
            .tokenizers()
            .register("gram", NgramTokenizer::new(3, 3, false).unwrap());
        let mut writer = index.writer(50_000_000).unwrap();
        writer
            .add_document(doc!(id => 1u64, body => "abc xyz bcd"))
            .unwrap();
        writer.commit().unwrap();
        assert_eq!(
            tantivy_candidates(&index, body, id, "abcd").unwrap(),
            vec![1]
        );
        assert!(!"abc xyz bcd".contains("abcd"));
    }
}
