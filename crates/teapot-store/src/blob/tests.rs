//! Blob store tests. Helpers are `pub(crate)` for the recovery tests.

use std::fs;
use std::os::unix::fs::symlink;

use proptest::prelude::*;
use proptest::test_runner::{Config as PropConfig, TestRunner};
use teapot_core::flow::Completeness;

use super::*;
use crate::project::Acquired;

/// A project with its lock held, a write connection and a blob store.
pub struct Fixture {
    pub tmp: tempfile::TempDir,
    pub dir: ProjectDir,
    pub acquired: Option<Acquired>,
    pub conn: Connection,
    pub store: BlobStore,
}

impl Fixture {
    pub fn new(config: BlobConfig) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path().join("p"));
        let (acquired, conn, store) = start(&dir, config);
        Self {
            tmp,
            dir,
            acquired: Some(acquired),
            conn,
            store,
        }
    }

    /// Simulates the process ending and an engine starting again: drops the
    /// store, the connection and the lock, then takes them anew.
    pub fn restart(&mut self) {
        let config = self.store.config();
        // Close the old connection before the lock goes.
        let (acquired, conn, store) = {
            self.acquired = None;
            start(&self.dir, config)
        };
        self.conn = conn;
        self.store = store;
        self.acquired = Some(acquired);
    }

    pub fn lock(&self) -> &crate::lock::EngineLock {
        &self.acquired.as_ref().expect("lock held").lock
    }

    pub fn capture(&self, chunks: &[&[u8]], end: BodyEnd) -> PendingBlob {
        capture(&self.store, chunks, end)
    }

    /// Captures `bytes` whole and commits the blob with a flow referring to
    /// it. Returns the flow ID and what was captured.
    pub fn commit_flow(&mut self, bytes: &[u8]) -> (i64, Captured) {
        let pending = self.capture(&[bytes], BodyEnd::Complete);
        let captured = *pending.captured();
        let batch = self.store.make_durable(vec![pending]).expect("durable");
        let tx = self.conn.transaction().expect("tx");
        batch.insert(&tx, 1).expect("insert");
        let flow = insert_flow(&tx, &captured);
        tx.commit().expect("commit");
        (flow, captured)
    }

    pub fn read(&self, hash: &BodyHash, verify: Verify) -> Result<Vec<u8>, BlobError> {
        let mut reader = self.store.open_blob(&self.conn, hash, verify)?;
        let mut out = Vec::new();
        reader
            .read_to_end(&mut out)
            .map_err(|source| BlobError::Io {
                path: PathBuf::from("reader"),
                source,
            })?;
        Ok(out)
    }

    pub fn blob_rows(&self) -> i64 {
        self.conn
            .query_row("SELECT count(*) FROM blobs", [], |r| r.get(0))
            .expect("count")
    }

    pub fn has_row(&self, hash: &BodyHash) -> bool {
        self.conn
            .query_row(
                "SELECT count(*) FROM blobs WHERE hash = ?1",
                [&hash.0[..]],
                |r| r.get::<_, i64>(0),
            )
            .expect("count")
            == 1
    }

    /// Every name under `blobs/`, as `fanout/file` or a top-level name.
    pub fn listing(&self) -> Vec<String> {
        listing(self.store.dir())
    }

    /// The store invariant: every row has complete, correct bytes, and every
    /// file under `blobs/` has a file-backed row. Returns the problems.
    pub fn invariant_problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let mut stmt = self
            .conn
            .prepare("SELECT hash, size, inline IS NULL FROM blobs")
            .expect("prepare");
        let rows: Vec<(Vec<u8>, i64, bool)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let mut files = BTreeSet::new();
        for (key, size, is_file) in rows {
            let hash = BodyHash(key.try_into().expect("32 bytes"));
            match self.read(&hash, Verify::Rehash) {
                Ok(bytes) => {
                    if bytes.len() as u64 != u64::try_from(size).expect("size") {
                        problems.push(format!("{hash}: short read"));
                    }
                    if BodyHash(*blake3::hash(&bytes).as_bytes()) != hash {
                        problems.push(format!("{hash}: wrong bytes"));
                    }
                }
                Err(e) => problems.push(e.to_string()),
            }
            if is_file {
                let (fanout, file) = split_hex(&hash);
                files.insert(format!("{fanout}/{file}"));
            }
        }
        for name in self.listing() {
            if !files.contains(&name) {
                problems.push(format!("file without a row: {name}"));
            }
        }
        problems
    }
}

fn start(dir: &ProjectDir, config: BlobConfig) -> (Acquired, Connection, BlobStore) {
    let acquired = dir.acquire("test").expect("acquire");
    let conn = crate::open::open_write(dir, &acquired.lock).expect("open");
    let store = BlobStore::open(dir, config).expect("store");
    (acquired, conn, store)
}

pub fn capture(store: &BlobStore, chunks: &[&[u8]], end: BodyEnd) -> PendingBlob {
    let mut writer = store.writer();
    for chunk in chunks {
        writer.write(chunk).expect("write");
    }
    writer.finish(end).expect("finish")
}

/// Inserts a flow whose response body is `captured`. Returns the flow ID.
pub fn insert_flow(conn: &Connection, captured: &Captured) -> i64 {
    conn.execute(
        "INSERT INTO flows (state, origin, provenance, started_at) VALUES ('complete', 'proxy', 'relayed', 1)",
        [],
    )
    .expect("flow");
    let flow = conn.last_insert_rowid();
    conn.execute(
        "INSERT INTO messages (flow_id, kind, headers, raw_head, started_at, body_hash, \
         body_captured, body_observed, body_completeness, body_delivery) \
         VALUES (?1, 'response', x'', x'', 1, ?2, ?3, ?4, ?5, 'buffered')",
        (
            flow,
            &captured.hash.0[..],
            i64::try_from(captured.captured_len).expect("len"),
            i64::try_from(captured.observed_len).expect("len"),
            captured.completeness.as_str(),
        ),
    )
    .expect("message");
    flow
}

pub fn listing(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for entry in entries {
        let entry = entry.expect("entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().expect("type").is_dir() {
            for inner in fs::read_dir(entry.path()).expect("read_dir") {
                let inner = inner.expect("entry");
                out.push(format!("{name}/{}", inner.file_name().to_string_lossy()));
            }
        } else {
            out.push(name);
        }
    }
    out.sort();
    out
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .expect("meta")
        .permissions()
        .mode()
        & 0o7777
}

fn hash_of(bytes: &[u8]) -> BodyHash {
    BodyHash(*blake3::hash(bytes).as_bytes())
}

/// Deterministic bytes that differ per `seed`.
pub fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

fn small(limit: u64) -> BlobConfig {
    BlobConfig {
        inline_max: 16,
        capture_limit: limit,
    }
}

#[test]
fn inline_up_to_the_limit_and_a_file_above_it() {
    let mut fx = Fixture::new(BlobConfig::default());
    let at_limit = pattern(usize::try_from(INLINE_MAX).expect("size"), 1);
    let above = pattern(at_limit.len() + 1, 2);

    let pending = fx.capture(&[&at_limit], BodyEnd::Complete);
    assert!(pending.is_inline());
    let inline = fx.store.store(&mut fx.conn, pending, 1).expect("store");
    let pending = fx.capture(&[&above], BodyEnd::Complete);
    assert!(!pending.is_inline());
    let file = fx.store.store(&mut fx.conn, pending, 1).expect("store");

    assert_eq!(
        fx.read(&inline.hash, Verify::Rehash).expect("read"),
        at_limit
    );
    assert_eq!(fx.read(&file.hash, Verify::Rehash).expect("read"), above);
    let path = fx.store.path_of(&file.hash);
    assert_eq!(fs::read(&path).expect("file"), above);
    // blobs/ab/<62 hex>
    let hex = file.hash.to_hex();
    assert!(path.ends_with(format!("{}/{}", &hex[..2], &hex[2..])));
    assert_eq!(fx.listing(), [format!("{}/{}", &hex[..2], &hex[2..])]);
    let inline_col: Option<Vec<u8>> = fx
        .conn
        .query_row(
            "SELECT inline FROM blobs WHERE hash = ?1",
            [&file.hash.0[..]],
            |r| r.get(0),
        )
        .expect("row");
    assert_eq!(inline_col, None);
    assert_eq!(fx.invariant_problems(), Vec::<String>::new());
}

/// Chunks, end, captured, observed, completeness, bytes kept.
type Case<'a> = (&'a [&'a [u8]], BodyEnd, u64, u64, Completeness, &'a [u8]);

#[test]
fn truncation_and_interruption_lengths() {
    let fx = Fixture::new(small(10));
    let cases: [Case<'_>; 6] = [
        (&[], BodyEnd::Complete, 0, 0, Completeness::Complete, b""),
        (
            &[b"abc", b"de"],
            BodyEnd::Complete,
            5,
            5,
            Completeness::Complete,
            b"abcde",
        ),
        (
            &[b"0123456789"],
            BodyEnd::Complete,
            10,
            10,
            Completeness::Complete,
            b"0123456789",
        ),
        (
            &[b"0123456", b"789abc", b"defghijklmno"],
            BodyEnd::Complete,
            10,
            25,
            Completeness::Truncated,
            b"0123456789",
        ),
        (
            &[b"abc", b"defg"],
            BodyEnd::Interrupted,
            7,
            7,
            Completeness::Interrupted,
            b"abcdefg",
        ),
        (
            &[b"0123456789", b"abcdef"],
            BodyEnd::Interrupted,
            10,
            16,
            Completeness::Interrupted,
            b"0123456789",
        ),
    ];
    for (chunks, end, captured, observed, completeness, kept) in cases {
        let pending = fx.capture(chunks, end);
        let got = *pending.captured();
        assert_eq!(
            (got.captured_len, got.observed_len, got.completeness),
            (captured, observed, completeness),
            "{chunks:?} {end:?}"
        );
        assert_eq!(got.hash, hash_of(kept));
        let body = got.to_body(Delivery::Buffered);
        assert_eq!(body.observed_len, Some(observed));
        assert_eq!(body.is_complete(), completeness == Completeness::Complete);
    }
}

/// Acceptance: truncated and interrupted bodies are distinguishable from
/// empty ones, in the rows that are stored.
#[test]
fn truncated_and_interrupted_are_not_empty_in_the_database() {
    let mut fx = Fixture::new(small(4));
    let bodies = [
        ("empty", fx.capture(&[], BodyEnd::Complete)),
        ("truncated", fx.capture(&[b"abcdefgh"], BodyEnd::Complete)),
        ("interrupted", fx.capture(&[b"ab"], BodyEnd::Interrupted)),
        ("interrupted-empty", fx.capture(&[], BodyEnd::Interrupted)),
    ];
    let mut flows = Vec::new();
    for (name, pending) in bodies {
        let captured = *pending.captured();
        let batch = fx.store.make_durable(vec![pending]).expect("durable");
        let tx = fx.conn.transaction().expect("tx");
        batch.insert(&tx, 1).expect("insert");
        flows.push((name, insert_flow(&tx, &captured)));
        tx.commit().expect("commit");
    }
    let row = |flow: i64| -> (i64, Option<i64>, String, i64) {
        fx.conn
            .query_row(
                "SELECT m.body_captured, m.body_observed, m.body_completeness, b.size \
                 FROM messages m JOIN blobs b ON b.hash = m.body_hash WHERE m.flow_id = ?1",
                [flow],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .expect("row")
    };
    let got: Vec<_> = flows
        .iter()
        .map(|&(name, flow)| (name, row(flow)))
        .collect();
    assert_eq!(
        got,
        [
            ("empty", (0, Some(0), "complete".to_owned(), 0)),
            ("truncated", (4, Some(8), "truncated".to_owned(), 4)),
            ("interrupted", (2, Some(2), "interrupted".to_owned(), 2)),
            (
                "interrupted-empty",
                (0, Some(0), "interrupted".to_owned(), 0)
            ),
        ]
    );
    // The empty body is a real row of size 0, readable as zero bytes; the
    // empty-but-interrupted body shares that row and differs only in its
    // completeness, which is on the message.
    let empty = hash_of(b"");
    let reader = fx
        .store
        .open_blob(&fx.conn, &empty, Verify::Rehash)
        .expect("open");
    assert!(reader.is_empty());
}

#[test]
fn an_existing_hash_is_not_rewritten() {
    let mut fx = Fixture::new(small(u64::MAX));
    let bytes = pattern(1000, 3);
    let (_, first) = fx.commit_flow(&bytes);
    let path = fx.store.path_of(&first.hash);
    let before = fs::metadata(&path).expect("meta");

    // Again, alone and twice in one batch.
    let (_, second) = fx.commit_flow(&bytes);
    let a = fx.capture(&[&bytes], BodyEnd::Complete);
    let b = fx.capture(&[&bytes[..10], &bytes[10..]], BodyEnd::Complete);
    let batch = fx.store.make_durable(vec![a, b]).expect("durable");
    assert_eq!(batch.len(), 2);
    batch.insert(&fx.conn, 2).expect("insert");

    assert_eq!(first, second);
    let after = fs::metadata(&path).expect("meta");
    assert_eq!(
        (before.ino(), before.mtime_nsec()),
        (after.ino(), after.mtime_nsec())
    );
    assert_eq!(fx.blob_rows(), 1);
    assert_eq!(
        fx.listing().len(),
        1,
        "temporary files left: {:?}",
        fx.listing()
    );
    let created: i64 = fx
        .conn
        .query_row("SELECT created_at FROM blobs", [], |r| r.get(0))
        .expect("row");
    assert_eq!(created, 1, "the first row is kept");
}

#[test]
fn a_damaged_or_missing_file_is_restored_by_capturing_the_same_bytes() {
    let mut fx = Fixture::new(small(u64::MAX));
    let bytes = pattern(500, 4);
    let (_, captured) = fx.commit_flow(&bytes);
    let path = fx.store.path_of(&captured.hash);

    fs::write(&path, b"short").expect("damage");
    assert!(matches!(
        fx.read(&captured.hash, Verify::Length),
        Err(BlobError::Corrupt {
            corruption: Corruption::Size { .. },
            ..
        })
    ));
    fx.commit_flow(&bytes);
    assert_eq!(
        fx.read(&captured.hash, Verify::Rehash).expect("read"),
        bytes
    );

    fs::remove_file(&path).expect("remove");
    assert!(matches!(
        fx.read(&captured.hash, Verify::Length),
        Err(BlobError::Missing { .. })
    ));
    fx.commit_flow(&bytes);
    assert_eq!(
        fx.read(&captured.hash, Verify::Rehash).expect("read"),
        bytes
    );
    assert_eq!(fx.invariant_problems(), Vec::<String>::new());
}

#[test]
fn reading_names_the_hash_on_every_failure() {
    let mut fx = Fixture::new(small(u64::MAX));
    let bytes = pattern(300, 5);
    let (_, file) = fx.commit_flow(&bytes);
    let (_, inline) = fx.commit_flow(b"tiny");
    let hex = file.hash.to_hex();
    let path = fx.store.path_of(&file.hash);

    // Same length, one byte changed: only re-hashing sees it.
    let mut evil = bytes.clone();
    evil[100] ^= 1;
    fs::write(&path, &evil).expect("corrupt");
    assert_eq!(fx.read(&file.hash, Verify::Length).expect("read"), evil);
    let err = fx.read(&file.hash, Verify::Rehash).expect_err("detected");
    assert!(
        matches!(&err, BlobError::Corrupt { hash, corruption: Corruption::Hash { found } }
            if *hash == file.hash && *found == hash_of(&evil)),
        "{err}"
    );
    assert!(err.to_string().contains(&hex));

    // Inline bytes changed in the row.
    fx.conn
        .execute(
            "UPDATE blobs SET inline = x'00000000' WHERE hash = ?1",
            [&inline.hash.0[..]],
        )
        .expect("update");
    assert!(matches!(
        fx.read(&inline.hash, Verify::Rehash),
        Err(BlobError::Corrupt {
            corruption: Corruption::Hash { .. },
            ..
        })
    ));

    // A file that shrinks after it was opened: an error, not a short body.
    fs::write(&path, &bytes).expect("restore");
    let mut reader = fx
        .store
        .open_blob(&fx.conn, &file.hash, Verify::Length)
        .expect("open");
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .and_then(|f| f.set_len(10))
        .expect("shrink");
    let mut out = Vec::new();
    let err = reader.read_to_end(&mut out).expect_err("short");
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    assert!(err.to_string().contains(&hex));

    fs::remove_file(&path).expect("remove");
    let err = fx.read(&file.hash, Verify::Length).expect_err("missing");
    assert!(matches!(err, BlobError::Missing { .. }) && err.to_string().contains(&hex));

    let absent = hash_of(b"never stored");
    let err = fx.read(&absent, Verify::Length).expect_err("no row");
    assert!(matches!(err, BlobError::NoRow { .. }));
    assert!(err.to_string().contains(&absent.to_hex()));
}

#[test]
fn symbolic_links_are_never_followed() {
    let mut fx = Fixture::new(small(u64::MAX));
    let victim = fx.tmp.path().join("victim");
    fs::write(&victim, pattern(300, 6)).expect("victim");
    let bytes = pattern(300, 6);
    let (_, captured) = fx.commit_flow(&bytes);
    let path = fx.store.path_of(&captured.hash);

    // The blob file itself is a link (to a file with the right bytes, even).
    fs::remove_file(&path).expect("remove");
    symlink(&victim, &path).expect("symlink");
    let err = fx
        .read(&captured.hash, Verify::Rehash)
        .expect_err("refused");
    assert!(matches!(err, BlobError::NotRegular { .. }), "{err}");

    // Writing the same bytes replaces the link with a file; the target is
    // untouched.
    fs::write(&victim, b"precious").expect("victim");
    fx.commit_flow(&bytes);
    assert!(path.symlink_metadata().expect("meta").file_type().is_file());
    assert_eq!(fs::read(&victim).expect("victim"), b"precious");

    // The fan-out directory is a link.
    let fanout = path.parent().expect("parent").to_owned();
    let elsewhere = fx.tmp.path().join("elsewhere");
    fs::rename(&fanout, &elsewhere).expect("move");
    symlink(&elsewhere, &fanout).expect("symlink");
    let err = fx
        .read(&captured.hash, Verify::Length)
        .expect_err("refused");
    assert!(matches!(err, BlobError::NotRegular { .. }), "{err}");
    let pending = fx.capture(&[&pattern(300, 6)], BodyEnd::Complete);
    let err = fx.store.make_durable(vec![pending]).expect_err("refused");
    assert!(matches!(err, BlobError::NotRegular { .. }), "{err}");
    assert_eq!(listing(&elsewhere).len(), 1);

    // blobs/ itself is a link.
    let blobs = fx.dir.blobs_dir();
    let moved = fx.tmp.path().join("blobs-moved");
    fs::rename(&blobs, &moved).expect("move");
    symlink(&moved, &blobs).expect("symlink");
    let err = BlobStore::open(&fx.dir, BlobConfig::default()).expect_err("refused");
    assert!(matches!(err, BlobError::NotRegular { .. }), "{err}");
}

#[test]
fn files_and_directories_are_owner_only() {
    let fx = Fixture::new(small(u64::MAX));
    let mut writer = fx.store.writer();
    writer.write(&pattern(100, 7)).expect("write");
    let temps = fx.listing();
    assert_eq!(temps.len(), 1);
    assert!(is_temp_name(&temps[0]), "{temps:?}");
    assert_eq!(mode(&fx.store.dir().join(&temps[0])), 0o600);
    let pending = writer.finish(BodyEnd::Complete).expect("finish");
    let hash = pending.captured().hash;
    let mut fx = fx;
    fx.store
        .make_durable(vec![pending])
        .expect("durable")
        .insert(&fx.conn, 1)
        .expect("insert");
    let path = fx.store.path_of(&hash);
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(path.parent().expect("fanout")), 0o700);
    assert_eq!(mode(fx.store.dir()), 0o700);
}

#[test]
fn an_abandoned_body_leaves_nothing() {
    let fx = Fixture::new(small(u64::MAX));
    let mut writer = fx.store.writer();
    writer.write(&pattern(100, 8)).expect("write");
    assert_eq!(fx.listing().len(), 1);
    drop(writer);
    assert_eq!(fx.listing(), Vec::<String>::new());

    let pending = fx.capture(&[&pattern(100, 8)], BodyEnd::Complete);
    assert_eq!(fx.listing().len(), 1);
    drop(pending);
    assert_eq!(fx.listing(), Vec::<String>::new());
}

/// Acceptance: a shared blob survives deletion of one referring flow.
#[test]
fn a_shared_blob_survives_deleting_one_flow() {
    let mut fx = Fixture::new(small(u64::MAX));
    let big = pattern(400, 9);
    let (one, shared) = fx.commit_flow(&big);
    let (two, again) = fx.commit_flow(&big);
    let (three, alone) = fx.commit_flow(b"inline-only");
    assert_eq!(shared, again);
    let path = fx.store.path_of(&shared.hash);

    fx.conn
        .execute("DELETE FROM flows WHERE id = ?1", [one])
        .expect("delete");
    let report = fx.store.collect_garbage(&mut fx.conn, 100).expect("gc");
    assert_eq!(report, GcReport::default());
    assert_eq!(fx.read(&shared.hash, Verify::Rehash).expect("read"), big);

    // A blob still referred to cannot be deleted even by hand: the foreign
    // key fails the commit.
    assert!(
        fx.conn
            .execute("DELETE FROM blobs WHERE hash = ?1", [&shared.hash.0[..]])
            .is_err()
    );

    fx.conn
        .execute("DELETE FROM flows WHERE id IN (?1, ?2)", [two, three])
        .expect("delete");
    let report = fx.store.collect_garbage(&mut fx.conn, 100).expect("gc");
    assert_eq!(
        report,
        GcReport {
            rows_deleted: 2,
            files_removed: 1,
            bytes_freed: 400 + 11,
        }
    );
    assert!(!fx.has_row(&shared.hash) && !fx.has_row(&alone.hash));
    assert!(path.symlink_metadata().is_err());
    assert_eq!(fx.listing(), Vec::<String>::new());

    // Rows referenced from WebSocket payloads and certificate chains count too.
    let (flow, chain) = fx.commit_flow(&pattern(50, 10));
    fx.conn
        .execute("DELETE FROM messages WHERE flow_id = ?1", [flow])
        .expect("delete");
    fx.conn
        .execute(
            "UPDATE flows SET server_chain_hash = ?1 WHERE id = ?2",
            (&chain.hash.0[..], flow),
        )
        .expect("chain");
    assert_eq!(
        fx.store
            .collect_garbage(&mut fx.conn, 100)
            .expect("gc")
            .rows_deleted,
        0
    );
}

/// The hash, lengths and stored bytes do not depend on how the body was
/// split into chunks, on either side of the inline limit and the capture
/// limit.
#[test]
fn chunk_split_does_not_change_the_result() {
    let mut fx = Fixture::new(small(u64::MAX));
    let mut runner = TestRunner::new(PropConfig {
        cases: 256,
        ..PropConfig::default()
    });
    let strategy = (
        proptest::collection::vec(any::<u8>(), 0..1500),
        proptest::collection::vec(any::<prop::sample::Index>(), 0..12),
        prop_oneof![Just(u64::MAX), 0u64..1600],
        prop_oneof![Just(BodyEnd::Complete), Just(BodyEnd::Interrupted)],
    );
    runner
        .run(&strategy, |(data, cuts, limit, end)| {
            let store = BlobStore::open(
                &fx.dir,
                BlobConfig {
                    inline_max: 64,
                    capture_limit: limit,
                },
            )
            .expect("store");
            let mut points: Vec<usize> = cuts.iter().map(|i| i.index(data.len() + 1)).collect();
            points.sort_unstable();
            let mut chunks = Vec::new();
            let mut at = 0;
            for p in points {
                chunks.push(&data[at..p]);
                at = p;
            }
            chunks.push(&data[at..]);

            let whole = capture(&store, &[&data], end);
            let split = capture(&store, &chunks, end);
            let kept = &data[..usize::try_from(limit.min(data.len() as u64)).expect("len")];
            prop_assert_eq!(whole.captured(), split.captured());
            prop_assert_eq!(split.captured().hash, hash_of(kept));
            prop_assert_eq!(split.captured().captured_len, kept.len() as u64);
            prop_assert_eq!(split.captured().observed_len, data.len() as u64);
            prop_assert_eq!(split.is_inline(), kept.len() <= 64);

            let hash = split.captured().hash;
            let mut store = store;
            let batch = store.make_durable(vec![split, whole]).expect("durable");
            batch.insert(&fx.conn, 1).expect("insert");
            let mut out = Vec::new();
            store
                .open_blob(&fx.conn, &hash, Verify::Rehash)
                .expect("open")
                .read_to_end(&mut out)
                .expect("read");
            prop_assert_eq!(out.as_slice(), kept);
            Ok(())
        })
        .expect("property");
    fx.store = BlobStore::open(&fx.dir, BlobConfig::default()).expect("store");
    assert_eq!(fx.invariant_problems(), Vec::<String>::new());
}

/// Environment variable that turns [`memory_child_entry`] into the child of
/// [`memory_is_bounded_for_huge_bodies`], naming its project directory.
const MEMORY_CHILD: &str = "TEAPOT_BLOB_MEMORY_CHILD";

/// Peak resident set (`VmHWM`) of this process, in KiB.
fn peak_rss_kib() -> u64 {
    let status = fs::read_to_string("/proc/self/status").expect("status");
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .expect("VmHWM")
}

/// Streams `total` generated bytes through a writer in 64 KiB chunks.
fn stream(store: &BlobStore, total: u64) -> PendingBlob {
    let mut chunk = pattern(64 * 1024, 11);
    let mut writer = store.writer();
    let mut sent = 0u64;
    let mut n = 0u64;
    while sent < total {
        chunk[..8].copy_from_slice(&n.to_le_bytes());
        let len = usize::try_from((total - sent).min(chunk.len() as u64)).expect("len");
        writer.write(&chunk[..len]).expect("write");
        sent += len as u64;
        n += 1;
    }
    writer.finish(BodyEnd::Complete).expect("finish")
}

/// The child half of [`memory_is_bounded_for_huge_bodies`]; does nothing in an
/// ordinary run.
#[test]
fn memory_child_entry() {
    let Some(dir) = std::env::var_os(MEMORY_CHILD) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    let dir = ProjectDir::new(PathBuf::from(dir));
    let (acquired, mut conn, mut store) = start(&dir, BlobConfig::default());
    let base = peak_rss_kib();

    // 512 MiB at the default capture limit: 20 MiB kept, the rest counted.
    let pending = stream(&store, 512 << 20);
    let truncated = store.store(&mut conn, pending, 1).expect("store");
    assert_eq!(truncated.completeness, Completeness::Truncated);
    assert_eq!(truncated.captured_len, DEFAULT_CAPTURE_LIMIT);
    assert_eq!(truncated.observed_len, 512 << 20);

    // 320 MiB with no limit: all of it to a file, then re-hashed on read.
    let mut unlimited = BlobStore::open(
        &dir,
        BlobConfig {
            capture_limit: u64::MAX,
            ..BlobConfig::default()
        },
    )
    .expect("store");
    let pending = stream(&unlimited, 320 << 20);
    let whole = unlimited.store(&mut conn, pending, 1).expect("store");
    assert_eq!(whole.completeness, Completeness::Complete);
    let reader = unlimited
        .open_blob(&conn, &whole.hash, Verify::Rehash)
        .expect("open");
    assert_eq!(
        io::copy(&mut { reader }, &mut io::sink()).expect("read"),
        320 << 20
    );
    drop(store);
    drop(acquired);
    println!("MEMORY base_kib={base} peak_kib={}", peak_rss_kib());
}

/// Memory use does not grow with the body: 832 MiB streamed (512 MiB past the
/// capture limit, 320 MiB stored and re-read) in a child process, whose peak
/// resident set must stay within 32 MiB of what it was before.
#[test]
fn memory_is_bounded_for_huge_bodies() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let output = teapot_test_support::role_command("blob::tests::memory_child_entry")
        .args(["--nocapture", "--test-threads=1"])
        .env(MEMORY_CHILD, tmp.path().join("p"))
        .output()
        .expect("child");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "child failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let line = stdout
        .lines()
        .find_map(|l| l.split_once("MEMORY ").map(|(_, rest)| rest))
        .expect("child report");
    let field = |name: &str| -> u64 {
        line.split_whitespace()
            .find_map(|kv| kv.strip_prefix(name))
            .and_then(|v| v.parse().ok())
            .expect("field")
    };
    let (base, peak) = (field("base_kib="), field("peak_kib="));
    assert!(
        peak.saturating_sub(base) < 32 * 1024,
        "peak {peak} KiB, base {base} KiB"
    );
}

/// bn-1bpsq: a commit may sync gigabytes of bodies; each file is a step.
#[test]
fn every_file_made_durable_is_a_step() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let (_acquired, conn, mut store) = start(&dir, small(1 << 20));
    let start = crate::progress::steps();
    let steps = move || crate::progress::steps() - start;
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    store.set_fault_hook({
        let seen = Arc::clone(&seen);
        Arc::new(move |_| {
            seen.lock().expect("seen").push(steps());
            false
        })
    });
    let bodies = (1..=5)
        .map(|seed| capture(&store, &[&pattern(100_000, seed)], BodyEnd::Complete))
        .collect();
    let batch = store.make_durable(bodies).expect("durable");
    // Before the syncs, the renames, the directories, the rows.
    let seen = seen.lock().expect("seen").clone();
    assert_eq!(seen[..3], [0, 5, 10]);
    assert!(seen[3] > 10, "{seen:?}");
    let before = steps();
    batch.insert(&conn, 0).expect("rows");
    assert_eq!(steps(), before + 5);
}
