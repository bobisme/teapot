//! Recovery tests: the crash matrix over the write order, one real kill of a
//! child process between blob and row, and hostile directory contents.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::symlink;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::blob::tests::{Fixture, capture, insert_flow, listing, pattern};
use crate::blob::{BlobConfig, BlobError, BodyEnd, FaultPoint, Verify};

use super::*;

fn config() -> BlobConfig {
    BlobConfig {
        inline_max: 64,
        capture_limit: u64::MAX,
    }
}

/// Where the write is stopped.
#[derive(Debug, Clone, Copy)]
enum Stop {
    At(FaultPoint),
    /// Rows inserted, transaction never committed.
    BeforeCommit,
    /// Not stopped: committed.
    Never,
}

const STOPS: [Stop; 6] = [
    Stop::At(FaultPoint::BeforeFileSync),
    Stop::At(FaultPoint::BeforeRename),
    Stop::At(FaultPoint::BeforeDirSync),
    Stop::At(FaultPoint::BeforeRows),
    Stop::BeforeCommit,
    Stop::Never,
];

/// Writes a batch (one file-backed and one inline body, with a flow for
/// each), stopping as `stop` says, then "crashes" (drops everything without
/// cleanup) and restarts with recovery. Returns the report and the hashes.
fn crash_and_recover(fx: &mut Fixture, stop: Stop, big: &[u8]) -> (RecoveryReport, [BodyHash; 2]) {
    let file = capture(&fx.store, &[big], BodyEnd::Complete);
    let inline = capture(&fx.store, &[b"small body"], BodyEnd::Complete);
    let hashes = [file.captured().hash, inline.captured().hash];
    let captured = [*file.captured(), *inline.captured()];
    if let Stop::At(point) = stop {
        fx.store.set_fault_hook(Arc::new(move |p| p == point));
    }
    match fx.store.make_durable(vec![file, inline]) {
        Err(BlobError::Fault(point)) => {
            assert!(matches!(stop, Stop::At(p) if p == point));
        }
        Err(e) => panic!("{e}"),
        Ok(batch) => {
            let tx = fx.conn.transaction().expect("tx");
            batch.insert(&tx, 1).expect("insert");
            for c in &captured {
                insert_flow(&tx, c);
            }
            if matches!(stop, Stop::Never) {
                tx.commit().expect("commit");
            }
            // BeforeCommit: dropping the transaction rolls it back, as a
            // crash before the commit would.
        }
    }
    fx.restart();
    let report = recover(&fx.dir, fx.lock()).expect("recover");
    (report, hashes)
}

/// The crash matrix: stop after each step of the write order, restart,
/// recover. Never a row without its bytes; nothing left behind.
#[test]
fn crash_at_every_step_leaves_no_dangling_reference() {
    for stop in STOPS {
        let mut fx = Fixture::new(config());
        let big = pattern(500, 1);
        let (report, [file, inline]) = crash_and_recover(&mut fx, stop, &big);
        let expect = |temp, orphans| RecoveryReport {
            temp_files_removed: temp,
            orphan_files_removed: orphans,
            ..RecoveryReport::default()
        };
        let (want, committed) = match stop {
            Stop::At(FaultPoint::BeforeFileSync | FaultPoint::BeforeRename) => {
                (expect(1, 0), false)
            }
            Stop::At(FaultPoint::BeforeDirSync | FaultPoint::BeforeRows) | Stop::BeforeCommit => {
                (expect(0, 1), false)
            }
            Stop::Never => (expect(0, 0), true),
        };
        assert_eq!(report, want, "{stop:?}");
        assert_eq!(fx.has_row(&file), committed, "{stop:?}");
        assert_eq!(fx.has_row(&inline), committed, "{stop:?}");
        assert_eq!(fx.invariant_problems(), Vec::<String>::new(), "{stop:?}");
        if committed {
            assert_eq!(fx.read(&file, Verify::Rehash).expect("read"), big);
        } else {
            assert!(fx.listing().is_empty(), "{stop:?}: {:?}", fx.listing());
        }
        // Recovery is idempotent.
        assert!(
            recover(&fx.dir, fx.lock()).expect("again").is_clean(),
            "{stop:?}"
        );
    }
}

/// The same matrix when the bytes are already stored and referenced: the
/// existing file is never removed or damaged.
#[test]
fn crash_while_rewriting_a_stored_hash_keeps_the_stored_file() {
    for stop in STOPS {
        let mut fx = Fixture::new(config());
        let big = pattern(500, 2);
        let (_, existing) = fx.commit_flow(&big);
        let (report, [file, _]) = crash_and_recover(&mut fx, stop, &big);
        assert_eq!(file, existing.hash);
        let temp = u64::from(matches!(
            stop,
            Stop::At(FaultPoint::BeforeFileSync | FaultPoint::BeforeRename)
        ));
        assert_eq!(report.temp_files_removed, temp, "{stop:?}");
        assert_eq!(report.orphan_files_removed, 0, "{stop:?}");
        assert_eq!(
            fx.read(&file, Verify::Rehash).expect("read"),
            big,
            "{stop:?}"
        );
        assert_eq!(fx.invariant_problems(), Vec::<String>::new(), "{stop:?}");
    }
}

#[test]
fn flows_left_live_or_intercepted_become_interrupted() {
    let mut fx = Fixture::new(config());
    for state in ["live", "intercepted", "complete", "error", "live"] {
        fx.conn
            .execute(
                "INSERT INTO flows (state, origin, provenance, started_at) VALUES (?1, 'proxy', 'relayed', 1)",
                [state],
            )
            .expect("flow");
    }
    fx.restart();
    let report = recover(&fx.dir, fx.lock()).expect("recover");
    assert_eq!(report.flows_interrupted, 3);
    let states: Vec<String> = fx
        .conn
        .prepare("SELECT state FROM flows ORDER BY id")
        .expect("prepare")
        .query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(
        states,
        [
            "interrupted",
            "interrupted",
            "complete",
            "error",
            "interrupted"
        ]
    );
    // bn-2xer: a recovered flow says why it ended.
    let errors: Vec<Option<String>> = fx
        .conn
        .prepare("SELECT error FROM flows ORDER BY id")
        .expect("prepare")
        .query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    let stopped = Some(ENGINE_STOPPED.to_owned());
    assert_eq!(
        errors,
        [stopped.clone(), stopped.clone(), None, None, stopped]
    );
}

/// A message row with a head and no body, for piece tests.
fn insert_message(conn: &Connection, flow: i64, kind: &str, observed: Option<i64>) -> i64 {
    conn.execute(
        "INSERT INTO messages (flow_id, kind, headers, raw_head, started_at, body_observed) \
         VALUES (?1, ?2, x'00', x'', 1, ?3)",
        (flow, kind, observed),
    )
    .expect("message");
    conn.last_insert_rowid()
}

/// Acceptance (bn-2xer): the committed pieces of bodies that never ended
/// become interrupted bodies (inline or file), with the observed length the
/// writer last recorded, and the pieces go; a body whose only piece is empty
/// is an empty interrupted body. Running recovery again finds nothing.
#[test]
fn pieces_of_unended_bodies_become_interrupted_bodies() {
    let mut fx = Fixture::new(config());
    fx.conn
        .execute(
            "INSERT INTO flows (state, origin, provenance, started_at) VALUES ('live', 'proxy', 'relayed', 1)",
            [],
        )
        .expect("flow");
    let flow = fx.conn.last_insert_rowid();
    let request = insert_message(&fx.conn, flow, "request", None);
    let response = insert_message(&fx.conn, flow, "response", Some(500_000));
    // Over the default inline limit, which recovery stores with.
    let big = pattern(300 * 1024, 9);
    let pieces: [(i64, i64, &[u8]); 4] = [
        (request, 0, b""),
        (response, 0, b"data: one\n\n"),
        (response, 1, &big),
        (response, 2, b"tail"),
    ];
    for (message, seq, bytes) in pieces {
        fx.conn
            .execute(
                "INSERT INTO body_pieces (message_id, seq, bytes) VALUES (?1, ?2, ?3)",
                (message, seq, bytes),
            )
            .expect("piece");
    }
    fx.restart();
    let report = recover(&fx.dir, fx.lock()).expect("recover");
    assert_eq!(report.bodies_kept, 2, "{report:?}");
    assert_eq!(report.flows_interrupted, 1, "{report:?}");
    let again = recover(&fx.dir, fx.lock()).expect("again");
    assert!(again.is_clean(), "{again:?}");

    let row = |kind: &str| -> (Vec<u8>, i64, i64, String, String) {
        fx.conn
            .query_row(
                "SELECT body_hash, body_captured, body_observed, body_completeness, \
                 body_delivery FROM messages WHERE kind = ?1",
                [kind],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .expect("row")
    };
    let mut want = b"data: one\n\n".to_vec();
    want.extend_from_slice(&big);
    want.extend_from_slice(b"tail");
    let (hash, captured, observed, completeness, delivery) = row("response");
    let hash = BodyHash(hash.try_into().expect("32 bytes"));
    assert_eq!(fx.read(&hash, Verify::Rehash).expect("blob"), want);
    assert!(fx.store.path_of(&hash).is_file(), "stored as a file");
    assert_eq!(captured, i64::try_from(want.len()).expect("small"));
    assert_eq!(observed, 500_000, "the length seen so far is kept");
    assert_eq!(
        (completeness.as_str(), delivery.as_str()),
        ("interrupted", "streamed")
    );
    let (hash, captured, observed, completeness, _) = row("request");
    let hash = BodyHash(hash.try_into().expect("32 bytes"));
    assert_eq!(fx.read(&hash, Verify::Rehash).expect("blob"), b"");
    assert_eq!((captured, observed), (0, 0));
    assert_eq!(completeness, "interrupted");
    let (left, response_size, request_size): (i64, i64, i64) = fx
        .conn
        .query_row(
            "SELECT (SELECT count(*) FROM body_pieces), res_size, req_size FROM flows",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("row");
    assert_eq!((left, response_size, request_size), (0, 500_000, 0));
}

#[test]
fn missing_and_wrong_size_files_are_reported_and_never_removed() {
    let mut fx = Fixture::new(config());
    let (_, gone) = fx.commit_flow(&pattern(300, 3));
    let (_, damaged) = fx.commit_flow(&pattern(300, 4));
    fs::remove_file(fx.store.path_of(&gone.hash)).expect("remove");
    let damaged_path = fx.store.path_of(&damaged.hash);
    fs::write(&damaged_path, b"short").expect("damage");

    fx.restart();
    let report = recover(&fx.dir, fx.lock()).expect("recover");
    assert_eq!(report.missing_files, 1);
    assert_eq!(report.missing_sample, [gone.hash]);
    assert_eq!(report.wrong_size_files, 1);
    assert_eq!(report.wrong_size_sample, [damaged.hash]);
    assert_eq!(report.orphan_files_removed, 0);
    // The rows stay (messages refer to them); the damaged file stays.
    assert!(fx.has_row(&gone.hash) && fx.has_row(&damaged.hash));
    assert_eq!(fs::read(&damaged_path).expect("kept"), b"short");
    assert!(matches!(
        fx.read(&gone.hash, Verify::Length),
        Err(BlobError::Missing { .. })
    ));
}

#[test]
fn a_file_whose_row_is_inline_is_removed() {
    let mut fx = Fixture::new(config());
    let (_, small) = fx.commit_flow(b"inline bytes");
    let path = fx.store.path_of(&small.hash);
    fs::create_dir_all(path.parent().expect("fanout")).expect("mkdir");
    fs::write(&path, b"inline bytes").expect("plant");
    fx.restart();
    let report = recover(&fx.dir, fx.lock()).expect("recover");
    assert_eq!(report.orphan_files_removed, 1);
    assert!(path.symlink_metadata().is_err());
    assert_eq!(
        fx.read(&small.hash, Verify::Rehash).expect("read"),
        b"inline bytes"
    );
}

/// Hostile directory contents: wrong names, symbolic links and wrong types
/// are left alone, and nothing outside `blobs/` is touched.
#[test]
fn hostile_entries_are_ignored_and_links_never_followed() {
    let mut fx = Fixture::new(config());
    let (_, kept) = fx.commit_flow(&pattern(300, 5));
    let blobs = fx.store.dir().to_owned();
    let outside = fx.tmp.path().join("outside");
    fs::create_dir(&outside).expect("mkdir");
    let victim = outside.join("victim");
    fs::write(&victim, b"precious").expect("victim");
    let victim_dir = outside.join("dir");
    fs::create_dir(&victim_dir).expect("mkdir");
    let orphan_name = "1".repeat(62);
    fs::write(victim_dir.join(&orphan_name), b"precious").expect("victim");

    let hex = kept.hash.to_hex();
    let fanout = blobs.join(&hex[..2]);
    // Top level: a temp-looking link, temp-like names of the wrong form, an
    // upper-case fan-out directory, a fan-out-named link to a directory
    // outside, and a fan-out-named regular file.
    symlink(&victim, blobs.join(format!("tmp-{}", "a".repeat(32)))).expect("link");
    fs::write(blobs.join("tmp-xyz"), b"x").expect("write");
    fs::write(blobs.join(format!("tmp-{}", "A".repeat(32))), b"x").expect("write");
    fs::create_dir(blobs.join("AB")).expect("mkdir");
    fs::write(blobs.join("AB").join("C".repeat(62)), b"x").expect("write");
    symlink(&victim_dir, blobs.join("11")).expect("link");
    fs::write(blobs.join("ff"), b"x").expect("write");
    // In a real fan-out directory: a link with a blob name, a directory with a
    // blob name, a short name, and `..`-style text.
    symlink(&victim, fanout.join("2".repeat(62))).expect("link");
    fs::create_dir(fanout.join("3".repeat(62))).expect("mkdir");
    fs::write(fanout.join("abc"), b"x").expect("write");
    fs::write(fanout.join("..x"), b"x").expect("write");

    let before = listing(&blobs);
    fx.restart();
    let report = recover(&fx.dir, fx.lock()).expect("recover");
    assert_eq!(report.temp_files_removed, 0);
    assert_eq!(report.orphan_files_removed, 0);
    assert_eq!(report.ignored_entries, 10, "{report:?}");
    assert_eq!(listing(&blobs), before);
    assert_eq!(fs::read(&victim).expect("victim"), b"precious");
    assert_eq!(
        fs::read(victim_dir.join(&orphan_name)).expect("victim"),
        b"precious"
    );
    assert_eq!(
        fx.read(&kept.hash, Verify::Rehash).expect("read").len(),
        300
    );
}

#[test]
fn a_symlinked_blob_directory_stops_recovery() {
    let mut fx = Fixture::new(config());
    fx.restart();
    let blobs = fx.dir.blobs_dir();
    let elsewhere = fx.tmp.path().join("elsewhere");
    fs::rename(&blobs, &elsewhere).expect("move");
    symlink(&elsewhere, &blobs).expect("link");
    let err = recover(&fx.dir, fx.lock()).expect_err("refused");
    assert!(
        matches!(err, RecoveryError::Blob(BlobError::NotRegular { .. })),
        "{err}"
    );
}

/// Environment variable naming the project directory of the child in
/// [`a_real_kill_between_blob_and_row`].
const KILL_CHILD: &str = "TEAPOT_BLOB_KILL_CHILD";
/// Ordinary commits the child makes before it stops between blob and row.
const CHILD_COMMITS: usize = 20;

/// The child half of [`a_real_kill_between_blob_and_row`]; does nothing in an
/// ordinary run. Commits flows, then makes one more blob durable, says so on
/// stdout and waits (at most 30 s, so it never outlives a failed parent)
/// without inserting its row.
#[test]
fn kill_child_entry() {
    let Some(dir) = std::env::var_os(KILL_CHILD) else {
        return;
    };
    let dir = ProjectDir::new(PathBuf::from(dir));
    let acquired = dir.acquire("child").expect("acquire");
    let mut conn = open::open_write(&dir, &acquired.lock).expect("open");
    let mut store = BlobStore::open(&dir, config()).expect("store");
    let mut out = io::stdout();
    for i in 0..CHILD_COMMITS {
        // Some repeats, so dedup is exercised under the kill too.
        let big = pattern(200_000, (i % 7) as u64);
        let small = pattern(40, i as u64);
        let pending = vec![
            capture(&store, &[&big], BodyEnd::Complete),
            capture(&store, &[&small], BodyEnd::Complete),
        ];
        let captured: Vec<_> = pending.iter().map(|p| *p.captured()).collect();
        let batch = store.make_durable(pending).expect("durable");
        let tx = conn.transaction().expect("tx");
        batch.insert(&tx, 1).expect("insert");
        for c in &captured {
            insert_flow(&tx, c);
        }
        tx.commit().expect("commit");
    }
    let last = capture(&store, &[&pattern(300_000, 999)], BodyEnd::Complete);
    let hash = last.captured().hash;
    let _batch = store.make_durable(vec![last]).expect("durable");
    writeln!(out, "DURABLE {hash}").expect("stdout");
    out.flush().expect("flush");
    std::thread::sleep(Duration::from_secs(30));
}

/// Acceptance: kill between blob and row, reopen: no dangling reference. A
/// real SIGKILL of a child process that has made a blob durable and not yet
/// committed its row.
#[test]
fn a_real_kill_between_blob_and_row() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("p");
    let mut child = Command::new(std::env::current_exe().expect("exe"))
        .args([
            "--exact",
            "recovery::tests::kill_child_entry",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(KILL_CHILD, &root)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let stdout = child.stdout.take().expect("stdout");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead as _;
        for line in io::BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Some((_, hash)) = line.split_once("DURABLE ") {
                let _ = tx.send(hash.trim().to_owned());
                return;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    let hash = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    child.kill().expect("kill");
    let status = child.wait().expect("wait");
    let hash: BodyHash = hash
        .expect("child reached the window")
        .parse()
        .expect("hash");
    assert!(!status.success());

    let dir = ProjectDir::new(&root);
    let acquired = dir.acquire("parent").expect("acquire");
    let store = BlobStore::open(&dir, config()).expect("store");
    let orphan = store.path_of(&hash);
    assert!(
        orphan.is_file(),
        "the durable file is there before recovery"
    );
    let report = recover(&dir, &acquired.lock).expect("recover");
    assert_eq!(report.orphan_files_removed, 1, "{report:?}");
    assert_eq!(report.missing_files, 0);
    assert!(!orphan.exists());

    // Every committed flow's body is whole; no row without its bytes.
    let conn = open::open_write(&dir, &acquired.lock).expect("open");
    let flows: i64 = conn
        .query_row("SELECT count(*) FROM flows", [], |r| r.get(0))
        .expect("count");
    assert_eq!(flows, i64::try_from(CHILD_COMMITS * 2).expect("count"));
    let mut stmt = conn
        .prepare("SELECT body_hash, body_captured FROM messages")
        .expect("prepare");
    let rows: Vec<(Vec<u8>, i64)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    for (key, len) in rows {
        let hash = BodyHash(key.try_into().expect("32 bytes"));
        let mut reader = store
            .open_blob(&conn, &hash, Verify::Rehash)
            .expect("whole");
        let n = io::copy(&mut reader, &mut io::sink()).expect("read");
        assert_eq!(i64::try_from(n).expect("len"), len);
    }
    assert!(
        listing(store.dir())
            .iter()
            .all(|name| !name.starts_with("tmp-"))
    );
}
