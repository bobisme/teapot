//! SIGKILL in the middle of a streamed body (bn-2xer).
//!
//! A child process captures one long streamed response with the engine's
//! writer (bodies kept as pieces from their first commit), printing
//! `P <bytes>` each time the body's bytes so far are committed. The parent
//! kills it after a seed-chosen number of bytes and recovers the project, as
//! the next engine start does. The response must then be an `interrupted`
//! body holding at least every byte reported committed, exactly the prefix
//! of what was sent, with the observed length known so far; the flow must be
//! `interrupted` with an error text; and the project must verify. A second
//! case kills a body that has had no byte yet: it must come back as an
//! interrupted empty body, not as no body.

use std::ffi::OsStr;
use std::io::Read as _;
use std::path::PathBuf;
use std::time::Instant;

use teapot_core::flow::BodyHash;
use teapot_store::blob::{BlobStore, Verify};
use teapot_store::open;
use teapot_store::project::ProjectDir;
use teapot_store::queue::MarkState;
use teapot_store::record::{BodyChunk, MessageKind, Record};
use teapot_store::recovery::{self, ENGINE_STOPPED};
use teapot_store::writer::Writer;
use teapot_test_support::pipe::Line;

use crate::support::{
    BLOBS, CHILD_DIR, CHILD_GUARD, CHILD_SEED, Rng, lines, reap, request_head, response_head,
    spawn_child, start, verify_all, writer_config,
};

/// Bytes per chunk the child sends.
const CHUNK: usize = 700;

/// The body the child streams: a fixed byte sequence, the same in both
/// processes.
fn stream_bytes(len: usize) -> Vec<u8> {
    let mut rng = Rng::new(0x5eed);
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        out.extend_from_slice(&rng.next().to_le_bytes());
    }
    out.truncate(len);
    out
}

/// The child: one flow whose response body streams until the process is
/// killed. `TEAPOT_DURABILITY_SEED` is the number of chunks to send (0: none,
/// the body only begins).
#[test]
#[ignore = "child process of the live body tests"]
fn child_stream() {
    let Some(root) = std::env::var_os(CHILD_DIR) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    let chunks: usize = std::env::var(CHILD_SEED)
        .expect("chunks")
        .parse()
        .expect("number");
    println!();
    let dir = ProjectDir::new(PathBuf::from(root));
    let acquired = dir.acquire("child").expect("acquire");
    recovery::recover(&dir, &acquired.lock).expect("recover");
    let writer = Writer::start(&dir, &acquired.lock, writer_config(), BLOBS).expect("writer");
    let tx = writer.sender();
    let id = tx.start_flow_blocking(start()).expect("flow");
    tx.send_blocking(request_head(id, 0, &[])).expect("head");
    tx.send_blocking(response_head(id)).expect("head");
    let body = stream_bytes(chunks * CHUNK);
    // The empty first piece the engine sends when a streamed body begins.
    let pieces = std::iter::once(&[][..]).chain(body.chunks(CHUNK));
    let mut sent = 0;
    for piece in pieces {
        tx.send_blocking(Record::BodyChunk(BodyChunk {
            flow: id,
            kind: MessageKind::Response,
            bytes: piece.to_vec(),
        }))
        .expect("chunk");
        sent += piece.len();
        let mark = tx.mark();
        let deadline = Instant::now() + CHILD_GUARD;
        while mark.state() == MarkState::Pending {
            assert!(Instant::now() < deadline, "no commit");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        println!("P {sent}");
    }
    // Hang guard: wait to be killed.
    std::thread::sleep(CHILD_GUARD);
    drop(writer);
}

/// Runs the child with `chunks` chunks and kills it once it has reported
/// `kill_at` bytes committed. Returns the bytes last reported.
fn kill_mid_stream(root: &std::path::Path, chunks: usize, kill_at: usize) -> usize {
    let chunks_text = chunks.to_string();
    let env: Vec<(&str, &OsStr)> = vec![
        (CHILD_DIR, root.as_os_str()),
        (CHILD_SEED, OsStr::new(&chunks_text)),
    ];
    let mut child = spawn_child("live_body::child_stream", &env);
    let rx = lines(&mut child);
    let deadline = Instant::now() + CHILD_GUARD;
    let mut reported = None;
    while reported.is_none_or(|n| n < kill_at) {
        let Line::Text(line) = rx.recv_until(deadline) else {
            let _ = child.kill();
            let (status, stderr) = reap(child);
            panic!("the child stopped reporting at {reported:?} ({status}): {stderr}");
        };
        if let Some(n) = line.strip_prefix("P ").and_then(|n| n.trim().parse().ok()) {
            reported = Some(n);
        }
    }
    child.kill().expect("SIGKILL");
    let (status, _) = reap(child);
    assert!(!status.success());
    reported.unwrap_or(0)
}

/// What recovery made of the killed body: (bytes, captured, observed,
/// completeness, flow state, flow error).
fn recovered_body(dir: &ProjectDir) -> (Vec<u8>, i64, i64, String, String, Option<String>) {
    {
        let acquired = dir.acquire("next-start").expect("acquire after the kill");
        let report = recovery::recover(dir, &acquired.lock).expect("recover");
        assert_eq!(report.bodies_kept, 1, "{report:?}");
        assert!(
            recovery::recover(dir, &acquired.lock)
                .expect("again")
                .is_clean()
        );
    }
    let found = verify_all(dir);
    assert!(found.is_clean(), "verify after recovery: {found:#?}");
    let conn = open::open_read(dir).expect("reader");
    let (hash, captured, observed, completeness, state, error): (
        Vec<u8>,
        i64,
        i64,
        String,
        String,
        Option<String>,
    ) = conn
        .query_row(
            "SELECT m.body_hash, m.body_captured, m.body_observed, m.body_completeness, \
             f.state, f.error FROM messages m JOIN flows f ON f.id = m.flow_id \
             WHERE m.kind = 'response'",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .expect("the response has a body");
    let store = BlobStore::open(dir, BLOBS).expect("blobs");
    let hash = BodyHash(hash.try_into().expect("32 bytes"));
    let mut bytes = Vec::new();
    store
        .open_blob(&conn, &hash, Verify::Rehash)
        .expect("blob")
        .read_to_end(&mut bytes)
        .expect("read");
    (bytes, captured, observed, completeness, state, error)
}

/// Acceptance (bn-2xer): after a SIGKILL mid-stream, recovery keeps the
/// committed prefix, marked interrupted, with the observed length so far.
/// Kill points from a few chunks (inline) to past the inline limit (a blob
/// file), each over several commits.
#[test]
fn a_sigkill_mid_stream_keeps_the_committed_prefix() {
    for kill_at in [3 * CHUNK, 9_000, 40_000] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("p");
        let reported = kill_mid_stream(&root, 2_000, kill_at);
        let dir = ProjectDir::new(&root);
        let (bytes, captured, observed, completeness, state, error) = recovered_body(&dir);
        assert!(
            bytes.len() >= reported,
            "kill at {kill_at}: {} bytes kept, {reported} were reported committed",
            bytes.len()
        );
        assert!(
            bytes == stream_bytes(bytes.len()),
            "kill at {kill_at}: not the prefix sent"
        );
        assert_eq!(captured, i64::try_from(bytes.len()).expect("small"));
        assert!(observed >= captured);
        assert_eq!(completeness, "interrupted");
        assert_eq!(state, "interrupted");
        assert_eq!(error.as_deref(), Some(ENGINE_STOPPED));
    }
}

/// Acceptance (bn-2xer): a body that had begun but got no byte when the
/// engine was killed is an interrupted empty body, not "no body".
#[test]
fn a_sigkill_before_the_first_byte_keeps_an_empty_interrupted_body() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("p");
    let reported = kill_mid_stream(&root, 0, 0);
    assert_eq!(reported, 0);
    let (bytes, captured, observed, completeness, state, error) =
        recovered_body(&ProjectDir::new(&root));
    assert_eq!(bytes, b"");
    assert_eq!((captured, observed), (0, 0));
    assert_eq!(completeness, "interrupted");
    assert_eq!(state, "interrupted");
    assert_eq!(error.as_deref(), Some(ENGINE_STOPPED));
}
