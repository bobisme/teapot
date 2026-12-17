//! Stalled writer at 5,000 events a second: memory within budget, stop still acts
//! (bn-3g8).
//!
//! The engine's capture supervisor runs with a 4 MiB queue while another
//! connection holds the database's write lock, so the writer can commit
//! nothing. A producer offers 5,000 records a second for two seconds, a flow
//! in every four records with a 16 KiB body (about 40 MiB offered, ten times
//! the queue's bound).
//! Asserted with deterministic measures, never with a duration:
//!
//! - the queue never holds more than its record and byte bounds, sampled
//!   after every send;
//! - the process's peak resident memory grows by less than twice the byte
//!   bound plus 8 MiB of slack (the child process measures itself, alone);
//! - every record the queue refused is counted as a full event, and its flow
//!   would be relayed uncaptured;
//! - shutting the supervisor down while the queue is full releases a sender
//!   blocked on it at once, refuses new records, and once the stall ends
//!   every accepted record is committed and the project verifies.
//!
//! The rate is paced by sleeping against a schedule; what it reaches on a
//! slow machine changes only how far past the bound the offer goes.
//!
//! The plan's "stalled UI" half needs the TUI (not in M1); the engine's
//! event bus has its own bound tests (bn-32s).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use teapot_store::backup::GcGate;
use teapot_store::budget::{CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::open;
use teapot_store::project::ProjectDir;
use teapot_store::queue::{SendError, TrySendError};
use teapot_store::record::MessageKind;
use teapot_store::writer::WriterConfig;

use crate::support::{
    BLOBS, CHILD_DIR, CHILD_GUARD, at, buffered, count, end, request_head, spawn_child, start,
    verify_all,
};

/// The queue's byte bound: the memory budget of a stalled writer.
const QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// Records offered per second.
const RATE: u64 = 5_000;
/// Seconds of offering.
const SECONDS: u64 = 2;
/// Body bytes per body record.
const BODY: usize = 16 * 1024;

fn kib(field: &str) -> u64 {
    // skip-guard: this process's own state
    let status = std::fs::read_to_string("/proc/self/status").expect("/proc/self/status");
    status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no {field} in /proc/self/status"))
}

/// What the producer did.
#[derive(Debug, Default)]
struct Offered {
    records: u64,
    flows: u64,
    accepted: u64,
    refused: u64,
    bytes: u64,
}

/// Offers `RATE` records a second for `SECONDS` (four per flow: start, head,
/// body, end), sampling the queue after every send.
fn offer(tx: &teapot_store::queue::Sender, limits: (usize, usize)) -> Offered {
    let mut offered = Offered::default();
    let began = Instant::now();
    let total = RATE * SECONDS;
    let mut idx = 0_u64;
    while offered.records < total {
        // Pace: record n is due at n / RATE seconds.
        let due = began + Duration::from_micros(offered.records * 1_000_000 / RATE);
        if let Some(wait) = due.checked_duration_since(Instant::now()) {
            std::thread::sleep(wait);
        }
        idx += 1;
        offered.records += 4;
        offered.bytes += BODY as u64;
        // A flow whose start is refused is relayed uncaptured: its other
        // records are never offered to the queue.
        let Ok(id) = tx.try_start_flow(start()) else {
            offered.refused += 4;
            continue;
        };
        offered.accepted += 1;
        offered.flows += 1;
        for record in [
            request_head(id, idx, &[]),
            buffered(id, MessageKind::Request, vec![b'x'; BODY]),
            end(id),
        ] {
            match tx.try_send(record) {
                Ok(()) => offered.accepted += 1,
                Err(TrySendError::Full(_)) => offered.refused += 1,
                Err(e) => panic!("the stalled writer refused for another reason: {e:?}"),
            }
        }
        let stats = tx.stats();
        assert!(stats.queued_records <= limits.0, "{stats:?}");
        assert!(stats.queued_bytes <= limits.1, "{stats:?}");
    }
    offered
}

/// Shuts the supervisor down while the queue is full and the writer cannot
/// commit: a sender blocked on the full queue is released at once, new
/// records are refused, and once the stall ends everything accepted is
/// written.
fn stop_while_stalled(
    dir: &ProjectDir,
    supervisor: CaptureSupervisor,
    tx: &teapot_store::queue::Sender,
    stall: Connection,
    offered: &Offered,
) {
    // Stop acts while the queue is full and the writer cannot commit: a
    // sender blocked on the full queue is released, new records refused.
    let blocked = {
        let tx = tx.clone();
        let body = buffered(
            teapot_core::flow::FlowId(1),
            MessageKind::Response,
            vec![0; BODY],
        );
        std::thread::spawn(move || tx.send_blocking(body))
    };
    std::thread::sleep(Duration::from_millis(20));
    let done = Arc::new(AtomicBool::new(false));
    let stopper = {
        let done = Arc::clone(&done);
        std::thread::spawn(move || {
            let out = supervisor.shutdown();
            done.store(true, Ordering::SeqCst);
            out
        })
    };
    let deadline = Instant::now() + CHILD_GUARD;
    while !blocked.is_finished() {
        assert!(
            Instant::now() < deadline,
            "stop did not release the blocked sender"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let result = blocked.join().expect("join");
    assert!(
        matches!(result, Err(SendError::Stopped(_))),
        "the blocked sender is told capture stopped: {result:?}"
    );
    assert!(matches!(
        tx.try_start_flow(start()),
        Err(TrySendError::Stopped(_))
    ));
    assert!(
        !done.load(Ordering::SeqCst),
        "the drain waits for the stall"
    );

    // The stall ends: everything accepted is written.
    drop(stall);
    let report = stopper
        .join()
        .expect("join")
        .expect("clean shutdown")
        .expect("a writer ran");
    assert_eq!(report.committed_records, offered.accepted);
    let conn = open::open_read(dir).expect("reader");
    assert_eq!(
        u64::try_from(count(&conn, "SELECT count(*) FROM flows")).expect("count"),
        offered.flows,
        "every accepted flow start"
    );
    drop(conn);
}

/// The child: measures itself while the stalled writer is flooded.
#[test]
#[ignore = "child process of a_stalled_writer_flooded_at_5000_a_second_stays_in_budget"]
fn child_stall() {
    let Some(root) = std::env::var_os(CHILD_DIR) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    let dir = ProjectDir::new(std::path::PathBuf::from(root));
    let acquired = dir.acquire("stall").expect("acquire");
    let budget = BudgetConfig {
        min_free: 16 * 1024 * 1024,
        ..BudgetConfig::default()
    };
    let supervisor = CaptureSupervisor::start(
        SupervisorParts {
            dir: dir.clone(),
            writer: WriterConfig {
                queue_bytes: QUEUE_BYTES,
                batch_window: Duration::from_millis(5),
                stall_limit: Duration::from_secs(300),
                ..WriterConfig::default()
            },
            blobs: BLOBS,
            budget,
            probes: Arc::new(SystemProbes),
            clock: Arc::new(|| at(0)),
            gate: GcGate::new(),
        },
        &acquired.lock,
    )
    .expect("supervisor");
    let handle = supervisor.handle();
    let tx = handle.sender().expect("capturing");
    let limits = {
        let stats = tx.stats();
        (stats.queue_records_limit, stats.queue_bytes_limit)
    };
    assert_eq!(limits.1, QUEUE_BYTES);

    // The stall: another connection holds the write lock.
    let stall = Connection::open(dir.db_path()).expect("raw open");
    stall
        .execute_batch("BEGIN IMMEDIATE")
        .expect("hold the write lock");

    let before = kib("VmRSS:");
    let offered = offer(&tx, limits);
    let peak = kib("VmHWM:");
    let stats = tx.stats();
    println!(
        "\noffered {} records ({} KiB of bodies), accepted {}, refused {}; queued {} records, {} bytes; rss {before} KiB -> peak {peak} KiB",
        offered.records,
        offered.bytes / 1024,
        offered.accepted,
        offered.refused,
        stats.queued_records,
        stats.queued_bytes
    );
    assert_eq!(stats.committed_records, 0, "the stall let a commit through");
    assert!(offered.refused > 0, "the queue never filled");
    assert!(stats.full_events > 0);
    assert!(
        offered.bytes > 4 * QUEUE_BYTES as u64,
        "the offer must be far beyond the bound to prove it"
    );
    let budget_kib = 2 * QUEUE_BYTES as u64 / 1024 + 8 * 1024;
    assert!(
        peak.saturating_sub(before) < budget_kib,
        "memory grew {} KiB, budget {budget_kib} KiB",
        peak.saturating_sub(before)
    );

    stop_while_stalled(&dir, supervisor, &tx, stall, &offered);
    drop(acquired);
    let found = verify_all(&dir);
    assert!(found.is_clean(), "{found:#?}");
    println!("CHILD DONE");
}

#[test]
fn a_stalled_writer_flooded_at_5000_a_second_stays_in_budget() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("p");
    let child = spawn_child(
        "writer_stall::child_stall",
        &[(CHILD_DIR, root.as_os_str())],
    );
    let out = child.wait_with_output().expect("child");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    assert!(text.contains("CHILD DONE"), "{text}");
}
