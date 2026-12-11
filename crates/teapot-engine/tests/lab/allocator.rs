//! Tests of the request allocator (bn-ppz): reservations, shared blocks,
//! revocation at a block spend, edits of the pass while it runs.
//!
//! Every test spends against a real pass file and its real ledger with
//! [`StateDirSpender`] and a temporary state directory (never the default
//! one, which would write the user's own witness). The assertions about
//! spending read the ledger itself (`teapot_lab::ledger`), not only the allocator's
//! report; the one about bytes reads the virtual peer's count.
//!
//! The lab runtime starts no OS threads, so lab runs use
//! [`SpendOn::Caller`]; the spend thread is tested on a real runtime.

use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::AsyncWriteExt;
use hallpass::time::OffsetDateTime;
use hallpass::{Charge, SpendBatchOutcome, SpendOutcome, SpendRequest, StateDir};
use proptest::prelude::*;
use teapot_api::registry::{ErrorClass, Failure};
use teapot_engine::allocator::dedicated::derived_job_reference;
use teapot_engine::allocator::{
    AllocError, Allocator, BLOCK, Book, COUNTER, ChargeLog, Dedicated, DedicatedCharge, Draw,
    Origin, Plan, SpendOn, Spender, StateDirSpender, block_size, stranded,
};
use teapot_engine::clock::SharedClock;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::runtime::{self, RuntimeSettings};
use teapot_engine::stop::{JobId, StopController, StopReason, Work, WorkKind};
use teapot_engine::upstream::dial::Dial as _;
use teapot_lab::clock::{LabClock, ManualClock};
use teapot_lab::driver::Lab;
use teapot_lab::peer::Peer;
use teapot_lab::vnet::VirtualNet;
use teapot_store::project::ProjectDir;
use time::macros::datetime;

const SINK: &str = "192.0.2.20:81";

/// A pass valid around the lab clock's base date, with `ceilings` as the
/// `[ceilings]` body (`None`: no section), `extra` appended verbatim.
fn pass_text(ceilings: Option<&str>, revoked: bool, extra: &str) -> String {
    let mut text = format!(
        r#"format = 1
id = "allocator-lab"
name = "allocator lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-02T00:00:00Z"
revoked = {revoked}

[[destination]]
label = "sink"
address = "192.0.2.20"
protocol = "tcp"
ports = [81]
"#
    );
    if let Some(body) = ceilings {
        text.push_str("\n[ceilings]\n");
        text.push_str(body);
        text.push('\n');
    }
    text.push_str(extra);
    text
}

fn write_pass(path: &Path, text: &str) {
    std::fs::write(path, text).expect("write pass");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

/// One test's pass, ledger, witness directory, gate and stop controller.
struct World {
    _dir: tempfile::TempDir,
    pass: PathBuf,
    state: StateDir,
    gate: Gate,
    stop: StopController,
    clock: SharedClock,
}

impl World {
    fn new(text: &str, clock: SharedClock) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let pass = dir.path().join("engagement.pass.toml");
        write_pass(&pass, text);
        let state = StateDir::new(dir.path().join("state").join("hallpass"));
        let gate = load::open(
            Some(&PassLocation {
                path: pass.clone(),
                source: PassSource::Flag,
            }),
            GateSettings {
                relay: RelayPolicy::Block,
                required: false,
            },
            clock.clone(),
        );
        let stop = StopController::new(gate.clone(), clock.clone());
        Self {
            _dir: dir,
            pass,
            state,
            gate,
            stop,
            clock,
        }
    }

    fn manual(text: &str) -> Self {
        Self::new(
            text,
            ManualClock::new(datetime!(2030-01-01 00:00:00 UTC)).shared(),
        )
    }

    fn spender(&self) -> Arc<dyn Spender> {
        Arc::new(StateDirSpender(self.state.clone()))
    }

    fn allocator(&self, spender: Arc<dyn Spender>, on: SpendOn) -> Allocator {
        Allocator::with(&self.gate, &self.stop, &self.clock, spender, on)
    }

    fn caller(&self) -> Allocator {
        self.allocator(self.spender(), SpendOn::Caller)
    }

    /// Spends `n` outside the allocator, as earlier runs would have.
    fn prespend(&self, n: u64) {
        if n == 0 {
            return;
        }
        let outcome = StateDirSpender(self.state.clone())
            .spend(
                &self.pass,
                &SpendRequest::new(Charge::new(COUNTER, n)).note("an earlier run"),
                self.clock.now_utc(),
            )
            .expect("spend");
        assert!(outcome.refusal.is_none(), "{outcome:?}");
    }

    /// The ledger's own tally for `requests` (0 before the first spend).
    /// A ledger that does not read fails the test with hallpass's reason,
    /// never reads as 0 (bn-24mr).
    fn ledger(&self) -> u64 {
        teapot_lab::ledger::tally(&self.pass)
            .unwrap_or_else(|error| panic!("the ledger does not read: {error}"))
            .spent(COUNTER)
    }

    fn ledger_exists(&self) -> bool {
        hallpass::ledger_path(&self.pass).exists()
    }

    fn edit(&self, text: &str) {
        write_pass(&self.pass, text);
    }
}

/// Polls a future that must not wait ([`SpendOn::Caller`] never does).
fn now<F: std::future::Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("a caller-mode reservation waited"),
    }
}

/// Runs `f` with a `Cx` from a one-worker runtime, for caller-mode
/// reservations (which never wait, so [`now`] polls them once).
fn with_cx<T>(f: impl FnOnce(&Cx) -> T) -> T {
    let rt = runtime::build(RuntimeSettings::new(1)).expect("runtime");
    rt.runtime.block_on(async move {
        let cx = Cx::current().expect("cx");
        f(&cx)
    })
}

fn reserve(
    cx: &Cx,
    allocator: &Allocator,
    draw: Draw,
) -> Result<teapot_engine::allocator::Units, AllocError> {
    now(allocator.reserve(cx, draw))
}

// ---- With 19 left, a 20-request reservation is refused; no peer gets a byte ----------

#[test]
fn with_19_left_a_20_request_reservation_is_refused_and_no_peer_receives_a_byte() {
    let net = VirtualNet::new();
    let sink: std::net::SocketAddr = SINK.parse().expect("addr");
    net.peer(sink, Peer::silent());
    let run = Lab::new("allocator 19 left")
        .max_steps(100_000)
        .run(7, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let world = World::new(
                &pass_text(Some("requests = 1000"), false, ""),
                LabClock::default().shared(),
            );
            world.prespend(981);
            let allocator = world.caller();
            assert_eq!(allocator.left(), Some(19));
            // The sender as bn-2gv writes it: every unit before any dial.
            let refused = allocator.reserve(&cx, Draw::units(20)).await.err();
            let bytes = net.handle(sink).bytes_received();
            // 19 fit, and they reach the peer.
            let mut units = allocator.reserve(&cx, Draw::units(19)).await.expect("19");
            let mut stream = net
                .dial(&cx, sink, Duration::from_secs(5))
                .await
                .expect("dial");
            while units.use_one().is_ok() {
                stream.write_all(b"x").await.expect("write");
            }
            asupersync::time::sleep(cx.now(), Duration::from_millis(10)).await;
            let bytes_after = net.handle(sink).bytes_received();
            let ledger = world.ledger();
            let left = allocator.left();
            drop(stream);
            peers.stop(&cx).await;
            (refused, bytes, bytes_after, ledger, left)
        });
    let (refused, bytes, bytes_after, ledger, left) = run.output;
    let refused = refused.expect("20 of 19 must be refused");
    assert_eq!(refused.class(), ErrorClass::Refused, "exit 4");
    assert_eq!(refused.reason(), "ceiling-reached");
    let message = refused.to_string();
    assert!(message.contains("19 left"), "{message}");
    assert!(message.contains("Nothing was recorded"), "{message}");
    assert_eq!(bytes, 0, "no peer received a byte");
    assert_eq!(bytes_after, 19);
    assert_eq!(ledger, 1000);
    assert_eq!(left, Some(0));
}

// ---- Two concurrent commands share one block ------------------------------------------

/// A spender that counts its spends and the units they asked for, and can
/// hold every spend until released.
#[derive(Debug)]
struct Counting {
    inner: StateDirSpender,
    calls: AtomicU64,
    units: AtomicU64,
    hold: Mutex<bool>,
    held: Condvar,
    entered: AtomicU64,
}

impl Counting {
    const fn new(state: StateDir, hold: bool) -> Self {
        Self {
            inner: StateDirSpender(state),
            calls: AtomicU64::new(0),
            units: AtomicU64::new(0),
            hold: Mutex::new(hold),
            held: Condvar::new(),
            entered: AtomicU64::new(0),
        }
    }

    fn release(&self) {
        *self.hold.lock().unwrap_or_else(PoisonError::into_inner) = false;
        self.held.notify_all();
    }
}

impl Spender for Counting {
    fn spend(
        &self,
        pass: &Path,
        request: &SpendRequest,
        now: OffsetDateTime,
    ) -> Result<SpendOutcome, hallpass::Error> {
        self.entered.fetch_add(1, Ordering::SeqCst);
        let mut hold = self.hold.lock().unwrap_or_else(PoisonError::into_inner);
        while *hold {
            // Hang guard: far above any wait the test makes.
            let (h, timeout) = self
                .held
                .wait_timeout(hold, Duration::from_secs(30))
                .unwrap_or_else(PoisonError::into_inner);
            hold = h;
            assert!(!timeout.timed_out(), "the test never released the spend");
        }
        drop(hold);
        let outcome = self.inner.spend(pass, request, now)?;
        self.calls.fetch_add(1, Ordering::SeqCst);
        if outcome.refusal.is_none() {
            let amount: u64 = request.charges.iter().map(|charge| charge.amount).sum();
            self.units.fetch_add(amount, Ordering::SeqCst);
        }
        Ok(outcome)
    }
}

#[test]
fn two_concurrent_commands_share_one_block_on_the_spend_thread() {
    let world = World::manual(&pass_text(Some("requests = 5000"), false, ""));
    let spender = Arc::new(Counting::new(world.state.clone(), true));
    let allocator = world.allocator(Arc::clone(&spender) as Arc<dyn Spender>, SpendOn::Thread);
    let rt = runtime::build(RuntimeSettings::new(2)).expect("runtime");
    let (a, b) = {
        let (allocator, spender) = (allocator.clone(), Arc::clone(&spender));
        rt.runtime.block_on(async move {
            let cx = Cx::current().expect("cx");
            let first = allocator.clone();
            let mut a =
                cx.spawn(move |cx| async move {
                    first.reserve(&cx, Draw::one()).await.map(|u| u.left())
                })
                .expect("spawn");
            // The first command's block spend is under way (held).
            while spender.entered.load(Ordering::SeqCst) == 0 {
                asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
            }
            let second = allocator.clone();
            let mut b = cx
                .spawn(move |cx| async move {
                    second.reserve(&cx, Draw::units(3)).await.map(|u| u.left())
                })
                .expect("spawn");
            asupersync::time::sleep(cx.now(), Duration::from_millis(20)).await;
            spender.release();
            (a.join(&cx).await.expect("a"), b.join(&cx).await.expect("b"))
        })
    };
    assert_eq!(a, Ok(1));
    assert_eq!(b, Ok(3));
    assert_eq!(
        spender.calls.load(Ordering::SeqCst),
        1,
        "one block for both"
    );
    assert_eq!(spender.units.load(Ordering::SeqCst), BLOCK);
    assert_eq!(world.ledger(), BLOCK, "the ledger holds the one block");
    let status = allocator.status().expect("metered");
    assert_eq!(status.blocks, 1);
    assert_eq!(status.drawn, BLOCK);
    // Both reservations were dropped unused: every unit is back in hand.
    assert_eq!(status.in_hand, BLOCK);
    assert_eq!(status.handed, 0);
    assert_eq!(status.left, Some(5000));
    drop(allocator);
    drop(rt);
}

#[derive(Debug)]
struct HoldingCharges {
    inner: StateDirSpender,
    hold: Mutex<bool>,
    held: Condvar,
    entered: AtomicU64,
}

impl HoldingCharges {
    const fn new(state: StateDir) -> Self {
        Self {
            inner: StateDirSpender(state),
            hold: Mutex::new(true),
            held: Condvar::new(),
            entered: AtomicU64::new(0),
        }
    }

    fn release(&self) {
        *self.hold.lock().unwrap_or_else(PoisonError::into_inner) = false;
        self.held.notify_all();
    }

    fn wait(&self) {
        self.entered.fetch_add(1, Ordering::SeqCst);
        let mut hold = self.hold.lock().unwrap_or_else(PoisonError::into_inner);
        while *hold {
            let (next, timeout) = self
                .held
                .wait_timeout(hold, Duration::from_secs(30))
                .unwrap_or_else(PoisonError::into_inner);
            hold = next;
            assert!(!timeout.timed_out(), "the test never released the debit");
        }
        drop(hold);
    }
}

impl Spender for HoldingCharges {
    fn spend(
        &self,
        pass: &Path,
        request: &SpendRequest,
        now: OffsetDateTime,
    ) -> Result<SpendOutcome, hallpass::Error> {
        self.inner.spend(pass, request, now)
    }

    fn spend_charges(
        &self,
        pass: &Path,
        request: &SpendRequest,
        now: OffsetDateTime,
    ) -> Result<SpendOutcome, hallpass::Error> {
        self.wait();
        self.inner.spend_charges(pass, request, now)
    }

    fn spend_charges_batch(
        &self,
        pass: &Path,
        units: &[SpendRequest],
        now: OffsetDateTime,
    ) -> Result<SpendBatchOutcome, hallpass::Error> {
        self.wait();
        self.inner.spend_charges_batch(pass, units, now)
    }
}

#[derive(Debug, Clone)]
struct ChargeRecorder(Arc<Mutex<Vec<DedicatedCharge>>>);

impl ChargeLog for ChargeRecorder {
    fn charged<'a>(
        &'a self,
        _cx: &'a Cx,
        charge: DedicatedCharge,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(charge);
        Box::pin(async { Ok(()) })
    }
}

#[derive(Debug)]
struct RolledBackAttempt;

impl ChargeLog for RolledBackAttempt {
    fn attempting<'a>(
        &'a self,
        _cx: &'a Cx,
        _n: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Err("injected rollback before durable acknowledgement".to_owned()) })
    }

    fn charged<'a>(
        &'a self,
        _cx: &'a Cx,
        _charge: DedicatedCharge,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { panic!("Hallpass cannot run after a rolled-back intent") })
    }
}

#[derive(Debug)]
struct RefuseChargeRecord;

impl ChargeLog for RefuseChargeRecord {
    fn charged<'a>(
        &'a self,
        _cx: &'a Cx,
        _charge: DedicatedCharge,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Err("injected atomic charge-record failure".to_owned()) })
    }
}

#[test]
fn a_rolled_back_charge_intent_never_reaches_hallpass() {
    const PROJECT: &str = "0123456789abcdef0123456789abcdef";
    let world = World::manual(&pass_text(Some("requests = 10"), false, ""));
    let allocator = world.caller();
    let units = Dedicated::for_job(
        PROJECT,
        "power-boundary",
        JobId(1),
        Box::new(RolledBackAttempt),
    );
    let destination = teapot_core::flow::Destination {
        scheme: teapot_core::flow::Scheme::Http,
        host: "192.0.2.20".to_owned(),
        port: 81,
    };
    let rt = runtime::build(RuntimeSettings::new(1)).expect("runtime");
    let error = rt.runtime.block_on(async move {
        let cx = Cx::current().expect("cx");
        allocator
            .dedicated(&cx, &units, &destination)
            .await
            .expect_err("rolled-back intent")
    });
    assert!(matches!(error, AllocError::Unrecorded(_)), "{error:?}");
    assert_eq!(world.ledger(), 0, "no debit crossed the failed intent");
    assert!(!world.ledger_exists(), "Hallpass was never called");
}

#[test]
fn an_atomic_batch_record_failure_returns_no_units_and_keeps_all_receipts_recoverable() {
    const PROJECT: &str = "0123456789abcdef0123456789abcdef";
    let world = World::manual(&pass_text(Some("requests = 10"), false, ""));
    let allocator = world.caller();
    let units = Dedicated::for_job(
        PROJECT,
        "batch-record-failure",
        JobId(1),
        Box::new(RefuseChargeRecord),
    );
    let destination = teapot_core::flow::Destination {
        scheme: teapot_core::flow::Scheme::Http,
        host: "192.0.2.20".to_owned(),
        port: 81,
    };
    let rt = runtime::build(RuntimeSettings::new(1)).expect("runtime");
    let error = rt.runtime.block_on(async move {
        let cx = Cx::current().expect("cx");
        let destinations = [Some(&destination), Some(&destination)];
        allocator
            .dedicated_batch(&cx, &units, &destinations)
            .await
            .expect_err("a caller must not receive any unit after its charge log fails")
    });
    assert!(matches!(error, AllocError::Unrecorded(_)), "{error:?}");
    assert_eq!(
        world.ledger(),
        2,
        "the complete atomic batch remains recoverable from Hallpass"
    );
}

#[test]
fn a_cancelled_dedicated_waiter_cannot_reuse_a_possibly_spent_ordinal() {
    const PROJECT: &str = "0123456789abcdef0123456789abcdef";
    let world = World::manual(&pass_text(Some("requests = 10"), false, ""));
    let spender = Arc::new(HoldingCharges::new(world.state.clone()));
    let allocator = world.allocator(Arc::clone(&spender) as Arc<dyn Spender>, SpendOn::Thread);
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let units = Dedicated::for_job(
        PROJECT,
        "cancelled",
        JobId(1),
        Box::new(ChargeRecorder(Arc::clone(&recorded))),
    );
    let destination = teapot_core::flow::Destination {
        scheme: teapot_core::flow::Scheme::Http,
        host: "192.0.2.20".to_owned(),
        port: 81,
    };
    let rt = runtime::build(RuntimeSettings::new(2)).expect("runtime");
    let second = rt.runtime.block_on(async move {
        let cx = Cx::current().expect("cx");
        let first_allocator = allocator.clone();
        let first_units = units.clone();
        let first_destination = destination.clone();
        let mut first = cx
            .spawn(move |tcx| async move {
                first_allocator
                    .dedicated(&tcx, &first_units, &first_destination)
                    .await
            })
            .expect("spawn");
        while spender.entered.load(Ordering::SeqCst) == 0 {
            asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
        }
        // Join before release (see the batch test below): released first,
        // the debit's reply could beat the cancellation and the waiter
        // would record its charge, so the cancelled path went unchecked.
        first.abort();
        let joined = first.join(&cx).await;
        assert!(
            !matches!(joined, Ok(Ok(_))),
            "the debit was still held, so its waiter got no unit: {joined:?}"
        );
        spender.release();
        allocator.dedicated(&cx, &units, &destination).await
    });
    assert!(
        second.is_ok(),
        "the next ordinal remains usable: {second:?}"
    );
    let recorded = recorded.lock().unwrap_or_else(PoisonError::into_inner);
    let ordinals: std::collections::BTreeSet<u64> =
        recorded.iter().map(|charge| charge.n).collect();
    assert_eq!(ordinals.len(), recorded.len(), "no charge ordinal repeats");
    assert!(
        ordinals.contains(&1),
        "the request after cancellation used a fresh ordinal: {recorded:?}"
    );
    drop(recorded);

    let loaded = hallpass::load(&world.pass).expect("pass");
    for n in 0..=1 {
        let reference = derived_job_reference(PROJECT, "cancelled", n);
        let receipt =
            hallpass::evidence::lookup_receipt(&loaded, &world.state, &reference).expect("receipt");
        assert_eq!(receipt.result, "found", "ordinal {n}: {receipt:?}");
        assert_eq!(receipt.matches.len(), 1, "ordinal {n}: {receipt:?}");
    }
}

#[test]
fn a_cancelled_atomic_batch_waiter_cannot_reuse_any_possibly_spent_ordinal() {
    const PROJECT: &str = "0123456789abcdef0123456789abcdef";
    let world = World::manual(&pass_text(Some("requests = 10"), false, ""));
    let spender = Arc::new(HoldingCharges::new(world.state.clone()));
    let allocator = world.allocator(Arc::clone(&spender) as Arc<dyn Spender>, SpendOn::Thread);
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let units = Dedicated::for_job(
        PROJECT,
        "cancelled-batch",
        JobId(1),
        Box::new(ChargeRecorder(Arc::clone(&recorded))),
    );
    let destination = teapot_core::flow::Destination {
        scheme: teapot_core::flow::Scheme::Http,
        host: "192.0.2.20".to_owned(),
        port: 81,
    };
    let rt = runtime::build(RuntimeSettings::new(2)).expect("runtime");
    let second = rt.runtime.block_on(async move {
        let cx = Cx::current().expect("cx");
        let first_allocator = allocator.clone();
        let first_units = units.clone();
        let first_destination = destination.clone();
        let mut first = cx
            .spawn(move |tcx| async move {
                let destinations = [Some(&first_destination), Some(&first_destination)];
                first_allocator
                    .dedicated_batch(&tcx, &first_units, &destinations)
                    .await
            })
            .expect("spawn");
        while spender.entered.load(Ordering::SeqCst) == 0 {
            asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
        }
        // bn-3qv6: the waiter is gone before the debit it asked for commits.
        // `join` waits for the aborted task to end, and the spend thread
        // holds the batch until `release`. Released first, the debit could
        // commit and its reply arrive before the aborted task was polled
        // again; a oneshot value wins over a cancellation, so that waiter
        // records the charges it got (correct, and not this test's case).
        first.abort();
        let joined = first.join(&cx).await;
        assert!(
            !matches!(joined, Ok(Ok(_))),
            "the batch was still held, so its waiter got no units: {joined:?}"
        );
        spender.release();
        allocator.dedicated(&cx, &units, &destination).await
    });
    assert!(
        second.is_ok(),
        "the next ordinal remains usable: {second:?}"
    );
    let recorded = recorded.lock().unwrap_or_else(PoisonError::into_inner);
    assert_eq!(
        recorded.iter().map(|charge| charge.n).collect::<Vec<_>>(),
        [2],
        "the cancelled batch owns ordinals 0 and 1 even though its waiter could not record them"
    );
    assert_eq!(
        world.ledger(),
        3,
        "the batch and later scalar debit are distinct"
    );
}

/// bn-24mr: a spender that records its first block for real, then reports
/// the error hallpass gives when it cannot write the witness after the
/// ledger append (a full disk does that).
#[derive(Debug)]
struct RecordThenFail {
    inner: StateDirSpender,
    failed: AtomicBool,
}

impl Spender for RecordThenFail {
    fn spend(
        &self,
        pass: &Path,
        request: &SpendRequest,
        now: OffsetDateTime,
    ) -> Result<SpendOutcome, hallpass::Error> {
        let outcome = self.inner.spend(pass, request, now)?;
        if self.failed.swap(true, Ordering::SeqCst) {
            return Ok(outcome);
        }
        Err(hallpass::Error::WitnessNotUpdated {
            path: hallpass::ledger_path(pass),
            seq: outcome.seq.unwrap_or(0),
            detail: "No space left on device (os error 28)".to_owned(),
        })
    }
}

/// After a failed block spend (nothing handed out, nothing in hand), the
/// next reservation of 5 draws one block of 99 (a tenth of the 999 the
/// allocator saw left at start) and the counts add up: the ledger is
/// `ledger`, and used + left is the total of 1000.
fn the_next_draw_works(world: &World, allocator: &Allocator, ledger: u64) {
    let status = allocator.status().expect("metered");
    assert_eq!(
        (status.handed, status.in_hand, status.drawn),
        (0, 0, 0),
        "nothing handed out or in hand: {status:?}"
    );
    let mut units = with_cx(|cx| reserve(cx, allocator, Draw::units(5))).expect("next draw");
    while units.use_one().is_ok() {}
    drop(units);
    let status = allocator.status().expect("metered");
    assert_eq!(world.ledger(), ledger);
    assert_eq!(status.ledger, Some(ledger));
    assert_eq!((status.handed, status.in_hand, status.drawn), (5, 94, 99));
    assert_eq!(
        status.spent.zip(status.left).map(|(s, l)| s + l),
        Some(1000),
        "used + left is the total: {status:?}"
    );
}

/// bn-24mr: hallpass refuses to spend when it cannot write its state
/// directory (here made read-only; a full disk fails the same write). The
/// reservation fails closed with hallpass's reason and records nothing; the
/// next one, once the directory can be written, draws as usual.
#[test]
fn a_state_dir_that_cannot_be_written_hands_out_nothing_and_the_next_draw_works() {
    let world = World::manual(&pass_text(Some("requests = 1000"), false, ""));
    world.prespend(1);
    let allocator = world.caller();
    let state = world.state.path().expect("state dir").to_owned();
    let mode = |bits| {
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(bits)).expect("chmod");
    };
    mode(0o500);
    let failed = with_cx(|cx| reserve(cx, &allocator, Draw::units(5)));
    mode(0o700);
    let failed = failed.expect_err("the state directory is read-only");
    assert_eq!(failed.class(), ErrorClass::System);
    assert_eq!(failed.reason(), "spend-failed");
    assert!(failed.to_string().contains("not writable"), "{failed}");
    assert_eq!(world.ledger(), 1, "nothing recorded");
    the_next_draw_works(&world, &allocator, 100);
}

/// bn-24mr: hallpass appended the block to the ledger, then reported an
/// error. The reservation fails closed: nothing is handed out or put in
/// hand. The block stays in the ledger, counted as used, never as left.
#[test]
fn a_block_recorded_with_an_error_hands_out_nothing_and_counts_as_used() {
    let world = World::manual(&pass_text(Some("requests = 1000"), false, ""));
    world.prespend(1);
    let spender = Arc::new(RecordThenFail {
        inner: StateDirSpender(world.state.clone()),
        failed: AtomicBool::new(false),
    });
    let allocator = world.allocator(spender, SpendOn::Caller);
    let failed = with_cx(|cx| reserve(cx, &allocator, Draw::units(5))).expect_err("failed");
    assert_eq!(failed.reason(), "spend-failed");
    assert!(failed.to_string().contains("No space left"), "{failed}");
    assert_eq!(world.ledger(), 100, "hallpass recorded the block");
    the_next_draw_works(&world, &allocator, 199);
}

/// One command of the property test: reservations of these sizes, each
/// used in full.
fn commands() -> impl Strategy<Value = Vec<Vec<u64>>> {
    proptest::collection::vec(proptest::collection::vec(1_u64..40, 1..6), 2..5)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    /// Concurrent commands on the spend thread, in whatever order the
    /// runtime's workers interleave them: the units drawn from hallpass are
    /// exactly the blocks spent (the ledger says so), every request sent had
    /// a unit, and nothing goes past the total.
    ///
    /// bn-24mr: a reservation refused for any reason but the ceiling fails
    /// the case with the allocator's error, which carries hallpass's (for
    /// example `No space left on device` when the temporary directory is
    /// full), so a failure caused by the machine says so.
    #[test]
    fn concurrent_commands_draw_exactly_what_the_ledger_records(
        commands in commands(),
        total in 20_u64..400,
        prespent in 0_u64..20,
    ) {
        let world = World::manual(&pass_text(Some(&format!("requests = {total}")), false, ""));
        world.prespend(prespent);
        let spender = Arc::new(Counting::new(world.state.clone(), false));
        let allocator = world.allocator(Arc::clone(&spender) as Arc<dyn Spender>, SpendOn::Thread);
        let rt = runtime::build(RuntimeSettings::new(4)).expect("runtime");
        let results: Vec<Result<u64, AllocError>> = {
            let allocator = allocator.clone();
            rt.runtime.block_on(async move {
                let cx = Cx::current().expect("cx");
                let mut handles = Vec::new();
                for sizes in commands {
                    let allocator = allocator.clone();
                    handles.push(cx.spawn(move |cx| async move {
                        let mut sent = 0_u64;
                        for size in sizes {
                            match allocator.reserve(&cx, Draw::units(size)).await {
                                Ok(mut units) => {
                                    // A request goes out only after its unit.
                                    while units.use_one().is_ok() {
                                        sent += 1;
                                    }
                                }
                                Err(AllocError::CeilingReached { .. }) => {}
                                Err(other) => return Err(other),
                            }
                            asupersync::time::sleep(cx.now(), Duration::from_micros(50)).await;
                        }
                        Ok(sent)
                    }).expect("spawn"));
                }
                let mut out = Vec::new();
                for mut h in handles {
                    out.push(h.join(&cx).await.expect("join"));
                }
                out
            })
        };
        let mut sent = 0_u64;
        for result in results {
            match result {
                Ok(n) => sent += n,
                Err(error) => {
                    return Err(TestCaseError::fail(format!(
                        "a reservation failed for a reason other than the ceiling ({}): {error}",
                        error.reason()
                    )));
                }
            }
        }
        let status = allocator.status().expect("metered");
        let drawn = spender.units.load(Ordering::SeqCst);
        prop_assert_eq!(world.ledger(), prespent + drawn, "the ledger records exactly the blocks");
        prop_assert_eq!(status.drawn, drawn);
        prop_assert_eq!(status.handed, sent, "every sent request had a unit");
        prop_assert_eq!(status.in_hand + status.handed, drawn);
        prop_assert!(world.ledger() <= total);
        prop_assert_eq!(status.left, Some(total - prespent - sent));
        drop(allocator);
        drop(rt);
    }

    /// The book's counts stay consistent under any order of operations,
    /// starting with units an earlier engine noted (bn-isq4).
    #[test]
    fn the_book_keeps_its_counts(
        ops in proptest::collection::vec((0_u8..5, 1_u64..60), 1..80),
        prespent in 0_u64..40,
        noted in 0_u64..50,
    ) {
        let total = 500;
        let mut book = Book::new(total, Some(prespent));
        let carried = book.carry(noted);
        prop_assert_eq!(carried, noted.min(prespent), "capped by the ledger");
        let mut ledger = prespent;
        let mut claimed = 0_u64;
        for (op, n) in ops {
            match op {
                0 => { let _ = book.take(n); }
                1 => claimed += book.claim(n),
                2 => { let c = claimed.min(n); book.unclaim(c); claimed -= c; }
                3 => match book.plan(n) {
                    Plan::Draw(block) => {
                        prop_assert!(block >= n.min(total - ledger));
                        prop_assert!(block <= total - ledger);
                        ledger += block;
                        book.credit(block, ledger, Some(total));
                    }
                    Plan::Short => prop_assert!(n > total - ledger),
                    Plan::Take => prop_assert!(false, "n > 0"),
                },
                _ => book.give_back(n),
            }
            prop_assert_eq!(book.in_hand() + book.handed() + claimed, book.drawn() + carried);
            prop_assert_eq!(book.drawn(), ledger - prespent);
            prop_assert_eq!(book.left(), Some(book.in_hand() + total - ledger));
            // Handed out never exceeds what the ledger records.
            prop_assert!(book.handed() + claimed <= ledger);
            // bn-3akz: used + in hand + unused is the ledger's tally;
            // bn-isq4: used + left is the total.
            let status = book.status();
            prop_assert_eq!(status.spent.map(|s| s + status.in_hand + status.unused), Some(ledger));
            prop_assert_eq!(status.spent.zip(status.left).map(|(s, l)| s + l), Some(total));
        }
    }

    /// bn-isq4: engines one after another on one pass, in one or two
    /// projects, each taking over its project's note at start, using some
    /// units, then stopping cleanly (noting what is in hand) or killed
    /// (noting nothing). At every step the units handed to requests, over
    /// all engines, never exceed the ledger, and the ledger never exceeds
    /// the ceiling. At the end, every unit of the ceiling was used except
    /// exactly those in hand at a kill.
    #[test]
    fn handed_never_exceeds_the_ledger_across_engines_and_kills(
        total in 1_u64..60,
        lives in proptest::collection::vec((0_usize..2, 0_u64..8, any::<bool>()), 1..10),
    ) {
        let world = World::manual(&pass_text(Some(&format!("requests = {total}")), false, ""));
        let start = world.gate.start_pass().expect("pass");
        let projects: Vec<(tempfile::TempDir, ProjectDir)> = (0..2)
            .map(|_| {
                let tmp = tempfile::tempdir().expect("tempdir");
                let dir = ProjectDir::new(tmp.path());
                std::fs::create_dir_all(dir.store()).expect("store");
                (tmp, dir)
            })
            .collect();
        with_cx(|cx| -> Result<(), TestCaseError> {
            let mut handed = 0_u64;
            let mut lost = 0_u64;
            let mut life = |project: &ProjectDir, uses: Option<u64>, killed: bool| -> Result<(), TestCaseError> {
                let allocator = world.caller();
                allocator.take_over_noted(project, &start.path, &start.pass.id);
                prop_assert!(handed <= world.ledger());
                let mut sent = 0;
                while uses.is_none_or(|u| sent < u) {
                    // bn-24mr: only the ceiling ends a life early. Any other
                    // refusal (a spend that failed on a full disk) fails the
                    // case with its reason, not with a count that is off.
                    let mut units = match reserve(cx, &allocator, Draw::one()) {
                        Ok(units) => units,
                        Err(AllocError::CeilingReached { .. }) => break,
                        Err(other) => {
                            return Err(TestCaseError::fail(format!(
                                "a reservation failed for a reason other than the ceiling ({}): {other}",
                                other.reason()
                            )));
                        }
                    };
                    units.use_one().expect("unit");
                    sent += 1;
                    handed += 1;
                    prop_assert!(handed <= world.ledger(), "handed {} > ledger {}", handed, world.ledger());
                    prop_assert!(world.ledger() <= total);
                }
                let at_stop = allocator.unused_at_stop().expect("metered");
                if killed {
                    lost += at_stop;
                } else {
                    stranded::write(project, &start.path, &start.pass.id, at_stop).expect("note");
                }
                Ok(())
            };
            for (which, uses, killed) in lives {
                life(&projects[which].1, Some(uses), killed)?;
            }
            // Last engines, cleanly stopped, use what is left in each project.
            for (_, project) in &projects {
                life(project, None, false)?;
            }
            prop_assert_eq!(world.ledger(), total, "the ceiling was drawn in full");
            prop_assert_eq!(handed + lost, total, "only units in hand at a kill are lost");
            Ok(())
        })?;
    }
}

/// bn-vqs4: single-unit reservations draw two at 20 available and one
/// below 20. Reservations for more than one can draw the full amount.
#[test]
fn single_unit_reservations_draw_one_below_20_available() {
    for total in 1..20 {
        for drawable in 1..=total {
            assert_eq!(
                block_size(1, drawable),
                1,
                "ceiling {total}, {drawable} left"
            );
        }
    }
    assert_eq!(block_size(1, 20), 2);
    assert_eq!(block_size(3, 19), 3);
}

#[test]
fn blocks_are_100_shrinking_to_a_tenth_of_what_is_left() {
    assert_eq!(block_size(1, 100_000), 100);
    assert_eq!(block_size(1, 500), 50);
    assert_eq!(block_size(1, 9), 1);
    assert_eq!(block_size(20, 500), 50);
    assert_eq!(
        block_size(200, 100_000),
        200,
        "never less than what is short"
    );
    assert_eq!(block_size(5, 3), 3, "never more than what is left");
}

// ---- No `requests` ceiling: nothing is spent --------------------------------------------

#[test]
fn a_pass_without_a_requests_ceiling_spends_nothing() {
    with_cx(|cx| {
        for ceilings in [None, Some("scans = 10")] {
            let world = World::manual(&pass_text(ceilings, false, ""));
            let allocator = world.caller();
            assert!(!allocator.is_metered());
            let units = reserve(cx, &allocator, Draw::units(5000)).expect("unmetered");
            assert!(!units.is_metered());
            assert_eq!(units.left(), 5000);
            assert_eq!(allocator.status(), None);
            assert!(
                !world.ledger_exists(),
                "the ledger is untouched (not even created)"
            );
        }
        // No pass at all.
        let clock = ManualClock::new(datetime!(2030-01-01 00:00:00 UTC)).shared();
        let gate = Gate::unbound(
            GateSettings {
                relay: RelayPolicy::Allow,
                required: false,
            },
            clock.clone(),
        );
        let stop = StopController::new(gate.clone(), clock.clone());
        let allocator = Allocator::start(&gate, &stop, &clock);
        assert!(!allocator.is_metered());
    });
}

// ---- Revocation at a block spend stops originated traffic -----------------------------

#[test]
fn revocation_found_at_a_block_spend_stops_originated_traffic() {
    with_cx(|cx| {
        let world = World::manual(&pass_text(Some("requests = 1000"), false, ""));
        let allocator = world.caller();
        let mut first = reserve(cx, &allocator, Draw::one()).expect("first");
        first.use_one().expect("unit");
        drop(first);
        // Work in flight, as a replay would hold.
        let ticket = world
            .stop
            .admit(Work::new(WorkKind::Replay, "replay of flow 1"))
            .expect("admitted");
        // The owner revokes. The watch has not looked yet; the next block
        // spend is the first to see it. Use up the block in hand first.
        world.edit(&pass_text(Some("requests = 1000"), true, ""));
        let rest = reserve(cx, &allocator, Draw::units(BLOCK - 1)).expect("in hand");
        drop(rest);
        let before = world.ledger();
        let error = reserve(cx, &allocator, Draw::units(BLOCK + 1)).expect_err("revoked");
        assert_eq!(error.class(), ErrorClass::Refused, "{error}");
        assert_eq!(error.reason(), "pass-revoked", "{error}");
        let interrupted = ticket.check().expect_err("the ticket was stopped");
        assert_eq!(interrupted.reason, StopReason::PassRevoked);
        let latched = world.stop.latched().expect("latched");
        assert_eq!(latched.reason, StopReason::PassRevoked);
        assert_eq!(world.ledger(), before, "nothing recorded");
        // New work is refused while latched.
        assert!(world.stop.admit(Work::new(WorkKind::Send, "send")).is_err());
    });
}

// ---- Who draws a unit ---------------------------------------------------------------------

#[test]
fn a_content_edit_draws_no_unit_and_a_destination_change_draws_one() {
    assert_eq!(Origin::Generated.units(), 1);
    assert_eq!(
        Origin::Relayed {
            destination_changed: false
        }
        .units(),
        0
    );
    assert_eq!(
        Origin::Relayed {
            destination_changed: true
        }
        .units(),
        1
    );
    with_cx(destination_changes_draw);
}

fn destination_changes_draw(cx: &Cx) {
    let world = World::manual(&pass_text(Some("requests = 1000"), false, ""));
    let allocator = world.caller();
    // A rule's or the intercept editor's content edit.
    let edit = reserve(
        cx,
        &allocator,
        Draw::origin(Origin::Relayed {
            destination_changed: false,
        }),
    )
    .expect("content edit");
    assert_eq!(edit.left(), 0);
    drop(edit);
    assert!(!world.ledger_exists(), "a content edit spends nothing");
    // `map-remote`, then a destination-changing intercept edit.
    for _ in 0..2 {
        let mut unit = reserve(
            cx,
            &allocator,
            Draw::origin(Origin::Relayed {
                destination_changed: true,
            }),
        )
        .expect("destination change");
        assert_eq!(unit.left(), 1);
        unit.use_one().expect("one unit");
    }
    let status = allocator.status().expect("metered");
    assert_eq!(status.handed, 2, "one unit each");
    assert_eq!(world.ledger(), BLOCK, "drawn as one block");
}

// ---- Edits of the ceiling while running ----------------------------------------------

#[test]
fn a_raised_ceiling_is_ignored_until_restart() {
    with_cx(|cx| {
        let world = World::manual(&pass_text(Some("requests = 30"), false, ""));
        let allocator = world.caller();
        let mut used = 0;
        while let Ok(mut units) = reserve(cx, &allocator, Draw::one()) {
            units.use_one().expect("unit");
            used += 1;
            assert!(used <= 30, "past the ceiling");
        }
        assert_eq!(used, 30);
        world.edit(&pass_text(Some("requests = 1000"), false, ""));
        let _ = world.gate.recheck();
        // A single unit, and a reservation that would fit the raised total.
        for n in [1, 5] {
            let error = reserve(cx, &allocator, Draw::units(n)).expect_err("still 30");
            assert_eq!(error.reason(), "ceiling-reached");
        }
        assert_eq!(world.ledger(), 30, "never past the total loaded at start");
        assert_eq!(allocator.left(), Some(0));
        assert!(
            world.stop.latched().is_none(),
            "a raised ceiling stops nothing"
        );
    });
}

#[test]
fn a_lowered_ceiling_applies_at_the_next_block_spend() {
    with_cx(|cx| {
        let world = World::manual(&pass_text(Some("requests = 1000"), false, ""));
        let allocator = world.caller();
        let mut units = reserve(cx, &allocator, Draw::one()).expect("one");
        units.use_one().expect("unit");
        drop(units);
        assert_eq!(world.ledger(), BLOCK);
        // The owner lowers the total to 150; the watch has not looked yet.
        world.edit(&pass_text(Some("requests = 150"), false, ""));
        // The 99 in hand are teapot's already.
        let mut in_hand = reserve(cx, &allocator, Draw::units(BLOCK - 1)).expect("in hand");
        while in_hand.use_one().is_ok() {}
        drop(in_hand);
        // 60 do not fit under 150 (100 spent): refused at the block spend.
        let error = reserve(cx, &allocator, Draw::units(60)).expect_err("lowered");
        assert_eq!(error.reason(), "ceiling-reached", "{error}");
        assert!(error.to_string().contains("50 left"), "{error}");
        assert_eq!(world.ledger(), BLOCK, "nothing recorded");
        // The 50 that are left still can be had.
        let units = reserve(cx, &allocator, Draw::units(50)).expect("50");
        assert_eq!(units.left(), 50);
        assert_eq!(world.ledger(), 150);
        assert_eq!(allocator.status().expect("metered").total, 150);
        assert!(world.stop.latched().is_none());
    });
}

#[test]
fn a_comment_only_edit_does_not_stop_spending() {
    with_cx(|cx| {
        let world = World::manual(&pass_text(Some("requests = 1000"), false, ""));
        let allocator = world.caller();
        drop(reserve(cx, &allocator, Draw::units(BLOCK)).expect("first block"));
        // An edit the watch has not seen: the next spend's expected digest is
        // stale, hallpass says `pass-changed`, the gate judges it, the spend is
        // retried with the new digest.
        world.edit(&pass_text(
            Some("requests = 1000"),
            false,
            "# reviewed by the owner on 2030-01-01\n",
        ));
        let mut more = reserve(cx, &allocator, Draw::units(BLOCK + 1)).expect("comment-only edit");
        more.use_one().expect("unit");
        assert!(world.stop.latched().is_none(), "nothing stopped");
        let current = world.gate.current_pass().expect("pass");
        assert_eq!(
            current.digest,
            hallpass::load(&world.pass).expect("load").digest,
            "the gate took the edit"
        );
    });
}

#[test]
fn a_job_at_its_ceiling_is_stopped_and_other_work_is_not() {
    with_cx(|cx| {
        let world = World::manual(&pass_text(Some("requests = 10"), false, ""));
        let allocator = world.caller();
        let job = JobId(4);
        let in_job = world
            .stop
            .admit_untracked_job(job, Work::new(WorkKind::Job, "script"))
            .expect("admit");
        let other = world
            .stop
            .admit(Work::new(WorkKind::Replay, "replay"))
            .expect("admit");
        let error = reserve(cx, &allocator, Draw::units(11).in_job(job)).expect_err("11 of 10");
        assert_eq!(error.reason(), "ceiling-reached");
        let cut = in_job.check().expect_err("the job stopped");
        assert_eq!(cut.reason, StopReason::CeilingReached);
        assert!(other.check().is_ok(), "only the job");
        assert!(!world.ledger_exists(), "refused without spending");
    });
}

/// Units an earlier engine noted as never used (bn-3akz) are neither spent
/// nor left while the engine cannot take them, and the note can never claim
/// more than the ledger holds.
#[test]
fn units_an_earlier_engine_never_used_are_unused_not_spent() {
    let mut book = Book::new(20, Some(2));
    book.set_stranded(1);
    let status = book.status();
    assert_eq!(
        (status.spent, status.unused, status.left, status.ledger),
        (Some(1), 1, Some(18), Some(2))
    );
    book.set_stranded(50);
    assert_eq!(book.stranded(), 2, "capped by the ledger");
    assert_eq!(book.status().spent, Some(0));
    let mut unknown = Book::new(20, None);
    unknown.set_stranded(3);
    assert_eq!(unknown.stranded(), 0, "nothing to cap by");
}

/// bn-isq4: noted units are carried into hand: left, not spent, not
/// unused; capped by the ledger, and by a ceiling lowered below them.
#[test]
fn noted_units_are_carried_into_hand() {
    let mut book = Book::new(20, Some(2));
    assert_eq!(book.carry(1), 1);
    let status = book.status();
    assert_eq!(
        (
            status.spent,
            status.unused,
            status.in_hand,
            status.carried,
            status.left
        ),
        (Some(1), 0, 1, 1, Some(19))
    );
    assert!(book.take(1), "used before any block is drawn");
    assert_eq!(book.drawn(), 0);
    let mut forged = Book::new(20, Some(2));
    assert_eq!(forged.carry(50), 2, "capped by the ledger");
    // The ceiling was 20 when 10 were drawn (4 used, 6 noted); it is 7 now.
    let mut lowered = Book::new(7, Some(10));
    assert_eq!(lowered.carry(6), 3, "4 used + 3 is the new total");
    let status = lowered.status();
    assert_eq!(
        (status.spent, status.unused, status.left),
        (Some(4), 3, Some(3))
    );
    let mut unknown = Book::new(20, None);
    assert_eq!(unknown.carry(3), 0, "the ledger is unknown");
}

/// bn-isq4: an allocator takes the note over at start: the note is gone on
/// disk, the units are in hand and used before a block is drawn.
#[test]
fn an_engine_takes_over_the_note_before_drawing() {
    with_cx(|cx| {
        let world = World::manual(&pass_text(Some("requests = 20"), false, ""));
        let (_tmp, project) = project_dir();
        let start = world.gate.start_pass().expect("pass");
        let first = world.caller();
        let mut units = reserve(cx, &first, Draw::one()).expect("one");
        units.use_one().expect("unit");
        drop(units);
        assert_eq!(world.ledger(), 2, "a block of 2");
        stranded::write(
            &project,
            &start.path,
            &start.pass.id,
            first.unused_at_stop().expect("metered"),
        )
        .expect("note");
        drop(first);
        assert_eq!(stranded::read(&project, &start.path, &start.pass.id), 1);

        let second = world.caller();
        assert_eq!(
            second.take_over_noted(&project, &start.path, &start.pass.id),
            1
        );
        assert_eq!(
            stranded::read(&project, &start.path, &start.pass.id),
            0,
            "consumed first"
        );
        let status = second.status().expect("metered");
        assert_eq!(
            (status.carried, status.in_hand, status.left, status.spent),
            (1, 1, Some(19), Some(1))
        );
        let mut units = reserve(cx, &second, Draw::one()).expect("one");
        units.use_one().expect("unit");
        drop(units);
        assert_eq!(world.ledger(), 2, "no block drawn for the carried unit");
        let status = second.status().expect("metered");
        assert_eq!(
            (status.spent, status.left, status.drawn, status.handed),
            (Some(2), Some(18), 0, 1)
        );
        // A third engine finds nothing: the unit was taken once.
        let third = world.caller();
        assert_eq!(
            third.take_over_noted(&project, &start.path, &start.pass.id),
            0
        );
    });
}

fn project_dir() -> (tempfile::TempDir, ProjectDir) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    std::fs::create_dir_all(dir.store()).expect("store");
    (tmp, dir)
}

#[test]
fn units_not_used_go_back_and_status_counts_them_as_left() {
    with_cx(|cx| {
        let world = World::manual(&pass_text(Some("requests = 1000"), false, ""));
        world.prespend(7);
        let allocator = world.caller();
        assert_eq!(allocator.left(), Some(993));
        let mut units = reserve(cx, &allocator, Draw::units(20)).expect("20");
        for _ in 0..5 {
            units.use_one().expect("unit");
        }
        drop(units);
        let status = allocator.status().expect("metered");
        // Drawn 99 (a tenth of 993), used 5: 94 in hand, and the ledger's 894
        // under the total. `spent` is units used (7 earlier, 5 now), never
        // the units in hand (bn-3akz); the ledger's tally is `ledger`.
        assert_eq!(status.drawn, 99);
        assert_eq!(status.in_hand, 94);
        assert_eq!(status.spent, Some(12));
        assert_eq!(status.ledger, Some(106));
        assert_eq!(status.unused, 0);
        assert_eq!(status.left, Some(988));
        // At stop the 94 in hand are what no request used.
        assert_eq!(allocator.unused_at_stop(), Some(94));
        assert_eq!(world.ledger(), 106);
    });
}
