//! The engine bridge.
//!
//! ```text
//! producer --(sync_channel, QUEUE_CAP records, blocking = backpressure)--> store writer
//! store writer --(applies batches under a short lock, bumps `rev`)--> ViewStore (ring, STORE_CAP)
//! bridge subscription thread --(at most ONE Dirty outstanding)--> ftui program
//! UI update(Dirty) --ack--> bridge; UI copies rows newer than its last seq.
//! ```
//!
//! Nothing in this chain grows without bound: the producer queue is bounded,
//! the store is a ring, and the UI's inbound channel (ftui 0.7.0 uses an
//! *unbounded* `std::sync::mpsc::channel`) never holds more than one `Dirty`.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::flow::{Flow, Rng};
use crate::{mono_ns, set_os_thread_name};

pub const QUEUE_CAP: usize = 4096;

pub struct Store {
    pub ring: VecDeque<Flow>,
    pub cap: usize,
    /// Sequence number of `ring[0]`.
    pub first_seq: u64,
}

impl Store {
    pub fn end_seq(&self) -> u64 {
        self.first_seq + self.ring.len() as u64
    }
}

#[derive(Default)]
struct Signal {
    rev: u64,
    outstanding: bool,
}

/// Shared state between producer, writer, bridge subscription and UI.
pub struct Shared {
    pub store: Mutex<Store>,
    signal: Mutex<Signal>,
    cv: Condvar,
    pub produced: AtomicU64,
    pub producer_blocked_ns: AtomicU64,
    pub committed: AtomicU64,
    pub dirty_sent: AtomicU64,
    pub dirty_acked: AtomicU64,
    /// mono ns until which the store writer is stalled (stall test b).
    pub writer_stall_until: AtomicU64,
    pub shutdown: AtomicBool,
    pub naive: bool,
    /// Experiment: after sending a Dirty, raise SIGWINCH on ourselves. ftui-tty
    /// 0.7.0 polls a SIGWINCH self-pipe next to the tty, so this wakes the loop.
    pub winch_wake: AtomicBool,
}

impl Shared {
    pub fn new(store_cap: usize, naive: bool) -> Arc<Self> {
        Arc::new(Shared {
            store: Mutex::new(Store {
                ring: VecDeque::with_capacity(store_cap),
                cap: store_cap,
                first_seq: 0,
            }),
            signal: Mutex::new(Signal::default()),
            cv: Condvar::new(),
            produced: AtomicU64::new(0),
            producer_blocked_ns: AtomicU64::new(0),
            committed: AtomicU64::new(0),
            dirty_sent: AtomicU64::new(0),
            dirty_acked: AtomicU64::new(0),
            writer_stall_until: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
            naive,
            winch_wake: AtomicBool::new(false),
        })
    }

    /// Called by the UI when it handles a `Dirty`. Must be called *before*
    /// reading the store so a change racing the read produces a fresh Dirty.
    pub fn ack(&self) {
        let mut s = self.signal.lock().unwrap();
        s.outstanding = false;
        self.dirty_acked.fetch_add(1, Ordering::Relaxed);
        self.cv.notify_all();
    }

    fn bump(&self) {
        let mut s = self.signal.lock().unwrap();
        s.rev += 1;
        self.cv.notify_all();
    }

    /// Bridge side: block until there is a new revision and no Dirty is
    /// outstanding (or until `timeout`). Returns true if a Dirty should be sent.
    pub fn wait_for_dirty(&self, last_sent_rev: &mut u64, timeout: Duration) -> bool {
        let mut s = self.signal.lock().unwrap();
        let deadline = Instant::now() + timeout;
        loop {
            if s.rev != *last_sent_rev && !s.outstanding {
                s.outstanding = true;
                *last_sent_rev = s.rev;
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            s = self.cv.wait_timeout(s, deadline - now).unwrap().0;
        }
    }

    /// Naive bridge: wait for any new revision, ignoring outstanding.
    pub fn wait_for_rev(&self, last_rev: &mut u64, timeout: Duration) -> bool {
        let mut s = self.signal.lock().unwrap();
        let deadline = Instant::now() + timeout;
        loop {
            if s.rev != *last_rev {
                *last_rev = s.rev;
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            s = self.cv.wait_timeout(s, deadline - now).unwrap().0;
        }
    }
}

pub struct ProducerConfig {
    /// Events per second; 0 = paused.
    pub rate: u64,
    /// Fill the store to capacity at start (unpaced) to warm memory.
    pub prefill: usize,
    /// Wake-latency test: single events at random 300..700 ms intervals.
    pub sparse: bool,
    /// Optional trace file: "id born_ns" per produced flow (sparse mode only).
    pub trace: Option<std::path::PathBuf>,
}

pub fn spawn_engine(shared: Arc<Shared>, cfg: ProducerConfig) -> Vec<thread::JoinHandle<()>> {
    let (tx, rx) = std::sync::mpsc::sync_channel::<Flow>(QUEUE_CAP);
    let s1 = shared.clone();
    let w = thread::Builder::new()
        .name("s2-writer".into())
        .spawn(move || writer(s1, rx))
        .unwrap();
    let s2 = shared;
    let p = thread::Builder::new()
        .name("s2-producer".into())
        .spawn(move || producer(s2, tx, cfg))
        .unwrap();
    vec![w, p]
}

fn send_blocking(shared: &Shared, tx: &SyncSender<Flow>, f: Flow) -> bool {
    match tx.try_send(f) {
        Ok(()) => true,
        Err(TrySendError::Full(f)) => {
            let t = mono_ns();
            let ok = tx.send(f).is_ok();
            shared
                .producer_blocked_ns
                .fetch_add(mono_ns() - t, Ordering::Relaxed);
            ok
        }
        Err(TrySendError::Disconnected(_)) => false,
    }
}

fn producer(shared: Arc<Shared>, tx: SyncSender<Flow>, cfg: ProducerConfig) {
    set_os_thread_name("s2-producer");
    let mut rng = Rng::new(0x5eed_1234);
    let mut id = 0u64;
    for _ in 0..cfg.prefill {
        id += 1;
        if !send_blocking(&shared, &tx, Flow::synth(id, &mut rng, mono_ns())) {
            return;
        }
        shared.produced.fetch_add(1, Ordering::Relaxed);
    }
    let mut trace = cfg
        .trace
        .as_ref()
        .map(|p| std::io::BufWriter::new(std::fs::File::create(p).expect("trace file")));
    if cfg.sparse {
        while !shared.shutdown.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(300 + rng.below(400)));
            id += 1;
            let born = mono_ns();
            if let Some(t) = trace.as_mut() {
                let _ = writeln!(t, "{id} {born}");
                let _ = t.flush();
            }
            if !send_blocking(&shared, &tx, Flow::synth(id, &mut rng, born)) {
                return;
            }
            shared.produced.fetch_add(1, Ordering::Relaxed);
        }
        return;
    }
    if cfg.rate == 0 {
        while !shared.shutdown.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(50));
        }
        return;
    }
    // Paced: every 1 ms, emit however many events are due by the deadline.
    let start = Instant::now();
    let mut sent: u64 = 0;
    while !shared.shutdown.load(Ordering::Relaxed) {
        let due = (start.elapsed().as_nanos() as u64).saturating_mul(cfg.rate) / 1_000_000_000;
        while sent < due {
            id += 1;
            if !send_blocking(&shared, &tx, Flow::synth(id, &mut rng, mono_ns())) {
                return;
            }
            sent += 1;
            shared.produced.fetch_add(1, Ordering::Relaxed);
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn writer(shared: Arc<Shared>, rx: Receiver<Flow>) {
    set_os_thread_name("s2-writer");
    let mut batch: Vec<Flow> = Vec::with_capacity(512);
    loop {
        // Stall test (b): the store consumer stops consuming.
        let until = shared.writer_stall_until.load(Ordering::Relaxed);
        let now = mono_ns();
        if until > now {
            thread::sleep(Duration::from_nanos((until - now).min(50_000_000)));
            continue;
        }
        batch.clear();
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(f) => batch.push(f),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if shared.shutdown.load(Ordering::Relaxed) {
                    return;
                }
                continue;
            }
            Err(_) => return,
        }
        while batch.len() < 512 {
            match rx.try_recv() {
                Ok(f) => batch.push(f),
                Err(_) => break,
            }
        }
        {
            let mut st = shared.store.lock().unwrap();
            for f in &batch {
                if st.ring.len() == st.cap {
                    st.ring.pop_front();
                    st.first_seq += 1;
                }
                st.ring.push_back(*f);
            }
        }
        shared
            .committed
            .fetch_add(batch.len() as u64, Ordering::Relaxed);
        shared.bump();
    }
}
