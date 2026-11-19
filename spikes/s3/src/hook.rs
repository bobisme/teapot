//! The hook state: one Lua state on its own OS thread, running synchronous
//! proxy hooks. It exposes no call that can wait on the network or on a
//! command; `t.http.send` and `t.cmd` raise a Lua error.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::time::timeout;
use mlua::{Function, HookTriggers, Lua, Table, VmState};

/// A small flow-like message: what the engine would hand a request hook.
#[derive(Debug, Clone)]
pub struct Flow {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
}

impl Flow {
    #[must_use]
    pub fn sample() -> Self {
        Self {
            method: "POST".into(),
            url: "https://example.test/v1/orders?id=42".into(),
            headers: vec![
                ("Host".into(), "example.test".into()),
                ("User-Agent".into(), "spike/0".into()),
                ("Accept".into(), "application/json".into()),
                ("Content-Type".into(), "application/json".into()),
            ],
        }
    }
}

/// What the hook thread sends back.
pub type HookReply = Result<Flow, String>;

enum HookMsg {
    Call {
        flow: Flow,
        reply: oneshot::Sender<HookReply>,
    },
}

/// Outcome seen by the async caller.
#[derive(Debug)]
pub enum HookOutcome {
    /// The hook ran; the (possibly edited) flow comes back.
    Done(Flow),
    /// The hook raised a Lua error.
    LuaError(String),
    /// The deadline passed first. The flow continues unedited and a late reply is dropped.
    TimedOut,
    /// The hook queue was full.
    Busy,
    /// The hook thread is gone.
    Closed,
}

/// Owner of the hook thread. Dropping it closes the queue and joins the thread.
pub struct HookHost {
    tx: Option<SyncSender<HookMsg>>,
    join: Option<JoinHandle<()>>,
    /// Late replies that found their receiver gone (after a timeout).
    late: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

/// Instruction budget per hook call; checked every 1,000 instructions.
const INSTRUCTION_BUDGET: u32 = 10_000_000;
const HOOK_EVERY: u32 = 1_000;

impl HookHost {
    /// Starts the hook thread and loads `script` into its state.
    ///
    /// # Errors
    /// Returns the Lua load error if the script does not load.
    pub fn start(script: &str, queue: usize) -> Result<Self, String> {
        let (tx, rx) = mpsc::sync_channel::<HookMsg>(queue);
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
        let script = script.to_owned();
        let late = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let late2 = late.clone();
        let join = std::thread::Builder::new()
            .name("lua-hook".into())
            .spawn(move || {
                // The Lua state is created on, and never leaves, this thread,
                // so mlua's `send` feature is not needed.
                let lua = Lua::new();
                let budget = Rc::new(Cell::new(0u32));
                let hook_fn = match setup(&lua, &script, &budget) {
                    Ok(f) => {
                        let _ = ready_tx.send(Ok(()));
                        f
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e.to_string()));
                        return;
                    }
                };
                while let Ok(msg) = rx.recv() {
                    match msg {
                        HookMsg::Call { flow, reply } => {
                            budget.set(0);
                            let out = run_hook(&lua, &hook_fn, flow).map_err(|e| e.to_string());
                            if reply.send_blocking(out).is_err() {
                                late2.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        ready_rx
            .recv()
            .map_err(|_| "hook thread died during load".to_string())??;
        Ok(Self {
            tx: Some(tx),
            join: Some(join),
            late,
        })
    }

    /// Replies that arrived after their caller had given up.
    #[must_use]
    pub fn late_replies(&self) -> u64 {
        self.late.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Sends a hook call from an asupersync task and awaits the reply with a deadline.
    pub async fn call(&self, cx: &Cx, flow: Flow, deadline: Duration) -> HookOutcome {
        let Some(tx) = &self.tx else {
            return HookOutcome::Closed;
        };
        let (reply, mut rx) = oneshot::channel();
        match tx.try_send(HookMsg::Call { flow, reply }) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => return HookOutcome::Busy,
            Err(TrySendError::Disconnected(_)) => return HookOutcome::Closed,
        }
        let recv = rx.recv(cx);
        match timeout(cx.now(), deadline, recv).await {
            Ok(Ok(Ok(flow))) => HookOutcome::Done(flow),
            Ok(Ok(Err(e))) => HookOutcome::LuaError(e),
            Ok(Err(_)) => HookOutcome::Closed,
            Err(_) => HookOutcome::TimedOut,
        }
    }
}

impl Drop for HookHost {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn setup(lua: &Lua, script: &str, budget: &Rc<Cell<u32>>) -> mlua::Result<Function> {
    let t = lua.create_table()?;
    let hooks = lua.create_table()?;
    t.set("_hooks", hooks.clone())?;
    let hooks2 = hooks.clone();
    t.set(
        "on",
        lua.create_function(move |_, (name, f): (String, Function)| hooks2.set(name, f))?,
    )?;
    let http = lua.create_table()?;
    http.set(
        "send",
        lua.create_function(|_, _: mlua::MultiValue| -> mlua::Result<()> {
            Err(mlua::Error::runtime(
                "t.http.send is not available in hooks: hooks run in the path of live traffic; \
                 use a check or a command instead",
            ))
        })?,
    )?;
    t.set("http", http)?;
    t.set(
        "cmd",
        lua.create_function(|_, _: mlua::MultiValue| -> mlua::Result<()> {
            Err(mlua::Error::runtime("t.cmd is not available in hooks"))
        })?,
    )?;
    let loaded: Table = lua.globals().get::<Table>("package")?.get("loaded")?;
    loaded.set("teapot", t)?;

    // Instruction limit per hook call.
    let b = budget.clone();
    lua.set_hook(
        HookTriggers::new().every_nth_instruction(HOOK_EVERY),
        move |_, _| {
            let n = b.get() + HOOK_EVERY;
            b.set(n);
            if n > INSTRUCTION_BUDGET {
                Err(mlua::Error::runtime("hook instruction limit exceeded"))
            } else {
                Ok(VmState::Continue)
            }
        },
    )?;

    lua.load(script).set_name("hook-script").exec()?;
    hooks.get::<Function>("request")
}

fn run_hook(lua: &Lua, f: &Function, flow: Flow) -> mlua::Result<Flow> {
    let tbl = lua.create_table_with_capacity(0, 3)?;
    tbl.set("method", flow.method)?;
    tbl.set("url", flow.url)?;
    let hs = lua.create_table_with_capacity(flow.headers.len(), 0)?;
    for (i, (k, v)) in flow.headers.into_iter().enumerate() {
        let h = lua.create_sequence_from([k, v])?;
        hs.raw_set(i + 1, h)?;
    }
    tbl.set("headers", hs.clone())?;
    f.call::<()>(&tbl)?;
    let mut headers = Vec::with_capacity(hs.raw_len());
    for h in hs.sequence_values::<Table>() {
        let h = h?;
        headers.push((h.raw_get(1)?, h.raw_get(2)?));
    }
    Ok(Flow {
        method: tbl.get("method")?,
        url: tbl.get("url")?,
        headers,
    })
}

/// Percentile summary of a set of durations, in microseconds.
#[derive(Debug, Clone, Copy)]
pub struct Summary {
    pub n: usize,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
    pub mean: f64,
}

#[must_use]
pub fn summarize(samples: &mut [u64]) -> Summary {
    samples.sort_unstable();
    let n = samples.len();
    let at = |q: f64| {
        let i = ((q * n as f64).ceil() as usize).clamp(1, n) - 1;
        samples[i] as f64 / 1000.0
    };
    let mean = samples.iter().map(|&x| x as f64).sum::<f64>() / n as f64 / 1000.0;
    Summary {
        n,
        p50: at(0.50),
        p95: at(0.95),
        p99: at(0.99),
        max: samples[n - 1] as f64 / 1000.0,
        mean,
    }
}

/// Runs at least `n` back-to-back hook calls from the current task, and keeps
/// going until `min_wall` has passed, returning per-call round-trip times in
/// nanoseconds. `gap` sleeps between calls when set.
pub async fn measure(
    cx: &Cx,
    host: &HookHost,
    n: usize,
    gap: Option<Duration>,
    min_wall: Duration,
) -> (Vec<u64>, usize) {
    let start = Instant::now();
    let mut out = Vec::with_capacity(n);
    let mut failures = 0;
    let deadline = Duration::from_millis(100);
    let mut i = 0usize;
    while i < n || start.elapsed() < min_wall {
        i += 1;
        let flow = Flow::sample();
        let t0 = Instant::now();
        let r = host.call(cx, flow, deadline).await;
        let dt = t0.elapsed();
        match r {
            HookOutcome::Done(f) if f.headers.len() == 5 => {}
            _ => failures += 1,
        }
        out.push(u64::try_from(dt.as_nanos()).unwrap_or(u64::MAX));
        if let Some(g) = gap {
            asupersync::time::sleep(cx.now(), g).await;
        }
    }
    (out, failures)
}
