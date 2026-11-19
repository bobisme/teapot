//! The check state: a second Lua state on its own OS thread. Checks run as Lua
//! coroutines. `t.http.send` yields the coroutine; the I/O (here simulated by an
//! asupersync sleep) runs as a task on the asupersync runtime, and its
//! completion is posted back to this thread, which resumes the coroutine.
//! Cancelling a job drops its coroutines; completions that arrive afterwards
//! find no coroutine and are counted and ignored.

use std::collections::HashMap;
use std::sync::mpsc::{self, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use asupersync::runtime::RuntimeHandle;
use mlua::thread::ThreadStatus;
use mlua::{Function, Lua, Table, Thread, Value};

/// Messages into the check thread. Completions come from asupersync tasks.
pub enum CheckMsg {
    /// Start `count` coroutines running check `check` for `job`. With
    /// `relaunch`, each finished coroutine is replaced while the job lives.
    Start {
        job: u64,
        check: String,
        count: usize,
        relaunch: bool,
    },
    /// An I/O operation finished.
    Complete { op: u64, status: u16, body: String },
    /// Drop every coroutine of `job`.
    Cancel { job: u64 },
    /// Report counters.
    Stats(Sender<CheckStats>),
    /// Stop the thread. (The thread holds its own sender for completions, so
    /// closing the queue alone would not end it.)
    Shutdown,
}

#[derive(Debug, Clone, Default)]
pub struct CheckStats {
    /// Coroutines currently suspended waiting on I/O.
    pub waiting: usize,
    /// Coroutines that ran to completion.
    pub finished: u64,
    /// Coroutines that ended in a Lua error.
    pub errors: u64,
    /// I/O operations issued.
    pub ops_issued: u64,
    /// Completions that arrived for a coroutine that no longer exists.
    pub late_ignored: u64,
    /// Coroutine objects still alive in Lua after a full GC (weak table count).
    pub lua_live_coroutines: usize,
    /// Lua heap after a full GC, bytes.
    pub lua_used_memory: usize,
    /// Results reported by finished checks (last 16).
    pub results: Vec<String>,
}

struct Pending {
    job: u64,
    thread: Thread,
}

struct Job {
    check: String,
    relaunch: bool,
}

/// Owner of the check thread.
pub struct CheckHost {
    tx: Sender<CheckMsg>,
    join: Option<JoinHandle<()>>,
}

impl CheckHost {
    /// Starts the check thread. `io_delay` is the simulated response time.
    ///
    /// # Errors
    /// Returns the Lua load error.
    pub fn start(script: &str, rt: RuntimeHandle, io_delay: Duration) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel::<CheckMsg>();
        let self_tx = tx.clone();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
        let script = script.to_owned();
        let join = std::thread::Builder::new()
            .name("lua-check".into())
            .spawn(move || {
                let lua = Lua::new();
                let (checks, live) = match setup(&lua, &script) {
                    Ok(x) => {
                        let _ = ready_tx.send(Ok(()));
                        x
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e.to_string()));
                        return;
                    }
                };
                let mut st = State {
                    lua: &lua,
                    checks,
                    live,
                    rt,
                    self_tx,
                    io_delay,
                    pending: HashMap::new(),
                    jobs: HashMap::new(),
                    next_op: 1,
                    stats: CheckStats::default(),
                };
                while let Ok(msg) = rx.recv() {
                    if matches!(msg, CheckMsg::Shutdown) {
                        break;
                    }
                    st.handle(msg);
                }
            })
            .map_err(|e| e.to_string())?;
        ready_rx
            .recv()
            .map_err(|_| "check thread died during load".to_string())??;
        Ok(Self {
            tx,
            join: Some(join),
        })
    }

    pub fn send(&self, m: CheckMsg) {
        let _ = self.tx.send(m);
    }

    #[must_use]
    pub fn stats(&self) -> CheckStats {
        let (tx, rx) = mpsc::channel();
        self.send(CheckMsg::Stats(tx));
        rx.recv().unwrap_or_default()
    }

    /// Stops and joins the thread. Completions still in flight are dropped.
    pub fn shutdown(mut self) {
        self.join_inner();
    }

    fn join_inner(&mut self) {
        if let Some(j) = self.join.take() {
            let _ = self.tx.send(CheckMsg::Shutdown);
            let _ = j.join();
        }
    }
}

impl Drop for CheckHost {
    fn drop(&mut self) {
        self.join_inner();
    }
}

struct State<'a> {
    lua: &'a Lua,
    checks: Table,
    live: Table,
    rt: RuntimeHandle,
    self_tx: Sender<CheckMsg>,
    io_delay: Duration,
    pending: HashMap<u64, Pending>,
    jobs: HashMap<u64, Job>,
    next_op: u64,
    stats: CheckStats,
}

impl State<'_> {
    fn handle(&mut self, msg: CheckMsg) {
        match msg {
            CheckMsg::Start {
                job,
                check,
                count,
                relaunch,
            } => {
                self.jobs.insert(
                    job,
                    Job {
                        check: check.clone(),
                        relaunch,
                    },
                );
                for _ in 0..count {
                    self.launch(job, &check);
                }
            }
            CheckMsg::Complete { op, status, body } => {
                let Some(p) = self.pending.remove(&op) else {
                    // The job was cancelled: its coroutine is gone. Ignore.
                    self.stats.late_ignored += 1;
                    return;
                };
                let res = self.lua.create_table().and_then(|t| {
                    t.set("status", status)?;
                    t.set("body", body)?;
                    Ok(t)
                });
                match res {
                    Ok(t) => self.step(p.job, p.thread, Value::Table(t)),
                    Err(_) => self.stats.errors += 1,
                }
            }
            CheckMsg::Cancel { job } => {
                self.jobs.remove(&job);
                self.pending.retain(|_, p| p.job != job);
            }
            CheckMsg::Shutdown => {}
            CheckMsg::Stats(reply) => {
                let _ = self.lua.gc_collect();
                let _ = self.lua.gc_collect();
                let mut s = self.stats.clone();
                s.waiting = self.pending.len();
                s.lua_live_coroutines = self.live.pairs::<Value, Value>().count();
                s.lua_used_memory = self.lua.used_memory();
                let _ = reply.send(s);
            }
        }
    }

    fn launch(&mut self, job: u64, check: &str) {
        let created = self
            .checks
            .get::<Function>(check)
            .and_then(|f| self.lua.create_thread(f))
            .and_then(|th| {
                self.live.set(th.clone(), true)?;
                Ok(th)
            });
        match created {
            Ok(th) => {
                let ctx = Value::Integer(i64::try_from(job).unwrap_or(0));
                self.step(job, th, ctx);
            }
            Err(_) => self.stats.errors += 1,
        }
    }

    /// Resumes `th` with `arg` and handles what it does next: yield for I/O,
    /// finish, or fail.
    fn step(&mut self, job: u64, th: Thread, arg: Value) {
        let r = th.resume::<Value>(arg);
        match (r, th.status()) {
            (Ok(Value::Table(req)), ThreadStatus::Resumable) => {
                let op = self.next_op;
                self.next_op += 1;
                self.stats.ops_issued += 1;
                let url: String = req.get("url").unwrap_or_default();
                self.pending.insert(op, Pending { job, thread: th });
                let tx = self.self_tx.clone();
                let delay = self.io_delay;
                // The I/O itself runs on the asupersync runtime.
                self.rt.spawn_with_cx(move |cx| async move {
                    asupersync::time::sleep(cx.now(), delay).await;
                    let _ = tx.send(CheckMsg::Complete {
                        op,
                        status: 200,
                        body: format!("simulated response for {url}"),
                    });
                });
            }
            (Ok(v), ThreadStatus::Finished) => {
                self.stats.finished += 1;
                if self.stats.results.len() >= 16 {
                    self.stats.results.remove(0);
                }
                self.stats.results.push(format!("{v:?}"));
                self.relaunch(job);
            }
            (Ok(_), _) => {
                // Yielded something that is not an I/O request.
                self.stats.errors += 1;
            }
            (Err(_), _) => {
                self.stats.errors += 1;
                self.relaunch(job);
            }
        }
    }

    fn relaunch(&mut self, job: u64) {
        let check = match self.jobs.get(&job) {
            Some(j) if j.relaunch => j.check.clone(),
            _ => return,
        };
        self.launch(job, &check);
    }
}

fn setup(lua: &Lua, script: &str) -> mlua::Result<(Table, Table)> {
    let t = lua.create_table()?;
    let checks = lua.create_table()?;
    let checks2 = checks.clone();
    let check = lua.create_table()?;
    check.set(
        "active",
        lua.create_function(move |_, spec: Table| {
            let id: String = spec.get("id")?;
            let run: Function = spec.get("run")?;
            checks2.set(id, run)
        })?,
    )?;
    t.set("check", check)?;
    let loaded: Table = lua.globals().get::<Table>("package")?.get("loaded")?;
    loaded.set("teapot", t)?;
    // t.http.send yields the running coroutine with the request; the host
    // resumes it with the response.
    lua.load(
        r#"
        local t = require("teapot")
        t.http = {
          send = function(req)
            if not coroutine.isyieldable() then
              error("t.http.send must be called from a check coroutine", 2)
            end
            return coroutine.yield(req)
          end,
        }
        "#,
    )
    .set_name("teapot-check-prelude")
    .exec()?;
    // Weak-keyed table: lets the host count coroutine objects that Lua still holds.
    let live: Table = lua
        .load("return setmetatable({}, { __mode = 'k' })")
        .eval()?;
    lua.load(script).set_name("check-script").exec()?;
    Ok((checks, live))
}
