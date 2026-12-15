//! The real Lua host for the lab suites, shared by `lab_scripts` and
//! `lab_transport` (bn-gg6g moved it here from `lua_stage.rs`, which
//! re-exports it): scripts loaded by the engine's loader, and hook calls
//! answered with the lab's virtual time stopped (`lua_stage.rs` explains
//! why).
#![allow(
    dead_code,
    reason = "each lab crate that includes this module uses a different part of it"
)]

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::runtime::RuntimeBuilder;
use teapot_engine::lua::Lua;
use teapot_engine::lua::call::HookRequest;
use teapot_engine::lua::loader::{ScriptDirs, ScriptSet, ScriptStatus};
use teapot_engine::lua::stage::{HookFuture, HookService, LuaStage};
use teapot_lua::handoff::{HookOutcome, HookReply};
use teapot_lua::hook::Work;
use teapot_store::config::lua::LuaConfig;

/// Only a hang guard (WORKER rule 11).
pub const HANG_GUARD: Duration = Duration::from_secs(30);

// ---- the Lua host -----------------------------------------------------------------

/// Runs `scenario` on the real asupersync runtime.
pub fn on_runtime<T>(scenario: impl AsyncFnOnce(&Cx) -> T) -> T {
    let rt = RuntimeBuilder::new()
        .worker_threads(2)
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let cx = Cx::current().expect("cx");
        scenario(&cx).await
    })
}

/// A started Lua host with scripts loaded from a user script directory;
/// stopped when dropped.
pub struct ScriptHost {
    /// The script directory's home, removed when dropped.
    pub _tmp: tempfile::TempDir,
    /// The host.
    pub lua: Arc<Lua>,
    /// The set the load swapped in.
    pub set: Arc<ScriptSet>,
    /// bn-2476: the stages over this host skip the head check
    /// (`LuaStage::without_head_check`), for the equivalence tests.
    pub no_head_check: bool,
}

impl ScriptHost {
    /// `scripts` (name, text) loaded with a deadline that is only a hang
    /// guard; every one must load.
    pub fn load(scripts: &[(&str, &str)]) -> Self {
        Self::load_with(
            scripts,
            LuaConfig {
                hook_deadline: HANG_GUARD,
                ..LuaConfig::default()
            },
        )
    }

    /// As [`ScriptHost::load`], under `config`.
    pub fn load_with(scripts: &[(&str, &str)], config: LuaConfig) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let user = tmp.path().join("scripts");
        std::fs::create_dir_all(&user).expect("dir");
        for (name, text) in scripts {
            std::fs::write(user.join(format!("{name}.lua")), text).expect("write");
        }
        let lua = Arc::new(Lua::start(&config));
        let dirs = ScriptDirs {
            user: Some(user),
            project: None,
        };
        let set = on_runtime(async |cx| lua.load_scripts(cx, dirs, None).await.expect("load"));
        for (name, _) in scripts {
            let entry = set
                .entry(name)
                .unwrap_or_else(|| panic!("{name} not found"));
            assert_eq!(entry.status, ScriptStatus::Loaded, "{name}: {entry:?}");
        }
        Self {
            _tmp: tmp,
            lua,
            set,
            no_head_check: false,
        }
    }

    /// The engine's stage over this host, with hook calls answered by
    /// [`Blocking`] (for the lab runtime).
    pub fn blocking_stage(&self, scope: teapot_engine::gate::scope::ScopeSnapshot) -> LuaStage {
        self.checked(
            self.lua
                .stage(scope)
                .with_service(Arc::new(Blocking(Arc::clone(&self.lua)))),
        )
    }

    /// `stage`, without the head check when [`ScriptHost::no_head_check`].
    pub const fn checked(&self, stage: LuaStage) -> LuaStage {
        if self.no_head_check {
            stage.without_head_check()
        } else {
            stage
        }
    }
}

impl Drop for ScriptHost {
    fn drop(&mut self) {
        self.lua.stop();
    }
}

/// The engine's hook caller, waited on with the lab's virtual time stopped
/// (module docs): the lab task polls the real call until the hook thread
/// answers, without yielding to the lab scheduler.
pub struct Blocking(pub Arc<Lua>);

impl HookService for Blocking {
    fn call<'a>(&'a self, cx: &'a Cx, request: HookRequest) -> HookFuture<'a> {
        let reply = wait_for_hook(&self.0, cx, request);
        Box::pin(std::future::ready(reply))
    }

    /// A notification (`flow_error`) is waited for too, so a test sees that
    /// it ran (bn-gg6g: the events' service; a stage never notifies).
    fn notify(&self, request: HookRequest, done: Box<dyn FnOnce(HookOutcome) + Send>) {
        let (tx, rx) = mpsc::channel();
        self.0.hook().notify(
            request,
            Box::new(move |outcome| {
                let _ = tx.send(outcome);
            }),
        );
        let outcome = rx
            .recv_timeout(HANG_GUARD)
            .expect("the hook thread never answered");
        done(outcome);
    }
}

/// An item ahead of the hook call parks the OS thread. Hold it through the
/// first poll so the caller always registers the same virtual deadline.
/// Then let the real thread reply while the lab is still frozen.
pub fn wait_for_hook(lua: &Lua, cx: &Cx, request: HookRequest) -> HookReply {
    let blocker = Blocker::hold(lua);
    wait_for_thread(lua.hook().call(cx, request), || drop(blocker), "hook reply")
}

/// Waits for a future whose pending work is on a real thread. The first
/// poll registers for its wake before releasing the external work.
pub fn wait_for_thread<T>(
    call: impl Future<Output = T>,
    release: impl FnOnce(),
    waiting_for: &str,
) -> T {
    struct WakeThread(mpsc::Sender<()>);

    impl Wake for WakeThread {
        fn wake(self: Arc<Self>) {
            let _ = self.0.send(());
        }
    }

    let (wake, ready) = mpsc::channel();
    let mut call = pin!(call);
    let waker = Waker::from(Arc::new(WakeThread(wake)));
    let mut context = Context::from_waker(&waker);
    let deadline = Instant::now() + HANG_GUARD;
    let mut outcome = call.as_mut().poll(&mut context);
    release();
    loop {
        if let Poll::Ready(reply) = outcome {
            return reply;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        ready.recv_timeout(left).unwrap_or_else(|error| {
            panic!("waiting for {waiting_for}: {error}");
        });
        outcome = call.as_mut().poll(&mut context);
    }
}

/// Parks the hook thread in a native work item until released or dropped.
pub struct Blocker(Option<mpsc::Sender<()>>);

impl Blocker {
    pub fn hold(lua: &Lua) -> Self {
        let (release, wait) = mpsc::channel();
        let (entered, on_thread) = mpsc::channel();
        let work: Work = Box::new(move |_, _| {
            let _ = entered.send(());
            let _ = wait.recv();
        });
        assert!(lua.hook().try_run(work).is_ok(), "the blocker was queued");
        on_thread
            .recv_timeout(HANG_GUARD)
            .expect("the hook thread took the blocker");
        Self(Some(release))
    }

    pub fn release(&mut self) {
        self.0.take();
    }
}
