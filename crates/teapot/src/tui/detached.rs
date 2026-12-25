use std::ffi::OsString;
use std::path::Path;
use std::time::{Duration, Instant};

use teapot_api::commands::proxy::ProxyStarted;
use teapot_api::registry::{ArgClass, CommandError, CommandLine, Confirmation, NoItems};
use teapot_api::socket::client::deadline_after;
use teapot_api::socket::discovery::DiscoveryConfig;
use teapot_core::dirs::Env;
use teapot_engine::commands::proxy::{self, DetachedEngine, find_engine, find_engine_until};
use teapot_engine::enforce::launcher::{
    PASS_ACCOUNTING_UNSUPPORTED, PASS_NOT_ENFORCEABLE, no_enforce_command,
};
use teapot_store::project::ProjectDir;
use teapot_tui::app::attach::Endpoint;

/// The engine to attach to. While `cleanup` is set, dropping this stops an
/// engine this TUI started: none is left behind that the user is not told of.
pub(super) struct Reached {
    dir: ProjectDir,
    env: Env,
    reaper: Option<DetachedEngine>,
    pub endpoint: Endpoint,
    pub owned: bool,
    pub cleanup: bool,
}

#[derive(Clone, Copy)]
pub(super) enum StopPolicy {
    AbortPaused,
    ForwardPaused,
}

impl Reached {
    pub fn log_path(&self) -> Option<&str> {
        self.reaper.as_ref().and_then(DetachedEngine::log_path)
    }

    pub fn wait_for_launcher(&mut self, deadline: Instant) -> Result<(), CommandError> {
        self.reaper
            .take()
            .map_or(Ok(()), |reaper| reaper.wait(deadline))
    }

    /// bn-1txy5: the TUI could not attach. An engine it started is up and
    /// answered its start, so it is left running and the error says so; one
    /// that is gone adds what its launcher said.
    pub fn attach_failed(&mut self, error: CommandError) -> CommandError {
        self.cleanup = false;
        let Some(launcher) = self.reaper.as_ref().filter(|_| self.owned) else {
            return error;
        };
        // As `teapot proxy stop` looks for it: also without its lock file.
        let config = DiscoveryConfig::default();
        if let Ok(Some(holder)) = proxy::project_holder(&self.dir, &self.env, &config, None)
            && holder.instance == self.endpoint.instance
        {
            return error.with_note(
                "the engine this TUI started was left running: attach to it with teapot, or stop it with teapot proxy stop",
            );
        }
        // Its lock file and its socket, or the project ID, may be gone while
        // it runs on: only the end of its process shows that it is gone. An
        // engine that is stopping frees its lock just before that.
        match launcher.ended(deadline_after(Duration::from_secs(1))) {
            Some(Ok(())) => error,
            Some(Err(gone)) => error.with_note(&gone.to_string()),
            None => {
                // The fix only looks (th-1gsftv): run late, a printed kill
                // could hit another process that got this PID.
                let pid = launcher.pid();
                error
                    .with_note(&format!(
                        "the engine this TUI started may still run, but nothing answers for it, so teapot proxy stop cannot stop it: its launcher is process {pid}; before you stop that process, check by its start time and command that it is still this teapot"
                    ))
                    .with_fix(CommandLine::with_classed(
                        "ps -o pid,lstart,args -p {}",
                        &[(ArgClass::Filter, &pid)],
                    ))
            }
        }
    }

    pub fn stop(&mut self, policy: StopPolicy) -> Result<(), CommandError> {
        // One attempt only: a failed or timed-out stop is reported to the caller.
        // Drop must not issue a second stop against a potentially replaced engine.
        self.cleanup = false;
        let found = find_engine(&self.dir, &self.env, &DiscoveryConfig::default())?;
        let timeout = teapot_api::commands::proxy::DEFAULT_STOP_TIMEOUT_SECS;
        let deadline = proxy::stop_deadline(timeout);
        if let Some(found) = found {
            if found.holder.instance != self.endpoint.instance {
                return Err(CommandError::system(
                    "wrong-engine",
                    "the engine was replaced; the replacement was not stopped",
                ));
            }
            let args = serde_json::json!({
                "forward_paused": matches!(policy, StopPolicy::ForwardPaused),
            });
            let (mut connection, _handle) = self.endpoint.dial()?;
            let answer = connection.call_until(
                teapot_api::commands::proxy::STOP,
                &args,
                Confirmation::None,
                &mut NoItems,
                deadline,
            );
            let result = proxy::stop_answer(answer, &found.holder.instance)?;
            proxy::finish_stop_until(&self.dir, &found, deadline, timeout, result)?;
        }
        self.wait_for_launcher(deadline)
    }
}

impl Drop for Reached {
    fn drop(&mut self) {
        if self.cleanup
            && self.owned
            && let Err(error) = self.stop(StopPolicy::AbortPaused)
        {
            tracing::warn!(%error, "could not stop engine after TUI setup failed");
        }
    }
}

pub(super) fn reach(
    dir: &ProjectDir,
    env: &Env,
    enforce: Option<bool>,
    pass: Option<&Path>,
    cancelled: impl Fn() -> bool,
) -> Result<Reached, CommandError> {
    let deadline = deadline_after(proxy::DETACH_TIMEOUT);
    reach_by(dir, env, enforce, pass, deadline, |argv, env| {
        // The terminal is not open yet: what a long start does goes to it.
        let say = |line: &str| eprintln!("{line}");
        proxy::start_for_tui(
            dir,
            argv,
            env,
            deadline,
            proxy::DETACH_TIMEOUT,
            cancelled,
            &say,
        )
    })
}

/// [`reach`] with the start's deadline and `start`, which starts the engine.
fn reach_by(
    dir: &ProjectDir,
    env: &Env,
    enforce: Option<bool>,
    pass: Option<&Path>,
    deadline: Instant,
    start: impl FnOnce(
        &[OsString],
        &Env,
    ) -> Result<(ProxyStarted, Option<DetachedEngine>), CommandError>,
) -> Result<Reached, CommandError> {
    let config = DiscoveryConfig::default();
    let Some(found) = find_engine_until(dir, env, &config, deadline)? else {
        if teapot_engine::enforce::shutdown::Enforced::marker(env).is_some() {
            return Err(super::not_built());
        }
        let mut tui_argv: Vec<OsString> =
            vec!["teapot".into(), "--project".into(), dir.root().into()];
        if let Some(pass) = pass {
            tui_argv.push("--pass".into());
            tui_argv.push(pass.into());
        }
        let mut argv = tui_argv.clone();
        argv.splice(
            1..1,
            ["proxy", "start", "--detach", "--json"].map(OsString::from),
        );
        if let Some(enforce) = enforce {
            argv.push(if enforce { "--enforce" } else { "--no-enforce" }.into());
        }
        let (started, reaper) = start(&argv, &env.clone().with(proxy::TUI_STARTED_ENV, "1"))
            .map_err(|error| {
                if matches!(
                    error.reason(),
                    PASS_NOT_ENFORCEABLE | PASS_ACCOUNTING_UNSUPPORTED
                ) {
                    error.with_fix(no_enforce_command(&tui_argv, dir.root()))
                } else {
                    error
                }
            })?;
        let info = started.engine.ok_or_else(|| {
            CommandError::system("engine-start-failed", "startup did not identify the engine")
        })?;
        let owned = reaper.is_some();
        let endpoint = Endpoint {
            socket: info.control_socket.into(),
            project: super::key_of(&info.project_id)?,
            instance: info.instance,
            via: None,
        };
        // bn-1txy5: the start checked this answer against the engine's lock,
        // project and socket. It is not looked up again: a lookup that failed
        // would stop an engine that is up.
        return Ok(Reached {
            dir: dir.clone(),
            env: env.clone(),
            reaper,
            endpoint,
            owned,
            cleanup: owned,
        });
    };
    let endpoint = Endpoint {
        socket: found.socket.clone(),
        project: super::key_of(&found.connection.welcome().project)?,
        instance: found.holder.instance.clone(),
        via: None,
    };
    Ok(Reached {
        dir: dir.clone(),
        env: env.clone(),
        reaper: None,
        endpoint,
        owned: false,
        cleanup: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use teapot_core::child::{DETACHED_ENV, INSTANCE_ENV};
    use teapot_store::lock::EngineLock;
    use teapot_tui::app::attach::Endpoint;

    fn project(tmp: &Path) -> (ProjectDir, Env) {
        std::fs::create_dir_all(tmp.join("run")).expect("run");
        let root = tmp.join("project");
        std::fs::create_dir_all(root.join(".teapot")).expect("project");
        std::fs::write(
            root.join(".teapot/config.toml"),
            "[proxy]\nport = 0\nworkers = 2\n",
        )
        .expect("config");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", tmp.join("run"))
            .with("XDG_DATA_HOME", tmp.join("data"))
            .with("XDG_STATE_HOME", tmp.join("state"));
        (ProjectDir::new(root), env)
    }

    const START_HERE: super::super::StartHere<'static> = super::super::StartHere {
        pass: None,
        handle_signals: false,
        log: None,
    };

    /// Not a test: the background process of [`start_own`], this test binary
    /// run again. It runs an engine until it is stopped.
    #[test]
    #[ignore = "the engine process of the tests below"]
    fn own_engine_process() {
        let tmp = PathBuf::from(std::env::args_os().next_back().expect("a directory"));
        let (dir, mut env) = project(&tmp);
        for name in [DETACHED_ENV, INSTANCE_ENV] {
            env = env.with(name, std::env::var_os(name).expect("started detached"));
        }
        let mut engine = super::super::start_here(&dir, &env, &START_HERE).expect("engine");
        engine.join().expect("a clean stop");
    }

    const HELD: &str = "held";
    const GO: &str = "go";
    const DIE: &str = "die";

    /// Not a test: as [`own_engine_process`], for an engine that upgrades its
    /// project store and stops in the middle of it, with [`HELD`] made in the
    /// directory, until there is a [`GO`], or a [`DIE`] (bn-38jzk).
    #[test]
    #[ignore = "the engine process of the tests below"]
    fn upgrading_engine_process() {
        use teapot_engine::engine::{self, EngineOptions, OnUpgrade};

        let tmp = PathBuf::from(std::env::args_os().next_back().expect("a directory"));
        let (dir, mut env) = project(&tmp);
        for name in [DETACHED_ENV, INSTANCE_ENV] {
            env = env.with(name, std::env::var_os(name).expect("started detached"));
        }
        let mut options = EngineOptions::new(dir, env);
        options.log = None;
        options.on_upgrade = Some(OnUpgrade(std::sync::Arc::new(move |_| {
            std::fs::write(tmp.join(HELD), "").expect("held");
            while !tmp.join(GO).exists() {
                if tmp.join(DIE).exists() || !tmp.exists() {
                    std::process::abort();
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        })));
        engine::run(options, |_| {}).expect("a clean stop");
    }

    /// A project whose store the last migration has not reached.
    fn old_project(tmp: &Path) -> (ProjectDir, Env) {
        let (dir, env) = project(tmp);
        drop(dir.acquire("make").expect("project"));
        let db = rusqlite::Connection::open(dir.db_path()).expect("database");
        db.execute_batch("DROP TABLE passive_waiting; PRAGMA user_version = 26;")
            .expect("schema 26");
        (dir, env)
    }

    /// [`proxy::start_for_tui`] of the engine that [`upgrading_engine_process`]
    /// is, with `stall` from its first word on.
    fn start_upgrading(
        tmp: &Path,
        env: &Env,
        stall: Duration,
        cancelled: impl Fn() -> bool,
        say: &dyn Fn(&str),
    ) -> Result<(ProxyStarted, Option<DetachedEngine>), CommandError> {
        let (_, module) = module_path!().split_once("::").expect("a module");
        let argv = [
            "teapot".into(),
            format!("{module}::upgrading_engine_process").into(),
            "--exact".into(),
            "--ignored".into(),
            "--nocapture".into(),
            tmp.into(),
        ];
        let env = env.clone().with(proxy::TUI_STARTED_ENV, "1");
        let (dir, _) = project(tmp);
        let deadline = deadline_after(proxy::DETACH_TIMEOUT);
        proxy::start_for_tui(&dir, &argv, &env, deadline, stall, cancelled, say)
    }

    fn version(dir: &ProjectDir) -> Option<u32> {
        teapot_store::open::stored_version(dir)
    }

    /// bn-38jzk: the start says what its engine upgrades, and has the engine
    /// when it is done. Until then every other command says why it waits.
    #[test]
    fn a_start_waits_for_an_engine_that_upgrades_and_says_so() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (dir, env) = old_project(tmp.path());
        let said = std::cell::RefCell::new(Vec::new());
        let say = |line: &str| {
            // The engine is in the migration: another command, then on.
            let other = find_engine(&dir, &env, &DiscoveryConfig::default())
                .map(|_| ())
                .expect_err("it does not answer yet");
            said.borrow_mut().push((line.to_owned(), other));
            assert_eq!(version(&dir), Some(26));
            std::fs::write(tmp.path().join(GO), "").expect("go");
        };
        let (started, engine) =
            start_upgrading(tmp.path(), &env, proxy::DETACH_TIMEOUT, || false, &say)
                .expect("the engine is up");
        assert_eq!(version(&dir), Some(teapot_store::schema::LATEST));
        let said = said.into_inner();
        let latest = teapot_store::schema::LATEST;
        let (line, other) = &said[0];
        assert!(
            line.starts_with(&format!(
                "teapot: starting: upgrading the project store: schema 27 of {latest} ("
            )),
            "{line}"
        );
        assert_eq!(other.reason(), "engine-unreachable");
        assert!(
            (other.message()).contains(&format!("from schema 26 to {latest}")),
            "{other}"
        );
        let mut reached = Reached {
            endpoint: Endpoint {
                socket: started
                    .engine
                    .as_ref()
                    .expect("engine")
                    .control_socket
                    .clone()
                    .into(),
                project: super::super::key_of(&started.engine.as_ref().expect("engine").project_id)
                    .expect("key"),
                instance: started.engine.expect("engine").instance,
                via: None,
            },
            dir,
            env,
            reaper: engine,
            owned: true,
            cleanup: true,
        };
        reached.stop(StopPolicy::AbortPaused).expect("stopped");
    }

    /// bn-38jzk: an upgrade that hangs ends the wait, not the engine: a stop
    /// would undo its work. A start that is cancelled stops it, and one whose
    /// engine dies says so at once. The store is whole each time.
    #[test]
    fn an_upgrade_that_hangs_is_left_and_one_that_ends_leaves_the_store_whole() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (dir, env) = old_project(tmp.path());
        let held = || tmp.path().join(HELD).exists();
        let holder = || {
            let holder = EngineLock::holder(&dir.lock_path()).expect("the lock");
            holder.expect("an engine").pid
        };

        // Cancelled, in the migration.
        let start = |cancelled: &dyn Fn() -> bool, stall| {
            start_upgrading(tmp.path(), &env, stall, cancelled, &|_| {})
                .map(|_| ())
                .expect_err("no engine")
        };
        let error = start(&held, proxy::DETACH_TIMEOUT);
        assert_eq!(error.reason(), "engine-start-cancelled", "{error}");
        assert_eq!(version(&dir), Some(26));
        std::fs::remove_file(tmp.path().join(HELD)).expect("held");

        // It dies in the migration: the wait ends with it.
        let kill = || {
            if held() {
                std::fs::write(tmp.path().join(DIE), "").expect("die");
            }
            false
        };
        let error = start(&kill, proxy::DETACH_TIMEOUT);
        assert_eq!(error.reason(), "engine-start-failed", "{error}");
        assert_eq!(version(&dir), Some(26));
        std::fs::remove_file(tmp.path().join(HELD)).expect("held");
        std::fs::remove_file(tmp.path().join(DIE)).expect("die");

        // It hangs: no word but the first.
        let error = start(&|| false, Duration::ZERO);
        assert_eq!(error.reason(), "engine-start-timeout", "{error}");
        let pid = holder();
        let text = error.message();
        for part in [
            "has not got on for",
            "upgrading the project store: schema 27",
            &format!("(pid {pid}) was left running"),
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert_eq!(error.fix(), Some("teapot proxy status"));
        std::fs::write(tmp.path().join(GO), "").expect("go");
        let config = DiscoveryConfig {
            start_grace: proxy::DETACH_TIMEOUT,
            ..DiscoveryConfig::default()
        };
        let mut found = find_engine(&dir, &env, &config)
            .expect("it answers when it is done")
            .expect("an engine");
        assert_eq!(found.holder.pid, pid);
        assert_eq!(version(&dir), Some(teapot_store::schema::LATEST));
        let args = serde_json::json!({});
        let stop = teapot_api::commands::proxy::STOP;
        (found.connection)
            .call(stop, &args, Confirmation::None, &mut NoItems)
            .expect("stopped");
        teapot_test_support::procs::wait_gone(pid, proxy::DETACH_TIMEOUT).expect("gone");
    }

    /// `reach` where the real start succeeds at the very end of its time.
    fn start_own(tmp: &Path) -> Result<Reached, CommandError> {
        let (dir, env) = project(tmp);
        let (_, module) = module_path!().split_once("::").expect("a module");
        let argv = [
            "teapot".into(),
            format!("{module}::own_engine_process").into(),
            "--exact".into(),
            "--ignored".into(),
            tmp.into(),
        ];
        let over = deadline_after(std::time::Duration::ZERO);
        reach_by(&dir, &env, None, None, over, |_, env| {
            let deadline = deadline_after(proxy::DETACH_TIMEOUT);
            proxy::start_for_tui(
                &dir,
                &argv,
                env,
                deadline,
                proxy::DETACH_TIMEOUT,
                || false,
                &|_| {},
            )
        })
    }

    fn runs(reached: &Reached) -> bool {
        let status = "proxy.status";
        let args = serde_json::json!({});
        reached
            .endpoint
            .call(status, &args, Confirmation::None, &mut NoItems)
            .is_ok()
    }

    /// bn-1txy5: the start has the engine's checked answer. Nothing after it
    /// (a lookup with no time left, on main) may fail the start and stop the
    /// engine.
    #[test]
    fn an_engine_that_answered_its_start_is_kept() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut reached = start_own(tmp.path())
            .map_err(|error| {
                let (dir, env) = project(tmp.path());
                let left = find_engine(&dir, &env, &DiscoveryConfig::default());
                format!("{error}; still runs: {}", matches!(left, Ok(Some(_))))
            })
            .expect("the engine is up");
        assert!(reached.owned && reached.cleanup);
        assert!(runs(&reached));
        reached.stop(StopPolicy::AbortPaused).expect("stopped");
        assert!(!runs(&reached));
    }

    /// bn-1txy5: a failed attach leaves the engine running and says how to
    /// reach and stop it; of an engine that is gone it says no such thing.
    #[test]
    fn a_failed_attach_leaves_the_engine_and_says_so() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut reached = start_own(tmp.path()).expect("the engine is up");
        let refused = || CommandError::system("attach-failed", "no client ID");
        let error = reached.attach_failed(refused());
        assert_eq!(error.reason(), "attach-failed");
        assert!(runs(&reached), "stopped: {error}");
        for part in ["no client ID", "left running", "teapot proxy stop"] {
            assert!(error.message().contains(part), "{part}: {error}");
        }
        assert!(!reached.cleanup, "the drop would stop it");
        let stop = teapot_api::commands::proxy::STOP;
        let args = serde_json::json!({});
        reached
            .endpoint
            .call(stop, &args, Confirmation::None, &mut NoItems)
            .expect("stopped");
        proxy::wait_gone(
            &reached.dir,
            &reached.endpoint.instance,
            proxy::DETACH_TIMEOUT,
        )
        .expect("gone");
        let error = reached.attach_failed(refused());
        assert_eq!(error.message(), "no client ID");
    }

    /// bn-1t75w (th-120416), bn-37n0h: without its lock file the engine is
    /// found by its socket. Without that too it looks gone, and `teapot proxy
    /// stop` does not find it. It is said to be gone only when its process has
    /// ended; until then the error names its launcher, and its fix only looks
    /// at that process (th-1gsftv).
    #[test]
    fn a_failed_attach_names_the_process_when_the_engine_cannot_be_found() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut reached = start_own(tmp.path()).expect("the engine is up");
        std::fs::remove_file(reached.dir.lock_path()).expect("the lock file");
        let refused = || CommandError::system("attach-failed", "no client ID");
        let error = reached.attach_failed(refused());
        assert!(error.message().contains("left running"), "{error}");
        let socket = reached.endpoint.socket.clone();
        let aside = socket.with_extension("aside");
        std::fs::rename(&socket, &aside).expect("the socket");
        let error = reached.attach_failed(refused());
        std::fs::rename(&aside, &socket).expect("the socket");
        assert!(runs(&reached), "stopped: {error}");
        assert!(error.message().contains("may still run"), "{error}");
        let pid = reached.reaper.as_ref().expect("owned").pid();
        let named = format!("its launcher is process {pid};");
        assert!(error.message().contains(&named), "{error}");
        let fix = error.fix().expect("a fix").to_string();
        assert_eq!(fix, format!("ps -o pid,lstart,args -p {pid}"));
        let ran = std::process::Command::new("sh")
            .args(["-c", &fix])
            .output()
            .expect("sh");
        assert!(ran.status.success(), "{fix}: {ran:?}");
        assert!(runs(&reached), "the fix stopped it");
        reached
            .endpoint
            .call(
                teapot_api::commands::proxy::STOP,
                &serde_json::json!({}),
                Confirmation::None,
                &mut NoItems,
            )
            .expect("stopped");
        let launcher = reached.reaper.as_ref().expect("owned");
        let ended = launcher.ended(deadline_after(proxy::DETACH_TIMEOUT));
        assert_eq!(ended, Some(Ok(())));
    }

    #[test]
    fn replacement_instance_is_never_stopped() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (dir, env) = project(tmp.path());
        let engine = super::super::reach(&dir, &env, None, &START_HERE).expect("engine");
        let mut attempted = Reached {
            dir,
            env,
            reaper: None,
            endpoint: Endpoint {
                instance: "different-instance".to_owned(),
                ..engine.endpoint.clone()
            },
            owned: true,
            cleanup: true,
        };
        let error = attempted
            .stop(StopPolicy::AbortPaused)
            .expect_err("replacement refused");
        assert_eq!(error.reason(), "wrong-engine");
        engine
            .endpoint
            .call(
                "proxy.status",
                &serde_json::json!({}),
                Confirmation::None,
                &mut NoItems,
            )
            .expect("replacement still runs");
        engine.engine.expect("engine").stop().expect("cleanup");
    }
}
