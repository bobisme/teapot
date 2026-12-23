use std::ffi::OsString;
use std::path::Path;
use std::time::Instant;

use teapot_api::commands::proxy::ProxyStarted;
use teapot_api::registry::{CommandError, Confirmation, NoItems};
use teapot_api::socket::client::deadline_after;
use teapot_api::socket::discovery::DiscoveryConfig;
use teapot_core::dirs::Env;
use teapot_engine::commands::proxy::{self, DetachedEngine, find_engine, find_engine_until};
use teapot_engine::enforce::launcher::{
    PASS_ACCOUNTING_UNSUPPORTED, PASS_NOT_ENFORCEABLE, no_enforce_command,
};
use teapot_store::lock::EngineLock;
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
        if !self.owned {
            return error;
        }
        let left = match EngineLock::holder(&self.dir.lock_path()) {
            Ok(Some(holder)) if holder.instance == self.endpoint.instance => "was left running",
            Ok(_) => {
                let timeout = teapot_api::commands::proxy::DEFAULT_STOP_TIMEOUT_SECS;
                return match self.wait_for_launcher(proxy::stop_deadline(timeout)) {
                    Ok(()) => error,
                    Err(gone) => error.with_note(&gone.to_string()),
                };
            }
            Err(_) => "may still run",
        };
        error.with_note(&format!(
            "the engine this TUI started {left}: attach to it with teapot, or stop it with teapot proxy stop"
        ))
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
            let result = connection.call_until(
                teapot_api::commands::proxy::STOP,
                &args,
                Confirmation::None,
                &mut NoItems,
                deadline,
            )?;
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
        proxy::start_for_tui(dir, argv, env, deadline, cancelled)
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
            proxy::start_for_tui(&dir, &argv, env, deadline, || false)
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
        reached.stop(StopPolicy::AbortPaused).expect("stopped");
        let error = reached.attach_failed(refused());
        assert_eq!(error.message(), "no client ID");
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
