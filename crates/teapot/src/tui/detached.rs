use std::ffi::OsString;
use std::path::Path;
use std::time::Instant;

use teapot_api::registry::{CommandError, Confirmation, NoItems};
use teapot_api::socket::client::deadline_after;
use teapot_api::socket::discovery::DiscoveryConfig;
use teapot_core::dirs::Env;
use teapot_engine::commands::proxy::{self, DetachedEngine, find_engine, find_engine_until};
use teapot_engine::enforce::launcher::{
    PASS_ACCOUNTING_UNSUPPORTED, PASS_NOT_ENFORCEABLE, no_enforce_command,
};
use teapot_store::project::ProjectDir;
use teapot_tui::app::attach::Endpoint;

/// A setup failure must not leave an engine this TUI started behind.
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
        let (started, reaper) = proxy::start_for_tui(
            dir,
            &argv,
            &env.clone().with(proxy::TUI_STARTED_ENV, "1"),
            deadline,
            cancelled,
        )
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
            instance: info.instance.clone(),
            via: None,
        };
        let reached = Reached {
            dir: dir.clone(),
            env: env.clone(),
            reaper,
            endpoint,
            owned,
            cleanup: owned,
        };
        let found = find_engine_until(dir, env, &config, deadline)?.ok_or_else(|| {
            CommandError::system("engine-unreachable", "the engine stopped during startup")
        })?;
        if found.holder.instance != info.instance || found.holder.pid != info.pid {
            return Err(CommandError::system(
                "wrong-engine",
                "the engine changed during startup; the replacement was not stopped",
            ));
        }
        return Ok(reached);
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
    use teapot_tui::app::attach::Endpoint;

    #[test]
    fn replacement_instance_is_never_stopped() {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(tmp.path().join("run")).expect("run");
        let root = tmp.path().join("project");
        std::fs::create_dir_all(root.join(".teapot")).expect("project");
        std::fs::write(
            root.join(".teapot/config.toml"),
            "[proxy]\nport = 0\nworkers = 2\n",
        )
        .expect("config");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", tmp.path().join("run"))
            .with("XDG_DATA_HOME", tmp.path().join("data"))
            .with("XDG_STATE_HOME", tmp.path().join("state"));
        let dir = ProjectDir::new(root);
        let start = super::super::StartHere {
            pass: None,
            handle_signals: false,
            log: None,
        };
        let engine = super::super::reach(&dir, &env, None, &start).expect("engine");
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
