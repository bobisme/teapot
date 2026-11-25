use std::ffi::OsString;
use std::path::Path;

use teapot_api::commands::proxy::{ProxyStartArgs, ProxyStarted, StartState};
use teapot_api::registry::{CommandError, Confirmation, NoItems};
use teapot_api::socket::discovery::DiscoveryConfig;
use teapot_core::dirs::Env;
use teapot_engine::commands::proxy::{self, find_engine};
use teapot_store::config::{Config, pass::Pass as PassConfig};
use teapot_store::project::ProjectDir;
use teapot_tui::app::attach::Endpoint;

/// A setup failure must not leave an engine this TUI started behind.
pub(super) struct Reached {
    dir: ProjectDir,
    env: Env,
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
    pub fn stop(&mut self, policy: StopPolicy) -> Result<(), CommandError> {
        // One attempt only: a failed or timed-out stop is reported to the caller.
        // Drop must not issue a second stop against a potentially replaced engine.
        self.cleanup = false;
        let Some(found) = find_engine(&self.dir, &self.env, &DiscoveryConfig::default())? else {
            self.cleanup = false;
            return Ok(());
        };
        if found.holder.instance != self.endpoint.instance {
            self.cleanup = false;
            return Err(CommandError::system(
                "wrong-engine",
                "the engine was replaced; the replacement was not stopped",
            ));
        }
        let args = serde_json::json!({
            "forward_paused": matches!(policy, StopPolicy::ForwardPaused),
        });
        let timeout = teapot_api::commands::proxy::DEFAULT_STOP_TIMEOUT_SECS;
        let deadline = proxy::stop_deadline(timeout);
        let (mut connection, _handle) = self.endpoint.dial()?;
        let result = connection.call_until(
            teapot_api::commands::proxy::STOP,
            &args,
            Confirmation::None,
            &mut NoItems,
            deadline,
        )?;
        self.cleanup = false;
        proxy::finish_stop_until(&self.dir, &found, deadline, timeout, result)?;
        Ok(())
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
) -> Result<Reached, CommandError> {
    let mut owned = false;
    let Some(found) = find_engine(dir, env, &DiscoveryConfig::default())? else {
        let config = Config::load(&dir.config_path())
            .map_err(|e| CommandError::usage("config-invalid", e.to_string()))?;
        let wants_enforce = enforce.unwrap_or_else(|| {
            config
                .section::<PassConfig>()
                .is_ok_and(|p| p.enforce == Some(true))
        });
        if wants_enforce || teapot_engine::enforce::shutdown::Enforced::marker(env).is_some() {
            return Err(super::not_built());
        }
        let mut argv: Vec<OsString> = vec![
            "teapot".into(),
            "proxy".into(),
            "start".into(),
            "--detach".into(),
            "--no-enforce".into(),
            "--project".into(),
            dir.root().into(),
        ];
        if let Some(pass) = pass {
            argv.push("--pass".into());
            argv.push(pass.into());
        }
        let request = proxy::StartRequest {
            args: ProxyStartArgs {
                detach: true,
                pass: pass.map(|p| p.display().to_string()),
                enforce: Some(false),
                ..ProxyStartArgs::default()
            },
            project: Some(dir.root().to_owned()),
            argv,
            env: env.clone().with(proxy::TUI_STARTED_ENV, "1"),
        };
        let reply = proxy::start(&request, &mut |_| {})?;
        let started: ProxyStarted = serde_json::from_value(reply.value).map_err(|e| {
            CommandError::system(
                "engine-start-failed",
                format!("invalid startup response: {e}"),
            )
        })?;
        let info = started.engine.ok_or_else(|| {
            CommandError::system("engine-start-failed", "startup did not identify the engine")
        })?;
        owned = started.state == StartState::Running;
        let endpoint = Endpoint {
            socket: info.control_socket.into(),
            project: super::key_of(&info.project_id)?,
            instance: info.instance.clone(),
        };
        let reached = Reached {
            dir: dir.clone(),
            env: env.clone(),
            endpoint,
            owned,
            cleanup: owned,
        };
        let found = find_engine(dir, env, &DiscoveryConfig::default())?.ok_or_else(|| {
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
    };
    Ok(Reached {
        dir: dir.clone(),
        env: env.clone(),
        endpoint,
        owned,
        cleanup: owned,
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
