//! `upstream backend set|unset|list` handlers.
//!
//! Owner: bn-2fg4.
//!
//! The map is the `[upstream.backend]` table of `config.toml`
//! (`teapot_store::config::upstream`). `set` and `unset` edit one key and keep
//! every other entry and comment ([`set_backend`], [`remove_backend`]), check
//! the whole file with the section's own validation, then save atomically,
//! like `config set`. A host is written in the form the engine looks it up
//! with ([`backend_key`]).
//!
//! A running engine reads the map at start, so a change made while one runs
//! says so and takes effect at the next start.

use std::future::{Future, ready};

use teapot_api::commands::upstream::{
    BackendChange, BackendRule, UpstreamBackendList, UpstreamBackendSet, UpstreamBackendSetArgs,
    UpstreamBackendUnset, UpstreamBackendUnsetArgs,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, NoArgs, Reply};
use teapot_store::config::upstream::{Upstream, backend_key, remove_backend, set_backend};
use teapot_store::config::{Config, ConfigError, ConfigLock, SECTIONS};

use super::Offline;
use super::projects::{ProjectCtx, existing, located};
use crate::engine::EngineCtx;
use crate::text::display_safe;

fn config_error(error: &ConfigError) -> CommandError {
    match error {
        ConfigError::Io { .. } => CommandError::system("config-unreadable", error.to_string()),
        ConfigError::Section { name, .. } if name == "upstream" => {
            CommandError::usage("invalid-backend", error.to_string())
                .with_fix("teapot upstream backend list")
        }
        _ => {
            CommandError::usage("config-invalid", error.to_string()).with_fix("teapot config path")
        }
    }
}

/// `config.toml` for reading (a missing file is an empty one) or for editing.
fn load(ctx: &impl ProjectCtx, must_exist: bool) -> Result<Config, CommandError> {
    let path = if must_exist {
        existing(ctx)?.config_path()
    } else {
        located(ctx)?.dir.config_path()
    };
    Config::load_with(&path, SECTIONS).map_err(|e| config_error(&e))
}

fn host_key(raw: &str) -> Result<String, CommandError> {
    backend_key(raw).map_err(|why| {
        CommandError::usage(
            "invalid-host",
            format!("`{}` is not usable: {why}", display_safe(raw)),
        )
        .with_fix("teapot upstream backend set app.example.test impersonate")
    })
}

fn restart_advice() -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        "restart-to-apply",
        "the running engine reads upstream.backend at start-up; restart it to apply this \
         (teapot proxy stop, then teapot proxy start)",
    )
}

fn list(ctx: &impl ProjectCtx) -> Result<Reply<Vec<BackendRule>>, CommandError> {
    let config = load(ctx, false)?;
    let upstream = config.section::<Upstream>().map_err(|e| config_error(&e))?;
    let rules: Vec<BackendRule> = upstream
        .backend_entries()
        .map(|(host, backend)| BackendRule {
            host: host.to_owned(),
            backend: backend.to_owned(),
        })
        .collect();
    let none = rules.is_empty();
    let reply = Reply::new(rules);
    Ok(if none {
        reply
            .advise(Advice::new(
                AdviceLevel::Info,
                "nothing-set",
                "no host has a backend entry; every host uses native",
            ))
            .next("teapot upstream backend set HOST impersonate")
    } else {
        reply.next("teapot upstream backend unset HOST")
    })
}

fn set(
    ctx: &impl ProjectCtx,
    args: &UpstreamBackendSetArgs,
) -> Result<Reply<BackendChange>, CommandError> {
    let key = host_key(&args.host)?;
    let backend = args.backend.as_str();
    let _held = ConfigLock::acquire(&existing(ctx)?.config_path()).map_err(|e| config_error(&e))?;
    let mut config = load(ctx, true)?;
    let previous = set_backend(&mut config, &key, backend).map_err(|e| config_error(&e))?;
    config.validate().map_err(|e| config_error(&e))?;
    let saved = previous.as_deref() != Some(backend) && !args.dry_run;
    if saved {
        config.save().map_err(|e| config_error(&e))?;
    }
    Ok(done(
        ctx,
        BackendChange {
            host: key,
            backend: Some(backend.to_owned()),
            previous,
            saved,
            config: config.path().display().to_string(),
        },
    ))
}

fn unset(
    ctx: &impl ProjectCtx,
    args: &UpstreamBackendUnsetArgs,
) -> Result<Reply<BackendChange>, CommandError> {
    let key = host_key(&args.host)?;
    let _held = ConfigLock::acquire(&existing(ctx)?.config_path()).map_err(|e| config_error(&e))?;
    let mut config = load(ctx, true)?;
    let Some(previous) = remove_backend(&mut config, &key).map_err(|e| config_error(&e))? else {
        let upstream = config.section::<Upstream>().map_err(|e| config_error(&e))?;
        let listed: Vec<&str> = upstream.backend_entries().map(|(host, _)| host).collect();
        let known = if listed.is_empty() {
            "no host has an entry".to_owned()
        } else {
            format!("hosts with an entry: {}", listed.join(", "))
        };
        return Err(CommandError::usage(
            "no-backend-entry",
            format!("{key} has no upstream.backend entry; {known}"),
        )
        .with_fix("teapot upstream backend list"));
    };
    config.validate().map_err(|e| config_error(&e))?;
    let saved = !args.dry_run;
    if saved {
        config.save().map_err(|e| config_error(&e))?;
    }
    Ok(done(
        ctx,
        BackendChange {
            host: key,
            backend: None,
            previous: Some(previous),
            saved,
            config: config.path().display().to_string(),
        },
    ))
}

fn done(ctx: &impl ProjectCtx, change: BackendChange) -> Reply<BackendChange> {
    let saved = change.saved;
    let reply = Reply::new(change);
    let reply = if saved && ctx.engine_running() {
        reply.advise(restart_advice())
    } else {
        reply
    };
    reply.next("teapot upstream backend list")
}

macro_rules! upstream_handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for UpstreamBackendList {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<Vec<BackendRule>>, CommandError>> + Send {
                ready(list(ctx))
            }
        }
        impl Handler<$ctx> for UpstreamBackendSet {
            fn run(
                ctx: &$ctx,
                args: UpstreamBackendSetArgs,
            ) -> impl Future<Output = Result<Reply<BackendChange>, CommandError>> + Send {
                ready(set(ctx, &args))
            }
        }
        impl Handler<$ctx> for UpstreamBackendUnset {
            fn run(
                ctx: &$ctx,
                args: UpstreamBackendUnsetArgs,
            ) -> impl Future<Output = Result<Reply<BackendChange>, CommandError>> + Send {
                ready(unset(ctx, &args))
            }
        }
    };
}

upstream_handlers!(Offline);
upstream_handlers!(EngineCtx);
