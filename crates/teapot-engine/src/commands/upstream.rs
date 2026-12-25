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
use teapot_api::registry::{
    Advice, AdviceLevel, ArgClass, CommandError, CommandLine, Handler, NoArgs, Reply,
};
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::mode::Mode;
use teapot_core::names::canonical::canonicalize_server_name;
use teapot_store::config::proxy::Proxy;
use teapot_store::config::upstream::{
    Upstream, backend_key, is_address, remove_backend, set_backend,
};
use teapot_store::config::{Config, ConfigError, ConfigLock, SECTIONS};

use super::Offline;
use super::jobs::JobsCtx;
use super::projects::{ProjectCtx, existing, located};
use crate::engine::EngineCtx;
use crate::text::display_safe;
use crate::upstream::backend::{BackendChoice, Route};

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

/// bn-f05w8: the upstream proxy that keeps the impersonate backend from
/// working, as `http://host:port`: the running engine's, or the one
/// `config.toml` sets for the next start. An unreadable `[proxy]` section
/// counts as none (the engine refuses to start with it).
pub(crate) fn upstream_proxy(ctx: &impl ProjectCtx, config: &Config) -> Option<String> {
    let shown = |mode: &Mode| match mode {
        Mode::Upstream { .. } => {
            let text = mode.to_string();
            Some(text.strip_prefix("upstream:").unwrap_or(&text).to_owned())
        }
        _ => None,
    };
    ctx.running_mode().and_then(shown).or_else(|| {
        let settings = config.section::<Proxy>().ok()?.settings().ok()?;
        shown(&settings.mode)
    })
}

/// [`upstream_proxy`] for a command that has not read `config.toml`.
pub(crate) fn behind_upstream_proxy(ctx: &impl ProjectCtx) -> bool {
    load(ctx, false).map_or_else(
        |_| matches!(ctx.running_mode(), Some(Mode::Upstream { .. })),
        |config| upstream_proxy(ctx, &config).is_some(),
    )
}

/// bn-228o: how `host` is sent now: as the running engine has it, or as
/// `config.toml` sets it for the next one. `None` when that cannot be read.
pub(crate) fn route_now(ctx: &impl JobsCtx, host: &str) -> Option<Route> {
    let host = canonicalize_server_name(host.as_bytes()).ok()?;
    if let Some(live) = ctx.live() {
        return Some(live.backends.route(&host));
    }
    let upstream = load(ctx, false).ok()?.section::<Upstream>().ok()?;
    Some(BackendChoice::new(upstream.rules().ok()?).route(&host))
}

/// bn-f05w8: refuses to store impersonate for `host` while teapot uses an
/// upstream proxy: every request to the host would then be refused. Called
/// with the `edited` config before it is saved.
///
/// The fix keeps the host on native. It never offers to leave the proxy: that
/// would send the traffic from another address.
///
/// # Errors
///
/// `impersonate-behind-proxy`, a usage error.
pub(crate) fn refuse_behind_proxy(
    ctx: &impl ProjectCtx,
    edited: &Config,
    host: &str,
) -> Result<(), CommandError> {
    let Some(proxy) = upstream_proxy(ctx, edited) else {
        return Ok(());
    };
    Err(CommandError::usage(
        "impersonate-behind-proxy",
        format!(
            "{host} cannot use the impersonate backend while teapot sends through the upstream \
             proxy {proxy}: that backend cannot send through a proxy, so every request to the \
             host would be refused. Nothing was changed. The native backend works through the proxy"
        ),
    )
    .with_fix(CommandLine::with_classed(
        "teapot upstream backend set {} native",
        &[(ArgClass::Filter, &host)],
    )))
}

/// bn-228o: refuses to store impersonate for `host` when that is an IP
/// address, `stored` when `config.toml` has the entry already: such a file
/// still loads, and every request to the address is refused.
///
/// # Errors
///
/// `impersonate-address-host`, a usage error.
pub(crate) fn refuse_address(host: &str, stored: bool) -> Result<(), CommandError> {
    if !is_address(host) {
        return Ok(());
    }
    let (now, fix) = if stored {
        (
            "config.toml has this entry already, so every request to the address is refused until it is removed and the engine restarted",
            "teapot upstream backend unset {}",
        )
    } else {
        (
            "Nothing was changed, and native works for an address",
            "teapot upstream backend set {} native",
        )
    };
    Err(CommandError::usage(
        "impersonate-address-host",
        format!(
            "{host} is an IP address, and the impersonate backend needs a host name: a browser's \
             TLS greeting names the host, so every request to it would be refused. {now}. To use \
             the impersonate backend, reach the host by its name"
        ),
    )
    .with_fix(CommandLine::with_classed(fix, &[(ArgClass::Filter, &host)])))
}

/// The host keys that `edited` sends with impersonate and `before` does not
/// (`config set upstream.backend` can change several).
pub(crate) fn newly_impersonated(before: &Config, edited: &Config) -> Vec<String> {
    let impersonated = |config: &Config| -> Vec<String> {
        config.section::<Upstream>().map_or_else(
            |_| Vec::new(),
            |upstream| {
                upstream
                    .backend_entries()
                    .filter(|(_, backend)| is_impersonate(backend))
                    .map(|(host, _)| host.to_owned())
                    .collect()
            },
        )
    };
    let before = impersonated(before);
    let mut new = impersonated(edited);
    new.retain(|host| !before.contains(host));
    new
}

fn is_impersonate(backend: &str) -> bool {
    backend == UpstreamBackend::Impersonate.to_string()
}

fn host_key(raw: &str) -> Result<String, CommandError> {
    backend_key(raw).map_err(|why| {
        CommandError::usage(
            "invalid-host",
            format!("`{}` is not usable: {why}", display_safe(raw)),
        )
        .with_fix("teapot upstream backend list")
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
    let proxy = upstream_proxy(ctx, &config);
    let refused: Vec<&str> = rules
        .iter()
        .filter(|rule| is_impersonate(&rule.backend))
        .map(|rule| rule.host.as_str())
        .collect();
    let stuck = proxy.as_ref().filter(|_| !refused.is_empty()).map(|proxy| {
        Advice::new(
            AdviceLevel::Warn,
            "impersonate-behind-proxy",
            format!(
                "teapot sends through the upstream proxy {proxy}, which the impersonate \
                     backend cannot: every request to {} is refused until its entry is removed \
                     and the engine restarted",
                refused.join(", ")
            ),
        )
    });
    // bn-228o: an entry an older teapot or an editor wrote.
    let addresses: Vec<String> = refused
        .iter()
        .filter(|host| is_address(host))
        .map(|host| (*host).to_owned())
        .collect();
    let mut reply = Reply::new(rules);
    if !addresses.is_empty() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "impersonate-address-host",
            format!(
                "the impersonate backend needs a host name: every request to {} is refused until \
                 its entry is removed and the engine restarted",
                addresses.join(", ")
            ),
        ));
    }
    let reply = match stuck {
        Some(advice) => reply.advise(advice),
        None => reply,
    };
    Ok(if none && proxy.is_some() {
        // bn-f05w8: no next step: impersonate does not work here.
        reply.advise(Advice::new(
            AdviceLevel::Info,
            "nothing-set",
            "no host has a backend entry; every host uses native, the only backend that works \
             through an upstream proxy",
        ))
    } else if none {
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
    if is_impersonate(backend) {
        refuse_address(&key, previous.as_deref() == Some(backend))?;
        refuse_behind_proxy(ctx, &config, &key)?;
    }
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
