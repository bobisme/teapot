//! `upstream override list|clear` handlers.
//!
//! Owner: bn-2zg9.
//!
//! The overrides are the running engine's
//! [`BackendChoice`](crate::upstream::backend::BackendChoice): exact host
//! keys shared by relay and replay on every port. A clear removes one host's
//! override under the same locks as the switch and as credential emission,
//! and turns automatic switching off for that host until the engine stops
//! ([`BackendChoice::clear_override`](crate::upstream::backend::BackendChoice::clear_override)),
//! so the switch cannot oscillate. The registry's audit middleware records
//! every clear, refused ones too. The host is read with the one upstream
//! normalisation ([`override_host`]).

use std::future::{Future, ready};

use teapot_api::commands::upstream_override::{
    OverrideCleared, OverrideRow, UpstreamOverrideClear, UpstreamOverrideClearArgs,
    UpstreamOverrideList,
};
use teapot_api::registry::{
    Advice, AdviceLevel, ArgClass, CommandError, CommandLine, Handler, NoArgs, Reply,
};
use teapot_core::scope::entry::host_text;
use teapot_store::config::upstream::override_host;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::Offline;
use crate::challenge::{impersonate_command, override_clear_command};
use crate::engine::EngineCtx;
use crate::text::display_safe;
use crate::upstream::backend::{ClearRefused, RuntimeOverride};

fn time(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_default()
}

fn row(host: String, live: &RuntimeOverride, cleared_at: Option<OffsetDateTime>) -> OverrideRow {
    let cause = live.cause.as_ref();
    OverrideRow {
        host,
        state: if cleared_at.is_some() {
            "cleared"
        } else {
            "active"
        }
        .to_owned(),
        backend: if cleared_at.is_some() {
            "native".to_owned()
        } else {
            live.backend.to_string()
        },
        ports: "all".to_owned(),
        vendor: cause.map(|c| c.vendor.clone()),
        flow: cause.and_then(|c| c.flow).map(|id| id.0),
        switched_at: cause.map(|c| time(c.at)),
        cleared_at: cleared_at.map(time),
    }
}

fn list(ctx: &EngineCtx) -> Reply<Vec<OverrideRow>> {
    let mut rows: Vec<OverrideRow> = ctx
        .backends
        .runtime_overrides()
        .into_iter()
        .map(|(host, live)| row(host_text(&host), &live, None))
        .collect();
    rows.extend(
        ctx.backends
            .cleared_overrides()
            .into_iter()
            .map(|(host, cleared)| row(host_text(&host), &cleared.previous, Some(cleared.at))),
    );
    let first_active = rows
        .iter()
        .find(|r| r.state == "active")
        .map(|r| r.host.clone());
    let reply = Reply::new(rows);
    match first_active {
        Some(host) => reply.next(override_clear_command(&host)),
        None => reply.advise(Advice::new(
            AdviceLevel::Info,
            "no-override",
            "no host has an active runtime override; every host uses its configured backend",
        )),
    }
}

fn offline_list() -> Reply<Vec<OverrideRow>> {
    Reply::new(Vec::new()).advise(Advice::new(
        AdviceLevel::Info,
        "no-engine",
        "no engine is running; runtime overrides exist only in a running engine",
    ))
}

fn clear(
    ctx: &EngineCtx,
    args: &UpstreamOverrideClearArgs,
) -> Result<Reply<OverrideCleared>, CommandError> {
    let host = override_host(&args.host).map_err(|why| {
        CommandError::usage(
            "invalid-host",
            format!("`{}` is not usable: {why}", display_safe(&args.host)),
        )
        .with_fix("teapot upstream override list")
    })?;
    let text = host_text(&host);
    let removed = ctx
        .backends
        .clear_override(&host, ctx.clock.now_utc())
        .map_err(|refused| match refused {
            ClearRefused::Configured { key, backend } => CommandError::usage(
                "configured-backend",
                format!(
                    "{text} has no runtime override: config.toml sets upstream.backend for \
                     {key} to {backend}. Remove that entry and restart the engine to use native"
                ),
            )
            .with_fix(CommandLine::with_classed(
                "teapot upstream backend unset {}",
                &[(ArgClass::Filter, &key)],
            )),
            ClearRefused::NoOverride { already: true } => CommandError::usage(
                "no-runtime-override",
                format!(
                    "{text} has no runtime override: it was cleared already and automatic \
                     switching is off for it until the engine stops"
                ),
            )
            .with_fix("teapot upstream override list"),
            ClearRefused::NoOverride { already: false } => {
                let active: Vec<String> = ctx
                    .backends
                    .runtime_overrides()
                    .iter()
                    .map(|(host, _)| host_text(host))
                    .collect();
                let known = if active.is_empty() {
                    "no host has one".to_owned()
                } else {
                    format!("hosts with one: {}", active.join(", "))
                };
                CommandError::usage(
                    "no-runtime-override",
                    format!("{text} has no runtime override; {known}"),
                )
                .with_fix("teapot upstream override list")
            }
        })?;
    let cause = removed.cause.as_ref();
    let cleared = OverrideCleared {
        host: text.clone(),
        backend: "native".to_owned(),
        previous: removed.backend.to_string(),
        ports: "all".to_owned(),
        auto_switch: "off".to_owned(),
        vendor: cause.map(|c| c.vendor.clone()),
        flow: cause.and_then(|c| c.flow).map(|id| id.0),
        switched_at: cause.map(|c| time(c.at)),
    };
    tracing::info!(host = %text, "runtime upstream override cleared; automatic switching is off for the host");
    Ok(Reply::new(cleared)
        .advise(
            Advice::new(
                AdviceLevel::Info,
                "auto-switch-off",
                format!(
                    "{text} uses native on every port now; automatic switching stays off for it \
                     until the engine stops. To present a browser fingerprint for it again, set \
                     its backend in config.toml and restart the engine"
                ),
            )
            .with_command(impersonate_command(&text)),
        )
        .next("teapot upstream override list"))
}

impl Handler<EngineCtx> for UpstreamOverrideList {
    fn run(
        ctx: &EngineCtx,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<Vec<OverrideRow>>, CommandError>> + Send {
        ready(Ok(list(ctx)))
    }
}

impl Handler<Offline> for UpstreamOverrideList {
    fn run(
        _ctx: &Offline,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<Vec<OverrideRow>>, CommandError>> + Send {
        ready(Ok(offline_list()))
    }
}

impl Handler<EngineCtx> for UpstreamOverrideClear {
    fn run(
        ctx: &EngineCtx,
        args: UpstreamOverrideClearArgs,
    ) -> impl Future<Output = Result<Reply<OverrideCleared>, CommandError>> + Send {
        ready(clear(ctx, &args))
    }
}
