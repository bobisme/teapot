//! `clearances list|show|drop` handlers over the exact-host clearance store.
//!
//! Owner: bn-2m4t (`drop`); bn-nfl4 (`list`, `show`).

use std::future::{Future, ready};

use teapot_api::commands::clearances::{
    ClearanceDropped, ClearanceInfo, ClearancesDrop, ClearancesDropArgs, ClearancesList,
    ClearancesShow, ClearancesShowArgs,
};
use teapot_api::registry::{ArgClass, CommandError, CommandLine, Handler, NoArgs, Reply};
use teapot_core::session::Clearance;
use teapot_store::lock::{EngineLock, LockError};
use teapot_store::open::{self, OpenError};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::Offline;
use super::projects::existing;
use super::sessions::{SessionHost, reader};
use crate::engine::EngineCtx;

fn host(raw: &str) -> Result<String, CommandError> {
    teapot_store::clearances::canonical_host(raw).map_err(|_| {
        CommandError::usage(
            "invalid-clearance-host",
            "HOST must be one DNS name or IP address",
        )
        .with_fix("teapot clearances drop app.example.test")
    })
}

fn lock_error(error: &LockError) -> CommandError {
    match error {
        LockError::Held { .. } => CommandError::system("engine-running", error.to_string())
            .with_fix("retry the command so it is sent to the running engine"),
        other => CommandError::system("engine-lock", other.to_string()),
    }
}

fn open_error(error: &OpenError) -> CommandError {
    CommandError::system("project-unreadable", error.to_string()).with_fix("teapot projects verify")
}

/// What `list` and `show` print of `clearance`: never a credential value.
fn info(clearance: &Clearance, now: OffsetDateTime) -> ClearanceInfo {
    let time = |at: OffsetDateTime| at.format(&Rfc3339).unwrap_or_default();
    ClearanceInfo {
        host: clearance.host.clone(),
        // bn-nfl4: a row stored before bn-inr9 has no offer; it is never
        // sent, and the operator needs to see why.
        alpn: clearance
            .egress
            .alpn()
            .map_or_else(|| "unrecorded".to_owned(), |offer| offer.to_string()),
        earned_at: time(clearance.earned_at),
        expires_at: clearance.expires_at.map(time),
        expired: clearance.expires_at.is_some_and(|at| at <= now),
    }
}

fn store_error(error: &teapot_store::clearances::ClearanceError) -> CommandError {
    CommandError::system("clearance-store", error.to_string()).with_fix("teapot projects verify")
}

fn list(ctx: &impl SessionHost) -> Result<Reply<Vec<ClearanceInfo>>, CommandError> {
    let conn = reader(ctx)?;
    let now = ctx.clock().now_utc();
    let rows: Vec<ClearanceInfo> = teapot_store::clearances::load_all(&conn)
        .map_err(|error| store_error(&error))?
        .iter()
        .map(|clearance| info(clearance, now))
        .collect();
    let next = rows.first().map(|row| {
        CommandLine::with_classed(
            "teapot clearances show {}",
            &[(ArgClass::Filter, &row.host)],
        )
    });
    let reply = Reply::new(rows);
    Ok(match next {
        Some(line) => reply.next(line),
        None => reply,
    })
}

fn show(
    ctx: &impl SessionHost,
    args: &ClearancesShowArgs,
) -> Result<Reply<ClearanceInfo>, CommandError> {
    let host = host(&args.host)?;
    let conn = reader(ctx)?;
    let clearance = teapot_store::clearances::load(&conn, &host)
        .map_err(|error| store_error(&error))?
        .ok_or_else(|| {
            CommandError::usage(
                "no-such-clearance",
                format!("no browser clearance is stored for {host}"),
            )
            .with_fix("teapot clearances list")
        })?;
    let info = info(&clearance, ctx.clock().now_utc());
    let reply = Reply::new(info);
    Ok(if clearance.egress.alpn().is_none() {
        reply.advise(
            teapot_api::registry::Advice::new(
                teapot_api::registry::AdviceLevel::Warn,
                "clearance-alpn-unrecorded",
                "this clearance was stored before teapot recorded its ALPN offer and is never \
                 sent; drop it and earn it again",
            )
            .with_command(CommandLine::with_classed(
                "teapot clearances drop {}",
                &[(ArgClass::Filter, &host)],
            )),
        )
    } else {
        reply.next(CommandLine::with_classed(
            "teapot clearances drop {}",
            &[(ArgClass::Filter, &host)],
        ))
    })
}

impl Handler<Offline> for ClearancesList {
    fn run(
        ctx: &Offline,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<Vec<ClearanceInfo>>, CommandError>> + Send {
        ready(list(ctx))
    }
}

impl Handler<EngineCtx> for ClearancesList {
    fn run(
        ctx: &EngineCtx,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<Vec<ClearanceInfo>>, CommandError>> + Send {
        ready(list(ctx))
    }
}

impl Handler<Offline> for ClearancesShow {
    fn run(
        ctx: &Offline,
        args: ClearancesShowArgs,
    ) -> impl Future<Output = Result<Reply<ClearanceInfo>, CommandError>> + Send {
        ready(show(ctx, &args))
    }
}

impl Handler<EngineCtx> for ClearancesShow {
    fn run(
        ctx: &EngineCtx,
        args: ClearancesShowArgs,
    ) -> impl Future<Output = Result<Reply<ClearanceInfo>, CommandError>> + Send {
        ready(show(ctx, &args))
    }
}

impl Handler<Offline> for ClearancesDrop {
    fn run(
        ctx: &Offline,
        args: ClearancesDropArgs,
    ) -> impl Future<Output = Result<Reply<ClearanceDropped>, CommandError>> + Send {
        ready((|| {
            let host = host(&args.host)?;
            let dir = existing(ctx)?;
            let lock = EngineLock::acquire(
                &dir.lock_path(),
                &format!("clearances-{}", std::process::id()),
            )
            .map_err(|error| lock_error(&error))?;
            let conn = open::open_write(&dir, &lock).map_err(|error| open_error(&error))?;
            let dropped = teapot_store::clearances::revoke(&conn, &host)
                .map_err(|error| CommandError::system("store-error", error.to_string()))?;
            Ok(Reply::new(ClearanceDropped { host, dropped }))
        })())
    }
}

impl Handler<EngineCtx> for ClearancesDrop {
    fn run(
        ctx: &EngineCtx,
        args: ClearancesDropArgs,
    ) -> impl Future<Output = Result<Reply<ClearanceDropped>, CommandError>> + Send {
        let result = (|| {
            let host = host(&args.host)?;
            let dropped = ctx.clearances.revoke(&host).map_err(|error| {
                CommandError::system("store-error", error.to_string())
                    .with_fix("teapot projects verify")
            })?;
            Ok(Reply::new(ClearanceDropped { host, dropped }))
        })();
        ready(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_is_exact_and_canonical() {
        assert_eq!(host("App.Example.Test."), Ok("app.example.test".to_owned()));
        assert!(host("*.example.test").is_err());
        assert!(host("https://app.example.test").is_err());
    }
}
