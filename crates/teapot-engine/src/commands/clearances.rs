//! `clearances drop` handler over the exact-host clearance store.
//!
//! Owner: bn-2m4t.

use std::future::{Future, ready};

use teapot_api::commands::clearances::{ClearanceDropped, ClearancesDrop, ClearancesDropArgs};
use teapot_api::registry::{CommandError, Handler, Reply};
use teapot_store::lock::{EngineLock, LockError};
use teapot_store::open::{self, OpenError};

use super::Offline;
use super::projects::existing;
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
