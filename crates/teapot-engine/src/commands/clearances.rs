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

/// bn-z11rw: a send that carries the clearance also carries the User-Agent
/// that earned it, which the impersonate backend refuses when that browser
/// version has no profile. teapot's own browser can be such a one.
fn no_profile_advice(clearance: &Clearance) -> Option<teapot_api::registry::Advice> {
    use crate::challenge::BrowserFit;
    let mut headers = teapot_core::flow::Headers::new();
    headers.push("user-agent", clearance.user_agent.expose_secret());
    for (name, value) in &clearance.client_hints {
        headers.push(name.as_str(), value.expose_secret());
    }
    let whose = match BrowserFit::of_headers(&headers) {
        BrowserFit::Usable => return None,
        BrowserFit::NoProfile(missing) => {
            format!(
                "{} earned this clearance, {}",
                missing.browser,
                missing.why()
            )
        }
        BrowserFit::Unusable => {
            "the browser headers stored with this clearance do not fit together or cannot be sent"
                .to_owned()
        }
    };
    Some(teapot_api::registry::Advice::new(
        teapot_api::registry::AdviceLevel::Warn,
        "clearance-no-profile",
        format!(
            "{whose}: the native backend sends it, and the impersonate backend refuses every \
             request that carries it, so keep {} on native",
            clearance.host,
        ),
    ))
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
    let reply = match no_profile_advice(&clearance) {
        Some(advice) => reply.advise(advice),
        None => reply,
    };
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

    /// bn-z11rw: the operator is told before the refusal.
    #[cfg(feature = "impersonate")]
    #[test]
    fn a_clearance_of_a_browser_without_a_profile_says_so() {
        use std::collections::BTreeMap;
        use teapot_core::session::{
            ClearanceRecordId, EgressIdentity, Secret, TransportGeneration,
        };
        let earned_by = |user_agent: &str| Clearance {
            record_id: ClearanceRecordId::from_bytes([1; 16]),
            host: "app.example.test".to_owned(),
            cookies: BTreeMap::new(),
            user_agent: Secret::new(user_agent),
            client_hints: BTreeMap::new(),
            earned_at: OffsetDateTime::from_unix_timestamp(0).expect("a time"),
            expires_at: None,
            egress: EgressIdentity::direct(
                TransportGeneration::parse("00000000000000000000000000000001").expect("generation"),
                teapot_core::flow::connection::UpstreamBackend::Native,
            ),
        };
        let advice = no_profile_advice(&earned_by("Mozilla/5.0 Chrome/999.0.1.2 Safari/537.36"))
            .expect("advice");
        assert_eq!(advice.kind, "clearance-no-profile");
        for part in ["Chrome 999 earned", "the newest is Chrome ", "on native"] {
            assert!(advice.message.contains(part), "{part}: {}", advice.message);
        }
        assert!(!advice.message.contains("999.0"), "{}", advice.message);
        assert!(
            no_profile_advice(&earned_by("Mozilla/5.0 Chrome/149.0.0.0 Safari/537.36")).is_none()
        );
        // th-35wfhd: hints that contradict the User-Agent are refused too.
        let mut torn = earned_by("Mozilla/5.0 Chrome/149.0.0.0 Safari/537.36");
        torn.client_hints
            .insert("sec-ch-ua".to_owned(), Secret::new(r#""Chromium";v="160""#));
        let advice = no_profile_advice(&torn).expect("advice");
        assert!(advice.message.contains("do not fit together"));
        assert!(!advice.message.contains("160"), "{}", advice.message);
    }

    #[test]
    fn host_is_exact_and_canonical() {
        assert_eq!(host("App.Example.Test."), Ok("app.example.test".to_owned()));
        assert!(host("*.example.test").is_err());
        assert!(host("https://app.example.test").is_err());
    }
}
