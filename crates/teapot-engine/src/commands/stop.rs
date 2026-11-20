//! `teapot stop` and `teapot resume` handlers over `crate::stop`.
//!
//! In the engine they act on [`crate::engine::EngineCtx::stop`]. With no
//! engine there is nothing in flight and nothing latched (both live in the
//! engine), so both succeed and say so.
//!
//! Owner: bn-1ih.

use std::future::{Future, ready};

use teapot_api::commands::stop::{
    CancelledWork, LatchedStop, ResumeCommand, Resumed, StopCommand, Stopped,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, NoArgs, Reply};

use super::Offline;
use crate::engine::EngineCtx;
use crate::stop::{Latched, Resumed as Lifted, StopReason};

fn latched(l: Latched) -> LatchedStop {
    LatchedStop {
        reason: l.reason.as_str().to_owned(),
        message: l.message,
        at: l.at,
        resumable: l.resumable,
        fix: l.fix,
    }
}

fn not_running(what: &str) -> Advice {
    Advice::new(
        AdviceLevel::Info,
        "not-running",
        format!("no engine runs for this project; {what}"),
    )
}

impl Handler<EngineCtx> for StopCommand {
    fn run(
        ctx: &EngineCtx,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<Stopped>, CommandError>> + Send {
        let record = ctx.stop.stop(StopReason::Operator, "teapot stop");
        let cancelled = record
            .cancelled
            .into_iter()
            .map(|c| CancelledWork {
                id: c.id,
                kind: c.work.kind.as_str().to_owned(),
                label: c.work.label,
                job: c.work.job.map(|j| j.0),
                sent_before_stop: c.sent_before_stop,
            })
            .collect();
        let latched_now = ctx.stop.latched().map(latched);
        let mut reply = Reply::new(Stopped {
            running: true,
            reason: StopReason::Operator.as_str().to_owned(),
            generation: record.generation,
            cancelled,
            latched: latched_now.clone(),
        });
        if let Some(l) = latched_now {
            reply = reply.advise(
                Advice::new(
                    AdviceLevel::Warn,
                    "pass-stop-latched",
                    format!("a pass stop is latched ({}): {}", l.reason, l.message),
                )
                .with_command(l.fix),
            );
        }
        ready(Ok(reply))
    }
}

impl Handler<EngineCtx> for ResumeCommand {
    fn run(
        ctx: &EngineCtx,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<Resumed>, CommandError>> + Send {
        ready(match ctx.stop.resume() {
            Ok(Lifted::NothingStopped) => Ok(Reply::new(Resumed {
                running: true,
                lifted: None,
            })
            .advise(Advice::new(
                AdviceLevel::Info,
                "nothing-stopped",
                "no pass stop is latched; nothing changed",
            ))),
            Ok(Lifted::Lifted(l)) => Ok(Reply::new(Resumed {
                running: true,
                lifted: Some(latched(l)),
            })),
            Err(refused) => Err(refused.into()),
        })
    }
}

impl Handler<Offline> for StopCommand {
    fn run(
        _ctx: &Offline,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<Stopped>, CommandError>> + Send {
        ready(Ok(Reply::new(Stopped {
            running: false,
            reason: StopReason::Operator.as_str().to_owned(),
            generation: 0,
            cancelled: Vec::new(),
            latched: None,
        })
        .advise(not_running("nothing to stop"))))
    }
}

impl Handler<Offline> for ResumeCommand {
    fn run(
        _ctx: &Offline,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<Resumed>, CommandError>> + Send {
        ready(Ok(Reply::new(Resumed {
            running: false,
            lifted: None,
        })
        .advise(not_running("nothing is stopped"))))
    }
}
