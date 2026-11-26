//! `runs show`: a current, read-only snapshot of grouped referenced work.

use std::future::Future;

use teapot_api::commands::jobs::{JobLookup, JobsLookup, JobsLookupArgs};
use teapot_api::commands::requests::{
    LookupUnits, RequestsLookup, RequestsLookupArgs, SendLookup, check_run,
};
use teapot_api::commands::runs::{RunAccounting, RunMember, RunShown, RunsShow, RunsShowArgs};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply};
use teapot_store::runs::RunMember as StoredMember;

use super::Offline;
use crate::engine::EngineCtx;

fn unknown(run: &str) -> CommandError {
    CommandError::usage(
        "unknown-run",
        format!("there are no durable referenced operations in run `{run}`"),
    )
    .with_fix("pass the same --run RUN with --ref REF when starting each operation")
}

fn stored(
    ctx: &impl super::projects::ProjectCtx,
    run: &str,
) -> Result<Vec<StoredMember>, CommandError> {
    check_run(run)?;
    let conn = super::findings::reader(ctx)?;
    let members = teapot_store::runs::members(&conn, run)
        .map_err(|error| super::findings::sql_error(&error))?;
    if members.is_empty() {
        Err(unknown(run))
    } else {
        Ok(members)
    }
}

fn sum(members: &[RunMember], value: impl Fn(&LookupUnits) -> Option<u64>) -> Option<u64> {
    members.iter().try_fold(0_u64, |total, member| {
        total.checked_add(value(&member.accounting.units)?)
    })
}

fn shown(run: String, members: Vec<RunMember>) -> Reply<RunShown> {
    let unestablished = members.iter().filter(|member| !member.established).count();
    let established = unestablished == 0;
    let count = u64::try_from(members.len()).unwrap_or(u64::MAX);
    let message = if established {
        format!("all {count} current run members are final and individually established")
    } else {
        format!(
            "{unestablished} of {count} current run members are not final with established accounting; later members can change this snapshot"
        )
    };
    let accounting = RunAccounting {
        established,
        why: (!established).then(|| "member-unestablished".to_owned()),
        message,
        member_count: count,
        units: LookupUnits {
            charged: sum(&members, |units| units.charged),
            used: sum(&members, |units| units.used),
            unused: sum(&members, |units| units.unused),
        },
    };
    let mut reply = Reply::new(RunShown {
        run,
        members,
        accounting,
    });
    if !established {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "accounting-unestablished",
            "the run's aggregate cost is not established; inspect each member's accounting and do not infer cost from pass totals",
        ));
    }
    reply
}

fn send_member(lookup: SendLookup) -> RunMember {
    RunMember {
        member: "send".to_owned(),
        reference: lookup.reference,
        job: None,
        kind: None,
        state: lookup.state,
        established: lookup.accounting.established,
        accounting: lookup.accounting,
    }
}

fn job_member(lookup: JobLookup) -> RunMember {
    RunMember {
        member: "job".to_owned(),
        reference: lookup.reference,
        job: Some(lookup.job),
        kind: Some(lookup.kind),
        state: lookup.state,
        established: lookup.accounting.established,
        accounting: lookup.accounting,
    }
}

async fn engine_show(ctx: &EngineCtx, args: RunsShowArgs) -> Result<Reply<RunShown>, CommandError> {
    let stored = stored(ctx, &args.run)?;
    let mut members = Vec::with_capacity(stored.len());
    for member in stored {
        match member {
            StoredMember::Send { reference, .. } => {
                let reply = <RequestsLookup as Handler<EngineCtx>>::run(
                    ctx,
                    RequestsLookupArgs { reference },
                )
                .await?;
                members.push(send_member(reply.value));
            }
            StoredMember::Job { reference, .. } => {
                let reply =
                    <JobsLookup as Handler<EngineCtx>>::run(ctx, JobsLookupArgs { reference })
                        .await?;
                members.push(job_member(reply.value));
            }
        }
    }
    Ok(shown(args.run, members))
}

async fn offline_show(ctx: &Offline, args: RunsShowArgs) -> Result<Reply<RunShown>, CommandError> {
    let stored = stored(ctx, &args.run)?;
    let mut members = Vec::with_capacity(stored.len());
    for member in stored {
        match member {
            StoredMember::Send { reference, .. } => {
                let reply = <RequestsLookup as Handler<Offline>>::run(
                    ctx,
                    RequestsLookupArgs { reference },
                )
                .await?;
                members.push(send_member(reply.value));
            }
            StoredMember::Job { reference, .. } => {
                let reply =
                    <JobsLookup as Handler<Offline>>::run(ctx, JobsLookupArgs { reference })
                        .await?;
                members.push(job_member(reply.value));
            }
        }
    }
    Ok(shown(args.run, members))
}

impl Handler<EngineCtx> for RunsShow {
    fn run(
        ctx: &EngineCtx,
        args: RunsShowArgs,
    ) -> impl Future<Output = Result<Reply<RunShown>, CommandError>> + Send {
        engine_show(ctx, args)
    }
}

impl Handler<Offline> for RunsShow {
    fn run(
        ctx: &Offline,
        args: RunsShowArgs,
    ) -> impl Future<Output = Result<Reply<RunShown>, CommandError>> + Send {
        offline_show(ctx, args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accounting(
        established: bool,
        charged: Option<u64>,
        used: Option<u64>,
    ) -> teapot_api::commands::requests::LookupAccounting {
        teapot_api::commands::requests::LookupAccounting {
            established,
            why: (!established).then(|| "record-incomplete".to_owned()),
            message: String::new(),
            pass: None,
            charges: Vec::new(),
            units: LookupUnits {
                charged,
                used,
                unused: charged.zip(used).and_then(|(c, u)| c.checked_sub(u)),
            },
        }
    }

    fn member(
        reference: &str,
        accounting: teapot_api::commands::requests::LookupAccounting,
    ) -> RunMember {
        RunMember {
            member: "send".to_owned(),
            reference: reference.to_owned(),
            job: None,
            kind: None,
            state: "completed".to_owned(),
            established: accounting.established,
            accounting,
        }
    }

    #[test]
    fn aggregate_requires_every_member_and_never_sums_unknowns() {
        let reply = shown(
            "batch-7".to_owned(),
            vec![
                member("a", accounting(true, Some(3), Some(2))),
                member("b", accounting(false, None, Some(1))),
            ],
        );
        assert!(!reply.value.accounting.established);
        assert_eq!(
            reply.value.accounting.why.as_deref(),
            Some("member-unestablished")
        );
        assert_eq!(reply.value.accounting.units.charged, None);
        assert_eq!(reply.value.accounting.units.used, Some(3));
        assert_eq!(reply.value.accounting.units.unused, None);
    }
}
