//! `flows values` handler: distinct tags, sessions or hosts, with counts, from
//! the store's reader connection. Runs offline.
//!
//! Owner: bn-24ts.
//!
//! One bounded `GROUP BY` per call, on the reader (never the writer's
//! connection). The query asks for one row more than `--limit`, which is how
//! a cut list is told from a complete one. A prefix is matched with `LIKE`
//! after escaping its `%`, `_` and `\`, so a typed `50%` finds `50%` and
//! nothing else.

use std::future::{Future, ready};
use teapot_api::registry::{ArgClass, CommandLine};

use teapot_api::commands::flows_values::{
    FlowsValues, FlowsValuesArgs, MAX_VALUES_LIMIT, ValueCount, ValuesField,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply, reason};
use teapot_store::query::DistinctField;

use super::Offline;
use super::flows::{open_reader, query_error};
use super::projects::ProjectCtx;
use crate::engine::EngineCtx;

fn values(
    ctx: &impl ProjectCtx,
    args: &FlowsValuesArgs,
) -> Result<Reply<Vec<ValueCount>>, CommandError> {
    let field = args.field.name();
    if args.limit == 0 || args.limit > MAX_VALUES_LIMIT {
        return Err(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            format!("--limit must be 1 to {MAX_VALUES_LIMIT}"),
        )
        .with_fix(CommandLine::with_classed(
            "teapot flows values {} --limit 200",
            &[(ArgClass::Filter, &field)],
        )));
    }
    let reader = open_reader(ctx)?;
    let prefix = args.prefix.as_deref().unwrap_or("");
    let field_kind = match args.field {
        ValuesField::Tag => DistinctField::Tag,
        ValuesField::Session => DistinctField::Session,
        ValuesField::Host => DistinctField::Host,
    };
    // One row more than asked for tells a cut list from a complete one.
    let mut found: Vec<ValueCount> = reader
        .distinct_values(field_kind, prefix, args.limit as usize + 1)
        .map_err(query_error)?
        .into_iter()
        .map(|(value, count)| ValueCount { value, count })
        .collect();
    let more = found.len() > args.limit as usize;
    found.truncate(args.limit as usize);
    let mut reply = Reply::new(found);
    if more {
        let narrower = CommandLine::with_classed(
            "teapot flows values {} --prefix {}",
            &[
                (ArgClass::Filter, &field),
                (ArgClass::Filter, &format!("{prefix}...")),
            ],
        );
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Info,
                "truncated",
                format!(
                    "more than {} values; the rest are left out (narrow with --prefix)",
                    args.limit
                ),
            )
            .with_command(narrower),
        );
    }
    Ok(reply)
}

macro_rules! values_handler {
    ($ctx:ty) => {
        impl Handler<$ctx> for FlowsValues {
            fn run(
                ctx: &$ctx,
                args: FlowsValuesArgs,
            ) -> impl Future<Output = Result<Reply<Vec<ValueCount>>, CommandError>> + Send {
                ready(values(ctx, &args))
            }
        }
    };
}

values_handler!(Offline);
values_handler!(EngineCtx);
