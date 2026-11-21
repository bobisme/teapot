//! Handler of `params list`, offline and live, from `teapot_store::sitemap`;
//! masks sensitive samples unless `--values`.
//!
//! Owner: bn-9y70 (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::params`.
//!
//! # Engine or not
//!
//! The site map is tables in `project.db`, read on a read-only connection
//! (`open_reader`), so the same function serves the engine and the CLI's own
//! process. With no engine nothing folds new flows: the reply says how many
//! are not in the map yet, and with an engine it says the engine is on it.
//!
//! # What the store is asked
//!
//! One page of `teapot_store::sitemap::param_groups` (a bounded read this
//! bone added: a `GROUP BY` of the inventory by location and name, one page,
//! then one small read per group of the page). The page is the only thing
//! held in memory; `--limit` is at most 500.
//!
//! # What `--values` can show, exactly
//!
//! The store never keeps a credential as a sample: a cookie, a credential
//! header, a sensitive name and a secret format are stored as
//! `[REDACTED]` (`teapot_store::sitemap`, "Sample values"). So `--values`
//! cannot bring such a value back from the inventory, and the handler does
//! not pretend to. What it does, only with `--values`:
//!
//! - a sample the store kept that this build calls sensitive (its name looked
//!   harmless when it was folded) is shown as stored;
//! - a `[REDACTED]` sample is read again from the first flow that carried the
//!   parameter on the example endpoint (`first_flow`, one flow per row,
//!   bounded by `--limit`): the request is analysed with
//!   `teapot_core::shape::params` as the follower did, and the values of that
//!   one flow (at most 5 distinct) replace the mask. If the flow was deleted
//!   or no longer yields the parameter, the mask stays and a warning says how
//!   many rows kept it.
//!
//! Without `--values` nothing sensitive is printed: every stored mask stays
//! `[REDACTED]`, and every other sample is checked again with
//! `sample_is_sensitive` and shown as `••••(N)` when it is one now.
//!
//! # Audit
//!
//! A `--values` run is destructive level 2, so the registry's audit
//! middleware records it with its arguments: the filters and `values: true`.
//! The row names which parameters were asked for (`--name`, `--location`,
//! `--host`), never a value, and does not list what the answer held.

use std::fmt::Write as _;
use std::future::{Future, ready};
use std::panic::{AssertUnwindSafe, catch_unwind};

use teapot_api::commands::params::{
    CLIP, MAX_FILTER, MAX_LIMIT, ParamRow, ParamsList, ParamsListArgs,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply, reason};
use teapot_core::flow::FlowId;
use teapot_core::shape::{self, Input, Location};
use teapot_store::query::{BodyRead, FlowReader};
use teapot_store::record::MessageKind;
use teapot_store::sitemap::{
    self, GroupQuery, MAX_SAMPLES, Node, ParamGroup, SAMPLE_MASK, sample_is_sensitive,
};

use super::Offline;
use super::flows::{open_reader, shell_word};
use super::projects::ProjectCtx;
use crate::engine::EngineCtx;

/// The text a sample shows in place of a sensitive one: four bullets and the
/// length in characters.
fn mask(value: &str) -> String {
    format!(
        "\u{2022}\u{2022}\u{2022}\u{2022}({})",
        value.chars().count()
    )
}

/// `value` for a terminal: cut at [`CLIP`] characters, with the whole length.
fn clipped(value: &str) -> String {
    let length = value.chars().count();
    if length <= CLIP {
        return value.to_owned();
    }
    let head: String = value.chars().take(CLIP).collect();
    format!("{head}...({length} chars)")
}

fn store_error(error: &impl std::fmt::Display) -> CommandError {
    CommandError::system("store-unreadable", format!("reading the site map: {error}"))
        .with_fix("teapot projects verify")
}

fn bad_filter(what: &str) -> CommandError {
    CommandError::usage(
        reason::INVALID_ARGUMENTS,
        format!("{what} must be 1 to {MAX_FILTER} bytes"),
    )
    .with_fix("teapot params list --help")
}

/// `METHOD scheme://host[:port]template` for the example endpoint.
fn example_of(node: &Node) -> String {
    let default_port = matches!(
        (node.scheme.as_str(), node.port),
        ("http", 80) | ("https", 443)
    );
    let mut text = format!("{} {}://{}", node.method, node.scheme, node.host);
    if !default_port {
        let _ = write!(text, ":{}", node.port);
    }
    text.push_str(&node.template);
    text
}

/// The values of parameter (`location`, `name`) in flow `id`'s request, as
/// the site map's follower reads it: at most [`MAX_SAMPLES`] distinct ones.
/// `None` when the flow is gone, unreadable, or has no such parameter.
fn first_flow_values(
    reader: &FlowReader,
    id: FlowId,
    location: Location,
    name: &str,
) -> Option<Vec<String>> {
    let flow = reader.get(id).ok()??;
    let destination = flow.destination.as_ref()?;
    let body = reader
        .read_body(
            id,
            MessageKind::Request,
            BodyRead {
                decode: true,
                max_bytes: shape::MAX_BODY + 1,
            },
        )
        .ok()
        .flatten()
        .map_or_default(|b| b.bytes);
    let input = Input::from_request(destination, &flow.request, &body)?;
    // The follower guards the analysis the same way: hostile input.
    let found = catch_unwind(AssertUnwindSafe(|| shape::params(&input))).ok()?;
    let mut values: Vec<String> = Vec::new();
    for param in found {
        if param.location == location
            && param.shape_name == name
            && !values.contains(&param.value)
            && values.len() < MAX_SAMPLES
        {
            values.push(param.value);
        }
    }
    (!values.is_empty()).then_some(values)
}

/// One row, and whether it kept a mask `--values` wanted to lift.
struct Built {
    row: ParamRow,
    unavailable: bool,
}

fn build(reader: &FlowReader, group: &ParamGroup, values: bool) -> Built {
    let location = group.location.parse::<Location>().ok();
    let mut samples: Vec<String> = Vec::new();
    let mut masked = false;
    let mut sensitive = false;
    let mut unavailable = false;
    for stored in &group.samples {
        let mut push = |text: String| {
            if !samples.contains(&text) {
                samples.push(text);
            }
        };
        if stored == SAMPLE_MASK {
            let revealed = values
                .then(|| {
                    let (location, flow) = (location?, group.first_flow?);
                    first_flow_values(reader, flow, location, &group.name)
                })
                .flatten();
            if let Some(found) = revealed {
                sensitive = true;
                for value in found {
                    push(value);
                }
            } else {
                masked = true;
                unavailable |= values;
                push(SAMPLE_MASK.to_owned());
            }
        } else if location.is_none_or(|l| sample_is_sensitive(l, &group.name, stored)) {
            // Decided again now, not trusted from the store.
            if values {
                sensitive = true;
                push(stored.clone());
            } else {
                masked = true;
                push(mask(stored));
            }
        } else {
            push(stored.clone());
        }
    }
    let samples_shown = samples.iter().map(|s| clipped(s)).collect();
    Built {
        row: ParamRow {
            location: group.location.clone(),
            name: group.name.clone(),
            nodes: group.nodes,
            count: group.count,
            example: example_of(&group.example),
            example_node: group.example.id,
            first_flow: group.first_flow.map(|f| f.0),
            samples,
            samples_shown,
            masked,
            sensitive,
        },
        unavailable,
    }
}

/// The command that shows the page after this one: the same filters, never
/// `--values` (a later page that shows credentials is a new decision).
fn more_command(args: &ParamsListArgs, offset: u64) -> String {
    let mut command = String::from("teapot params list");
    if let Some(host) = &args.host {
        let _ = write!(command, " --host {}", shell_word(host));
    }
    if let Some(location) = args.location {
        let _ = write!(command, " --location {}", location.as_str());
    }
    if let Some(name) = &args.name {
        let _ = write!(command, " --name {}", shell_word(name));
    }
    let _ = write!(command, " --limit {} --offset {offset}", args.limit);
    command
}

fn list(
    ctx: &impl ProjectCtx,
    args: &ParamsListArgs,
) -> Result<Reply<Vec<ParamRow>>, CommandError> {
    if args.limit == 0 || args.limit > MAX_LIMIT {
        return Err(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            format!("--limit must be 1 to {MAX_LIMIT}"),
        )
        .with_fix("teapot params list --limit 50"));
    }
    for (what, text) in [("--host", &args.host), ("--name", &args.name)] {
        if text
            .as_ref()
            .is_some_and(|t| t.is_empty() || t.len() > MAX_FILTER)
        {
            return Err(bad_filter(what));
        }
    }
    let reader = open_reader(ctx)?;
    let conn = reader.connection();
    let page = args.limit as usize;
    let mut groups = sitemap::param_groups(
        conn,
        &GroupQuery {
            host: args.host.as_deref(),
            location: args.location,
            name_contains: args.name.as_deref(),
            // One more than asked for tells a cut list from a complete one.
            limit: page + 1,
            offset: args.offset as usize,
        },
    )
    .map_err(|e| store_error(&e))?;
    let more = groups.len() > page;
    groups.truncate(page);

    let mut kept_mask = 0usize;
    let mut rows = Vec::with_capacity(groups.len());
    for group in &groups {
        let built = build(&reader, group, args.values);
        kept_mask += usize::from(built.unavailable);
        rows.push(built.row);
    }
    let first_flow = rows.iter().find_map(|r| r.first_flow);
    let empty = rows.is_empty();
    let mut reply = Reply::new(rows);

    if args.values {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "sensitive-output",
            "this output holds credential values: keep it out of reports, tickets and chats",
        ));
    }
    if kept_mask > 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "value-unavailable",
            format!(
                "{kept_mask} rows keep their mask: the store holds no value for a \
                 credential, and the flow that carried it first is gone"
            ),
        ));
    }
    if more {
        let next_offset = u64::from(args.offset) + u64::from(args.limit);
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Info,
                "more",
                format!(
                    "more parameters follow: --offset {next_offset} shows the next {}",
                    args.limit
                ),
            )
            .with_command(more_command(args, next_offset)),
        );
    }
    let behind = sitemap::counts(conn)
        .map_err(|e| store_error(&e))?
        .backlog_flows;
    if behind > 0 {
        let message = if ctx.engine_running() {
            format!(
                "the site map is {behind} flows behind capture: the engine is folding them, \
                 so run this again for the rest"
            )
        } else {
            format!(
                "{behind} flows are not in the site map yet: a running engine folds them \
                 (teapot proxy start)"
            )
        };
        reply = reply.advise(Advice::new(AdviceLevel::Info, "sitemap-behind", message));
    } else if empty && args.offset == 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "no-params",
            "no parameters match: they appear as flows are captured",
        ));
    }
    if let Some(flow) = first_flow {
        reply = reply.next(format!("teapot flows show {flow}"));
    }
    Ok(reply)
}

macro_rules! params_handler {
    ($ctx:ty) => {
        impl Handler<$ctx> for ParamsList {
            fn run(
                ctx: &$ctx,
                args: ParamsListArgs,
            ) -> impl Future<Output = Result<Reply<Vec<ParamRow>>, CommandError>> + Send {
                ready(list(ctx, &args))
            }
        }
    };
}

params_handler!(Offline);
params_handler!(EngineCtx);
