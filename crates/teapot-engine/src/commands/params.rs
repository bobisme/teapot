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
//! # One snapshot (bn-3paoq)
//!
//! A page is the observed groups, their discovery marks, the discovered
//! names no flow carries, and the site map's backlog. The follower commits
//! while a command runs, and a name moves from "no flow carries it" to an
//! observed group in one of its commits. Each read on its own would see the
//! map at its own time: groups read before the commit and discovered names
//! after it leave the name in neither, and the page loses its row. So all the
//! store reads of a page run in one read transaction, and the
//! flow bodies `--values` reads again come after it (the flow reader opens
//! transactions of its own, which cannot nest).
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
use teapot_api::registry::CommandLine;

use teapot_api::commands::params::{
    CLIP, Discovered, MAX_FILTER, MAX_LIMIT, ParamRow, ParamsList, ParamsListArgs,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply, reason};
use teapot_core::flow::FlowId;
use teapot_core::shape::{self, Input, Location};
use teapot_store::param_discoveries::{self, Discovery, OnlyQuery};
use teapot_store::query::{BodyRead, FlowReader};
use teapot_store::record::MessageKind;
use teapot_store::sitemap::{
    self, GroupQuery, MAX_SAMPLES, Node, ParamGroup, SAMPLE_MASK, sample_is_sensitive,
};

use super::Offline;
use super::flows::open_reader;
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

/// What the row says of a discovery (module docs of the API type).
fn discovered_of(d: &Discovery) -> Discovered {
    Discovered {
        leads: d
            .leads
            .iter()
            .filter_map(|l| u64::try_from(*l).ok())
            .collect(),
        leads_total: d.leads_total,
        observed: d.observed,
        job: d.job,
        last_seen: crate::text::stamp(d.last_at),
        evidence_flows: d.evidence.iter().map(|f| f.0).collect(),
        evidence_total: d.evidence_total,
    }
}

/// Rows a `discovered` line names at most.
const DISCOVERED_SHOWN: usize = 8;

/// `query "debug": lead 7 (job 12)`, `leads 7, 9 and 2 more`: a row as the
/// `discovered` line writes it (the name quoted, so it is data).
fn discovered_line(row: &ParamRow, d: &Discovered) -> String {
    let ids = d
        .leads
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let more = d.leads_total.saturating_sub(d.leads.len() as u64);
    let mut text = match (d.leads.len(), more) {
        (1, 0) => format!("lead {ids}"),
        (_, 0) => format!("leads {ids}"),
        _ => format!("leads {ids} and {more} more"),
    };
    if let Some(job) = d.job {
        let _ = write!(text, " (job {job})");
    }
    let seen = if row.nodes == 0 {
        "no flow carried it"
    } else if d.observed {
        "also seen in traffic"
    } else {
        "seen on other endpoints"
    };
    format!("{} {:?}: {text}, {seen}", row.location, row.name)
}

/// The `discovered` line of a page: the rows `params discover` found.
fn discovered_advice(rows: &[ParamRow]) -> Option<Advice> {
    let found: Vec<(&ParamRow, &Discovered)> = rows
        .iter()
        .filter_map(|r| r.discovered.as_ref().map(|d| (r, d)))
        .collect();
    if found.is_empty() {
        return None;
    }
    let shown: Vec<String> = found
        .iter()
        .take(DISCOVERED_SHOWN)
        .map(|(r, d)| discovered_line(r, d))
        .collect();
    let more = found.len().saturating_sub(DISCOVERED_SHOWN);
    let mut text = format!(
        "{} of these parameters were found by params discover: {}",
        found.len(),
        shown.join("; ")
    );
    if more > 0 {
        let _ = write!(text, "; and {more} more");
    }
    let first = found[0].1.leads.first().copied();
    let advice = Advice::new(AdviceLevel::Info, "discovered", text);
    Some(match first {
        Some(lead) => advice.with_command(CommandLine::with_ids("teapot leads show {}", &[&lead])),
        None => advice,
    })
}

/// The marked row of a discovered name no flow carries: no counts, no
/// samples, the endpoint of its latest discovery as the example.
fn marked_row(d: &Discovery) -> ParamRow {
    let discovered = discovered_of(d);
    let e = &d.example;
    let scheme = e
        .scheme
        .clone()
        .unwrap_or_else(|| if e.port == 443 { "https" } else { "http" }.to_owned());
    let default_port = matches!((scheme.as_str(), e.port), ("http", 80) | ("https", 443));
    let mut example = format!("{} {scheme}://{}", e.method, e.host);
    if !default_port {
        let _ = write!(example, ":{}", e.port);
    }
    example.push_str(&e.template);
    ParamRow {
        location: d.location.clone(),
        name: d.name.clone(),
        nodes: 0,
        count: 0,
        example,
        example_node: e.node.unwrap_or(0),
        first_flow: None,
        samples: Vec::new(),
        samples_shown: Vec::new(),
        masked: false,
        sensitive: false,
        discovered: Some(discovered),
    }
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
            discovered: None,
        },
        unavailable,
    }
}

/// The command that shows the page after this one: the same filters, never
/// `--values` (a later page that shows credentials is a new decision).
fn more_command(args: &ParamsListArgs, offset: u64) -> CommandLine {
    teapot_api::registry::call_command::<ParamsList>(&ParamsListArgs {
        offset: u32::try_from(offset).unwrap_or(u32::MAX),
        ..args.clone()
    })
    .unwrap_or_else(|| CommandLine::fixed("teapot params list --help"))
}

/// The discovered names no flow carries, to show after the `built` observed
/// rows, in the same offsets (module docs of the API type, "Discovered
/// parameters"), up to `page` rows in all; whether more follow. A read of
/// the page's snapshot (module doc, "One snapshot").
fn marked_rows(
    conn: &teapot_store::annotate::Connection,
    args: &ParamsListArgs,
    page: usize,
    built: usize,
) -> Result<(Vec<Discovery>, bool), CommandError> {
    let room = page.saturating_sub(built);
    let location = args.location.map(Location::as_str);
    // Where the observed rows end: past the page's end when it came back
    // short, else the whole count.
    let observed = if built == 0 && args.offset > 0 {
        param_discoveries::observed_groups(
            conn,
            args.host.as_deref(),
            location,
            args.name.as_deref(),
        )
        .map_err(|e| store_error(&e))?
    } else {
        u64::from(args.offset) + built as u64
    };
    let skip = u64::from(args.offset).saturating_sub(observed);
    let marked = param_discoveries::only_discovered(
        conn,
        &OnlyQuery {
            host: args.host.as_deref(),
            location,
            name_contains: args.name.as_deref(),
            limit: room + 1,
            offset: usize::try_from(skip).unwrap_or(usize::MAX),
        },
    )
    .map_err(|e| store_error(&e))?;
    let more = marked.len() > room;
    Ok((marked.into_iter().take(room).collect(), more))
}

/// Says how far the site map is behind capture, or that no parameter matches
/// when the map is caught up and the first page is empty.
fn backlog_advice(
    ctx: &impl ProjectCtx,
    conn: &teapot_store::annotate::Connection,
    empty_first_page: bool,
) -> Result<Option<Advice>, CommandError> {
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
        return Ok(Some(Advice::new(
            AdviceLevel::Info,
            "sitemap-behind",
            message,
        )));
    }
    Ok(empty_first_page.then(|| {
        Advice::new(
            AdviceLevel::Info,
            "no-params",
            "no parameters match: they appear as flows are captured",
        )
    }))
}

/// The arguments `params list` takes.
fn check_args(args: &ParamsListArgs) -> Result<(), CommandError> {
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
    Ok(())
}

fn list(
    ctx: &impl ProjectCtx,
    args: &ParamsListArgs,
) -> Result<Reply<Vec<ParamRow>>, CommandError> {
    check_args(args)?;
    let reader = open_reader(ctx)?;
    let page = args.limit as usize;
    // Every store read of the page, in one snapshot (module doc).
    let snapshot = reader
        .connection()
        .unchecked_transaction()
        .map_err(|e| store_error(&e))?;
    let mut groups = sitemap::param_groups(
        &snapshot,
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
    let pairs: Vec<(&str, &str)> = groups
        .iter()
        .map(|g| (g.location.as_str(), g.name.as_str()))
        .collect();
    let marks = param_discoveries::marks(&snapshot, &pairs, args.host.as_deref())
        .map_err(|e| store_error(&e))?;
    #[cfg(test)]
    tests::between_reads();
    let (marked, more_marked) = marked_rows(&snapshot, args, page, groups.len())?;
    let more = more || more_marked;
    let backlog = backlog_advice(
        ctx,
        &snapshot,
        groups.is_empty() && marked.is_empty() && args.offset == 0,
    )?;
    drop(snapshot);

    let mut kept_mask = 0usize;
    let mut rows = Vec::with_capacity(groups.len() + marked.len());
    for (group, mark) in groups.iter().zip(marks) {
        let mut built = build(&reader, group, args.values);
        if let Some(mark) = mark {
            let discovered = discovered_of(&mark);
            built.row.discovered = Some(discovered);
        }
        kept_mask += usize::from(built.unavailable);
        rows.push(built.row);
    }
    rows.extend(marked.iter().map(marked_row));
    let first_flow = rows.iter().find_map(|r| r.first_flow);
    let discovered = discovered_advice(&rows);
    let mut reply = Reply::new(rows);
    if let Some(advice) = discovered {
        reply = reply.advise(advice);
    }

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
    if let Some(advice) = backlog {
        reply = reply.advise(advice);
    }
    if let Some(flow) = first_flow {
        reply = reply.next(CommandLine::with_ids("teapot flows show {}", &[&flow]));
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

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use serde_json::json;
    use teapot_core::findings::{LeadSource, PointRef};
    use teapot_store::leads::NewLead;
    use teapot_store::open::open_write;
    use teapot_store::project::ProjectDir;
    use time::macros::datetime;

    use super::*;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
    }

    /// Runs the hook the test set, if any: the point of a page's reads where
    /// the follower's commit can land.
    pub(super) fn between_reads() {
        HOOK.with(|h| {
            if let Some(hook) = h.borrow_mut().as_mut() {
                hook();
            }
        });
    }

    const SHAPE: &str = "s1-0000000000000000000000000000000a";

    /// bn-3paoq: a discovered name that the follower folds while `params
    /// list` reads is on the page once, whichever side of the commit the
    /// reads fall: before it as a marked row, after it as an observed one.
    /// Never on neither, which is what reads of separate snapshots gave when
    /// the groups were read before the commit and the discovered names
    /// after it.
    #[test]
    fn a_name_folded_while_the_page_is_read_is_not_lost_from_it() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("test").expect("acquire");
        let mut conn = open_write(&dir, &acquired.lock).expect("writer");
        teapot_store::leads::raise(
            &mut conn,
            &NewLead {
                rule: teapot_core::leads::params::DISCOVERED.to_owned(),
                shape_key: SHAPE.to_owned(),
                host: "shop.example".to_owned(),
                port: 443,
                method: "GET".to_owned(),
                template: "/orders".to_owned(),
                point: Some(PointRef {
                    id: "p1:query:debug".to_owned(),
                    point: json!({"location": "query", "name": "debug", "inventory_name": "debug"}),
                }),
                title: "Discovered query parameter debug".to_owned(),
                detail: json!({"job": 1, "outcome": "found"}),
                weight: 6,
                follow_up: None,
                source: LeadSource::Cross,
                flows: Vec::new(),
                at: datetime!(2026-12-15 10:00:00 UTC),
            },
        )
        .expect("lead");
        let folded = RefCell::new(Some(conn));
        HOOK.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                // The follower's commit: the endpoint's node, now with the name.
                let Some(conn) = folded.borrow_mut().take() else {
                    return;
                };
                conn.execute_batch(&format!(
                    "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, count) \
                     VALUES ('{SHAPE}', 'https', 'shop.example', 443, 'GET', '/orders', 1); \
                     INSERT INTO params (node, location, name, count) \
                     VALUES ((SELECT id FROM sitemap_nodes WHERE shape_key = '{SHAPE}'), 'query', 'debug', 1);"
                ))
                .expect("fold");
            }));
        });
        let ctx = Offline::new(Some(tmp.path().to_owned()));
        let args = ParamsListArgs {
            name: Some("debug".to_owned()),
            ..ParamsListArgs::default()
        };
        // The page began before the commit: the name is a marked row.
        let first = list(&ctx, &args).expect("list").value;
        HOOK.with(|h| *h.borrow_mut() = None);
        assert_eq!(first.len(), 1, "{first:#?}");
        assert_eq!(first[0].name, "debug");
        assert_eq!(first[0].nodes, 0, "{first:#?}");
        // The next page began after it: the name is an observed row.
        let second = list(&ctx, &args).expect("list").value;
        assert_eq!(second.len(), 1, "{second:#?}");
        assert_eq!(second[0].nodes, 1, "{second:#?}");
        assert!(second[0].discovered.is_some(), "{second:#?}");
    }
}
