//! Handler of `scope suggest` (bn-1wd5): from `crate::scope_suggest` in
//! the engine, from stored flows offline.
//!
//! Owner: bn-1wd5. Types: `teapot_api::commands::scope_suggest`.
//!
//! # What it does
//!
//! Reads the stored flows (`FlowReader::origin_traffic`: the noise class
//! stored with each flow decides what is left out), reads the names of the
//! attached pass, and ranks them with `teapot_core::scope::suggest::rank`
//! against the scope in force. Each row names the exact `scope add` command;
//! with a pass attached, a host the pass cannot cover has the reason and no
//! command. It changes nothing: not the scope, not `config.toml`. A running
//! engine only refreshes its snapshot of suggested hosts, which views colour
//! from and no gate reads.

use std::future::{Future, ready};
use std::sync::Arc;

use hallpass::Pass;
use teapot_api::commands::scope_suggest::{
    DEFAULT_LIMIT, ScopeSuggest, ScopeSuggestArgs, Suggestion,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply};
use teapot_core::names::canonical::WireHost;
use teapot_core::scope::suggest::{Candidate, MAX_CANDIDATES, Source, rank};

use super::Offline;
use super::flows::{open_reader, query_error};
use super::pass::{PassCtx, pass_in_use};
use super::scope::scope_in_force;
use crate::engine::EngineCtx;
use crate::scope_suggest::{pass_cover, pass_names, seen};

/// What the handler needs beyond [`PassCtx`]: somewhere to keep the hosts it
/// suggested, in a process that keeps them.
trait SuggestCtx: PassCtx {
    /// Keeps `hosts` as the last suggestion. An offline process keeps
    /// nothing.
    fn keep(&self, _hosts: Vec<WireHost>) {}
}

impl SuggestCtx for Offline {}

impl SuggestCtx for EngineCtx {
    fn keep(&self, hosts: Vec<WireHost>) {
        self.scope_suggest.replace(hosts);
    }
}

fn row(rank: u32, c: &Candidate, pass: Option<&Pass>) -> Suggestion {
    let cover = pass.map(|p| pass_cover(p, &c.host, c.port));
    let refused = cover.as_ref().and_then(|c| c.refused.clone());
    let add = refused.is_none().then(|| super::scope::add_line(&c.entry));
    let add_subdomains = c
        .subdomains_entry()
        .filter(|_| cover.as_ref().is_none_or(|c| c.subdomains))
        .map(|e| super::scope::add_line(&e));
    Suggestion {
        rank,
        entry: c.entry.target_text(),
        host: crate::scope_suggest::host_text(&c.host),
        sources: c.sources.iter().map(|s| s.as_str().to_owned()).collect(),
        flows: c.flows,
        add,
        add_subdomains,
        refused,
    }
}

fn suggest<C: SuggestCtx>(
    ctx: &C,
    args: &ScopeSuggestArgs,
) -> Result<Reply<Vec<Suggestion>>, CommandError> {
    let limit = args.limit.unwrap_or(DEFAULT_LIMIT);
    if limit == 0 || limit > MAX_CANDIDATES {
        return Err(CommandError::usage(
            "invalid-limit",
            format!("--limit is 1 to {MAX_CANDIDATES}"),
        )
        .with_fix("teapot scope suggest --limit 10"));
    }
    let reader = open_reader(ctx)?;
    let traffic = reader.origin_traffic().map_err(query_error)?;
    let loaded: Option<Arc<crate::gate::load::PassSnapshot>> = pass_in_use(ctx)?;
    let pass = loaded.as_deref().map(|l| &l.pass);
    let names = pass.map_or_default(pass_names);
    let ranking = rank(&seen(&traffic, names), &scope_in_force(ctx));
    ctx.keep(ranking.candidates.iter().map(|c| c.host.clone()).collect());

    let shown = ranking.candidates.iter().take(limit);
    let rows: Vec<Suggestion> = (1_u32..).zip(shown).map(|(n, c)| row(n, c, pass)).collect();
    let mut reply = Reply::new(rows.clone());
    if rows.is_empty() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "nothing-to-suggest",
            if ranking.in_scope > 0 {
                "everything seen is in scope already"
            } else {
                "no traffic that is not noise is recorded yet, and no pass names a host: browse through the proxy first"
            },
        ));
        return Ok(reply.next("teapot scope list"));
    }
    if ranking.in_scope > 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "in-scope-hidden",
            format!(
                "{} origin(s) the scope covers already are not offered",
                ranking.in_scope
            ),
        ));
    }
    let more = ranking.candidates.len().saturating_sub(rows.len()) + ranking.cut;
    if more > 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "more-offers",
            format!("{more} more offer(s) not shown; raise --limit"),
        ));
    }
    if rows.iter().any(|r| r.refused.is_some()) {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "pass-cannot-cover",
            "the attached pass cannot cover some hosts: they have no add command, and the reason is in `refused`",
        ));
    }
    if rows
        .iter()
        .any(|r| r.sources.iter().any(|s| s == Source::Pass.as_str()))
    {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "from-pass",
            "rows marked `pass` come from the attached pass's hostnames; the pass still decides what may be sent",
        ));
    }
    reply = reply.advise(Advice::new(
        AdviceLevel::Info,
        "offer-only",
        "nothing was added: a suggestion is not scope, and a send to a host that is only suggested is still refused",
    ));
    Ok(match rows.iter().find_map(|r| r.add.clone()) {
        Some(command) => reply.next(command),
        None => reply.next("teapot scope add <host>"),
    })
}

macro_rules! suggest_handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for ScopeSuggest {
            fn run(
                ctx: &$ctx,
                args: ScopeSuggestArgs,
            ) -> impl Future<Output = Result<Reply<Vec<Suggestion>>, CommandError>> + Send {
                ready(suggest(ctx, &args))
            }
        }
    };
}

suggest_handlers!(Offline);
suggest_handlers!(EngineCtx);
