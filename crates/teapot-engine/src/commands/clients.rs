//! Attached clients and the selection behind `@sel` (plan 5.1).
//!
//! The `clients attach|select|list` handlers, and [`SelectionResolver`],
//! the registry's argument hook that resolves `@sel` once, when a command
//! is accepted.
//!
//! - [`Clients`] is the engine's table of attached clients
//!   ([`crate::engine::EngineCtx::clients`]), at most [`MAX_CLIENTS`]. An
//!   entry lives exactly as long as its `clients attach` request: the
//!   handler holds a [`Registration`], and the socket server drops the
//!   handler's future when the connection closes, which drops it.
//! - [`SelectionResolver`] rewrites every flow selector argument, including
//!   each `@sel` in documented comma-separated ID lists, to the flow ID it
//!   names before the command's arguments are parsed. It adds one
//!   `selector-resolved` advice per distinct selector. A bare `@sel` with several clients
//!   attached is refused with the list; with none, refused with a hint.
//!   The command's audit row records the flow ID, never `@sel`.
//!
//! With no engine there are no attached clients: `clients list` is empty,
//! `attach` and `select` need an engine, and `@sel` stays unresolved, so the
//! handlers refuse it (`teapot_store::selector::SelectorError::NeedsTui`).
//!
//! Provisional, as `teapot_api::commands::clients`.
//!
//! Owner: bn-1nb.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::future::{Future, ready};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::time::sleep;
use serde_json::Value;
use teapot_api::commands::clients::{
    Attached, ClientInfo, ClientsAttach, ClientsList, ClientsSelect, ClientsSelectArgs, Detached,
    SEL, Selected, comma_flow_id_fields, sel_target, selector_args, selector_values,
};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Envelope, Handler, Items, NoArgs, Prepare, Prepared,
    Replacement, Reply, Request, SelectorKind, StreamHandler, reason,
};
use teapot_store::selector::Selector;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::Offline;
use crate::engine::EngineCtx;

/// The most clients attached at once; one more is refused.
pub const MAX_CLIENTS: usize = 64;

/// How often a held `clients attach` looks whether the engine is stopping.
const HOLD_POLL: Duration = Duration::from_millis(100);

/// `@sel` with no client attached.
pub const SEL_NO_CLIENT: &str = "sel-no-client";
/// A bare `@sel` with several clients attached.
pub const SEL_AMBIGUOUS: &str = "sel-ambiguous";
/// `@sel:<client>` or `clients select` naming a client that is not attached.
pub const CLIENT_UNKNOWN: &str = "client-unknown";
/// The client has nothing selected.
pub const SEL_EMPTY: &str = "sel-empty";
/// [`MAX_CLIENTS`] are attached.
pub const TOO_MANY_CLIENTS: &str = "too-many-clients";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Clone)]
struct Entry {
    selection: Option<u64>,
    attached_at: OffsetDateTime,
    order: u64,
}

#[derive(Debug, Default)]
struct State {
    /// Client numbers given out so far.
    next: u64,
    attached: BTreeMap<String, Entry>,
}

/// The engine's attached clients and their selections. See the module docs.
#[derive(Debug, Default)]
pub struct Clients {
    state: Mutex<State>,
}

/// An attached client: removed from [`Clients`] when dropped.
#[derive(Debug)]
pub struct Registration {
    clients: Arc<Clients>,
    id: String,
}

impl Registration {
    /// The client ID.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        lock(&self.clients.state).attached.remove(&self.id);
        tracing::info!(client = %self.id, "client detached");
    }
}

impl Clients {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches a new client at `at`; it stays until the registration is
    /// dropped.
    ///
    /// # Errors
    ///
    /// Refused (exit 4, [`TOO_MANY_CLIENTS`]) when [`MAX_CLIENTS`] are
    /// attached.
    pub fn attach(self: &Arc<Self>, at: OffsetDateTime) -> Result<Registration, CommandError> {
        let mut state = lock(&self.state);
        if state.attached.len() >= MAX_CLIENTS {
            return Err(CommandError::refused(
                TOO_MANY_CLIENTS,
                format!("{MAX_CLIENTS} clients are attached already"),
            )
            .with_fix("teapot clients list"));
        }
        state.next += 1;
        let order = state.next;
        let id = format!("tui-{order}");
        state.attached.insert(
            id.clone(),
            Entry {
                selection: None,
                attached_at: at,
                order,
            },
        );
        drop(state);
        tracing::info!(client = %id, "client attached");
        Ok(Registration {
            clients: Arc::clone(self),
            id,
        })
    }

    /// Sets client `id`'s selection.
    ///
    /// # Errors
    ///
    /// Usage (exit 1, [`CLIENT_UNKNOWN`]) when `id` is not attached.
    pub fn select(&self, id: &str, flow: Option<u64>) -> Result<(), CommandError> {
        match lock(&self.state).attached.get_mut(id) {
            Some(entry) => {
                entry.selection = flow;
                Ok(())
            }
            None => Err(unknown(id)),
        }
    }

    /// The attached clients, oldest first.
    #[must_use]
    pub fn list(&self) -> Vec<ClientInfo> {
        let mut entries: Vec<(String, Entry)> = lock(&self.state)
            .attached
            .iter()
            .map(|(id, e)| (id.clone(), e.clone()))
            .collect();
        entries.sort_by_key(|(_, e)| e.order);
        entries
            .into_iter()
            .map(|(id, e)| ClientInfo {
                client: id,
                selection: e.selection,
                attached_at: e.attached_at.format(&Rfc3339).unwrap_or_default(),
            })
            .collect()
    }

    /// The flow `@sel` names now, and the client whose selection it is:
    /// `client`'s, or with `None` the one attached client's.
    ///
    /// # Errors
    ///
    /// Usage (exit 1): no client attached ([`SEL_NO_CLIENT`]); several and
    /// none named ([`SEL_AMBIGUOUS`], the message lists them); the named
    /// client is not attached ([`CLIENT_UNKNOWN`]); it has nothing selected
    /// ([`SEL_EMPTY`]).
    pub fn resolve(&self, client: Option<&str>) -> Result<(u64, String), CommandError> {
        let list = self.list();
        let found = match client {
            Some(id) => list
                .iter()
                .find(|c| c.client == id)
                .ok_or_else(|| unknown(id))?,
            None => match list.as_slice() {
                [] => {
                    return Err(CommandError::usage(
                        SEL_NO_CLIENT,
                        "@sel is a TUI's selection, and no TUI is attached to this engine; give a flow ID",
                    )
                    .with_fix("teapot flows list"));
                }
                [one] => one,
                several => {
                    return Err(CommandError::usage(
                        SEL_AMBIGUOUS,
                        format!(
                            "@sel is ambiguous: {} TUIs are attached ({}); name one with --client {}, or give a flow ID",
                            several.len(),
                            describe(several),
                            several[0].client
                        ),
                    )
                    .with_fix("teapot clients list"));
                }
            },
        };
        found
            .selection
            .map(|flow| (flow, found.client.clone()))
            .ok_or_else(|| {
                CommandError::usage(
                    SEL_EMPTY,
                    format!(
                        "{} has no flow selected; select one, or give a flow ID",
                        found.client
                    ),
                )
                .with_fix("teapot clients list")
            })
    }
}

fn unknown(id: &str) -> CommandError {
    CommandError::usage(
        CLIENT_UNKNOWN,
        format!(
            "no client {:?} is attached to this engine",
            teapot_api::registry::clipped_for_record(id, 64)
        ),
    )
    .with_fix("teapot clients list")
}

/// `tui-1: flow 12, tui-2: nothing selected`.
fn describe(clients: &[ClientInfo]) -> String {
    let mut out = String::new();
    for (i, c) in clients.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = match c.selection {
            Some(flow) => write!(out, "{}: flow {flow}", c.client),
            None => write!(out, "{}: nothing selected", c.client),
        };
    }
    out
}

/// The registry hook that resolves `@sel` (see the module docs).
#[derive(Clone)]
pub struct SelectionResolver(pub Arc<Clients>, pub Option<BackResolver>);

/// The flow id `@last` (1) or `@-n` names now; `None` when there is none.
pub type BackResolver = Arc<dyn Fn(u32) -> Option<u64> + Send + Sync>;

impl std::fmt::Debug for SelectionResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelectionResolver")
            .field("clients", &self.0)
            .field("back", &self.1.is_some())
            .finish()
    }
}

fn mentions_sel(args: &Value, command: &str) -> bool {
    let mut args = args.clone();
    selector_values(&mut args, command).any(|value| {
        if value.contains(',') {
            selection_list(value, command)
        } else {
            sel_target(value).is_some()
        }
    })
}

/// Whether `value` is a documented comma-separated list containing `@sel`.
/// Validate every other item first so malformed filters are left to their
/// normal parser instead of being mistaken for a selector list.
fn selection_list(value: &str, command: &str) -> bool {
    if comma_flow_id_fields(command).is_empty() {
        return false;
    }
    let mut has_selection = false;
    for item in value.split(',').map(str::trim) {
        if item.is_empty() && matches!(command, "macros.create" | "macros.check") {
            continue;
        }
        if sel_target(item).is_some() {
            has_selection = true;
        } else if matches!(command, "flows.tag" | "flows.delete") {
            if item.parse::<Selector>().is_err() {
                return false;
            }
        } else if item.parse::<u64>().ok().is_none_or(|id| id == 0) {
            return false;
        }
    }
    has_selection
}

fn resolve_selection(
    clients: &Clients,
    target: Option<&str>,
    cache: &mut BTreeMap<Option<String>, (u64, String)>,
) -> Result<(u64, String), CommandError> {
    let key = target.map(str::to_owned);
    if let Some(resolved) = cache.get(&key) {
        return Ok(resolved.clone());
    }
    let resolved = clients.resolve(target)?;
    cache.insert(key, resolved.clone());
    Ok(resolved)
}

/// The selectors of `sent`, in the arguments `command` declares as flow
/// selectors, that name a flow by what is current, with the flows they name:
/// `prepared` (what [`Prepare::prepare`] made of the request) has `@sel`
/// resolved already, and `back` resolves `@last` and `@-n` now. Nothing but
/// the declared arguments is read, and only plain flow ids come out. `None`
/// when a selector names no flow.
fn replaced(
    sent: &Request,
    prepared: &Request,
    back: Option<&BackResolver>,
) -> Option<Vec<Replacement>> {
    let declared = selector_args(&sent.command);
    let (Value::Object(was), Value::Object(now)) = (&sent.args, &prepared.args) else {
        return Some(Vec::new());
    };
    let mut out = Vec::new();
    for (arg, kind) in declared {
        let (Some(was), Some(now)) = (was.get(arg), now.get(arg)) else {
            continue;
        };
        let list = kind == SelectorKind::FlowList;
        match (was, now) {
            (Value::String(was), Value::String(now)) => {
                push_replaced(&mut out, arg, None, was, now, list, back)?;
            }
            (Value::Array(was), Value::Array(now)) if was.len() == now.len() => {
                for (item, (was, now)) in was.iter().zip(now).enumerate() {
                    if let (Value::String(was), Value::String(now)) = (was, now) {
                        push_replaced(&mut out, arg, Some(item), was, now, list, back)?;
                    }
                }
            }
            _ => {}
        }
    }
    Some(out)
}

fn push_replaced(
    out: &mut Vec<Replacement>,
    arg: &str,
    item: Option<usize>,
    was: &str,
    now: &str,
    list: bool,
    back: Option<&BackResolver>,
) -> Option<()> {
    let split = list && was.contains(',');
    let typed: Vec<&str> = if split {
        was.split(',').collect()
    } else {
        vec![was]
    };
    let current: Vec<&str> = if split {
        now.split(',').collect()
    } else {
        vec![now]
    };
    if typed.len() != current.len() {
        return Some(());
    }
    for (part, (typed, current)) in typed.iter().zip(&current).enumerate() {
        let (typed, current) = (typed.trim(), current.trim());
        let now = match typed.parse::<Selector>() {
            Ok(Selector::Back(n)) => back.and_then(|b| b(n))?.to_string(),
            _ => current.to_owned(),
        };
        if now == typed {
            continue;
        }
        let id = now.parse::<u64>().ok().filter(|id| *id > 0)?;
        out.push(Replacement {
            arg: arg.to_owned(),
            item,
            part: split.then_some(part),
            typed: typed.to_owned(),
            id,
        });
    }
    Some(())
}

impl Prepare for SelectionResolver {
    fn prepare(&self, request: &Request) -> Result<Option<Prepared>, CommandError> {
        // `clients select` names its client by ID and has no selector.
        if !mentions_sel(&request.args, &request.command) {
            return Ok(None);
        }
        let mut args = request.args.clone();
        let mut resolved: Vec<(String, u64, String)> = Vec::new();
        let mut selections = BTreeMap::new();
        for value in selector_values(&mut args, &request.command) {
            if value.contains(',') && selection_list(value, &request.command) {
                let mut rewritten = Vec::new();
                for part in value.split(',') {
                    let trimmed = part.trim();
                    if let Some(target) = sel_target(trimmed) {
                        let written = trimmed.to_owned();
                        let (flow, client) = resolve_selection(&self.0, target, &mut selections)?;
                        if !resolved.iter().any(|(w, _, _)| *w == written) {
                            resolved.push((written, flow, client));
                        }
                        let leading = part.len() - part.trim_start().len();
                        let trailing = part.len() - part.trim_end().len();
                        rewritten.push(format!(
                            "{}{}{}",
                            &part[..leading],
                            flow,
                            &part[part.len() - trailing..]
                        ));
                    } else {
                        rewritten.push(part.to_owned());
                    }
                }
                *value = rewritten.join(",");
            } else if !value.contains(',') {
                let target = sel_target(value).flatten().map(str::to_owned);
                let written = value.clone();
                let (flow, client) =
                    resolve_selection(&self.0, target.as_deref(), &mut selections)?;
                *value = flow.to_string();
                if !resolved.iter().any(|(w, _, _)| *w == written) {
                    resolved.push((written, flow, client));
                }
            }
        }
        let advice = resolved
            .into_iter()
            .map(|(written, flow, client)| {
                let shown = if written == SEL {
                    SEL
                } else {
                    written.as_str()
                };
                Advice::new(
                    AdviceLevel::Info,
                    "selector-resolved",
                    format!("{shown} is flow {flow}, the selection of {client}"),
                )
            })
            .collect();
        Ok(Some(Prepared { args, advice }))
    }

    fn replacements(&self, sent: &Request, prepared: &Request) -> Vec<Replacement> {
        replaced(sent, prepared, self.1.as_ref()).unwrap_or_default()
    }

    /// bn-3cbh: a result that names its one flow with `id` or `flow` and the
    /// selector as given in `selector` (`flows show`, `flows note`) gets
    /// `@sel` there, as `@last` does.
    fn finish(&self, request: &Request, envelope: &mut Envelope) {
        if !SELECTOR_ECHOED.contains(&request.command.as_str()) {
            return;
        }
        let Some(written) = request.args.get("flow").and_then(Value::as_str) else {
            return;
        };
        if sel_target(written).is_none() {
            return;
        }
        if let Value::Object(map) = &mut envelope.value
            && map.get("selector").is_none_or(Value::is_null)
        {
            map.insert("selector".to_owned(), Value::String(written.to_owned()));
        }
    }
}

/// The commands whose result carries the `selector` its `flow` argument gave.
const SELECTOR_ECHOED: &[&str] = &["flows.show", "flows.note"];

fn engine_not_running(words: &str) -> CommandError {
    CommandError::system(
        "engine-not-running",
        format!("teapot clients {words} talks to attached TUIs; no engine runs for this project"),
    )
    .with_fix("teapot proxy start")
}

/// Holds a registration until the engine stops (the client going away
/// drops this future, and with it the registration).
async fn hold(
    ctx: &EngineCtx,
    mut items: Items<'_, Attached>,
) -> Result<Reply<Detached>, CommandError> {
    let registration = ctx.clients.attach(ctx.clock.now_utc())?;
    let client = registration.id().to_owned();
    if items
        .send(&Attached {
            client: client.clone(),
        })
        .is_err()
    {
        return Err(CommandError::system(
            "stream-closed",
            "the client went away before it was told its ID",
        ));
    }
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "clients attach has no runtime context")
    })?;
    while !ctx.shutdown.is_requested() && !cx.is_cancel_requested() {
        sleep(cx.now(), HOLD_POLL).await;
    }
    drop(registration);
    Ok(Reply::new(Detached {
        client,
        ended: "engine-stopped".to_owned(),
    }))
}

impl StreamHandler<EngineCtx> for ClientsAttach {
    fn run(
        ctx: &EngineCtx,
        _args: NoArgs,
        items: Items<'_, Attached>,
    ) -> impl Future<Output = Result<Reply<Detached>, CommandError>> + Send {
        hold(ctx, items)
    }
}

impl StreamHandler<Offline> for ClientsAttach {
    fn run(
        _ctx: &Offline,
        _args: NoArgs,
        _items: Items<'_, Attached>,
    ) -> impl Future<Output = Result<Reply<Detached>, CommandError>> + Send {
        ready(Err(engine_not_running("attach")))
    }
}

impl Handler<EngineCtx> for ClientsSelect {
    fn run(
        ctx: &EngineCtx,
        args: ClientsSelectArgs,
    ) -> impl Future<Output = Result<Reply<Selected>, CommandError>> + Send {
        ready(ctx.clients.select(&args.id, args.flow).map(|()| {
            Reply::new(Selected {
                client: args.id,
                flow: args.flow,
            })
        }))
    }
}

impl Handler<Offline> for ClientsSelect {
    fn run(
        _ctx: &Offline,
        _args: ClientsSelectArgs,
    ) -> impl Future<Output = Result<Reply<Selected>, CommandError>> + Send {
        ready(Err(engine_not_running("select")))
    }
}

impl Handler<EngineCtx> for ClientsList {
    fn run(
        ctx: &EngineCtx,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<Vec<ClientInfo>>, CommandError>> + Send {
        ready(Ok(Reply::new(ctx.clients.list())))
    }
}

impl Handler<Offline> for ClientsList {
    fn run(
        _ctx: &Offline,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<Vec<ClientInfo>>, CommandError>> + Send {
        ready(Ok(Reply::new(Vec::new()).advise(Advice::new(
            AdviceLevel::Info,
            "not-running",
            "no engine runs for this project, so no TUI is attached",
        ))))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use teapot_api::registry::{Client, ClientKind};

    use super::*;

    fn at() -> OffsetDateTime {
        time::macros::datetime!(2026-11-20 10:00:00 UTC)
    }

    fn request(args: Value) -> Request {
        Request::new("flows.show", args, Client::new(ClientKind::Cli), at())
    }

    fn request_as(command: &str, args: Value) -> Request {
        Request::new(command, args, Client::new(ClientKind::Cli), at())
    }

    #[test]
    fn a_registration_lasts_as_long_as_it_is_held() {
        let clients = Arc::new(Clients::new());
        let one = clients.attach(at()).expect("attach");
        let two = clients.attach(at()).expect("attach");
        assert_eq!((one.id(), two.id()), ("tui-1", "tui-2"));
        drop(one);
        let left: Vec<String> = clients.list().into_iter().map(|c| c.client).collect();
        assert_eq!(left, ["tui-2"]);
        assert!(clients.select("tui-1", Some(3)).is_err(), "gone");
        // IDs are not reused.
        assert_eq!(clients.attach(at()).expect("attach").id(), "tui-3");
    }

    #[test]
    fn the_table_is_bounded() {
        let clients = Arc::new(Clients::new());
        let held: Vec<Registration> = (0..MAX_CLIENTS)
            .map(|_| clients.attach(at()).expect("attach"))
            .collect();
        let err = clients.attach(at()).expect_err("full");
        assert_eq!(err.reason(), TOO_MANY_CLIENTS);
        drop(held);
        assert_eq!(clients.list().len(), 0);
    }

    /// bn-e3up: a confirmation names only the selectors of the arguments the
    /// command declares, with the flows they name; request content and prose
    /// that says `@last`, `@-1` or `@sel` is never in it.
    #[test]
    fn only_declared_selector_arguments_are_replaced() {
        let back: BackResolver = Arc::new(|n| Some(40 + u64::from(n)));
        let resolver = SelectionResolver(Arc::new(Clients::new()), Some(back));
        let replaced = |command: &str, args: Value| {
            let request = request_as(command, args);
            resolver.replacements(&request, &request)
        };
        let secret = json!({
            "flow": "@last",
            "macro": "checkout",
            "step": 1,
            "body": "@last",
            "header": ["X-Ref: @-1", "@-2"],
            "set": ["json:a=@last", "@-1"],
            "request": "@-3",
            "session": "@last",
        });
        let got = replaced("flows.replay", secret);
        assert_eq!(
            got,
            [Replacement {
                arg: "flow".to_owned(),
                item: None,
                part: None,
                typed: "@last".to_owned(),
                id: 41,
            }]
        );
        // A declared list is replaced part by part, with the index.
        let got = replaced(
            "flows.tag",
            json!({"target": "3,@last, @-2", "tags": ["@last"]}),
        );
        let places: Vec<_> = got
            .iter()
            .map(|r| (r.arg.as_str(), r.part, r.typed.as_str(), r.id))
            .collect();
        assert_eq!(
            places,
            [
                ("target", Some(1), "@last", 41),
                ("target", Some(2), "@-2", 42)
            ]
        );
        // A repeated argument gives the item.
        let got = replaced("flows.export", json!({"flows": ["1", "@last"]}));
        assert_eq!((got[0].item, got[0].part, got[0].id), (Some(1), None, 41));
        // A command that declares no selector gives nothing.
        assert_eq!(replaced("notes.add", json!({"text": "@last"})), []);
        // One that names no flow gives nothing at all.
        let none: BackResolver = Arc::new(|_| None);
        let resolver = SelectionResolver(Arc::new(Clients::new()), Some(none));
        let request = request_as("flows.delete", json!({"target": "@last"}));
        assert_eq!(resolver.replacements(&request, &request), []);
    }

    /// bn-e3up: `@sel` in content is not a selector either: `prepare` leaves
    /// it, and resolves the one in the flow argument.
    #[test]
    fn at_sel_in_content_is_not_resolved() {
        let clients = Arc::new(Clients::new());
        let tui = clients.attach(at()).expect("attach");
        clients.select(tui.id(), Some(7)).expect("select");
        let resolver = SelectionResolver(Arc::clone(&clients), None);
        let prepared = resolver
            .prepare(&request_as(
                "flows.replay",
                json!({"flow": "@sel", "body": "@sel", "header": ["X: @sel"], "set": ["@sel"]}),
            ))
            .expect("prepared")
            .expect("rewritten");
        assert_eq!(prepared.args["flow"], "7");
        assert_eq!(prepared.args["body"], "@sel");
        assert_eq!(prepared.args["header"], json!(["X: @sel"]));
        assert_eq!(prepared.args["set"], json!(["@sel"]));
    }

    /// bn-3cbh: `flows show @sel` and `flows note @sel` say the selector in
    /// the result, as `@last` does; other commands and a selector the
    /// handler already set are left alone.
    #[test]
    fn the_result_names_the_selector_as_written() {
        let resolver = SelectionResolver(Arc::new(Clients::new()), None);
        let finish = |command: &str, flow: &str, value: Value| {
            let mut envelope = Envelope {
                key: "flow".into(),
                value,
                advice: Vec::new(),
                exit: teapot_api::registry::Exit::Success,
            };
            resolver.finish(&request_as(command, json!({"flow": flow})), &mut envelope);
            envelope.value
        };
        assert_eq!(
            finish("flows.show", "@sel", json!({"id": 12})),
            json!({"id": 12, "selector": "@sel"})
        );
        assert_eq!(
            finish(
                "flows.note",
                "@sel:tui-2",
                json!({"flow": 12, "selector": null})
            ),
            json!({"flow": 12, "selector": "@sel:tui-2"})
        );
        assert_eq!(
            finish("flows.show", "@sel", json!({"id": 12, "selector": "@last"})),
            json!({"id": 12, "selector": "@last"})
        );
        assert_eq!(
            finish("flows.diff", "@sel", json!({"id": 12})),
            json!({"id": 12})
        );
        assert_eq!(
            finish("flows.show", "12", json!({"id": 12})),
            json!({"id": 12})
        );
    }

    #[test]
    fn one_client_resolves_several_need_a_name() {
        let clients = Arc::new(Clients::new());
        let resolver = SelectionResolver(Arc::clone(&clients), None);
        let none = resolver
            .prepare(&request(json!({"flow": "@sel"})))
            .expect_err("no client");
        assert_eq!(none.reason(), SEL_NO_CLIENT);

        let one = clients.attach(at()).expect("attach");
        assert_eq!(
            resolver
                .prepare(&request(json!({"flow": "@sel"})))
                .expect_err("empty")
                .reason(),
            SEL_EMPTY
        );
        clients.select(one.id(), Some(12)).expect("select");
        let p = resolver
            .prepare(&request(json!({"flow": "@sel", "part": "all"})))
            .expect("resolves")
            .expect("rewritten");
        assert_eq!(p.args, json!({"flow": "12", "part": "all"}));
        assert_eq!(p.advice.len(), 1);
        assert_eq!(p.advice[0].kind, "selector-resolved");
        assert_eq!(
            p.advice[0].message,
            "@sel is flow 12, the selection of tui-1"
        );

        let two = clients.attach(at()).expect("attach");
        clients.select(two.id(), Some(40)).expect("select");
        let err = resolver
            .prepare(&request(json!({"flow": "@sel"})))
            .expect_err("ambiguous");
        assert_eq!(err.reason(), SEL_AMBIGUOUS);
        assert!(
            err.message().contains("tui-1: flow 12, tui-2: flow 40"),
            "{}",
            err.message()
        );
        let named = resolver
            .prepare(&request(json!({"flow": "@sel:tui-2"})))
            .expect("named")
            .expect("rewritten");
        assert_eq!(named.args, json!({"flow": "40"}));
        let unknown = resolver
            .prepare(&request(json!({"flow": "@sel:tui-9"})))
            .expect_err("unknown");
        assert_eq!(unknown.reason(), CLIENT_UNKNOWN);
    }

    #[test]
    fn arguments_without_a_selector_are_left_alone() {
        let resolver = SelectionResolver(Arc::new(Clients::new()), None);
        for args in [
            json!({"flow": "12"}),
            json!({"text": "about @sel", "flows": ["1,@sel"]}),
            json!(null),
        ] {
            assert_eq!(resolver.prepare(&request(args)).expect("ok"), None);
        }
        assert_eq!(
            resolver
                .prepare(&request_as(
                    "flows.tag",
                    json!({"target": "host:example.com,@sel"}),
                ))
                .expect("filter is not an ID list"),
            None
        );
    }

    #[test]
    fn mixed_id_lists_resolve_selection_once_and_keep_list_semantics() {
        let clients = Arc::new(Clients::new());
        let resolver = SelectionResolver(Arc::clone(&clients), None);
        let one = clients.attach(at()).expect("attach");
        clients.select(one.id(), Some(12)).expect("select");

        let p = resolver
            .prepare(&request_as(
                "flows.tag",
                json!({"target": "3, @sel, @sel", "tags": ["todo"]}),
            ))
            .expect("resolves")
            .expect("rewritten");
        assert_eq!(p.args["target"], "3, 12, 12");
        assert_eq!(p.advice.len(), 1, "duplicate selectors share advice");
        assert_eq!(
            p.advice[0].message,
            "@sel is flow 12, the selection of tui-1"
        );

        let two = clients.attach(at()).expect("attach second");
        clients.select(two.id(), Some(40)).expect("select second");
        let ambiguous = resolver
            .prepare(&request_as("flows.delete", json!({"target": "3,@sel"})))
            .expect_err("ambiguous list selection");
        assert_eq!(ambiguous.reason(), SEL_AMBIGUOUS);
        assert_eq!(ambiguous.fix(), Some("teapot clients list"));

        let named = resolver
            .prepare(&request_as(
                "macros.check",
                json!({"name": "checkout", "flows": ["3,@sel:tui-2"]}),
            ))
            .expect("named selection")
            .expect("rewritten");
        assert_eq!(named.args["flows"], json!(["3,40"]));
        assert_eq!(named.advice.len(), 1);
        assert!(named.advice[0].message.contains("selection of tui-2"));
        let repeated_steps = resolver
            .prepare(&request_as(
                "macros.check",
                json!({"name": "checkout", "flows": ["@sel:tui-2,@sel:tui-2"]}),
            ))
            .expect("repeated step selectors")
            .expect("rewritten");
        assert_eq!(repeated_steps.args["flows"], json!(["40,40"]));
        let empty_slots = resolver
            .prepare(&request_as(
                "macros.create",
                json!({"name": "checkout", "from": "3,,@sel:tui-1"}),
            ))
            .expect("empty macro list slots are ignored")
            .expect("rewritten");
        assert_eq!(empty_slots.args["from"], "3,,12");

        let no_selection = Arc::new(Clients::new());
        let resolver = SelectionResolver(Arc::clone(&no_selection), None);
        let err = resolver
            .prepare(&request_as(
                "macros.create",
                json!({"name": "checkout", "from": "3,@sel"}),
            ))
            .expect_err("missing selection");
        assert_eq!(err.reason(), SEL_NO_CLIENT);
        assert_eq!(err.fix(), Some("teapot flows list"));
    }
}
