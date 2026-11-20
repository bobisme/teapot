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
//! - [`SelectionResolver`] rewrites every whole-value `@sel` or
//!   `@sel:<client>` argument to the flow ID it names before the command's
//!   arguments are parsed, and adds a `selector-resolved` advice naming the
//!   ID and the client to the reply. A bare `@sel` with several clients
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
    SEL, Selected, sel_target, selector_values,
};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Handler, Items, NoArgs, Prepare, Prepared, Reply, Request,
    StreamHandler, reason,
};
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
            id.chars().take(64).collect::<String>()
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
#[derive(Debug, Clone)]
pub struct SelectionResolver(pub Arc<Clients>);

fn mentions_sel(args: &Value) -> bool {
    let is_sel = |v: &Value| v.as_str().is_some_and(|s| sel_target(s).is_some());
    match args {
        Value::Object(map) => map.values().any(|v| match v {
            Value::Array(items) => items.iter().any(is_sel),
            other => is_sel(other),
        }),
        _ => false,
    }
}

impl Prepare for SelectionResolver {
    fn prepare(&self, request: &Request) -> Result<Option<Prepared>, CommandError> {
        // `clients select` names its client by ID and has no selector.
        if !mentions_sel(&request.args) {
            return Ok(None);
        }
        let mut args = request.args.clone();
        let mut resolved: Vec<(String, u64, String)> = Vec::new();
        for value in selector_values(&mut args) {
            let target = sel_target(value).flatten().map(str::to_owned);
            let written = value.clone();
            let (flow, client) = self.0.resolve(target.as_deref())?;
            *value = flow.to_string();
            if !resolved.iter().any(|(w, _, _)| *w == written) {
                resolved.push((written, flow, client));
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
}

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

    #[test]
    fn one_client_resolves_several_need_a_name() {
        let clients = Arc::new(Clients::new());
        let resolver = SelectionResolver(Arc::clone(&clients));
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
        let resolver = SelectionResolver(Arc::new(Clients::new()));
        for args in [
            json!({"flow": "12"}),
            json!({"text": "about @sel", "flows": ["1,@sel"]}),
            json!(null),
        ] {
            assert_eq!(resolver.prepare(&request(args)).expect("ok"), None);
        }
    }
}
