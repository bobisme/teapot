//! In process or attached, the TUI reaches the engine only through its
//! control socket (plan 10.4).
//!
//! That is the interface every CLI command uses, so the two modes run the
//! same code and the CLI can do everything the TUI can.
//!
//! The `teapot` binary (`bin/tui.rs`) finds the engine or starts one in its
//! own process, then gives this module an [`Endpoint`]: the socket and the
//! engine it must answer as. [`Attachment::start`] then opens:
//!
//! - **the registration**: one connection holding `clients attach` open. Its
//!   first item is this TUI's client ID (`tui-1`); the engine forgets the
//!   client when that request ends, so a TUI that quits or dies is gone
//!   from `teapot clients list` at once.
//! - **the flow stream**: a thread that reloads the view store with the
//!   newest rows (`flows list`, the [`Snapshot`]) and follows `flows tail
//!   --since` into the bridge's [`Feed`]. A gap frame from the socket (the
//!   engine dropped items for this slow reader) reloads the store through
//!   the snapshot ([`Feed::gap`]); a dropped connection reconnects, reloads
//!   and follows again from [`Feed::resume_since`]. It asks for intercept
//!   notices (`--intercept`, bn-s1oc), so a paused flow is a row at once and
//!   the queue is read again on each pause and release ([`Feed::intercept`]).
//! - **the selection**: [`Selection`], a latest-wins slot a thread publishes
//!   with `clients select`, so `@sel` names what this TUI has selected.
//! - **commands**: [`AttachedClient`], a [`CommandClient`] that opens one
//!   connection per call (an idle connection would be closed by the engine)
//!   and binds every bare `@sel` to this TUI (`@sel:tui-1`), so a key that
//!   acts on `@sel` acts on this TUI's selection even with several attached;
//!   such a call first waits for the selection to reach the engine (bn-1mdh).
//!
//! Chosen for bn-1vd's question: both modes use the socket
//! ([`AttachedClient`]), never `RegistryClient`, because engine handlers
//! need the engine's reactor and `RegistryClient` polls them on a parking
//! thread.
//!
//! The flow table (bn-3gx) calls [`App::publish_selection`] when its cursor
//! moves.
//!
//! Owner: bn-1nb.

use std::collections::{HashSet, VecDeque};
use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::clients::{self as clients_api, Attached};
use teapot_api::commands::flows::{FlowRow, FlowsListed, FlowsTailArgs, TailGap};
use teapot_api::registry::{
    ClientKind, CommandError, Confirmation, Envelope, ItemSink, NoItems, StreamClosed,
};
use teapot_api::socket::client::{ClientConfig, ClientError, Connection};
use teapot_api::socket::dir::ProjectKey;
use teapot_api::socket::handshake::check_welcome;
use teapot_api::socket::protocol::Hello;

use super::App;
use super::client::{Call, Cancel, CommandClient};
use crate::bridge::store::is_final;
use crate::bridge::{Feed, Snapshot};

/// How long to wait for the engine to give this TUI its client ID. A hang
/// guard: the engine answers at once.
pub const ATTACH_TIMEOUT: Duration = Duration::from_secs(30);

/// The most rows the store is reloaded with (`flows list` pages of
/// [`teapot_api::commands::flows::MAX_LIST_LIMIT`]).
pub const SNAPSHOT_ROWS: usize = 10_000;

/// How long the flow stream waits before it reconnects.
const RECONNECT: Duration = Duration::from_millis(250);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The engine to attach to: its socket and who must answer there.
#[derive(Debug, Clone)]
pub struct Endpoint {
    /// The control socket.
    pub socket: PathBuf,
    /// The project the engine must serve.
    pub project: ProjectKey,
    /// The engine instance (from the lock or the in-process start); a
    /// different instance answering is refused (`wrong-engine`).
    pub instance: String,
}

impl Endpoint {
    /// A new handshaken connection as the TUI, and a second handle on its
    /// stream, to shut it down from another thread.
    ///
    /// # Errors
    ///
    /// Exit 2 when the engine cannot be reached, is busy, or is not the one
    /// this endpoint names.
    pub fn dial(&self) -> Result<(Connection, UnixStream), CommandError> {
        let stream = UnixStream::connect(&self.socket).map_err(|source| {
            CommandError::from(ClientError::Connect {
                path: self.socket.clone(),
                source,
            })
        })?;
        let handle = stream
            .try_clone()
            .map_err(|e| CommandError::from(ClientError::Io(e)))?;
        let hello = Hello::new(ClientKind::Tui, Some(self.project.to_string()));
        let conn = Connection::handshake(stream, &self.socket, &hello, &ClientConfig::default())
            .map_err(CommandError::from)?;
        check_welcome(conn.welcome(), &self.project, Some(&self.instance))
            .map_err(|e| CommandError::from(ClientError::Handshake(e)))?;
        Ok((conn, handle))
    }

    /// Runs one call on a new connection.
    ///
    /// # Errors
    ///
    /// The command's error, or the connection's (exit 2).
    pub fn call(
        &self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
        items: &mut dyn ItemSink,
    ) -> Result<Envelope, CommandError> {
        let (mut conn, _handle) = self.dial()?;
        conn.call(command, args, confirmation, items)
    }
}

/// The store's [`Snapshot`] over the socket: the newest rows by `flows list`.
#[derive(Debug, Clone)]
pub struct SocketSnapshot {
    endpoint: Endpoint,
    filter: Option<TailFilter>,
}

impl SocketSnapshot {
    /// Reads every flow through `endpoint`.
    #[must_use]
    pub const fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            filter: None,
        }
    }

    /// Reads the flows that match `filter`'s text at the time of each read.
    #[must_use]
    pub const fn filtered(endpoint: Endpoint, filter: TailFilter) -> Self {
        Self {
            endpoint,
            filter: Some(filter),
        }
    }

    fn terms(&self) -> Vec<String> {
        self.filter
            .as_ref()
            .map_or_else(Vec::new, TailFilter::terms)
    }
}

impl Snapshot for SocketSnapshot {
    fn newest(&self, limit: usize) -> Result<Vec<FlowRow>, CommandError> {
        let want = limit.min(SNAPSHOT_ROWS);
        let page = teapot_api::commands::flows::MAX_LIST_LIMIT;
        let mut rows: Vec<FlowRow> = Vec::new();
        let mut after: Option<String> = None;
        let filter = self.terms();
        while rows.len() < want {
            let envelope = self.endpoint.call(
                "flows.list",
                &json!({"limit": page, "order": "newest", "after": after, "filter": filter}),
                Confirmation::None,
                &mut NoItems,
            )?;
            let listed: FlowsListed = serde_json::from_value(envelope.value)
                .map_err(|e| CommandError::system("malformed-reply", format!("flows list: {e}")))?;
            let FlowsListed::Rows(mut got) = listed else {
                break;
            };
            got.truncate(want - rows.len());
            rows.append(&mut got);
            after = envelope
                .advice
                .iter()
                .find(|a| a.kind == "next-page")
                .and_then(|a| a.message.strip_prefix("after "))
                .map(str::to_owned);
            if after.is_none() {
                break;
            }
        }
        rows.reverse();
        Ok(rows)
    }
}

/// How long a command naming `@sel` waits for this TUI's selection to reach
/// the engine. A hang guard: publishing is one call.
pub const SELECTION_WAIT: Duration = Duration::from_secs(10);

/// The TUI's command client: one connection per call, `@sel` bound to this
/// TUI. See the module docs.
#[derive(Debug, Clone)]
pub struct AttachedClient {
    endpoint: Endpoint,
    client: String,
    selection: Option<Selection>,
}

impl AttachedClient {
    /// Commands through `endpoint`, as client `client`.
    #[must_use]
    pub const fn new(endpoint: Endpoint, client: String) -> Self {
        Self {
            endpoint,
            client,
            selection: None,
        }
    }

    /// A command naming `@sel` first waits until the engine has `selection`'s
    /// latest value (bn-1mdh): the selection is published by its own thread,
    /// and a key pressed right after the cursor moved (`r` replays `@sel`)
    /// would otherwise act on the flow selected before, or on none.
    #[must_use]
    pub fn with_selection(mut self, selection: Selection) -> Self {
        self.selection = Some(selection);
        self
    }
}

impl AttachedClient {
    /// `call`'s arguments with `@sel` bound to this TUI, once the engine has
    /// the latest selection.
    fn bound(&self, call: &Call) -> Value {
        let mut args = call.args.clone();
        if clients_api::bind_selection(&mut args, &self.client) > 0
            && let Some(selection) = &self.selection
            && !selection.wait_published(SELECTION_WAIT)
        {
            tracing::warn!("the selection did not reach the engine in time; sending anyway");
        }
        args
    }
}

impl CommandClient for AttachedClient {
    fn invoke(
        &mut self,
        call: &Call,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        let args = self.bound(call);
        self.endpoint
            .call(&call.command, &args, call.confirmation, items)
            .map_err(plain)
    }

    /// bn-f6h6: each call dials its own connection already, so a call never
    /// needs to wait for another.
    fn independent(&self) -> Option<Box<dyn CommandClient>> {
        Some(Box::new(self.clone()))
    }

    /// bn-f6h6: `cancel` shuts the call's connection down; the engine drops
    /// a command whose caller has gone (a capture that waits stores
    /// nothing; a job started with `--wait` goes on).
    fn call_cancellable(&mut self, call: &Call, cancel: &Cancel) -> Result<Envelope, CommandError> {
        let args = self.bound(call);
        let (mut conn, handle) = self.endpoint.dial().map_err(plain)?;
        cancel.on_cancel(move || {
            let _ = handle.shutdown(std::net::Shutdown::Both);
        });
        conn.call(&call.command, &args, call.confirmation, &mut NoItems)
            .map_err(plain)
    }
}

/// The sentence the screen shows when the engine cannot be reached.
pub const ENGINE_STOPPED: &str = "the engine has stopped";

/// Whether `error` says the engine is gone: nothing listens on its socket,
/// the connection broke, or the engine is shutting down. A busy engine is
/// not gone.
#[must_use]
pub fn is_gone(error: &CommandError) -> bool {
    use teapot_api::socket::protocol::reason;
    matches!(
        error.reason(),
        reason::ENGINE_UNREACHABLE | reason::CONNECTION_LOST | reason::ENGINE_STOPPING
    )
}

/// Turns the socket's own text (a path and an OS error) into a sentence for
/// the person, keeping the reason (bn-dqg3). Other errors pass unchanged.
#[must_use]
pub fn plain(error: CommandError) -> CommandError {
    use teapot_api::socket::protocol::reason;
    match error.reason() {
        reason::ENGINE_UNREACHABLE => {
            CommandError::system(reason::ENGINE_UNREACHABLE, ENGINE_STOPPED)
        }
        reason::CONNECTION_LOST => CommandError::system(reason::CONNECTION_LOST, ENGINE_STOPPED),
        _ => error,
    }
}

#[derive(Debug, Default)]
struct SelSlot {
    flow: Option<u64>,
    /// Bumped by every change.
    version: u64,
    /// The version the engine has.
    published: u64,
    closed: bool,
}

#[derive(Debug, Default)]
struct SelShared {
    slot: Mutex<SelSlot>,
    changed: Condvar,
}

/// This TUI's selection, as `@sel` sees it: set it whenever the selected
/// flow changes; a thread publishes the latest value (`clients select`),
/// never blocking the caller. Cheap to clone.
#[derive(Debug, Clone, Default)]
pub struct Selection {
    shared: Arc<SelShared>,
}

impl Selection {
    /// Sets the selected flow (`None`: nothing selected).
    pub fn set(&self, flow: Option<u64>) {
        let mut slot = lock(&self.shared.slot);
        if slot.flow == flow && slot.version > 0 {
            return;
        }
        slot.flow = flow;
        slot.version += 1;
        drop(slot);
        self.shared.changed.notify_all();
    }

    /// The selected flow.
    #[must_use]
    pub fn get(&self) -> Option<u64> {
        lock(&self.shared.slot).flow
    }

    /// Waits up to `timeout` for the engine to have the latest value; true
    /// when it has.
    #[must_use]
    pub fn wait_published(&self, timeout: Duration) -> bool {
        let (slot, _) = self
            .shared
            .changed
            .wait_timeout_while(lock(&self.shared.slot), timeout, |s| {
                s.published != s.version && !s.closed
            })
            .unwrap_or_else(PoisonError::into_inner);
        slot.published == slot.version
    }

    fn close(&self) {
        lock(&self.shared.slot).closed = true;
        self.shared.changed.notify_all();
    }

    /// The publishing thread's loop.
    fn publish_loop(&self, endpoint: &Endpoint, client: &str) {
        loop {
            let (flow, version) = {
                let slot = self
                    .shared
                    .changed
                    .wait_while(lock(&self.shared.slot), |s| {
                        s.version == s.published && !s.closed
                    })
                    .unwrap_or_else(PoisonError::into_inner);
                if slot.closed {
                    return;
                }
                (slot.flow, slot.version)
            };
            let sent = endpoint.call(
                clients_api::SELECT,
                &json!({"id": client, "flow": flow}),
                Confirmation::None,
                &mut NoItems,
            );
            if let Err(e) = &sent {
                tracing::warn!(error = %e, "the selection was not published");
            }
            let mut slot = lock(&self.shared.slot);
            slot.published = slot.published.max(version);
            drop(slot);
            self.shared.changed.notify_all();
        }
    }
}

/// Shuts a connection's stream down from another thread, so the thread
/// blocked reading it returns. Once pulled, a stream set later is shut down
/// at once.
#[derive(Debug, Default)]
struct Plug(Mutex<(Option<UnixStream>, bool)>);

impl Plug {
    fn set(&self, stream: UnixStream) {
        let mut plug = lock(&self.0);
        if plug.1 {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        } else {
            plug.0 = Some(stream);
        }
    }

    fn pull(&self) {
        let mut plug = lock(&self.0);
        plug.1 = true;
        if let Some(s) = plug.0.take() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}

impl Plug {
    /// Shuts the current stream down without refusing the next one: the
    /// thread reading it starts over.
    fn kick(&self) {
        let stream = lock(&self.0).0.take();
        if let Some(s) = stream {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// The filter the flow stream follows (the filter bar's applied text).
///
/// Setting a new one restarts `flows tail` and reloads the store with that
/// filter, so rows that arrive later match it too. Cheap to clone.
#[derive(Debug, Clone)]
pub struct TailFilter {
    text: Arc<Mutex<Option<String>>>,
    restart: Arc<AtomicBool>,
    plug: Arc<Plug>,
}

impl TailFilter {
    /// Follows `text` from now on (`None` or empty: every flow). The same
    /// text again changes nothing.
    pub fn set(&self, text: Option<String>) {
        let text = text.filter(|t| !t.trim().is_empty());
        {
            let mut now = lock(&self.text);
            if *now == text {
                return;
            }
            *now = text;
        }
        self.restart.store(true, Ordering::Relaxed);
        self.plug.kick();
    }

    /// The text followed now.
    #[must_use]
    pub fn get(&self) -> Option<String> {
        lock(&self.text).clone()
    }

    /// The `filter` argument of `flows list` and `flows tail`.
    fn terms(&self) -> Vec<String> {
        self.get().into_iter().collect()
    }
}

/// The first item of `clients attach` goes to the starter; later ones are
/// not expected and are dropped.
struct FirstItem(Option<mpsc::Sender<Value>>);

impl ItemSink for FirstItem {
    fn send(&mut self, item: Value) -> Result<(), StreamClosed> {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(item);
        }
        Ok(())
    }
}

/// Flow IDs already in the view store, so a reload and the tail never put a
/// flow there twice. Bounded: the oldest are forgotten first.
#[derive(Debug, Default)]
struct Seen {
    ids: HashSet<u64>,
    order: VecDeque<u64>,
}

/// The most IDs [`Seen`] keeps.
const SEEN_MAX: usize = 2 * SNAPSHOT_ROWS;

impl Seen {
    /// Only finished rows count as seen: a row still live or paused is
    /// provisional in the store, and its finished row from the tail must
    /// reach the store to replace it (bn-s1oc).
    fn reset(&mut self, rows: &[FlowRow]) {
        self.ids.clear();
        self.order.clear();
        for row in rows.iter().filter(|r| is_final(&r.state)) {
            self.insert(row.id);
        }
    }

    /// True when `id` was not there.
    fn insert(&mut self, id: u64) -> bool {
        if !self.ids.insert(id) {
            return false;
        }
        self.order.push_back(id);
        if self.order.len() > SEEN_MAX
            && let Some(old) = self.order.pop_front()
        {
            self.ids.remove(&old);
        }
        true
    }
}

type SharedSeen = Arc<Mutex<Seen>>;

/// The snapshot the feed reloads through on a gap: [`SocketSnapshot`],
/// remembering what it loaded.
struct TrackedSnapshot {
    inner: SocketSnapshot,
    seen: SharedSeen,
}

impl Snapshot for TrackedSnapshot {
    fn newest(&self, limit: usize) -> Result<Vec<FlowRow>, CommandError> {
        let rows = self.inner.newest(limit)?;
        lock(&self.seen).reset(&rows);
        Ok(rows)
    }
}

/// Reloads the store from the engine, with no flow item or intercept notice
/// committed in between (the tail's sink waits for the lock).
fn reconcile(feed: &Feed, snapshot: &dyn Snapshot, seen: &Mutex<Seen>) -> Result<(), CommandError> {
    let mut seen = lock(seen);
    let rows = snapshot.newest(SNAPSHOT_ROWS)?;
    seen.reset(&rows);
    feed.replace(rows);
    drop(seen);
    Ok(())
}

/// The flow stream's sink: the feed, skipping flows already in the store.
/// Flows finish, and so arrive, in any order of ID.
///
/// Every item but a gap is committed under the [`Seen`] lock, as a reload
/// is: an intercept notice too, or a reload that read the engine before a
/// flow was paused and replaced the store after its notice put the paused
/// row there would drop the row (bn-1mdh).
struct Follow {
    feed: Feed,
    seen: SharedSeen,
}

impl ItemSink for Follow {
    fn send(&mut self, item: Value) -> Result<(), StreamClosed> {
        let kind = item.get("item").and_then(Value::as_str);
        if kind == Some("gap") {
            // A gap item reloads through the snapshot, which takes the lock.
            return self.feed.send(item);
        }
        let flow = (kind == Some("flow"))
            .then(|| item.get("id").and_then(Value::as_u64))
            .flatten();
        let mut seen = lock(&self.seen);
        if let Some(id) = flow
            && !seen.insert(id)
        {
            drop(seen);
            return if self.feed.is_closed() {
                Err(StreamClosed)
            } else {
                Ok(())
            };
        }
        let sent = self.feed.send(item);
        drop(seen);
        sent
    }
}

/// One TUI attached to an engine. Dropping it detaches: the registration
/// and the flow stream end and their threads are joined.
#[derive(Debug)]
pub struct Attachment {
    endpoint: Endpoint,
    client: String,
    selection: Selection,
    filter: TailFilter,
    stop: Arc<AtomicBool>,
    feed: Feed,
    plugs: [Arc<Plug>; 2],
    threads: Vec<JoinHandle<()>>,
}

impl Attachment {
    /// Registers with the engine at `endpoint` and starts following its
    /// flows into `feed` (its snapshot is set here).
    ///
    /// # Errors
    ///
    /// The engine cannot be reached, refused the registration, or did not
    /// give a client ID within [`ATTACH_TIMEOUT`].
    pub fn start(endpoint: Endpoint, feed: Feed) -> Result<Self, CommandError> {
        Self::start_with(endpoint, feed, None)
    }

    /// As [`Attachment::start`], with the flow stream following `filter`
    /// from its first load (bn-2dne: the TUI starts with noise hidden
    /// beneath no filter, `noise:none`, so the first load needs no restart).
    ///
    /// # Errors
    ///
    /// As [`Attachment::start`].
    pub fn start_with(
        endpoint: Endpoint,
        feed: Feed,
        filter: Option<String>,
    ) -> Result<Self, CommandError> {
        let stop = Arc::new(AtomicBool::new(false));
        let plugs = [Arc::new(Plug::default()), Arc::new(Plug::default())];
        let mut threads = Vec::new();

        // The registration.
        let (mut conn, handle) = endpoint.dial()?;
        plugs[0].set(handle);
        let (tx, rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel::<Result<Envelope, CommandError>>();
        threads.push(spawn("teapot-tui-attach", move || {
            let result = conn.call(
                clients_api::ATTACH,
                &json!({}),
                Confirmation::None,
                &mut FirstItem(Some(tx)),
            );
            let _ = done_tx.send(result);
        })?);
        let first = rx.recv_timeout(ATTACH_TIMEOUT).map_err(|_| {
            plugs[0].pull();
            match done_rx.try_recv() {
                Ok(Err(e)) => e,
                _ => CommandError::system(
                    "attach-failed",
                    "the engine did not give this TUI a client ID",
                )
                .with_fix("teapot proxy status"),
            }
        })?;
        let client = serde_json::from_value::<Attached>(first)
            .map_err(|e| CommandError::system("malformed-reply", format!("clients attach: {e}")))?
            .client;

        // The selection.
        let selection = Selection::default();
        {
            let (selection, endpoint, client) =
                (selection.clone(), endpoint.clone(), client.clone());
            threads.push(spawn("teapot-tui-selection", move || {
                selection.publish_loop(&endpoint, &client);
            })?);
        }

        // The flows, under the applied filter.
        let filter = TailFilter {
            text: Arc::new(Mutex::new(filter.filter(|t| !t.trim().is_empty()))),
            restart: Arc::default(),
            plug: Arc::clone(&plugs[1]),
        };
        let seen = SharedSeen::default();
        {
            let (endpoint, feed, stop, filter, seen) = (
                endpoint.clone(),
                feed.clone(),
                Arc::clone(&stop),
                filter.clone(),
                Arc::clone(&seen),
            );
            threads.push(spawn("teapot-tui-scope", move || {
                watch_scope(&endpoint, &feed, &stop, &filter, &seen);
            })?);
        }
        feed.set_snapshot(TrackedSnapshot {
            inner: SocketSnapshot::filtered(endpoint.clone(), filter.clone()),
            seen: Arc::clone(&seen),
        });
        {
            let (endpoint, feed, stop, filter) = (
                endpoint.clone(),
                feed.clone(),
                Arc::clone(&stop),
                filter.clone(),
            );
            threads.push(spawn("teapot-tui-flows", move || {
                follow(&endpoint, &feed, &stop, &filter, &seen);
            })?);
        }
        tracing::info!(client = %client, socket = %endpoint.socket.display(), "attached");
        Ok(Self {
            endpoint,
            client,
            selection,
            filter,
            stop,
            feed,
            plugs,
            threads,
        })
    }

    /// This TUI's client ID (`tui-1`).
    #[must_use]
    pub fn client(&self) -> &str {
        &self.client
    }

    /// The engine this TUI is attached to.
    #[must_use]
    pub const fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// The selection handle `@sel` reads.
    #[must_use]
    pub fn selection(&self) -> Selection {
        self.selection.clone()
    }

    /// The filter the flow stream follows; [`App::follow_filter`] keeps it
    /// equal to the filter bar's applied filter.
    #[must_use]
    pub fn tail_filter(&self) -> TailFilter {
        self.filter.clone()
    }

    /// The command client for keys, the palette and the `:` line.
    #[must_use]
    pub fn command_client(&self) -> AttachedClient {
        AttachedClient::new(self.endpoint.clone(), self.client.clone())
            .with_selection(self.selection.clone())
    }

    /// Detaches now (as dropping does).
    pub fn detach(self) {
        drop(self);
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.feed.close();
        self.selection.close();
        for plug in &self.plugs {
            plug.pull();
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) -> Result<JoinHandle<()>, CommandError> {
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(f)
        .map_err(|e: io::Error| CommandError::system("thread-failed", e.to_string()))
}

/// How often the scope is looked at for a change.
const SCOPE_POLL: Duration = Duration::from_millis(1000);

/// Rows say whether they are in scope (`in_scope`, as the engine answered
/// when it made them), so when the scope changes, from the CLI or from this
/// TUI, the rows already in the view store are stale: reload them through
/// the snapshot path (`Feed::replace`) so they are marked again (bn-2lre).
fn watch_scope(
    endpoint: &Endpoint,
    feed: &Feed,
    stop: &AtomicBool,
    filter: &TailFilter,
    seen: &Mutex<Seen>,
) {
    let snapshot = SocketSnapshot::filtered(endpoint.clone(), filter.clone());
    let mut last: Option<Value> = None;
    while !stop.load(Ordering::Relaxed) && !feed.is_closed() {
        let now = endpoint
            .call("scope.list", &json!({}), Confirmation::None, &mut NoItems)
            .ok()
            .map(|e| e.value);
        if let Some(now) = now {
            // The first look reloads too: the scope may have changed since
            // the flow stream's first reload.
            if last.as_ref().is_none_or(|before| *before != now)
                && let Err(e) = reconcile(feed, &snapshot, seen)
            {
                tracing::warn!(error = %e, "the flow view was not reloaded after a scope change");
            }
            last = Some(now);
        }
        // Sleep in small steps, so detaching does not wait a whole poll.
        let mut slept = Duration::ZERO;
        while slept < SCOPE_POLL && !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(20));
            slept += Duration::from_millis(20);
        }
    }
}

/// The flow stream: reload, follow, and on any end reconnect, until
/// stopped.
fn follow(
    endpoint: &Endpoint,
    feed: &Feed,
    stop: &Arc<AtomicBool>,
    filter: &TailFilter,
    seen: &SharedSeen,
) {
    let snapshot = SocketSnapshot::filtered(endpoint.clone(), filter.clone());
    let mut warned = false;
    while !stop.load(Ordering::Relaxed) && !feed.is_closed() {
        filter.restart.store(false, Ordering::Relaxed);
        match follow_once(endpoint, feed, &snapshot, &filter.plug, seen) {
            Ok(()) => warned = false,
            Err(e) => {
                if !warned {
                    tracing::warn!(error = %e, "the flow stream from the engine ended; reconnecting");
                    warned = true;
                }
            }
        }
        if stop.load(Ordering::Relaxed) {
            return;
        }
        // A new filter starts over at once; anything else waits a little.
        if !filter.restart.load(Ordering::Relaxed) {
            thread::sleep(RECONNECT);
        }
    }
}

fn follow_once(
    endpoint: &Endpoint,
    feed: &Feed,
    snapshot: &SocketSnapshot,
    plug: &Plug,
    seen: &SharedSeen,
) -> Result<(), CommandError> {
    let (mut conn, handle) = endpoint.dial()?;
    plug.set(handle);
    // bn-2dne: a filter set before the plug had this connection (the noise
    // hiding is set at start-up) could not kick it: start over now, so the
    // store never keeps rows the new filter hides.
    if snapshot
        .filter
        .as_ref()
        .is_some_and(|f| f.restart.load(Ordering::Relaxed))
    {
        return Ok(());
    }
    // What is stored now, then everything after it. The engine's tail waits
    // for the writer's commits before it replays (bn-hg6e), so a flow that
    // finished just before the connect is not lost and needs no second load;
    // a flow paused between this load and the tail's subscription comes as
    // a `held` notice at the tail's start (bn-1mdh).
    reconcile(feed, snapshot, seen)?;
    let args = FlowsTailArgs {
        filter: snapshot.terms(),
        since: Some(feed.resume_since().unwrap_or(0).to_string()),
        recover: true,
        // bn-s1oc: a pause, resume or drop reaches the view at once.
        intercept: true,
        ..FlowsTailArgs::default()
    };
    let args =
        serde_json::to_value(&args).map_err(|e| CommandError::system("internal", e.to_string()))?;
    let gap_feed = feed.clone();
    let mut on_gap = move |dropped: u64| {
        gap_feed.gap(&TailGap {
            missed: dropped,
            first: None,
            last: None,
            command: None,
        });
    };
    let mut sink = Follow {
        feed: feed.clone(),
        seen: Arc::clone(seen),
    };
    let result = conn.invoke_observing(
        "flows.tail",
        &args,
        Confirmation::None,
        &mut sink,
        &mut on_gap,
    );
    match result {
        Ok(Ok(_)) | Err(ClientError::StreamClosed) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(e) => Err(e.into()),
    }
}

impl App {
    /// bn-1nb: `@sel` follows `selection` from now on.
    #[must_use]
    pub fn with_selection(mut self, selection: Selection) -> Self {
        self.selection = Some(selection);
        self
    }

    /// bn-1nb: the flow stream follows the filter bar's applied filter
    /// through `filter` ([`Attachment::tail_filter`]).
    #[must_use]
    pub fn with_tail_filter(mut self, filter: TailFilter) -> Self {
        // bn-2dne: with noise hidden beneath the user's filter.
        filter.set(self.effective_filter());
        self.tail_filter = Some((filter, self.filter().generation()));
        self
    }

    /// bn-1nb: when the filter bar applied a new filter (its generation
    /// changed), the flow stream restarts `flows tail` with its text, or
    /// with no filter when none is applied. `App::update` calls it after
    /// every message; it never blocks.
    pub fn follow_filter(&mut self) {
        let generation = self.filter().generation();
        // bn-2dne: the stream follows the filter with noise hidden beneath
        // it; `set` ignores the same text, so a toggle restarts it and
        // nothing else does.
        let wanted = self.effective_filter();
        if let Some((filter, followed)) = &mut self.tail_filter {
            *followed = generation;
            filter.set(wanted);
        }
    }

    /// bn-1nb: the flow with the cursor is now `flow`: what `@sel` means
    /// for this TUI. The flow table (bn-3gx) calls it when its cursor
    /// moves; it never blocks.
    pub fn publish_selection(&self, flow: Option<u64>) {
        if let Some(selection) = &self.selection {
            selection.set(flow);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::Bridge;
    use teapot_api::commands::flows::{TailIntercept, TailItem};

    /// A snapshot that reads nothing, and returns only once released: a
    /// reload that read the engine before the flow was paused.
    struct Held {
        entered: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
    }

    impl Snapshot for Held {
        fn newest(&self, _limit: usize) -> Result<Vec<FlowRow>, CommandError> {
            let _ = self.entered.send(());
            let _ = lock(&self.release).recv();
            Ok(Vec::new())
        }
    }

    fn paused_notice(id: u64) -> Value {
        let row: FlowRow = serde_json::from_value(json!({
            "id": id, "state": "intercepted", "started_at": "2026-11-20T10:00:00Z",
            "websocket": false, "method": "POST", "scheme": "http", "host": "127.0.0.1",
            "port": 80, "path": "/v1/orders", "in_scope": false, "origin": "proxy",
        }))
        .expect("a row");
        serde_json::to_value(TailItem::Intercept(TailIntercept {
            hold: Some(1),
            flow: Some(id),
            change: "held".to_owned(),
            direction: Some("request".to_owned()),
            release: None,
            row: Some(Box::new(row)),
        }))
        .expect("an item")
    }

    /// bn-1mdh: a command naming `@sel` is not sent before the engine has
    /// the selection the TUI made last; one that names none is not held.
    #[test]
    fn a_command_on_sel_waits_for_the_selection_to_reach_the_engine() {
        let endpoint = Endpoint {
            socket: PathBuf::from("/nonexistent/teapot-bn-1mdh.sock"),
            project: ProjectKey::parse("0123456789abcdef0123456789abcdef").expect("key"),
            instance: "test".to_owned(),
        };
        let selection = Selection::default();
        let client =
            AttachedClient::new(endpoint, "tui-1".to_owned()).with_selection(selection.clone());
        let call = |args: Value| Call {
            command: "flows.replay".to_owned(),
            args,
            confirmation: Confirmation::None,
        };
        // Nothing to wait for: the call is made (and fails to connect).
        selection.set(Some(5));
        let mut other = client.clone();
        assert!(
            other
                .invoke(&call(json!({"flow": "12"})), &mut NoItems)
                .is_err()
        );
        let (sent, on_sent) = mpsc::channel();
        let waiting = {
            let mut client = client;
            thread::spawn(move || {
                let out = client.invoke(&call(json!({"flow": "@sel"})), &mut NoItems);
                let _ = sent.send(());
                out
            })
        };
        // Not sent while unpublished (a look, not a bound: a call made
        // early would be seen here nearly always).
        assert!(on_sent.recv_timeout(Duration::from_millis(100)).is_err());
        {
            let mut slot = lock(&selection.shared.slot);
            slot.published = slot.version;
        }
        selection.shared.changed.notify_all();
        assert!(
            waiting.join().expect("joined").is_err(),
            "sent, then refused"
        );
    }

    /// bn-1mdh: the scope watcher's reload read the engine before a flow was
    /// paused; the paused flow's notice arrives on the stream while that read
    /// is in flight. The notice waits for the reload, so the reload cannot
    /// replace the store after the paused row went in.
    #[test]
    fn a_reload_in_flight_never_drops_a_paused_row_its_notice_brought() {
        let (bridge, feed) = Bridge::new(10);
        let seen = SharedSeen::default();
        let (entered, on_enter) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let snapshot = Held {
            entered,
            release: Mutex::new(released),
        };
        let reload = {
            let (feed, seen) = (feed.clone(), Arc::clone(&seen));
            thread::spawn(move || reconcile(&feed, &snapshot, &seen))
        };
        on_enter.recv().expect("the reload reads");
        let (sent, on_sent) = mpsc::channel();
        let notice = {
            let mut sink = Follow {
                feed,
                seen: Arc::clone(&seen),
            };
            thread::spawn(move || {
                let out = sink.send(paused_notice(7));
                let _ = sent.send(());
                out
            })
        };
        // Give the notice its chance to go in before the reload ends (as it
        // did before the fix, when it did not wait); not a bound: the
        // assertion below holds either way the threads are scheduled.
        let _ = on_sent.recv_timeout(Duration::from_millis(100));
        release.send(()).expect("release the reload");
        reload.join().expect("reload").expect("reloaded");
        notice.join().expect("notice").expect("sent");
        let rows = bridge.rows();
        assert_eq!(
            rows.iter()
                .map(|r| (r.id, r.state.as_str()))
                .collect::<Vec<_>>(),
            [(7, "intercepted")],
            "the paused row is in the store"
        );
    }
}
