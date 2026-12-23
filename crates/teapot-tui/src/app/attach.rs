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
//! - **the flow stream**: subscribes before paging the newest 100,000 rows,
//!   queues bounded committed change keys, re-reads those keys in batches,
//!   and waits for a writer-ordered fence before reporting the load complete.
//!   A stream gap, full queue, disconnect or filter change restarts the load.
//!   Intercept notices still signal the queue to be re-read.
//! - **the selection**: [`Selection`], a latest-wins slot a thread publishes
//!   with `clients select`, so `@sel` names what this TUI has selected.
//! - **commands**: [`AttachedClient`], a [`CommandClient`] that opens one
//!   connection per call (an idle connection would be closed by the engine;
//!   bn-w1ky2: over `--remote` a short call may run on an idle connection
//!   the [`Dial`] kept, [`Dial::short`]) and binds every bare `@sel` to this TUI (`@sel:tui-1`), so a key that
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
//! bn-1n7m: an [`Endpoint`] with a [`Dial`] reaches the engine another way
//! than its socket (`teapot --remote`: ssh to `teapot engine pipe`). Every
//! connection above then goes through it, with the same handshake and
//! welcome check.
//!
//! Owner: bn-1nb.

use std::collections::{BTreeSet, HashMap};
#[cfg(test)]
use std::collections::{HashSet, VecDeque};
use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::commands::clients::{self as clients_api, Attached};
use teapot_api::commands::flows::{ATTACH_BATCH_CAPABILITY, FlowRow, FlowsListed, FlowsTailArgs};
use teapot_api::registry::{
    ClientKind, CommandError, Confirmation, Envelope, ItemSink, NoItems, StreamClosed,
};
use teapot_api::socket::client::{ClientConfig, ClientError, Connection, StreamHandle};
use teapot_api::socket::dir::ProjectKey;
use teapot_api::socket::handshake::check_welcome;
use teapot_api::socket::protocol::Hello;

use super::App;
use super::client::{Call, Cancel, CommandClient};
use crate::bridge::certified::{CertifiedRows, Ticket};
#[cfg(test)]
use crate::bridge::store::is_final;
use crate::bridge::{Bridge, Feed, Snapshot};

mod trace;

/// How long to wait for the engine to give this TUI its client ID. A hang
/// guard: the engine answers at once.
pub const ATTACH_TIMEOUT: Duration = Duration::from_secs(30);

/// The most rows the store is reloaded with (`flows list` pages of
/// [`teapot_api::commands::flows::MAX_LIST_LIMIT`]).
pub const SNAPSHOT_ROWS: usize = 100_000;

/// How long the flow stream waits before it reconnects.
const RECONNECT: Duration = Duration::from_millis(250);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// bn-1n7m: opens a connection to the engine another way than its socket.
pub trait Dial: Send + Sync + std::fmt::Debug {
    /// A new connection as the TUI, handshaken with `config`'s request and
    /// write timeouts. `opened` gets a handle on the stream before the
    /// handshake, so another thread can shut it down while it waits. The
    /// welcome's project and instance are checked by the caller.
    ///
    /// # Errors
    ///
    /// The connection's error, as the CLI reports it.
    fn dial(
        &self,
        config: &ClientConfig,
        opened: &mut dyn FnMut(StreamHandle),
    ) -> Result<Connection, CommandError>;

    /// bn-w1ky2: a connection for one short request/reply call: one this
    /// dial kept ([`Dial::keep`]) when it has one known healthy, with
    /// `config`'s request and write timeouts, else a new one. `opened` gets
    /// a handle on it either way (for a new one before the handshake). The
    /// default makes a new one. The welcome is checked by the caller.
    ///
    /// # Errors
    ///
    /// As [`Dial::dial`].
    fn short(
        &self,
        config: &ClientConfig,
        opened: &mut dyn FnMut(StreamHandle),
    ) -> Result<Connection, CommandError> {
        self.dial(config, opened)
    }

    /// bn-w1ky2: a connection of [`Dial::short`] whose call succeeded and
    /// whose reply was read whole, given back for a later short call. The
    /// default closes it.
    fn keep(&self, conn: Connection) {
        drop(conn);
    }
}

/// The engine to attach to: its socket and who must answer there.
#[derive(Debug, Clone)]
pub struct Endpoint {
    /// The control socket (with [`Endpoint::via`], only a name for logs).
    pub socket: PathBuf,
    /// The project the engine must serve.
    pub project: ProjectKey,
    /// The engine instance (from the lock or the in-process start); a
    /// different instance answering is refused (`wrong-engine`).
    pub instance: String,
    /// bn-1n7m: how to reach it when not through `socket` (`teapot
    /// --remote`); `None` for the socket.
    pub via: Option<Arc<dyn Dial>>,
}

impl Endpoint {
    /// A handshaken connection checked against this endpoint; `opened` gets
    /// a handle on its stream first.
    fn open(
        &self,
        config: &ClientConfig,
        opened: &mut dyn FnMut(StreamHandle),
    ) -> Result<Connection, CommandError> {
        let conn = if let Some(via) = &self.via {
            via.dial(config, opened)?
        } else {
            let stream = UnixStream::connect(&self.socket).map_err(|source| {
                CommandError::from(ClientError::Connect {
                    path: self.socket.clone(),
                    source,
                })
            })?;
            let handle = stream
                .try_clone()
                .map_err(|e| CommandError::from(ClientError::Io(e)))?;
            opened(StreamHandle::Unix(handle));
            let hello = Hello::new(ClientKind::Tui, Some(self.project.to_string()));
            Connection::handshake(stream, &self.socket, &hello, config)
                .map_err(CommandError::from)?
        };
        check_welcome(conn.welcome(), &self.project, Some(&self.instance))
            .map_err(|e| CommandError::from(ClientError::Handshake(e)))?;
        Ok(conn)
    }

    /// bn-w1ky2: a connection for one short call, its stream registered on
    /// `plug` as [`Endpoint::dial_registered`] registers it, so detach or a
    /// restart can still end the call. Through a [`Dial`] it may be one the
    /// dial kept, and [`Short::call`] gives it back after a success.
    fn short_registered<'a>(
        &'a self,
        plug: &'a Plug,
        restart: &AtomicBool,
    ) -> Result<Short<'a>, CommandError> {
        let mut register = |handle: StreamHandle| {
            plug.set(handle);
            if restart.load(Ordering::Relaxed) {
                plug.kick();
            }
        };
        let Some(via) = &self.via else {
            let conn = self.open(&ClientConfig::default(), &mut register)?;
            return Ok(Short::new(conn, None, plug));
        };
        let conn = via.short(&ClientConfig::default(), &mut register)?;
        let checked = check_welcome(conn.welcome(), &self.project, Some(&self.instance));
        if let Err(e) = checked {
            plug.clear();
            return Err(CommandError::from(ClientError::Handshake(e)));
        }
        Ok(Short::new(conn, Some(via.as_ref()), plug))
    }

    /// Register the stream before the handshake so detach can interrupt it.
    fn dial_registered(
        &self,
        plug: &Plug,
        restart: &AtomicBool,
    ) -> Result<Connection, CommandError> {
        self.open(&ClientConfig::default(), &mut |handle| {
            plug.set(handle);
            if restart.load(Ordering::Relaxed) {
                plug.kick();
            }
        })
    }

    /// A new handshaken connection as the TUI, and a second handle on its
    /// stream, to shut it down from another thread.
    ///
    /// # Errors
    ///
    /// Exit 2 when the engine cannot be reached, is busy, or is not the one
    /// this endpoint names.
    pub fn dial(&self) -> Result<(Connection, StreamHandle), CommandError> {
        let mut handle = None;
        let conn = self.open(&ClientConfig::default(), &mut |h| handle = Some(h))?;
        let handle = match handle {
            Some(handle) => handle,
            None => conn
                .handle()
                .map_err(|e| CommandError::from(ClientError::Io(e)))?,
        };
        Ok((conn, handle))
    }

    /// Runs one call: on a new connection, or through [`Endpoint::via`]
    /// on one it kept (bn-w1ky2, [`Dial::short`]).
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
        self.short_call(&ClientConfig::default(), command, args, confirmation, items)
    }

    fn call_with_timeout(
        &self,
        command: &str,
        args: &Value,
        timeout: Duration,
    ) -> Result<Envelope, CommandError> {
        let config = ClientConfig {
            handshake_timeout: timeout,
            request_timeout: Some(timeout),
            write_timeout: timeout,
        };
        self.short_call(&config, command, args, Confirmation::None, &mut NoItems)
    }

    /// bn-w1ky2: one request/reply call. Through a [`Dial`], the connection
    /// may be one it kept, and it is given back only when the call
    /// succeeded: its reply was read whole. After any error (the command's,
    /// a timeout, a broken or partial frame, a closed connection) it is
    /// closed, never given back.
    fn short_call(
        &self,
        config: &ClientConfig,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
        items: &mut dyn ItemSink,
    ) -> Result<Envelope, CommandError> {
        let Some(via) = &self.via else {
            let mut conn = self.open(config, &mut |_| {})?;
            return conn.call(command, args, confirmation, items);
        };
        let mut conn = via.short(config, &mut |_| {})?;
        check_welcome(conn.welcome(), &self.project, Some(&self.instance))
            .map_err(|e| CommandError::from(ClientError::Handshake(e)))?;
        match conn.invoke(command, args, confirmation, items) {
            Ok(Ok(envelope)) => {
                via.keep(conn);
                Ok(envelope)
            }
            Ok(Err(error)) => Err(error),
            Err(error) => Err(error.into()),
        }
    }
}

/// bn-w1ky2: a connection for one short call, registered on a [`Plug`]
/// ([`Endpoint::short_registered`]). [`Short::call`] runs the call, takes
/// the stream off the plug, and gives the connection back to its [`Dial`]
/// only after a success (the reply read whole); after any error, or when
/// dropped unused, it is closed.
struct Short<'a> {
    conn: Option<Connection>,
    via: Option<&'a dyn Dial>,
    plug: &'a Plug,
    max_frame_bytes: usize,
}

impl<'a> Short<'a> {
    const fn new(conn: Connection, via: Option<&'a dyn Dial>, plug: &'a Plug) -> Self {
        Self {
            conn: Some(conn),
            via,
            plug,
            max_frame_bytes: 0,
        }
    }

    /// Runs the one call ([`Connection::call`]). A second call fails.
    fn call(
        &mut self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
        items: &mut dyn ItemSink,
    ) -> Result<Envelope, CommandError> {
        let mut conn = self.conn.take().ok_or_else(|| {
            CommandError::system("internal", "a short connection carries one call")
        })?;
        // th-1cc7q2: a kept connection carried other calls before; only
        // this call's frames are its own.
        conn.reset_max_frame_bytes();
        let result = conn.invoke(command, args, confirmation, items);
        self.max_frame_bytes = conn.max_frame_bytes();
        // Off the plug first: a kick from now on cannot reach a connection
        // given back for another call. One that came before hung it up, and
        // it is not kept.
        self.plug.clear();
        match result {
            Ok(Ok(envelope)) => {
                if let Some(via) = self.via {
                    via.keep(conn);
                }
                Ok(envelope)
            }
            Ok(Err(error)) => Err(error),
            Err(error) => Err(error.into()),
        }
    }

    /// The largest frame its call read ([`Connection::max_frame_bytes`]).
    const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }
}

impl Drop for Short<'_> {
    fn drop(&mut self) {
        if self.conn.is_some() {
            self.plug.clear();
        }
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
            let next_after = next_page_after(&envelope)?;
            let listed: FlowsListed = teapot_api::registry::from_wire(envelope.value)
                .map_err(|e| CommandError::system("malformed-reply", format!("flows list: {e}")))?;
            let FlowsListed::Rows(mut got) = listed else {
                break;
            };
            got.truncate(want - rows.len());
            rows.append(&mut got);
            after = next_after;
            if after.is_none() {
                break;
            }
        }
        rows.reverse();
        Ok(rows)
    }
}

/// The paging advice is part of the completeness proof. An advertised next
/// page whose cursor cannot be recovered is not the same as the last page.
fn next_page_after(envelope: &Envelope) -> Result<Option<String>, CommandError> {
    let mut advice = envelope.advice.iter().filter(|a| a.kind == "next-page");
    let Some(next) = advice.next() else {
        return Ok(None);
    };
    if advice.next().is_some() {
        return Err(CommandError::system(
            "malformed-reply",
            "flows list returned duplicate next-page advice",
        ));
    }
    let cursor = next
        .message
        .strip_prefix("after ")
        .filter(|cursor| !cursor.is_empty())
        .ok_or_else(|| {
            CommandError::system(
                "malformed-reply",
                "flows list returned malformed next-page advice",
            )
        })?;
    Ok(Some(cursor.to_owned()))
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
        if clients_api::bind_selection(&mut args, &call.command, &self.client) > 0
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
    /// nothing; a job started with `--wait` ends).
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
    use teapot_api::socket::client::remote_reason;
    use teapot_api::socket::protocol::reason;
    matches!(
        error.reason(),
        reason::ENGINE_UNREACHABLE
            | reason::CONNECTION_LOST
            | reason::ENGINE_STOPPING
            // bn-1n7m: the remote pipe found no engine.
            | remote_reason::ENGINE_NOT_RUNNING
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
    fn publish_loop(&self, endpoint: &Endpoint, client: &str, stop: &AtomicBool, plug: &Plug) {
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
            let sent = endpoint.short_registered(plug, stop).and_then(|mut conn| {
                conn.call(
                    clients_api::SELECT,
                    &json!({"id": client, "flow": flow}),
                    Confirmation::None,
                    &mut NoItems,
                )
            });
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
struct Plug(Mutex<(Option<StreamHandle>, bool)>);

impl Plug {
    fn set(&self, stream: StreamHandle) {
        let mut plug = lock(&self.0);
        if plug.1 {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        } else {
            plug.0 = Some(stream);
        }
    }

    /// bn-w1ky2: forgets the current stream without shutting it down: its
    /// call is over, and the connection may be given back for another.
    fn clear(&self) {
        lock(&self.0).0 = None;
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
    batch_changes: bool,
    restart: Arc<AtomicBool>,
    plug: Arc<Plug>,
    page_plug: Arc<Plug>,
    certified: Arc<Mutex<CertifiedRows>>,
    certification_enabled: Arc<AtomicBool>,
    scope_known: Arc<AtomicBool>,
    active: Arc<Mutex<Option<Arc<ChangeState>>>>,
    generation: Arc<Mutex<u64>>,
    source: Arc<Mutex<Option<Arc<CertifiedSource>>>>,
    /// Why the engine ended itself, when it said so (bn-2025i).
    ended: Arc<OnceLock<String>>,
}

/// The display state needed to restart its follower without owning the source.
#[derive(Debug)]
struct ScopeRestart {
    generation: Arc<Mutex<u64>>,
    restart: Arc<AtomicBool>,
    plug: Arc<Plug>,
    page_plug: Arc<Plug>,
}

impl ScopeRestart {
    fn after_invalidation(&self, invalidate: impl FnOnce()) {
        // Match publication's lock order: display generation, then source cache.
        let mut generation = lock(&self.generation);
        invalidate();
        *generation = generation.wrapping_add(1);
        self.restart.store(true, Ordering::Relaxed);
        drop(generation);
        self.plug.kick();
        self.page_plug.kick();
    }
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
            let mut generation = lock(&self.generation);
            let mut certified = lock(&self.certified);
            *now = text;
            *generation = generation.wrapping_add(1);
            self.restart.store(true, Ordering::Relaxed);
            certified.invalidate();
            drop(now);
            drop(certified);
            drop(generation);
        }
        self.plug.kick();
        self.page_plug.kick();
    }

    /// The text followed now.
    #[must_use]
    pub fn get(&self) -> Option<String> {
        lock(&self.text).clone()
    }

    /// The opt-in certified source for a local refilter. Enabling it takes
    /// effect on the next complete unfiltered load.
    #[must_use]
    pub fn certified_rows(&self) -> Arc<Mutex<CertifiedRows>> {
        Arc::clone(&self.certified)
    }

    /// The optional source used by the local refilter worker.
    #[must_use]
    pub fn source(&self) -> Option<Arc<CertifiedSource>> {
        lock(&self.source).clone()
    }

    /// Enable source certification and reload through a fresh stream/fence.
    pub fn enable_certified_rows(&self) {
        let mut generation = lock(&self.generation);
        lock(&self.certified).enable();
        self.certification_enabled.store(true, Ordering::Release);
        self.restart.store(true, Ordering::Relaxed);
        *generation = generation.wrapping_add(1);
        drop(generation);
        self.plug.kick();
        self.page_plug.kick();
    }

    /// The `filter` argument of `flows list` and `flows tail`.
    fn terms(&self) -> Vec<String> {
        self.get().into_iter().collect()
    }

    fn scope_restart(&self) -> ScopeRestart {
        ScopeRestart {
            generation: Arc::clone(&self.generation),
            restart: Arc::clone(&self.restart),
            plug: Arc::clone(&self.plug),
            page_plug: Arc::clone(&self.page_plug),
        }
    }

    fn observe_scope(
        &self,
        last: &mut Option<Value>,
        now: Option<Value>,
        display: Option<&ScopeRestart>,
    ) {
        if *last == now {
            return;
        }
        let invalidate = || {
            let mut generation = lock(&self.generation);
            let mut certified = lock(&self.certified);
            self.restart.store(true, Ordering::Relaxed);
            *generation = generation.wrapping_add(1);
            drop(generation);
            self.scope_known.store(now.is_some(), Ordering::Release);
            certified.invalidate();
        };
        if let Some(display) = display.filter(|_| last.is_some()) {
            // This display may already have published rows from the old scope.
            display.after_invalidation(invalidate);
        } else {
            invalidate();
        }
        *last = now;
        self.plug.kick();
        self.page_plug.kick();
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
#[cfg(test)]
struct Seen {
    ids: HashSet<u64>,
    order: VecDeque<u64>,
}

/// The most IDs [`Seen`] keeps.
#[cfg(test)]
const SEEN_MAX: usize = 2 * SNAPSHOT_ROWS;

#[cfg(test)]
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

#[cfg(test)]
type SharedSeen = Arc<Mutex<Seen>>;

/// Reloads the store from the engine, with no flow item or intercept notice
/// committed in between (the tail's sink waits for the lock).
#[cfg(test)]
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
#[cfg(test)]
struct Follow {
    feed: Feed,
    seen: SharedSeen,
}

#[cfg(test)]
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
    plugs: [Arc<Plug>; 5],
    threads: Vec<JoinHandle<()>>,
}

/// An independent, bounded, unfiltered source that stays subscribed while a
/// display filter changes. It is opt-in: ordinary attachments pay no cost.
#[derive(Debug)]
pub struct CertifiedSource {
    // Keeps the source feed alive. The display has its own bridge.
    _bridge: Bridge,
    feed: Feed,
    filter: TailFilter,
    stop: Arc<AtomicBool>,
    scope_plug: Arc<Plug>,
    endpoint: Endpoint,
    fence_lock: Mutex<()>,
    threads: Vec<JoinHandle<()>>,
}

impl CertifiedSource {
    /// Start the source using the same bounded snapshot and ordered-fence
    /// protocol as an attachment. No ticket exists until it has settled.
    ///
    /// # Errors
    ///
    /// The engine lacks the attach capability or a worker cannot be started.
    pub fn start(endpoint: Endpoint) -> Result<Self, CommandError> {
        Self::start_with_display(endpoint, None)
    }

    fn start_with_display(
        endpoint: Endpoint,
        display: Option<ScopeRestart>,
    ) -> Result<Self, CommandError> {
        let batch_changes = verify_attach_capability(&endpoint)?;
        let (bridge, feed) = Bridge::new(SNAPSHOT_ROWS);
        let stop = Arc::new(AtomicBool::new(false));
        let scope_plug = Arc::new(Plug::default());
        let filter = TailFilter {
            text: Arc::default(),
            batch_changes,
            restart: Arc::default(),
            plug: Arc::new(Plug::default()),
            page_plug: Arc::new(Plug::default()),
            certified: Arc::new(Mutex::new(CertifiedRows::new(SNAPSHOT_ROWS))),
            certification_enabled: Arc::new(AtomicBool::new(true)),
            scope_known: Arc::new(AtomicBool::new(false)),
            active: Arc::default(),
            generation: Arc::default(),
            source: Arc::default(),
            ended: Arc::default(),
        };
        lock(&filter.certified).enable();
        let scope = {
            let (endpoint, feed, stop, filter, plug) = (
                endpoint.clone(),
                feed.clone(),
                Arc::clone(&stop),
                filter.clone(),
                Arc::clone(&scope_plug),
            );
            spawn("teapot-certified-scope", move || {
                watch_scope(&endpoint, &feed, &stop, &filter, &plug, display.as_ref());
            })?
        };
        let stream = {
            let (endpoint, feed, stream_stop, filter) = (
                endpoint.clone(),
                feed.clone(),
                Arc::clone(&stop),
                filter.clone(),
            );
            match spawn("teapot-certified-flows", move || {
                follow(&endpoint, &feed, &stream_stop, &filter);
            }) {
                Ok(thread) => thread,
                Err(error) => {
                    stop.store(true, Ordering::Relaxed);
                    scope_plug.pull();
                    let _ = scope.join();
                    return Err(error);
                }
            }
        };
        Ok(Self {
            _bridge: bridge,
            feed,
            filter,
            stop,
            scope_plug,
            endpoint,
            fence_lock: Mutex::new(()),
            threads: vec![scope, stream],
        })
    }

    /// Ask the writer for a fence and return a settled source through it.
    /// Call from a worker, not the UI thread. `None` means use the server path.
    #[must_use]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the pending lock must be held across condition checks and the condvar wait"
    )]
    pub fn fenced_ticket(&self, timeout: Duration) -> Option<Ticket> {
        if timeout.is_zero() {
            return None;
        }
        let Ok(_exclusive) = self.fence_lock.try_lock() else {
            return None;
        };
        let active = lock(&self.filter.active).clone()?;
        let token = format!(
            "cert-{}-{}",
            std::process::id(),
            NEXT_FENCE.fetch_add(1, Ordering::Relaxed)
        );
        {
            let mut state = lock(&active.pending);
            if state.invalid || state.loading || !lock(&self.filter.certified).is_ready() {
                return None;
            }
            state.fence = Some(token.clone());
            state.fence_seq = None;
        }
        let started = Instant::now();
        self.endpoint
            .call_with_timeout("flows.list", &json!({"fence": token}), timeout)
            .ok()?;
        let mut state = lock(&active.pending);
        loop {
            if state.invalid || self.stop.load(Ordering::Relaxed) {
                return None;
            }
            let ticket = if state.ready_through_fence() && state.rows.is_empty() && !state.loading {
                lock(&self.filter.certified).ticket()
            } else {
                None
            };
            if let Some(ticket) = ticket {
                return Some(ticket);
            }
            let remaining = timeout.checked_sub(started.elapsed())?;
            let (next, result) = active
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            state = next;
            if result.timed_out() {
                return None;
            }
        }
    }

    /// Publish while both the display generation and the source ticket are
    /// still current. The caller must update its generation under this same
    /// mutex whenever the display filter changes.
    pub fn publish_if_current(
        &self,
        ticket: &Ticket,
        generation: &Mutex<u64>,
        expected: u64,
        publish: impl FnOnce(),
    ) -> bool {
        let generation = lock(generation);
        let cache = lock(&self.filter.certified);
        if *generation != expected || !cache.valid(ticket) {
            return false;
        }
        publish();
        drop(cache);
        drop(generation);
        true
    }
}

impl Drop for CertifiedSource {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.feed.close();
        self.filter.plug.pull();
        self.filter.page_plug.pull();
        self.scope_plug.pull();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        lock(&self.filter.certified).invalidate();
    }
}

/// Owns every resource acquired during startup until Attachment takes over.
struct Starting {
    stop: Arc<AtomicBool>,
    feed: Feed,
    selection: Selection,
    plugs: [Arc<Plug>; 5],
    threads: Vec<JoinHandle<()>>,
    armed: bool,
}

impl Drop for Starting {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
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

/// Verify the required attach protocol and read its optional batching capability.
fn verify_attach_capability(endpoint: &Endpoint) -> Result<bool, CommandError> {
    let capability = endpoint.call(
        "flows.list",
        &json!({"fence": teapot_api::commands::flows::ATTACH_CAPABILITY}),
        Confirmation::None,
        &mut NoItems,
    );
    match capability {
        Ok(reply)
            if reply
                .advice
                .iter()
                .any(|advice| advice.kind == "attach-protocol-v1") =>
        {
            Ok(reply
                .advice
                .iter()
                .any(|advice| advice.kind == ATTACH_BATCH_CAPABILITY))
        }
        Err(error) if error.reason() != teapot_api::registry::reason::INVALID_ARGUMENTS => {
            Err(error)
        }
        _ => Err(CommandError::system(
            "attach-protocol-unsupported",
            "the engine does not support bounded TUI attach; restart it with the same teapot build",
        )),
    }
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
    #[expect(
        clippy::too_many_lines,
        reason = "attachment starts the cooperating workers together"
    )]
    pub fn start_with(
        endpoint: Endpoint,
        feed: Feed,
        filter: Option<String>,
    ) -> Result<Self, CommandError> {
        let batch_changes = verify_attach_capability(&endpoint)?;
        let stop = Arc::new(AtomicBool::new(false));
        let plugs: [Arc<Plug>; 5] = std::array::from_fn(|_| Arc::new(Plug::default()));
        let selection = Selection::default();
        let mut starting = Starting {
            stop: Arc::clone(&stop),
            feed: feed.clone(),
            selection: selection.clone(),
            plugs: plugs.clone(),
            threads: Vec::new(),
            armed: true,
        };

        // The registration.
        let (mut conn, handle) = endpoint.dial()?;
        plugs[0].set(handle);
        let (tx, rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel::<Result<Envelope, CommandError>>();
        starting.threads.push(spawn("teapot-tui-attach", move || {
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
        let client = teapot_api::registry::from_wire::<Attached>(first)
            .map_err(|e| CommandError::system("malformed-reply", format!("clients attach: {e}")))?
            .client;

        // The selection.
        {
            let (selection, endpoint, client, stop, plug) = (
                selection.clone(),
                endpoint.clone(),
                client.clone(),
                Arc::clone(&stop),
                Arc::clone(&plugs[3]),
            );
            starting
                .threads
                .push(spawn("teapot-tui-selection", move || {
                    selection.publish_loop(&endpoint, &client, &stop, &plug);
                })?);
        }

        // The flows, under the applied filter.
        let filter = TailFilter {
            text: Arc::new(Mutex::new(filter.filter(|t| !t.trim().is_empty()))),
            batch_changes,
            restart: Arc::default(),
            plug: Arc::clone(&plugs[1]),
            page_plug: Arc::clone(&plugs[2]),
            certified: Arc::new(Mutex::new(CertifiedRows::new(SNAPSHOT_ROWS))),
            certification_enabled: Arc::new(AtomicBool::new(false)),
            scope_known: Arc::new(AtomicBool::new(false)),
            active: Arc::default(),
            generation: Arc::default(),
            source: Arc::default(),
            ended: Arc::default(),
        };
        {
            let (endpoint, feed, stop, filter, plug) = (
                endpoint.clone(),
                feed.clone(),
                Arc::clone(&stop),
                filter.clone(),
                Arc::clone(&plugs[4]),
            );
            starting.threads.push(spawn("teapot-tui-scope", move || {
                watch_scope(&endpoint, &feed, &stop, &filter, &plug, None);
            })?);
        }
        {
            let (endpoint, feed, stop, filter) = (
                endpoint.clone(),
                feed.clone(),
                Arc::clone(&stop),
                filter.clone(),
            );
            starting.threads.push(spawn("teapot-tui-flows", move || {
                follow(&endpoint, &feed, &stop, &filter);
            })?);
        }
        tracing::info!(client = %client, socket = %endpoint.socket.display(), "attached");
        let threads = std::mem::take(&mut starting.threads);
        starting.armed = false;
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

    /// Start an independent certified source for local head-field refilters.
    /// If it cannot be established, the existing server-filtered path remains available.
    ///
    /// # Errors
    ///
    /// The source capability check or worker startup fails.
    pub fn enable_local_refilter(&self) -> Result<(), CommandError> {
        if lock(&self.filter.source).is_none() {
            let source = Arc::new(CertifiedSource::start_with_display(
                self.endpoint.clone(),
                Some(self.filter.scope_restart()),
            )?);
            *lock(&self.filter.source) = Some(source);
        }
        Ok(())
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
    plug: &Plug,
    display: Option<&ScopeRestart>,
) {
    let mut last: Option<Value> = None;
    while !stop.load(Ordering::Relaxed) && !feed.is_closed() {
        let now = endpoint
            .short_registered(plug, stop)
            .and_then(|mut conn| {
                conn.call("scope.list", &json!({}), Confirmation::None, &mut NoItems)
            })
            .ok()
            .map(|e| e.value);
        filter.observe_scope(&mut last, now, display);
        // Sleep in small steps, so detaching does not wait a whole poll.
        let mut slept = Duration::ZERO;
        while slept < SCOPE_POLL && !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(20));
            slept += Duration::from_millis(20);
        }
    }
}

/// A bounded set of keys collected until their current rows can be re-read.
const PENDING_MAX: usize = 100_000;
const LOOKUP_BATCH: usize = 64;
static NEXT_FENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Default)]
struct PendingChanges {
    loading: bool,
    invalid: bool,
    watermark: u64,
    last_seq: u64,
    rows: HashMap<u64, u64>,
    order: BTreeSet<(u64, u64)>,
    fence: Option<String>,
    fence_seq: Option<u64>,
    received: u64,
}

impl PendingChanges {
    fn ready_through_fence(&self) -> bool {
        self.fence_seq
            .is_some_and(|fence| self.order.first().is_none_or(|(seq, _)| *seq > fence))
    }
}

#[derive(Debug, Default)]
struct ChangeState {
    pending: Mutex<PendingChanges>,
    changed: Condvar,
    trace: Option<trace::Trace>,
}

impl ChangeState {
    fn invalidate(&self, filter: &TailFilter) {
        let mut state = lock(&self.pending);
        lock(&filter.certified).invalidate();
        state.invalid = true;
        drop(state);
        self.changed.notify_all();
    }
}

/// Read one bounded page at a time. The change sink stays active in the
/// calling thread; it never waits for the socket page query.
#[expect(
    clippy::too_many_lines,
    clippy::significant_drop_tightening,
    clippy::while_immutable_condition,
    reason = "the loader's ordered snapshot, fence and reconciliation form one protocol"
)]
fn load_pages(
    endpoint: &Endpoint,
    feed: &Feed,
    filter: &TailFilter,
    shared: &ChangeState,
) -> Result<(), CommandError> {
    let trace = shared.trace.as_ref();
    let started = trace.map(|_| Instant::now());
    let mut rows = Vec::new();
    let mut after: Option<String> = None;
    let mut page_limit = teapot_api::commands::flows::MAX_LIST_LIMIT;
    let terms = filter.terms();
    let mut complete = terms.is_empty();
    feed.set_loading(Some(0));
    let generation = *lock(&filter.generation);
    // A caller explicitly building this follower's own certificate needs the
    // pagination and fence protocol below, even if another source is ready.
    let local = (!filter.certification_enabled.load(Ordering::Acquire))
        .then(|| filter.source())
        .flatten()
        .and_then(|source| {
            let ticket = source.fenced_ticket(Duration::from_millis(200))?;
            let selected = crate::bridge::certified_filter::narrow(
                terms.first().map_or("", String::as_str),
                &ticket.rows,
            )?;
            Some((source, ticket, selected))
        });
    let mut published = false;
    if let Some((source, ticket, selected)) = local {
        let state = lock(&shared.pending);
        if !state.invalid && !filter.restart.load(Ordering::Relaxed) && !feed.is_closed() {
            published = source.publish_if_current(&ticket, &filter.generation, generation, || {
                feed.replace_rows(selected);
            });
        }
    }
    while !published {
        if lock(&shared.pending).invalid
            || filter.restart.load(Ordering::Relaxed)
            || feed.is_closed()
        {
            return Ok(());
        }
        let mut conn = endpoint.short_registered(&filter.page_plug, &filter.restart)?;
        if filter.restart.load(Ordering::Relaxed) || lock(&shared.pending).invalid {
            filter.page_plug.kick();
            return Ok(());
        }
        let page_started = trace.map(|_| Instant::now());
        let envelope = match conn.call(
            "flows.list",
            &json!({"limit": page_limit, "order": "newest", "after": after, "filter": terms}),
            Confirmation::None,
            &mut NoItems,
        ) {
            Ok(envelope) => envelope,
            Err(_)
                if page_limit > 1
                    && !filter.restart.load(Ordering::Relaxed)
                    && !lock(&shared.pending).invalid =>
            {
                // A page can exceed the transport frame bound when captured
                // request lines are unusually large; retry the same cursor.
                page_limit /= 2;
                continue;
            }
            Err(error) => return Err(error),
        };
        feed.snapshot_page(conn.max_frame_bytes());
        if envelope
            .advice
            .iter()
            .any(|a| matches!(a.kind.as_ref(), "scan-stopped" | "unreadable-flows"))
        {
            complete = false;
        }
        let next_after = next_page_after(&envelope)?;
        let listed: FlowsListed = teapot_api::registry::from_wire(envelope.value)
            .map_err(|e| CommandError::system("malformed-reply", format!("flows list: {e}")))?;
        let FlowsListed::Rows(mut page) = listed else {
            return Err(CommandError::system(
                "malformed-reply",
                "flows list did not return rows",
            ));
        };
        if page.len() > SNAPSHOT_ROWS - rows.len() {
            complete = false;
        }
        page.truncate(SNAPSHOT_ROWS - rows.len());
        rows.append(&mut page);
        if let Some(trace) = trace {
            trace.event(
                "page",
                || json!({"elapsed_us": trace::elapsed_us(page_started), "rows": rows.len()}),
            );
        }
        feed.set_loading(Some(rows.len()));
        after = next_after;
        if rows.len() == SNAPSHOT_ROWS && after.is_some() {
            complete = false;
        }
        if after.is_none() || rows.len() == 100_000 {
            break;
        }
    }
    if !published {
        rows.reverse();
        let state = lock(&shared.pending);
        let current_generation = lock(&filter.generation);
        if state.invalid
            || *current_generation != generation
            || filter.restart.load(Ordering::Relaxed)
            || feed.is_closed()
        {
            return Ok(());
        }
        let rows: Vec<_> = rows.into_iter().map(Arc::new).collect();
        if filter.certification_enabled.load(Ordering::Acquire) {
            let mut certified = lock(&filter.certified);
            if filter.restart.load(Ordering::Relaxed) || !filter.scope_known.load(Ordering::Acquire)
            {
                certified.invalidate();
            } else {
                certified.begin(&rows, complete);
            }
        }
        feed.replace_rows(rows);
        drop(current_generation);
    }
    let mut state = lock(&shared.pending);
    if state.invalid || filter.restart.load(Ordering::Relaxed) || feed.is_closed() {
        return Ok(());
    }
    let fence = format!(
        "{}-{}",
        std::process::id(),
        NEXT_FENCE.fetch_add(1, Ordering::Relaxed)
    );
    state.fence = Some(fence.clone());
    drop(state);
    let fence_started = trace.map(|_| Instant::now());
    let mut conn = endpoint.short_registered(&filter.page_plug, &filter.restart)?;
    conn.call(
        "flows.list",
        &json!({"fence": fence}),
        Confirmation::None,
        &mut NoItems,
    )?;
    let mut lookup_limit = LOOKUP_BATCH;
    loop {
        let mut state = lock(&shared.pending);
        if state.invalid || filter.restart.load(Ordering::Relaxed) || feed.is_closed() {
            return Ok(());
        }
        if state.loading && state.ready_through_fence() {
            state.loading = false;
            if state.rows.is_empty() && filter.certification_enabled.load(Ordering::Acquire) {
                lock(&filter.certified).settle();
            }
            feed.set_loading(None);
            shared.changed.notify_all();
            if let Some(trace) = trace {
                trace.event("settled", || json!({"elapsed_us": trace::elapsed_us(started), "fence_us": trace::elapsed_us(fence_started), "pending": state.rows.len()}));
            }
        }
        if state.rows.is_empty() {
            if !state.loading && filter.certification_enabled.load(Ordering::Acquire) {
                lock(&filter.certified).settle();
                shared.changed.notify_all();
            }
            let (next, _) = shared
                .changed
                .wait_timeout(state, Duration::from_millis(50))
                .unwrap_or_else(PoisonError::into_inner);
            drop(next);
            continue;
        }
        let keys: Vec<_> = state.order.iter().take(lookup_limit).copied().collect();
        let ids: Vec<_> = keys
            .iter()
            .copied()
            .map(|key @ (_, id)| {
                state.order.remove(&key);
                state.rows.remove(&id);
                id
            })
            .collect();
        drop(state);
        let dial_started = trace.map(|_| Instant::now());
        let mut conn = endpoint.short_registered(&filter.page_plug, &filter.restart)?;
        let dial_us = trace::elapsed_us(dial_started);
        if lock(&shared.pending).invalid || filter.restart.load(Ordering::Relaxed) {
            filter.page_plug.kick();
            return Ok(());
        }
        let lookup_started = trace.map(|_| Instant::now());
        let result = conn.call(
            "flows.list",
            &json!({"ids": ids, "filter": terms}),
            Confirmation::None,
            &mut NoItems,
        );
        let envelope = match result {
            Ok(envelope) => envelope,
            Err(error) if lookup_limit > 1 => {
                let mut state = lock(&shared.pending);
                if state.invalid || filter.restart.load(Ordering::Relaxed) {
                    return Err(error);
                }
                for (seq, id) in keys {
                    if let Some(&newer) = state.rows.get(&id) {
                        if seq < newer {
                            state.order.remove(&(newer, id));
                            state.rows.insert(id, seq);
                            state.order.insert((seq, id));
                        }
                    } else {
                        if state.rows.len() == PENDING_MAX {
                            state.invalid = true;
                            return Err(error);
                        }
                        state.rows.insert(id, seq);
                        state.order.insert((seq, id));
                    }
                }
                drop(state);
                lookup_limit /= 2;
                continue;
            }
            Err(error) => return Err(error),
        };
        let listed: FlowsListed = teapot_api::registry::from_wire(envelope.value)
            .map_err(|e| CommandError::system("malformed-reply", format!("flows list: {e}")))?;
        let FlowsListed::Rows(rows) = listed else {
            return Err(CommandError::system(
                "malformed-reply",
                "flow lookup did not return rows",
            ));
        };
        if rows.iter().any(|row| !ids.contains(&row.id)) {
            return Err(CommandError::system(
                "malformed-reply",
                "flow lookup returned an unrequested row",
            ));
        }
        let lookup_us = trace::elapsed_us(lookup_started);
        let state = lock(&shared.pending);
        let current_generation = lock(&filter.generation);
        if state.invalid
            || *current_generation != generation
            || filter.restart.load(Ordering::Relaxed)
            || feed.is_closed()
        {
            return Ok(());
        }
        let apply_started = trace.map(|_| Instant::now());
        let returned = rows.len();
        let rows: Vec<_> = rows.into_iter().map(Arc::new).collect();
        if filter.certification_enabled.load(Ordering::Acquire) {
            lock(&filter.certified).apply(&ids, &rows);
        }
        let final_ids = feed.apply_change_rows(&ids, rows, trace.is_some());
        drop(current_generation);
        let apply_us = trace::elapsed_us(apply_started);
        let (pending, received, loading) = (state.rows.len(), state.received, state.loading);
        shared.changed.notify_all();
        drop(state);
        if let Some(trace) = trace {
            trace.event("batch", || {
                json!({"dial_us": dial_us, "lookup_us": lookup_us, "apply_us": apply_us,
                "pending": pending, "received": received, "loading": loading,
                "requested": ids.len(), "returned": returned, "final_ids": final_ids})
            });
        }
    }
}

struct ChangeFollow {
    endpoint: Endpoint,
    filter: TailFilter,
    feed: Feed,
    state: Arc<ChangeState>,
    loader: Option<JoinHandle<()>>,
}

impl ChangeFollow {
    fn queue_changes(&self, seq: u64, flows: &[u64]) -> Result<(), StreamClosed> {
        let mut state = lock(&self.state.pending);
        if seq < state.watermark || seq < state.last_seq || state.invalid {
            return Err(StreamClosed);
        }
        if self.filter.certification_enabled.load(Ordering::Acquire) {
            lock(&self.filter.certified).changed();
        }
        state.last_seq = seq;
        state.received = state.received.saturating_add(flows.len() as u64);
        for &flow in flows {
            if !state.rows.contains_key(&flow) && state.rows.len() == PENDING_MAX {
                state.invalid = true;
                drop(state);
                if let Some(trace) = &self.state.trace {
                    trace.event("gap", || json!({"source": "pending", "seq": seq}));
                }
                self.feed.source_gap();
                self.filter.page_plug.kick();
                self.state.changed.notify_all();
                return Err(StreamClosed);
            }
            if let std::collections::hash_map::Entry::Vacant(entry) = state.rows.entry(flow) {
                entry.insert(seq);
                state.order.insert((seq, flow));
            }
        }
        drop(state);
        self.state.changed.notify_one();
        Ok(())
    }
}

impl ItemSink for ChangeFollow {
    fn send(&mut self, item: Value) -> Result<(), StreamClosed> {
        use teapot_api::commands::flows::TailItem;
        if self.feed.is_closed() {
            return Err(StreamClosed);
        }
        match teapot_api::registry::from_wire::<TailItem>(item) {
            Ok(TailItem::Ready { watermark }) if self.loader.is_none() => {
                {
                    let mut state = lock(&self.state.pending);
                    state.loading = true;
                    state.watermark = watermark;
                    state.last_seq = watermark;
                }
                if let Some(trace) = &self.state.trace {
                    trace.event("ready", || json!({"watermark": watermark}));
                }
                let (endpoint, feed, filter, state) = (
                    self.endpoint.clone(),
                    self.feed.clone(),
                    self.filter.clone(),
                    Arc::clone(&self.state),
                );
                self.loader = Some(thread::spawn(move || {
                    if let Err(e) = load_pages(&endpoint, &feed, &filter, &state) {
                        tracing::warn!(error = %e, "snapshot page failed; reconnecting");
                        state.invalidate(&filter);
                        filter.plug.kick();
                    }
                }));
            }
            Ok(TailItem::Change { seq, flow }) => self.queue_changes(seq, &[flow])?,
            Ok(TailItem::Changes { seq, flows })
                if !flows.is_empty()
                    && flows.len() <= teapot_api::commands::flows::MAX_CHANGE_BATCH =>
            {
                self.queue_changes(seq, &flows)?;
            }
            Ok(TailItem::Fence { seq, token }) => {
                let mut state = lock(&self.state.pending);
                if seq < state.last_seq || state.invalid {
                    return Err(StreamClosed);
                }
                state.last_seq = seq;
                let ours = state.fence.as_deref() == Some(token.as_str());
                if ours {
                    state.fence_seq = Some(seq);
                }
                drop(state);
                if ours {
                    self.state.changed.notify_all();
                }
            }
            Ok(TailItem::Gap(gap)) => {
                self.state.invalidate(&self.filter);
                if let Some(trace) = &self.state.trace {
                    trace.event("gap", || json!({"source": "bus", "missed": gap.missed}));
                }
                self.feed.source_gap();
                self.filter.page_plug.kick();
                return Err(StreamClosed);
            }
            Ok(TailItem::Intercept(_)) => self.feed.notice_intercept(),
            _ => {
                self.state.invalidate(&self.filter);
                return Err(StreamClosed);
            }
        }
        Ok(())
    }
}

/// The flow stream: reload, follow, and on any end reconnect, until
/// stopped.
fn follow(endpoint: &Endpoint, feed: &Feed, stop: &Arc<AtomicBool>, filter: &TailFilter) {
    let snapshot = SocketSnapshot::filtered(endpoint.clone(), filter.clone());
    let mut warned = false;
    while !stop.load(Ordering::Relaxed) && !feed.is_closed() {
        lock(&filter.certified).invalidate();
        feed.set_loading(Some(0));
        filter.restart.store(false, Ordering::Relaxed);
        let result = follow_once(endpoint, feed, &snapshot, &filter.plug);
        lock(&filter.certified).invalidate();
        match result {
            Ok(()) => warned = false,
            Err(e) => {
                if e.reason() == teapot_api::socket::protocol::reason::STORE_GONE {
                    let _ = filter.ended.set(e.message().to_owned());
                    feed.notice_intercept();
                }
                if !warned {
                    tracing::warn!(error = %e, "the flow stream from the engine ended; reconnecting");
                    warned = true;
                }
            }
        }
        if stop.load(Ordering::Relaxed) {
            return;
        }
        feed.set_loading(Some(0));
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
) -> Result<(), CommandError> {
    let mut conn = endpoint.dial_registered(
        plug,
        &snapshot
            .filter
            .as_ref()
            .ok_or_else(|| CommandError::system("internal", "missing tail filter"))?
            .restart,
    )?;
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
    let filter = snapshot
        .filter
        .as_ref()
        .ok_or_else(|| CommandError::system("internal", "missing tail filter"))?
        .clone();
    let args = FlowsTailArgs {
        filter: snapshot.terms(),
        since: None,
        recover: false,
        // bn-s1oc: a pause, resume or drop reaches the view at once.
        intercept: true,
        watch_changes: true,
        batch_changes: filter.batch_changes,
        ..FlowsTailArgs::default()
    };
    let args =
        serde_json::to_value(&args).map_err(|e| CommandError::system("internal", e.to_string()))?;
    let state = Arc::new(ChangeState {
        trace: trace::Trace::open(filter.certification_enabled.load(Ordering::Acquire)),
        ..ChangeState::default()
    });
    *lock(&filter.active) = Some(Arc::clone(&state));
    let gap_state = Arc::clone(&state);
    let gap_filter = filter.clone();
    let gap_feed = feed.clone();
    let mut on_gap = move |dropped: u64| {
        gap_state.invalidate(&gap_filter);
        if let Some(trace) = &gap_state.trace {
            trace.event("gap", || json!({"source": "socket", "missed": dropped}));
        }
        gap_feed.source_gap();
        gap_filter.page_plug.kick();
        gap_filter.plug.kick();
    };
    let mut sink = ChangeFollow {
        endpoint: endpoint.clone(),
        filter: filter.clone(),
        feed: feed.clone(),
        state: Arc::clone(&state),
        loader: None,
    };
    let result = conn.invoke_observing(
        "flows.tail",
        &args,
        Confirmation::None,
        &mut sink,
        &mut on_gap,
    );
    state.invalidate(&filter);
    if let Some(trace) = &state.trace {
        trace.event(
            "ended",
            || json!({"received": lock(&state.pending).received}),
        );
    }
    *lock(&filter.active) = None;
    filter.page_plug.kick();
    if let Some(loader) = sink.loader.take() {
        let _ = loader.join();
    }
    match result {
        Ok(Ok(_)) | Err(ClientError::StreamClosed) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(e) => Err(e.into()),
    }
}

impl App {
    pub(crate) const fn has_tail_filter(&self) -> bool {
        self.tail_filter.is_some()
    }

    pub(crate) fn certified_source(&self) -> Option<Arc<CertifiedSource>> {
        self.tail_filter
            .as_ref()
            .and_then(|(filter, _)| filter.source())
    }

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
            if let Some(why) = filter.ended.get() {
                self.shell.engine_ended(why);
            }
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
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use teapot_api::commands::flows::{TailIntercept, TailItem};
    use teapot_api::registry::Exit;
    use teapot_api::socket::protocol::{
        ClientFrame, FrameDecoder, MAX_CLIENT_FRAME, MAX_SERVER_FRAME, PROTOCOL_VERSION,
        RequestFrame, ServerFrame, Welcome, decode, encode,
    };
    use teapot_test_support::sock::bounded;

    const TEST_PROJECT: &str = "0123456789abcdef0123456789abcdef";

    fn read_client_frame(stream: &UnixStream, decoder: &mut FrameDecoder) -> ClientFrame {
        // One frame, one bound; writes through `stream` are not bounded.
        let mut reader = bounded(stream.try_clone().expect("clone"));
        loop {
            if let Some(bytes) = decoder.next_frame().expect("frame") {
                break decode::<ClientFrame>(&bytes, MAX_CLIENT_FRAME).expect("decode");
            }
            let mut bytes = [0; 4096];
            let n = reader.read(&mut bytes).expect("read");
            assert!(n > 0, "client disconnected");
            decoder.push(&bytes[..n]).expect("buffer");
        }
    }

    fn fake_welcome(listener: &UnixListener, protocol: u32) -> (UnixStream, FrameDecoder) {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut decoder = FrameDecoder::new(MAX_CLIENT_FRAME);
        assert!(matches!(
            read_client_frame(&stream, &mut decoder),
            ClientFrame::Hello(_)
        ));
        let welcome = ServerFrame::Welcome(Welcome {
            protocol,
            build: "test".into(),
            project: TEST_PROJECT.into(),
            instance: "test".into(),
            pid: 1,
            directory: None,
        });
        stream
            .write_all(&encode(&welcome, MAX_SERVER_FRAME).expect("welcome"))
            .expect("write");
        (stream, decoder)
    }

    fn fake_request(listener: &UnixListener) -> (UnixStream, RequestFrame) {
        let (stream, mut decoder) = fake_welcome(listener, PROTOCOL_VERSION);
        let ClientFrame::Request(request) = read_client_frame(&stream, &mut decoder) else {
            panic!("request")
        };
        (stream, request)
    }

    #[test]
    fn a_stale_version_one_engine_is_refused_with_restart_guidance() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("engine.sock");
        let listener = UnixListener::bind(&path).expect("listen");
        let server = thread::spawn(move || {
            let (_stream, _decoder) = fake_welcome(&listener, 1);
        });
        let (_bridge, feed) = Bridge::new(10);
        let Err(error) = Attachment::start(fake_endpoint(path), feed) else {
            panic!("stale engine was accepted");
        };
        assert_eq!(
            error.reason(),
            teapot_api::socket::protocol::reason::PROTOCOL_MISMATCH
        );
        assert_eq!(error.fix(), Some("teapot proxy stop && teapot proxy start"));
        assert!(
            error
                .message()
                .contains("running engine (build test) speaks 1"),
            "{error}"
        );
        server.join().expect("server");
    }

    #[test]
    fn an_older_engine_without_attach_capability_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("engine.sock");
        let listener = UnixListener::bind(&path).expect("listen");
        let server = thread::spawn(move || {
            let (mut stream, request) = fake_request(&listener);
            assert_eq!(request.command, "flows.list");
            // An older engine ignores the new field and returns a normal list.
            fake_done(&mut stream, &request, &[], None);
        });
        let (_bridge, feed) = Bridge::new(10);
        let Err(error) = Attachment::start(fake_endpoint(path), feed) else {
            panic!("old engine was accepted");
        };
        assert_eq!(error.reason(), "attach-protocol-unsupported");
        server.join().expect("server");
    }

    #[test]
    fn attach_requests_batches_only_when_the_engine_advertises_them() {
        for batched in [false, true] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let path = tmp.path().join("engine.sock");
            let listener = UnixListener::bind(&path).expect("listen");
            let server = thread::spawn(move || {
                let (mut probe, request) = fake_request(&listener);
                assert_eq!(request.command, "flows.list");
                assert_eq!(
                    request.args["fence"],
                    teapot_api::commands::flows::ATTACH_CAPABILITY
                );
                let mut advice = vec![
                    json!({"level": "info", "type": "attach-protocol-v1", "message": "attach"}),
                ];
                if batched {
                    advice.push(json!({"level": "info", "type": ATTACH_BATCH_CAPABILITY, "message": "batches"}));
                }
                fake_done_with_advice(&mut probe, &request, &[], &advice);
                let (mut tail, request) = fake_request(&listener);
                assert_eq!(request.command, "flows.tail");
                assert_eq!(request.args["watch_changes"], true);
                assert_eq!(
                    request.args.get("batch_changes"),
                    batched.then_some(&Value::Bool(true))
                );
                fake_done(&mut tail, &request, &[], None);
            });
            let endpoint = fake_endpoint(path);
            let (_bridge, feed) = Bridge::new(10);
            let mut filter = change_sink(feed.clone(), Arc::default()).filter;
            filter.batch_changes = verify_attach_capability(&endpoint).expect("attach capability");
            let snapshot = SocketSnapshot::filtered(endpoint.clone(), filter.clone());
            follow_once(&endpoint, &feed, &snapshot, &filter.plug).expect("tail");
            server.join().expect("server");
        }
    }

    #[test]
    fn capability_probe_preserves_an_unreachable_engine_error() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (_bridge, feed) = Bridge::new(10);
        let Err(error) = Attachment::start(fake_endpoint(tmp.path().join("missing.sock")), feed)
        else {
            panic!("missing engine was accepted");
        };
        assert_eq!(
            error.reason(),
            teapot_api::socket::protocol::reason::ENGINE_UNREACHABLE
        );
    }

    fn fake_done(
        stream: &mut UnixStream,
        request: &RequestFrame,
        rows: &[FlowRow],
        after: Option<&str>,
    ) {
        let advice = after.map_or_else(Vec::new, |cursor| {
            vec![json!({"level":"info", "type":"next-page", "message":format!("after {cursor}")})]
        });
        fake_done_with_advice(stream, request, rows, &advice);
    }

    fn fake_done_with_advice(
        stream: &mut UnixStream,
        request: &RequestFrame,
        rows: &[FlowRow],
        advice: &[Value],
    ) {
        let frame = ServerFrame::Done {
            id: request.id,
            exit: Exit::Success,
            body: json!({"flows": rows, "advice": advice}),
        };
        stream
            .write_all(&encode(&frame, MAX_SERVER_FRAME).expect("done"))
            .expect("write");
    }

    fn fake_endpoint(path: PathBuf) -> Endpoint {
        Endpoint {
            socket: path,
            project: ProjectKey::parse(TEST_PROJECT).expect("key"),
            instance: "test".into(),
            via: None,
        }
    }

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
        let row: FlowRow = teapot_api::registry::from_wire(json!({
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

    fn change_sink(feed: Feed, state: Arc<ChangeState>) -> ChangeFollow {
        ChangeFollow {
            endpoint: Endpoint {
                socket: PathBuf::from("/unused"),
                project: ProjectKey::parse("0123456789abcdef0123456789abcdef").expect("key"),
                instance: "test".to_owned(),
                via: None,
            },
            filter: TailFilter {
                text: Arc::default(),
                batch_changes: false,
                restart: Arc::default(),
                plug: Arc::default(),
                page_plug: Arc::default(),
                certified: Arc::new(Mutex::new(CertifiedRows::new(SNAPSHOT_ROWS))),
                certification_enabled: Arc::new(AtomicBool::new(true)),
                scope_known: Arc::new(AtomicBool::new(true)),
                active: Arc::default(),
                generation: Arc::default(),
                source: Arc::default(),
                ended: Arc::default(),
            },
            feed,
            state,
            loader: None,
        }
    }

    fn changed(seq: u64, flow: u64) -> Value {
        serde_json::to_value(TailItem::Change { seq, flow }).expect("change")
    }

    fn paused_row(id: u64) -> FlowRow {
        match teapot_api::registry::from_wire::<TailItem>(paused_notice(id)).expect("notice") {
            TailItem::Intercept(notice) => *notice.row.expect("row"),
            _ => panic!("intercept"),
        }
    }

    #[test]
    fn certified_rows_require_fence_and_invalidate_tickets_before_changes() {
        let mut cache = CertifiedRows::new(2);
        cache.enable();
        cache.begin(&[Arc::new(paused_row(1)), Arc::new(paused_row(2))], true);
        assert!(cache.ticket().is_none());
        cache.settle();
        let ticket = cache.ticket().expect("complete fenced snapshot");
        assert!(cache.valid(&ticket));
        cache.changed();
        assert!(!cache.valid(&ticket));
        assert!(cache.ticket().is_none());
        cache.apply(&[1, 2], &[Arc::new(paused_row(2))]);
        cache.settle();
        let next = cache.ticket().expect("reconciled deletion");
        assert_eq!(next.rows.iter().map(|row| row.id).collect::<Vec<_>>(), [2]);
        assert!(!cache.valid(&ticket));
    }

    #[test]
    fn certified_rows_refuse_incomplete_duplicates_and_overflow() {
        let mut cache = CertifiedRows::new(2);
        cache.enable();
        cache.begin(&[Arc::new(paused_row(1))], false);
        cache.settle();
        assert!(cache.ticket().is_none());
        cache.begin(&[Arc::new(paused_row(1)), Arc::new(paused_row(1))], true);
        cache.settle();
        assert!(cache.ticket().is_none());
        cache.begin(&[Arc::new(paused_row(1)), Arc::new(paused_row(2))], true);
        cache.settle();
        let old = cache.ticket().expect("exact capacity");
        cache.changed();
        cache.apply(&[3], &[Arc::new(paused_row(3))]);
        cache.settle();
        assert!(cache.ticket().is_none());
        assert!(!cache.valid(&old));
    }

    #[test]
    fn certified_rows_reject_foreign_tickets_and_unrequested_lookup_rows() {
        let mut first = CertifiedRows::new(2);
        let mut second = CertifiedRows::new(2);
        for cache in [&mut first, &mut second] {
            cache.enable();
            cache.begin(&[Arc::new(paused_row(1))], true);
            cache.settle();
        }
        let ticket = first.ticket().expect("first source");
        assert!(!second.valid(&ticket));
        first.changed();
        first.apply(&[1], &[Arc::new(paused_row(2))]);
        first.settle();
        assert!(first.ticket().is_none());
    }

    #[test]
    fn filter_switch_and_stream_change_invalidate_source_ticket() {
        let (_bridge, feed) = Bridge::new(10);
        let state = Arc::new(ChangeState::default());
        let mut sink = change_sink(feed, state);
        {
            let mut cache = lock(&sink.filter.certified);
            cache.enable();
            cache.begin(&[Arc::new(paused_row(1))], true);
            cache.settle();
        }
        let old = lock(&sink.filter.certified).ticket().expect("ticket");
        sink.send(changed(0, 1)).expect("change");
        assert!(!lock(&sink.filter.certified).valid(&old));
        {
            let mut cache = lock(&sink.filter.certified);
            cache.apply(&[1], &[Arc::new(paused_row(1))]);
            cache.settle();
        }
        let current = lock(&sink.filter.certified).ticket().expect("ticket");
        sink.filter.set(Some("method:GET".into()));
        assert!(!lock(&sink.filter.certified).valid(&current));
    }

    #[test]
    fn source_scope_observation_reloads_a_display_that_used_old_markers() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("engine.sock");
        let listener = UnixListener::bind(&path).expect("listen");
        let endpoint = fake_endpoint(path);
        let (bridge, feed) = Bridge::new(10);
        let state = Arc::new(ChangeState::default());
        let display = change_sink(feed.clone(), Arc::clone(&state)).filter;
        display
            .certification_enabled
            .store(false, Ordering::Release);
        display.set(Some("method:POST".into()));

        let (source_bridge, source_feed) = Bridge::new(10);
        let source_filter = change_sink(source_feed.clone(), Arc::default()).filter;
        let source = Arc::new(CertifiedSource {
            _bridge: source_bridge,
            feed: source_feed,
            filter: source_filter,
            stop: Arc::default(),
            scope_plug: Arc::default(),
            endpoint: endpoint.clone(),
            fence_lock: Mutex::new(()),
            threads: Vec::new(),
        });
        *lock(&display.source) = Some(Arc::clone(&source));
        let mut last_display = Some(json!(["example.test"]));
        let mut last_source = last_display.clone();
        let new_scope = Some(json!(["127.0.0.1"]));
        let stale_row = paused_row(1);
        let ticket = {
            let mut cache = lock(&source.filter.certified);
            cache.enable();
            cache.begin(&[Arc::new(stale_row.clone())], true);
            cache.settle();
            cache.ticket().expect("settled source")
        };

        // The display processes the scope change and reloads while the source
        // watcher is still paused at its previous scope observation.
        display.observe_scope(&mut last_display, new_scope.clone(), None);
        display.restart.store(false, Ordering::Relaxed);
        let first_reload = *lock(&display.generation);
        assert!(
            source.publish_if_current(&ticket, &display.generation, first_reload, || {
                feed.replace_rows(ticket.rows.clone());
            })
        );
        assert_eq!(bridge.rows()[0].in_scope, Some(false));

        // Release the source watcher. It must request a new display reload
        // even though the display watcher has already observed this scope.
        source.filter.observe_scope(
            &mut last_source,
            new_scope.clone(),
            Some(&display.scope_restart()),
        );
        display.observe_scope(&mut last_display, new_scope, None);
        assert!(display.restart.swap(false, Ordering::Relaxed));
        assert_eq!(*lock(&display.generation), first_reload + 1);
        assert!(!lock(&source.filter.certified).valid(&ticket));

        let server_state = Arc::clone(&state);
        let server = thread::spawn(move || {
            let mut current_row = stale_row;
            current_row.in_scope = Some(true);
            let (mut page, request) = fake_request(&listener);
            assert_eq!(request.command, "flows.list");
            assert_eq!(request.args["filter"], json!(["method:POST"]));
            fake_done(
                &mut page,
                &request,
                std::slice::from_ref(&current_row),
                None,
            );
            let (mut marker, request) = fake_request(&listener);
            assert!(request.args["fence"].is_string());
            lock(&server_state.pending).invalid = true;
            fake_done(&mut marker, &request, &[], None);
            current_row
        });
        load_pages(&endpoint, &feed, &display, &state).expect("display reload");
        let current_row = server.join().expect("server");
        assert_eq!(bridge.rows()[0].in_scope, current_row.in_scope);
    }

    #[test]
    fn changes_during_pages_coalesce_by_id_and_apply_current_rows_in_sequence() {
        let (bridge, feed) = Bridge::new(10);
        let state = Arc::new(ChangeState::default());
        {
            let mut pending = lock(&state.pending);
            pending.loading = true;
            pending.watermark = 10;
            pending.last_seq = 10;
        }
        let mut sink = change_sink(feed.clone(), Arc::clone(&state));
        // The snapshot's two pages saw 1 and 2 before 1 finalized, 2 was
        // deleted and 3 was inserted. Repeated changes coalesce to one key.
        sink.send(changed(10, 1)).expect("first update");
        sink.send(changed(11, 2)).expect("delete");
        sink.send(
            serde_json::to_value(TailItem::Changes {
                seq: 13,
                flows: vec![3, 1, 3],
            })
            .expect("batch"),
        )
        .expect("batched finalize and insert");
        feed.replace(vec![paused_row(1), paused_row(2)]);
        let keys: Vec<_> = lock(&state.pending).order.iter().copied().collect();
        assert_eq!(keys, [(10, 1), (11, 2), (13, 3)]);
        let mut finished = paused_row(1);
        finished.state = "complete".to_owned();
        feed.apply_changes(&[2, 1, 3], vec![finished, paused_row(3)]);
        assert_eq!(
            bridge
                .rows()
                .iter()
                .map(|r| (r.id, r.state.as_str()))
                .collect::<Vec<_>>(),
            [(1, "complete"), (3, "intercepted")]
        );
        lock(&state.pending).fence = Some("f".to_owned());
        sink.send(
            serde_json::to_value(TailItem::Fence {
                seq: 14,
                token: "f".to_owned(),
            })
            .expect("fence"),
        )
        .expect("fence received");
        assert_eq!(lock(&state.pending).fence_seq, Some(14));
    }

    #[test]
    fn overflow_and_gap_invalidate_the_whole_subscription() {
        let (_bridge, feed) = Bridge::new(10);
        let state = Arc::new(ChangeState::default());
        {
            let mut pending = lock(&state.pending);
            pending.loading = true;
            for id in 0..PENDING_MAX as u64 {
                pending.rows.insert(id, 0);
                pending.order.insert((0, id));
            }
        }
        let mut sink = change_sink(feed.clone(), Arc::clone(&state));
        assert!(sink.send(changed(1, PENDING_MAX as u64)).is_err());
        assert!(lock(&state.pending).invalid);
        let other = Arc::new(ChangeState::default());
        let mut sink = change_sink(feed, Arc::clone(&other));
        {
            let mut cache = lock(&sink.filter.certified);
            cache.enable();
            cache.begin(&[Arc::new(paused_row(1))], true);
            cache.settle();
        }
        let ticket = lock(&sink.filter.certified).ticket().expect("ticket");
        let gap = TailItem::Gap(teapot_api::commands::flows::TailGap {
            missed: 1,
            first: None,
            last: None,
            command: None,
            command_redacted: false,
        });
        assert!(sink.send(serde_json::to_value(gap).expect("gap")).is_err());
        assert!(lock(&other.pending).invalid);
        assert!(!lock(&sink.filter.certified).valid(&ticket));
    }

    #[test]
    fn post_fence_activity_does_not_delay_completion() {
        let mut pending = PendingChanges {
            loading: true,
            fence_seq: Some(10),
            ..PendingChanges::default()
        };
        pending.rows.insert(1, 9);
        pending.order.insert((9, 1));
        pending.rows.insert(2, 11);
        pending.order.insert((11, 2));
        assert!(!pending.ready_through_fence());
        pending.rows.remove(&1);
        pending.order.remove(&(9, 1));
        assert!(pending.ready_through_fence());
    }

    #[test]
    fn recovery_during_a_page_discards_it_and_restarts_from_a_fresh_boundary() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("engine.sock");
        let listener = UnixListener::bind(&path).expect("listen");
        let (entered, on_entered) = mpsc::channel();
        let (release, on_release) = mpsc::channel();
        let (fence, on_fence) = mpsc::channel();
        let server = thread::spawn(move || {
            let (page, _) = fake_request(&listener);
            entered.send(()).expect("page entered");
            on_release
                .recv_timeout(Duration::from_secs(60))
                .expect("reset");
            drop(page);
            let (mut page, request) = fake_request(&listener);
            fake_done(&mut page, &request, &[paused_row(2)], None);
            let (mut marker, request) = fake_request(&listener);
            fence
                .send(request.args["fence"].as_str().expect("token").to_owned())
                .expect("token");
            fake_done(&mut marker, &request, &[], None);
        });
        let (bridge, feed) = Bridge::new(10);
        feed.replace(vec![paused_row(99)]);
        let state = Arc::new(ChangeState::default());
        let mut sink = change_sink(feed.clone(), Arc::clone(&state));
        let filter = sink.filter.clone();
        let (endpoint, worker_feed, worker_state, worker_filter) = (
            fake_endpoint(path),
            feed.clone(),
            Arc::clone(&state),
            filter,
        );
        let first = thread::spawn(move || {
            load_pages(&endpoint, &worker_feed, &worker_filter, &worker_state)
        });
        on_entered
            .recv_timeout(Duration::from_secs(60))
            .expect("page entered");
        let reset = TailItem::Gap(teapot_api::commands::flows::TailGap {
            missed: 1,
            first: None,
            last: None,
            command: None,
            command_redacted: false,
        });
        assert!(
            sink.send(serde_json::to_value(reset).expect("reset"))
                .is_err()
        );
        release.send(()).expect("release");
        let _ = first.join().expect("first loader");
        assert_eq!(
            bridge.rows().iter().map(|row| row.id).collect::<Vec<_>>(),
            [99]
        );
        let state = Arc::new(ChangeState::default());
        lock(&state.pending).loading = true;
        let mut sink = change_sink(feed.clone(), Arc::clone(&state));
        let (endpoint, worker_feed, worker_state, worker_filter) = (
            fake_endpoint(tmp.path().join("engine.sock")),
            feed,
            Arc::clone(&state),
            sink.filter.clone(),
        );
        let second = thread::spawn(move || {
            load_pages(&endpoint, &worker_feed, &worker_filter, &worker_state)
        });
        let token = on_fence
            .recv_timeout(Duration::from_secs(60))
            .expect("fence");
        sink.send(serde_json::to_value(TailItem::Fence { seq: 1, token }).expect("fence"))
            .expect("fence delivered");
        let (guard, wait) = state
            .changed
            .wait_timeout_while(lock(&state.pending), Duration::from_secs(60), |s| s.loading)
            .expect("wait");
        assert!(!wait.timed_out(), "fresh snapshot did not finish");
        drop(guard);
        assert_eq!(
            bridge.rows().iter().map(|row| row.id).collect::<Vec<_>>(),
            [2]
        );
        lock(&state.pending).invalid = true;
        state.changed.notify_all();
        let _ = second.join().expect("second loader");
        server.join().expect("server");
    }

    #[test]
    fn loading_finishes_through_the_fence_while_later_changes_remain() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("engine.sock");
        let listener = UnixListener::bind(&path).expect("listen");
        let (fence, on_fence) = mpsc::channel();
        let (marker_release, on_marker_release) = mpsc::channel();
        let (first, on_first) = mpsc::channel();
        let (first_release, on_first_release) = mpsc::channel();
        let (second, on_second) = mpsc::channel();
        let (second_release, on_second_release) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut page, request) = fake_request(&listener);
            fake_done(&mut page, &request, &[], None);
            let (mut marker, request) = fake_request(&listener);
            fence
                .send(request.args["fence"].as_str().expect("token").to_owned())
                .expect("token");
            on_marker_release
                .recv_timeout(Duration::from_secs(60))
                .expect("release marker");
            fake_done(&mut marker, &request, &[], None);
            let (mut lookup, request) = fake_request(&listener);
            assert_eq!(request.args["ids"], json!([1]));
            first.send(()).expect("first lookup");
            on_first_release
                .recv_timeout(Duration::from_secs(60))
                .expect("release first");
            fake_done(&mut lookup, &request, &[paused_row(1)], None);
            let (mut lookup, request) = fake_request(&listener);
            second.send(()).expect("second lookup");
            on_second_release
                .recv_timeout(Duration::from_secs(60))
                .expect("release second");
            fake_done(&mut lookup, &request, &[], None);
        });
        let (bridge, feed) = Bridge::new(100);
        let state = Arc::new(ChangeState::default());
        lock(&state.pending).loading = true;
        let mut sink = change_sink(feed.clone(), Arc::clone(&state));
        let (endpoint, worker_feed, worker_state, filter) = (
            fake_endpoint(path),
            feed.clone(),
            Arc::clone(&state),
            sink.filter.clone(),
        );
        let worker =
            thread::spawn(move || load_pages(&endpoint, &worker_feed, &filter, &worker_state));
        let token = on_fence
            .recv_timeout(Duration::from_secs(60))
            .expect("fence");
        sink.send(changed(1, 1)).expect("before fence");
        sink.send(serde_json::to_value(TailItem::Fence { seq: 2, token }).expect("fence"))
            .expect("fence delivered");
        marker_release.send(()).expect("release marker");
        on_first
            .recv_timeout(Duration::from_secs(60))
            .expect("first lookup");
        for id in 2..=70 {
            sink.send(changed(id + 1, id)).expect("after fence");
        }
        first_release.send(()).expect("release first");
        on_second
            .recv_timeout(Duration::from_secs(60))
            .expect("second lookup");
        assert!(
            bridge.loading().is_none(),
            "later changes must not delay the initial fence"
        );
        assert!(
            !lock(&state.pending).rows.is_empty(),
            "later work is still pending"
        );
        feed.close();
        second_release.send(()).expect("release second");
        let _ = worker.join().expect("worker");
        server.join().expect("server");
    }

    #[test]
    fn pages_racing_commits_reconcile_before_the_fence() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("engine.sock");
        let listener = UnixListener::bind(&path).expect("listen");
        let (paused, on_paused) = mpsc::channel();
        let (release, on_release) = mpsc::channel();
        let (fence, on_fence) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut first, request) = fake_request(&listener);
            fake_done(&mut first, &request, &[paused_row(2)], Some("2"));
            let (mut second, request) = fake_request(&listener);
            paused.send(()).expect("paused");
            on_release
                .recv_timeout(Duration::from_secs(60))
                .expect("release");
            fake_done(&mut second, &request, &[paused_row(1)], None);
            let (mut marker, request) = fake_request(&listener);
            let token = request.args["fence"]
                .as_str()
                .expect("fence token")
                .to_owned();
            fence.send(token).expect("fence observed");
            fake_done(&mut marker, &request, &[], None);
            let (mut lookup, request) = fake_request(&listener);
            assert_eq!(request.args["ids"], json!([1, 2, 3]));
            let mut finalized = paused_row(1);
            finalized.state = "complete".into();
            fake_done(&mut lookup, &request, &[finalized, paused_row(3)], None);
        });
        let (bridge, feed) = Bridge::new(10);
        let state = Arc::new(ChangeState::default());
        {
            let mut pending = lock(&state.pending);
            pending.loading = true;
            pending.watermark = 10;
            pending.last_seq = 10;
        }
        let mut sink = change_sink(feed.clone(), Arc::clone(&state));
        lock(&sink.filter.certified).enable();
        let (endpoint, filter, worker_state) =
            (fake_endpoint(path), sink.filter.clone(), Arc::clone(&state));
        let worker_feed = feed;
        let worker =
            thread::spawn(move || load_pages(&endpoint, &worker_feed, &filter, &worker_state));
        on_paused
            .recv_timeout(Duration::from_secs(60))
            .expect("page paused");
        sink.send(changed(10, 1)).expect("update before page");
        sink.send(changed(11, 2)).expect("delete after page");
        sink.send(changed(12, 1)).expect("finalize");
        sink.send(changed(13, 3)).expect("insert");
        release.send(()).expect("release page");
        let token = on_fence
            .recv_timeout(Duration::from_secs(60))
            .expect("fence requested");
        sink.send(serde_json::to_value(TailItem::Fence { seq: 14, token }).expect("fence"))
            .expect("fence delivered");
        let (state_guard, wait) = state
            .changed
            .wait_timeout_while(lock(&state.pending), Duration::from_secs(60), |s| s.loading)
            .expect("wait");
        assert!(!wait.timed_out(), "reconciliation did not finish");
        drop(state_guard);
        assert_eq!(
            bridge
                .rows()
                .iter()
                .map(|r| (r.id, r.state.as_str()))
                .collect::<Vec<_>>(),
            [(1, "complete"), (3, "intercepted")]
        );
        let ticket = lock(&sink.filter.certified)
            .ticket()
            .expect("fenced certificate");
        assert_eq!(
            ticket
                .rows
                .iter()
                .map(|r| (r.id, r.state.as_str()))
                .collect::<Vec<_>>(),
            [(1, "complete"), (3, "intercepted")]
        );
        lock(&state.pending).invalid = true;
        state.changed.notify_all();
        worker.join().expect("worker").expect("load");
        server.join().expect("server");
    }

    #[test]
    fn failed_page_preserves_the_previous_view() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("engine.sock");
        let listener = UnixListener::bind(&path).expect("listen");
        let server = thread::spawn(move || {
            let (mut first, request) = fake_request(&listener);
            fake_done(&mut first, &request, &[paused_row(2)], Some("2"));
            let (second, _) = fake_request(&listener);
            drop(second);
        });
        let (bridge, feed) = Bridge::new(10);
        feed.replace(vec![paused_row(9)]);
        let state = ChangeState::default();
        let sink = change_sink(feed.clone(), Arc::new(ChangeState::default()));
        assert!(load_pages(&fake_endpoint(path), &feed, &sink.filter, &state).is_err());
        assert_eq!(bridge.rows().iter().map(|r| r.id).collect::<Vec<_>>(), [9]);
        server.join().expect("server");
    }

    #[test]
    fn malformed_or_ambiguous_pagination_cannot_publish_or_certify() {
        let cases = [
            vec![json!({
                "level": "info",
                "type": "next-page",
                "message": "continue at 1"
            })],
            vec![json!({
                "level": "info",
                "type": "next-page",
                "message": "after "
            })],
            vec![
                json!({"level":"info", "type":"next-page", "message":"after 1"}),
                json!({"level":"info", "type":"next-page", "message":"after 2"}),
            ],
        ];
        for advice in cases {
            let tmp = tempfile::tempdir().expect("tempdir");
            let path = tmp.path().join("engine.sock");
            let listener = UnixListener::bind(&path).expect("listen");
            let server = thread::spawn(move || {
                let (mut page, request) = fake_request(&listener);
                fake_done_with_advice(&mut page, &request, &[paused_row(1)], &advice);
            });
            let (bridge, feed) = Bridge::new(10);
            feed.replace(vec![paused_row(9)]);
            let state = ChangeState::default();
            let sink = change_sink(feed.clone(), Arc::new(ChangeState::default()));
            lock(&sink.filter.certified).enable();
            let error = load_pages(&fake_endpoint(path), &feed, &sink.filter, &state)
                .expect_err("bad pagination must fail closed");
            assert_eq!(error.reason(), "malformed-reply");
            assert_eq!(
                bridge.rows().iter().map(|row| row.id).collect::<Vec<_>>(),
                [9],
                "a partial page was published"
            );
            assert!(
                lock(&sink.filter.certified).ticket().is_none(),
                "a partial page was certified"
            );
            server.join().expect("server");
        }
    }

    #[test]
    fn changing_filter_cancels_a_page_stalled_in_handshake() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("engine.sock");
        let listener = UnixListener::bind(&path).expect("listen");
        let (accepted, on_accepted) = mpsc::channel();
        let (release, on_release) = mpsc::channel();
        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().expect("accept");
            accepted.send(()).expect("accepted");
            on_release
                .recv_timeout(Duration::from_secs(60))
                .expect("release server");
        });
        let (_bridge, feed) = Bridge::new(10);
        let state = Arc::new(ChangeState::default());
        let sink = change_sink(feed, state);
        let filter = sink.filter;
        let worker_filter = filter.clone();
        let endpoint = fake_endpoint(path);
        let (done, on_done) = mpsc::channel();
        let worker = thread::spawn(move || {
            let result = endpoint.dial_registered(&worker_filter.page_plug, &worker_filter.restart);
            done.send(result.is_err()).expect("worker result");
        });
        on_accepted
            .recv_timeout(Duration::from_secs(60))
            .expect("connection accepted");
        filter.set(Some("tag:changed".to_owned()));
        assert!(
            on_done
                .recv_timeout(Duration::from_secs(60))
                .expect("dial cancelled")
        );
        release.send(()).expect("release server");
        worker.join().expect("worker");
        server.join().expect("server");
    }

    #[test]
    fn disconnected_tail_reconnects_and_reloads_from_a_new_fence() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("engine.sock");
        let listener = UnixListener::bind(&path).expect("listen");
        let (step, on_step) = mpsc::channel();
        let (release, on_release) = mpsc::channel();
        let server = thread::spawn(move || {
            for id in [1, 2] {
                let (mut tail, request) = fake_request(&listener);
                assert_eq!(request.command, "flows.tail");
                let item = ServerFrame::Item {
                    id: request.id,
                    item: serde_json::to_value(TailItem::Ready { watermark: 0 }).expect("ready"),
                };
                tail.write_all(&encode(&item, MAX_SERVER_FRAME).expect("frame"))
                    .expect("ready");
                let (mut page, page_request) = fake_request(&listener);
                fake_done(&mut page, &page_request, &[paused_row(id)], None);
                let (mut marker, marker_request) = fake_request(&listener);
                let token = marker_request.args["fence"]
                    .as_str()
                    .expect("token")
                    .to_owned();
                let item = ServerFrame::Item {
                    id: request.id,
                    item: serde_json::to_value(TailItem::Fence { seq: 0, token }).expect("fence"),
                };
                tail.write_all(&encode(&item, MAX_SERVER_FRAME).expect("frame"))
                    .expect("fence");
                fake_done(&mut marker, &marker_request, &[], None);
                step.send(id).expect("step");
                on_release
                    .recv_timeout(Duration::from_secs(60))
                    .expect("release");
            }
        });
        let (mut bridge, feed) = Bridge::new(10);
        let state = Arc::new(ChangeState::default());
        let sink = change_sink(feed.clone(), state);
        let filter = sink.filter;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (worker_stop, worker_filter, worker_feed) =
            (Arc::clone(&stop_flag), filter.clone(), feed.clone());
        let worker = thread::spawn(move || {
            follow(
                &fake_endpoint(path),
                &worker_feed,
                &worker_stop,
                &worker_filter,
            );
        });
        for id in [1, 2] {
            assert_eq!(
                on_step
                    .recv_timeout(Duration::from_secs(60))
                    .expect("server step"),
                id
            );
            let started = std::time::Instant::now();
            loop {
                bridge.on_dirty();
                if bridge.loading().is_none()
                    && bridge.rows().iter().map(|row| row.id).collect::<Vec<_>>() == [id]
                {
                    break; // skip-guard: a wait that ends when the reload is seen
                }
                assert!(
                    started.elapsed() < Duration::from_secs(60),
                    "reload hang guard"
                );
                thread::yield_now();
            }
            if id == 2 {
                stop_flag.store(true, Ordering::Relaxed);
                feed.close();
                filter.plug.pull();
                filter.page_plug.pull();
            }
            release.send(()).expect("release server");
        }
        worker.join().expect("follower");
        server.join().expect("server");
    }

    /// bn-1mdh: a command naming `@sel` is not sent before the engine has
    /// the selection the TUI made last; one that names none is not held.
    #[test]
    fn a_command_on_sel_waits_for_the_selection_to_reach_the_engine() {
        let endpoint = Endpoint {
            socket: PathBuf::from("/nonexistent/teapot-bn-1mdh.sock"),
            project: ProjectKey::parse("0123456789abcdef0123456789abcdef").expect("key"),
            instance: "test".to_owned(),
            via: None,
        };
        let selection = Selection::default();
        let client =
            AttachedClient::new(endpoint, "tui-1".to_owned()).with_selection(selection.clone());
        let call = |args: Value| Call {
            command: "flows.replay".to_owned(),
            args,
            confirmation: Confirmation::None,
            op: 0,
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
