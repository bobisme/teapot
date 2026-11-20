//! The command client: how the TUI runs registry commands.
//!
//! Keys, the palette and the `:` line all end here (plan 2, principle 1). A
//! [`CommandClient`] takes a [`Call`] (the same `{command, args}` the control
//! socket carries, plus the confirmation) and returns the registry's own
//! [`Envelope`] or [`CommandError`], so the TUI shows exactly what the CLI
//! would print and the engine's middleware (policy lock, audit log) runs the
//! same for a key press as for `teapot <command>`.
//!
//! Two implementations:
//!
//! - [`SocketClient`]: a connection to a running engine's control socket
//!   (attached mode). The handshake and discovery are bn-2rt's; bn-1nb makes
//!   the connection and wraps it here.
//! - [`RegistryClient`]: a registry in this process, with its context (the
//!   in-process start of bn-1nb passes the engine's registry).
//!
//! Calls block until the command finishes, so the app runs them with
//! `Cmd::task` (see `actions::run_command`), never inside `update`. `@sel`
//! and the other selectors go through in `args` as text; the engine resolves
//! them (bn-1nb adds `@sel`).
//!
//! Owner: bn-1vd.

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use serde_json::Value;
use teapot_api::registry::{
    Client, ClientKind, CommandError, Confirmation, Envelope, ItemSink, NoItems, Registry, Request,
};
use teapot_api::socket::client::Connection;
use time::OffsetDateTime;

/// One command to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// Dotted command name (`flows.replay`).
    pub command: String,
    /// The arguments, a JSON object.
    pub args: Value,
    /// The confirmation the person gave, if any.
    pub confirmation: Confirmation,
}

impl Call {
    /// A call with no confirmation.
    #[must_use]
    pub fn new(command: impl Into<String>, args: Value) -> Self {
        Self {
            command: command.into(),
            args,
            confirmation: Confirmation::None,
        }
    }

    /// The same call with the person's yes.
    #[must_use]
    pub const fn confirmed(mut self) -> Self {
        self.confirmation = Confirmation::Yes;
        self
    }
}

/// Something that runs registry commands.
pub trait CommandClient: Send {
    /// Runs one call. Items of a streaming command go to `items`.
    ///
    /// # Errors
    ///
    /// The command's [`CommandError`] (exit codes 1 to 4), or exit 2 when the
    /// engine cannot be reached.
    fn invoke(
        &mut self,
        call: &Call,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError>;

    /// Runs one call that does not stream.
    ///
    /// # Errors
    ///
    /// As [`CommandClient::invoke`].
    fn call(&mut self, call: &Call) -> Result<Envelope, CommandError> {
        self.invoke(call, &mut NoItems)
    }
}

/// A shared handle to the client: the app and its worker tasks both use it,
/// one call at a time.
#[derive(Clone)]
pub struct SharedClient(Arc<Mutex<Box<dyn CommandClient>>>);

impl SharedClient {
    /// Wraps `client` for sharing.
    #[must_use]
    pub fn new(client: impl CommandClient + 'static) -> Self {
        Self(Arc::new(Mutex::new(Box::new(client))))
    }

    /// Runs one call, waiting for any call in flight to finish first.
    ///
    /// # Errors
    ///
    /// As [`CommandClient::call`].
    pub fn call(&self, call: &Call) -> Result<Envelope, CommandError> {
        // A call that panicked must not take the TUI's commands down with it.
        let mut client = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        client.call(call)
    }
}

impl std::fmt::Debug for SharedClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedClient(..)")
    }
}

/// The engine over its control socket.
#[derive(Debug)]
pub struct SocketClient {
    connection: Connection,
}

impl SocketClient {
    /// Uses a connection that has completed the handshake (made with
    /// `Hello::new(ClientKind::Tui, ..)` so the engine audits the TUI as
    /// the client).
    #[must_use]
    pub const fn new(connection: Connection) -> Self {
        Self { connection }
    }
}

impl CommandClient for SocketClient {
    fn invoke(
        &mut self,
        call: &Call,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        self.connection
            .invoke(&call.command, &call.args, call.confirmation, items)
            .map_err(CommandError::from)?
    }
}

/// Where a request's timestamp comes from: the engine's clock in a running
/// program, a fixed time in a test.
pub type Clock = Box<dyn Fn() -> OffsetDateTime + Send>;

/// A registry in this process.
pub struct RegistryClient<C> {
    registry: Registry<C>,
    context: C,
    identity: Client,
    clock: Clock,
}

impl<C> std::fmt::Debug for RegistryClient<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryClient")
            .field("registry", &self.registry)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl<C: Sync + 'static> RegistryClient<C> {
    /// Commands run in `registry` with `context`, as the TUI; `clock` stamps
    /// each request (the engine's clock, never the wall clock read here).
    #[must_use]
    pub fn new(registry: Registry<C>, context: C, clock: Clock) -> Self {
        Self {
            registry,
            context,
            identity: Client::new(ClientKind::Tui),
            clock,
        }
    }
}

impl<C: Sync + Send + 'static> CommandClient for RegistryClient<C> {
    fn invoke(
        &mut self,
        call: &Call,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        let request = Request::new(
            call.command.clone(),
            call.args.clone(),
            self.identity.clone(),
            (self.clock)(),
        )
        .confirmed(call.confirmation);
        block_on(self.registry.invoke(&self.context, &request, items))
    }
}

struct ThreadWaker(Thread);

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Runs a future on this thread, parking while it waits. Handlers that need
/// the engine's reactor are not run this way: the in-process start (bn-1nb)
/// reaches the engine through [`SocketClient`] or its own client.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
        thread::park();
    }
}
