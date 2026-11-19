//! Socket server on asupersync: an accept loop that spawns one task per
//! connection into a region of its own, each task running
//! [`Registry::invoke`] with an [`ItemSink`] that writes frames.
//!
//! Owner: bn-2rt.
//!
//! # Start-up (bn-1kw)
//!
//! ```text
//! let acquired = project_dir.acquire(&instance)?;          // the engine lock
//! let key = ProjectKey::parse(&acquired.id.to_string())?;
//! let paths = SocketPaths::new(&dirs::runtime_dir(&env)?, &key)?;
//! let server = ControlServer::bind(&paths, EngineIdentity::this_process(key, instance))?;
//! // ... in the runtime:
//! server.serve(&cx, registry, ctx, now, ServerConfig::default(), shutdown).await?;
//! ```
//!
//! [`ControlServer::bind`] must be called while the engine lock is held: it
//! removes a socket left by an engine that died, and only the lock proves
//! that no live engine owns it. As a second guard it never removes a socket
//! that still answers.
//!
//! # Bounds
//!
//! Every frame has a maximum size ([`MAX_CLIENT_FRAME`] in,
//! [`MAX_SERVER_FRAME`] out); connections are capped
//! ([`ServerConfig::max_connections`]); a connection with no request running
//! is closed after [`ServerConfig::idle_timeout`]; the hello must arrive
//! within [`ServerConfig::handshake_timeout`]; streamed items wait in a
//! bounded queue and are dropped, with a `gap` frame, when the client falls
//! behind. A bad frame closes that connection only.
//!
//! # Cancellation
//!
//! The runtime does not notice a client that goes away (spike 1), so while a
//! command runs the connection task keeps reading from the client. End of
//! stream, a read error, or a frame bound broken mid-command drops the
//! command's future, which cancels it.

use std::collections::VecDeque;
use std::fs;
use std::future::{Future, poll_fn};
use std::io;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use asupersync::Cx;
use asupersync::cx::ChildRegionSpec;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::net::unix::{UnixListener, UnixStream};
use asupersync::types::CancelReason;
use serde_json::Value;
use thiserror::Error;
use time::OffsetDateTime;

use super::dir::{SocketDirError, SocketFile, SocketPaths, check_peer, own_uid, socket_file};
use super::handshake::{EngineIdentity, accept_hello};
use super::protocol::{
    ClientFrame, FrameDecoder, FrameError, MAX_CLIENT_FRAME, MAX_SERVER_FRAME, ServerFrame, decode,
    encode, reason,
};
use crate::registry::{
    Client, ClientKind, CommandError, Confirmation, ErrorClass, Failure, ItemSink, Registry,
    Request, StreamClosed,
};

/// The engine's UTC clock (`teapot-engine`'s `SharedClock`), used to stamp
/// each request as it is accepted.
pub type UtcNow = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// Limits of the control socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Connections served at once; more are answered with
    /// `too-many-connections` and closed.
    pub max_connections: usize,
    /// Time from accept to the hello.
    pub handshake_timeout: Duration,
    /// Time a connection may sit with no request running.
    pub idle_timeout: Duration,
    /// Time a single frame write may stall (the final reply, a refusal).
    pub write_timeout: Duration,
    /// Streamed items queued for a slow client before items are dropped.
    pub max_queued_items: usize,
    /// Bytes of streamed items queued for a slow client before items are
    /// dropped.
    pub max_queued_bytes: usize,
    /// Time given to connection tasks to stop when the server shuts down.
    pub shutdown_grace: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_connections: 64,
            handshake_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(300),
            write_timeout: Duration::from_secs(30),
            max_queued_items: 1024,
            max_queued_bytes: 8 << 20,
            shutdown_grace: Duration::from_secs(3),
        }
    }
}

/// The server could not start or stopped with an error.
#[derive(Debug, Error)]
pub enum ServerError {
    /// The socket directory or socket is not safe, or the path is too long.
    #[error(transparent)]
    Dir(#[from] SocketDirError),
    /// A socket at the path still answers: another engine serves this
    /// project ID (a copied project, or a caller that does not hold the
    /// lock).
    #[error(
        "another engine already answers on {}; a copy of this project (same project ID) may be running",
        path.display()
    )]
    AlreadyServed {
        /// The socket.
        path: PathBuf,
    },
    /// The socket was created but did not end up a 0600 socket of ours.
    #[error("the control socket {} has mode {mode:04o} after bind, not 0600", path.display())]
    BadSocketMode {
        /// The socket.
        path: PathBuf,
        /// Its mode.
        mode: u32,
    },
    /// An I/O error binding or accepting.
    #[error("control socket {}: {source}", path.display())]
    Io {
        /// The socket.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
    /// The connection region could not be opened.
    #[error("control socket: cannot open the connection region: {0}")]
    Region(String),
}

impl Failure for ServerError {
    fn class(&self) -> ErrorClass {
        ErrorClass::System
    }

    fn reason(&self) -> &'static str {
        match self {
            Self::Dir(e) => e.reason(),
            Self::AlreadyServed { .. } => "engine-already-running",
            Self::BadSocketMode { .. } => reason::SOCKET_UNSAFE,
            Self::Io { .. } | Self::Region(_) => "control-socket-failed",
        }
    }

    fn fix(&self) -> Option<String> {
        match self {
            Self::Dir(e) => e.fix(),
            Self::AlreadyServed { .. } => Some("teapot proxy status".to_owned()),
            _ => None,
        }
    }
}

/// Removes the socket file when the server ends, if it is still the inode
/// this server bound.
#[derive(Debug)]
struct SocketFileGuard {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Drop for SocketFileGuard {
    fn drop(&mut self) {
        if let Ok(SocketFile::Socket { dev, ino }) = socket_file(&self.path)
            && dev == self.dev
            && ino == self.ino
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// A bound control socket, ready to serve.
#[derive(Debug)]
pub struct ControlServer {
    listener: UnixListener,
    guard: SocketFileGuard,
    identity: EngineIdentity,
    replaced_stale: bool,
}

impl ControlServer {
    /// Prepares the socket directory, removes a stale socket, and binds the
    /// socket mode 0600. Call it while holding the engine lock.
    ///
    /// Synchronous and runtime-free (the listener registers with the reactor
    /// when first polled).
    ///
    /// # Errors
    ///
    /// [`ServerError::Dir`] when the directory is not safe (symlink, other
    /// owner, wider mode, foreign entries, path too long);
    /// [`ServerError::AlreadyServed`] when a live engine answers on the
    /// socket; [`ServerError::Io`] otherwise.
    pub fn bind(paths: &SocketPaths, identity: EngineIdentity) -> Result<Self, ServerError> {
        paths.prepare()?;
        let path = paths.socket().to_owned();
        let io_err = |source| ServerError::Io {
            path: path.clone(),
            source,
        };
        let mut replaced_stale = false;
        if let SocketFile::Socket { .. } = socket_file(&path)? {
            match std::os::unix::net::UnixStream::connect(&path) {
                Ok(_) => return Err(ServerError::AlreadyServed { path }),
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(&path).map_err(io_err)?;
                    replaced_stale = true;
                }
                Err(e) => return Err(io_err(e)),
            }
        }
        // The directory is 0700, so the socket is private from the moment
        // it exists; the chmod narrows what the umask left.
        let std_listener = std::os::unix::net::UnixListener::bind(&path).map_err(io_err)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(io_err)?;
        let meta = fs::symlink_metadata(&path).map_err(io_err)?;
        let mode = meta.mode() & 0o7777;
        let guard = SocketFileGuard {
            path: path.clone(),
            dev: meta.dev(),
            ino: meta.ino(),
        };
        if mode != 0o600 || meta.uid() != own_uid() {
            return Err(ServerError::BadSocketMode { path, mode });
        }
        let listener = UnixListener::from_std(std_listener).map_err(io_err)?;
        Ok(Self {
            listener,
            guard,
            identity,
            replaced_stale,
        })
    }

    /// True when a socket left by an earlier engine was removed.
    #[must_use]
    pub const fn replaced_stale(&self) -> bool {
        self.replaced_stale
    }

    /// The socket path.
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.guard.path
    }

    /// The identity sent in every welcome.
    #[must_use]
    pub const fn identity(&self) -> &EngineIdentity {
        &self.identity
    }

    /// Serves until `shutdown` completes or the calling task is cancelled,
    /// then cancels every connection, waits up to
    /// [`ServerConfig::shutdown_grace`] for them, and removes the socket.
    ///
    /// # Errors
    ///
    /// [`ServerError::Region`] when the connection region cannot be opened;
    /// [`ServerError::Io`] when accepting fails for good.
    pub async fn serve<C, S>(
        self,
        cx: &Cx,
        registry: Arc<Registry<C>>,
        ctx: Arc<C>,
        now: UtcNow,
        config: ServerConfig,
        shutdown: S,
    ) -> Result<(), ServerError>
    where
        C: Send + Sync + 'static,
        S: Future<Output = ()>,
    {
        let region = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .map_err(|e| ServerError::Region(e.to_string()))?;
        let shared = Arc::new(Shared {
            registry,
            ctx,
            now,
            welcome: encode(
                &ServerFrame::Welcome(self.identity.welcome()),
                MAX_SERVER_FRAME,
            )
            .unwrap_or_default(),
            identity: self.identity.clone(),
            config,
            active: Arc::new(AtomicUsize::new(0)),
            next_conn: AtomicU64::new(1),
        });
        let uid = own_uid();
        let mut shutdown = pin!(shutdown);
        let result = loop {
            let accepted = poll_fn(|tcx| {
                if shutdown.as_mut().poll(tcx).is_ready() {
                    return Poll::Ready(None);
                }
                self.listener.poll_accept(tcx).map(Some)
            })
            .await;
            let stream = match accepted {
                None => break Ok(()),
                Some(Ok((stream, _))) => stream,
                Some(Err(e)) if e.kind() == io::ErrorKind::Interrupted => break Ok(()),
                Some(Err(e)) if is_transient_accept_error(&e) => {
                    // Out of descriptors or buffers: back off instead of spinning.
                    asupersync::time::sleep(cx.now(), Duration::from_millis(50)).await;
                    continue;
                }
                Some(Err(source)) => {
                    break Err(ServerError::Io {
                        path: self.guard.path.clone(),
                        source,
                    });
                }
            };
            let Ok((peer, pid)) = peer_cred(&stream) else {
                continue;
            };
            if check_peer(peer, uid).is_err() {
                // Say nothing to a stranger; just close.
                continue;
            }
            let Some(slot) = Slot::take(&shared.active, shared.config.max_connections) else {
                refuse_busy(&stream);
                continue;
            };
            let conn = shared.next_conn.fetch_add(1, Ordering::Relaxed);
            let shared = Arc::clone(&shared);
            let spawned = region.cx().spawn(move |ccx| async move {
                let _slot = slot;
                Box::pin(serve_connection(&ccx, stream, &shared, conn, pid)).await;
            });
            if spawned.is_err() {
                break Ok(());
            }
        };
        let _ = region.cancel(CancelReason::user("control socket shut down"));
        let _ = region.close_within(shared.config.shutdown_grace).await;
        drop(self.listener);
        drop(self.guard);
        result
    }
}

/// The uid and pid of the connecting process (`SO_PEERCRED`, recorded by the
/// kernel at `connect` and translated into this process's namespaces).
///
/// The pid is 0 when the peer is outside this process's PID namespace: the
/// engine under playpen sees host clients that way. That is why this reads
/// the credentials through asupersync (nix, a plain integer pid) rather than
/// rustix 1.1, whose `UCred` holds the pid as a non-zero type.
fn peer_cred(stream: &UnixStream) -> io::Result<(u32, u32)> {
    let cred = stream.peer_cred()?;
    let pid = cred.pid.and_then(|p| u32::try_from(p).ok()).unwrap_or(0);
    Ok((cred.uid, pid))
}

fn is_transient_accept_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionAborted | io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory
    ) || matches!(e.raw_os_error(), Some(23 | 24 | 105))
}

/// Tells a client over the connection limit why, without waiting: the frame
/// is small and the socket buffer is empty.
fn refuse_busy(stream: &UnixStream) {
    use std::io::Write as _;
    let error = CommandError::system(
        reason::TOO_MANY_CONNECTIONS,
        "the engine already serves its maximum number of control connections",
    );
    if let Ok(frame) = encode(&ServerFrame::error(None, &error), MAX_SERVER_FRAME) {
        let mut socket = stream.as_std();
        let _ = socket.write(&frame);
    }
}

struct Shared<C> {
    registry: Arc<Registry<C>>,
    ctx: Arc<C>,
    now: UtcNow,
    welcome: Vec<u8>,
    identity: EngineIdentity,
    config: ServerConfig,
    active: Arc<AtomicUsize>,
    next_conn: AtomicU64,
}

/// One of the `max_connections` places; given back on drop.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(active: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()?;
        Some(Self(Arc::clone(active)))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// How reading a frame ended without one.
enum ReadEnd {
    /// End of stream or a read error: the client is gone.
    Gone,
    /// Nothing arrived in time.
    Timeout,
    /// The bytes broke the frame bound.
    Frame(FrameError),
}

/// A connection's reading state: its two halves, the frame decoder and the
/// read buffer.
struct Conn<R, W> {
    rd: R,
    wr: W,
    decoder: FrameDecoder,
    scratch: Vec<u8>,
}

/// Reads the hello, answers with the welcome, and checks the hello. `None`
/// when the connection ended or was refused (the refusal already sent).
async fn handshake<C, R, W>(
    cx: &Cx,
    conn: &mut Conn<R, W>,
    shared: &Shared<C>,
) -> Option<crate::socket::protocol::Hello>
where
    C: Send + Sync + 'static,
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let config = &shared.config;
    let frame = read_frame(
        cx,
        &mut conn.rd,
        &mut conn.decoder,
        &mut conn.scratch,
        config.handshake_timeout,
    )
    .await;
    let hello = match frame {
        Ok(frame) => decode::<ClientFrame>(&frame, MAX_CLIENT_FRAME),
        Err(end) => {
            close_with(cx, &mut conn.wr, config, None, end).await;
            return None;
        }
    };
    let hello = match hello {
        Ok(ClientFrame::Hello(hello)) => hello,
        Ok(ClientFrame::Request(r)) => {
            let error = CommandError::usage(
                reason::HANDSHAKE_EXPECTED,
                "the first frame on a control connection must be a hello",
            );
            send_error(cx, &mut conn.wr, config, Some(r.id), &error).await;
            return None;
        }
        Err(e) => {
            send_error(cx, &mut conn.wr, config, None, &e.to_command_error()).await;
            return None;
        }
    };
    // The engine always answers with its identity, then refuses if it must,
    // so a client of another version can say what it reached.
    write_all(cx, &mut conn.wr, &shared.welcome, config.write_timeout)
        .await
        .ok()?;
    if let Err(e) = accept_hello(&hello, &shared.identity) {
        send_error(cx, &mut conn.wr, config, None, &CommandError::from(e)).await;
        return None;
    }
    Some(hello)
}

async fn serve_connection<C: Send + Sync + 'static>(
    cx: &Cx,
    stream: UnixStream,
    shared: &Shared<C>,
    conn_no: u64,
    peer_pid: u32,
) {
    let (rd, wr) = stream.into_split();
    let mut conn = Conn {
        rd,
        wr,
        decoder: FrameDecoder::new(MAX_CLIENT_FRAME),
        scratch: vec![0u8; READ_CHUNK],
    };
    let config = &shared.config;
    let Some(hello) = handshake(cx, &mut conn, shared).await else {
        return;
    };
    let client = Client {
        kind: hello.client,
        id: Some(format!("socket-{conn_no}-pid-{peer_pid}")),
    };
    let Conn {
        mut rd,
        mut wr,
        mut decoder,
        mut scratch,
    } = conn;

    loop {
        let frame =
            match read_frame(cx, &mut rd, &mut decoder, &mut scratch, config.idle_timeout).await {
                Ok(frame) => frame,
                Err(end) => {
                    close_with(cx, &mut wr, config, None, end).await;
                    return;
                }
            };
        let request = match decode::<ClientFrame>(&frame, MAX_CLIENT_FRAME) {
            Ok(ClientFrame::Request(r)) => r,
            Ok(ClientFrame::Hello(_)) => {
                let error = CommandError::usage(
                    reason::HANDSHAKE_EXPECTED,
                    "a hello may be sent only once, as the first frame",
                );
                send_error(cx, &mut wr, config, None, &error).await;
                return;
            }
            Err(e) => {
                send_error(cx, &mut wr, config, None, &e.to_command_error()).await;
                return;
            }
        };
        let id = request.id;
        // A typed confirmation stands for a person at a terminal; only the
        // CLI and the TUI can ask one. Anything else gets at most `--yes`.
        let confirmation = match (request.confirmation, client.kind) {
            (Confirmation::Typed, ClientKind::Cli | ClientKind::Tui) => Confirmation::Typed,
            (Confirmation::None, _) => Confirmation::None,
            _ => Confirmation::Yes,
        };
        let request = Request::new(
            request.command,
            request.args,
            client.clone(),
            (shared.now)(),
        )
        .confirmed(confirmation);
        match run_request(
            cx,
            (&mut rd, &mut wr),
            &mut decoder,
            &mut scratch,
            shared,
            id,
            &request,
        )
        .await
        {
            RunEnd::Finished => {}
            RunEnd::Gone => return,
            RunEnd::Frame(e) => {
                send_error(cx, &mut wr, config, Some(id), &e.to_command_error()).await;
                return;
            }
        }
    }
}

/// Answers how a read ended: a timeout or a bad frame gets an error frame;
/// a client that is gone gets nothing.
async fn close_with<W: AsyncWrite + Unpin>(
    cx: &Cx,
    wr: &mut W,
    config: &ServerConfig,
    id: Option<u64>,
    end: ReadEnd,
) {
    match end {
        ReadEnd::Gone => {}
        ReadEnd::Timeout => {
            let error = CommandError::usage(
                reason::IDLE_TIMEOUT,
                "no frame arrived in time; the engine closed the control connection",
            );
            send_error(cx, wr, config, id, &error).await;
        }
        ReadEnd::Frame(e) => send_error(cx, wr, config, id, &e.to_command_error()).await,
    }
}

async fn send_error<W: AsyncWrite + Unpin>(
    cx: &Cx,
    wr: &mut W,
    config: &ServerConfig,
    id: Option<u64>,
    error: &CommandError,
) {
    if let Ok(frame) = encode(&ServerFrame::error(id, error), MAX_SERVER_FRAME) {
        let _ = write_all(cx, wr, &frame, config.write_timeout).await;
    }
}

/// Size of each read from a client.
const READ_CHUNK: usize = 16 * 1024;

/// Reads until the decoder has a whole frame, or `timeout` passes with none.
async fn read_frame<R: AsyncRead + Unpin>(
    cx: &Cx,
    rd: &mut R,
    decoder: &mut FrameDecoder,
    scratch: &mut [u8],
    timeout: Duration,
) -> Result<Vec<u8>, ReadEnd> {
    let mut sleep = pin!(asupersync::time::sleep(cx.now(), timeout));
    loop {
        match decoder.next_frame() {
            Ok(Some(frame)) => return Ok(frame),
            Ok(None) => {}
            Err(e) => return Err(ReadEnd::Frame(e)),
        }
        let read = poll_fn(|tcx| {
            if let Poll::Ready(r) = poll_read(rd, tcx, scratch) {
                return Poll::Ready(Some(r));
            }
            sleep.as_mut().poll(tcx).map(|()| None)
        })
        .await;
        match read {
            None => return Err(ReadEnd::Timeout),
            Some(Ok(0) | Err(_)) => return Err(ReadEnd::Gone),
            Some(Ok(n)) => decoder.push(&scratch[..n]).map_err(ReadEnd::Frame)?,
        }
    }
}

fn poll_read<R: AsyncRead + Unpin>(
    rd: &mut R,
    tcx: &mut Context<'_>,
    scratch: &mut [u8],
) -> Poll<io::Result<usize>> {
    let mut buf = ReadBuf::new(scratch);
    match Pin::new(rd).poll_read(tcx, &mut buf) {
        Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.filled().len())),
        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        Poll::Pending => Poll::Pending,
    }
}

/// Writes all of `bytes`, failing if it stalls for `timeout`.
async fn write_all<W: AsyncWrite + Unpin>(
    cx: &Cx,
    wr: &mut W,
    bytes: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    let mut sleep = pin!(asupersync::time::sleep(cx.now(), timeout));
    let mut written = 0;
    poll_fn(|tcx| {
        while written < bytes.len() {
            match Pin::new(&mut *wr).poll_write(tcx, &bytes[written..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => written += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    return sleep
                        .as_mut()
                        .poll(tcx)
                        .map(|()| Err(io::ErrorKind::TimedOut.into()));
                }
            }
        }
        Poll::Ready(Ok(()))
    })
    .await
}

/// Streamed frames waiting for the client.
struct Outbox {
    id: u64,
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
    dropped: u64,
    closed: bool,
    max_items: usize,
    max_bytes: usize,
    waker: Option<Waker>,
}

impl Outbox {
    fn push(&mut self, frame: Vec<u8>) {
        self.bytes += frame.len();
        self.frames.push_back(frame);
        if let Some(w) = self.waker.take() {
            w.wake();
        }
    }

    /// Queues the gap frame for items dropped so far, if any.
    fn flush_gap(&mut self) {
        if self.dropped > 0 {
            let gap = ServerFrame::Gap {
                id: self.id,
                dropped: self.dropped,
            };
            if let Ok(frame) = encode(&gap, MAX_SERVER_FRAME) {
                self.dropped = 0;
                self.push(frame);
            }
        }
    }
}

/// The [`ItemSink`] of a streaming command on the socket: lossy when the
/// client falls behind, closed when it has gone.
struct SocketSink {
    outbox: Arc<Mutex<Outbox>>,
}

impl ItemSink for SocketSink {
    fn send(&mut self, item: Value) -> Result<(), StreamClosed> {
        let id = {
            let out = self.outbox.lock().unwrap_or_else(PoisonError::into_inner);
            if out.closed {
                return Err(StreamClosed);
            }
            out.id
        };
        // Encoded outside the lock.
        let frame = encode(&ServerFrame::Item { id, item }, MAX_SERVER_FRAME);
        let mut out = self.outbox.lock().unwrap_or_else(PoisonError::into_inner);
        let Ok(frame) = frame else {
            // An item too large for a frame is dropped and reported as a gap.
            out.dropped += 1;
            return Ok(());
        };
        // Room for the item and a gap frame in front of it.
        if out.frames.len() + 2 > out.max_items || out.bytes + frame.len() > out.max_bytes {
            out.dropped += 1;
            return Ok(());
        }
        out.flush_gap();
        out.push(frame);
        drop(out);
        Ok(())
    }
}

enum RunEnd {
    Finished,
    Gone,
    Frame(FrameError),
}

/// Runs one request: drives the command, writes its items as the client can
/// take them, watches the client, then writes the `done` frame.
async fn run_request<C, R, W>(
    cx: &Cx,
    (rd, wr): (&mut R, &mut W),
    decoder: &mut FrameDecoder,
    scratch: &mut [u8],
    shared: &Shared<C>,
    id: u64,
    request: &Request,
) -> RunEnd
where
    C: Send + Sync + 'static,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let config = &shared.config;
    let outbox = Arc::new(Mutex::new(Outbox {
        id,
        frames: VecDeque::new(),
        bytes: 0,
        dropped: 0,
        closed: false,
        max_items: config.max_queued_items.max(2),
        max_bytes: config.max_queued_bytes,
        waker: None,
    }));
    let mut sink = SocketSink {
        outbox: Arc::clone(&outbox),
    };
    // The frame being written and how much of it is out.
    let mut writing: Option<(Vec<u8>, usize)> = None;
    let result = {
        let mut command = pin!(shared.registry.invoke(&*shared.ctx, request, &mut sink));
        let ended = poll_fn(|tcx| {
            // Watch the client: end of stream or an error means it is gone.
            loop {
                match poll_read(rd, tcx, scratch) {
                    Poll::Ready(Ok(0) | Err(_)) => return Poll::Ready(Err(RunEnd::Gone)),
                    Poll::Ready(Ok(n)) => {
                        // A pipelined next request: keep it for later, bounded.
                        if let Err(e) = decoder.push(&scratch[..n]) {
                            return Poll::Ready(Err(RunEnd::Frame(e)));
                        }
                    }
                    Poll::Pending => break,
                }
            }
            // Send queued items.
            if pump(&outbox, &mut writing, wr, tcx).is_err() {
                return Poll::Ready(Err(RunEnd::Gone));
            }
            command.as_mut().poll(tcx).map(Ok)
        })
        .await;
        match ended {
            Ok(result) => result,
            Err(end) => {
                // Dropping `command` here cancels it.
                outbox.lock().unwrap_or_else(PoisonError::into_inner).closed = true;
                return end;
            }
        }
    };
    // The command has finished: send what is still queued, a last gap
    // notice, then the reply.
    let rest: Vec<Vec<u8>> = {
        let mut out = outbox.lock().unwrap_or_else(PoisonError::into_inner);
        out.closed = true;
        out.flush_gap();
        out.frames.drain(..).collect()
    };
    if let Some((frame, done)) = writing.take()
        && write_all(cx, wr, &frame[done..], config.write_timeout)
            .await
            .is_err()
    {
        return RunEnd::Gone;
    }
    for frame in rest {
        if write_all(cx, wr, &frame, config.write_timeout)
            .await
            .is_err()
        {
            return RunEnd::Gone;
        }
    }
    let frame = encode(&ServerFrame::done(id, &result), MAX_SERVER_FRAME).or_else(|_| {
        let error = CommandError::system(
            reason::RESULT_TOO_LARGE,
            format!("the result is larger than {MAX_SERVER_FRAME} bytes; narrow the request"),
        );
        encode(&ServerFrame::done(id, &Err(error)), MAX_SERVER_FRAME)
    });
    match frame {
        Ok(frame)
            if write_all(cx, wr, &frame, config.write_timeout)
                .await
                .is_ok() =>
        {
            RunEnd::Finished
        }
        _ => RunEnd::Gone,
    }
}

/// Writes queued frames while the socket takes them. Registers the task's
/// waker with the outbox so a new item wakes it.
fn pump<W: AsyncWrite + Unpin>(
    outbox: &Mutex<Outbox>,
    writing: &mut Option<(Vec<u8>, usize)>,
    wr: &mut W,
    tcx: &mut Context<'_>,
) -> io::Result<()> {
    loop {
        if writing.is_none() {
            let mut out = outbox.lock().unwrap_or_else(PoisonError::into_inner);
            let next = out.frames.pop_front();
            if let Some(frame) = &next {
                out.bytes -= frame.len();
            } else {
                out.waker = Some(tcx.waker().clone());
            }
            drop(out);
            match next {
                Some(frame) => *writing = Some((frame, 0)),
                None => return Ok(()),
            }
        }
        let Some((frame, done)) = writing.as_mut() else {
            return Ok(());
        };
        match Pin::new(&mut *wr).poll_write(tcx, &frame[*done..]) {
            Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
            Poll::Ready(Ok(n)) => {
                *done += n;
                if *done == frame.len() {
                    *writing = None;
                }
            }
            Poll::Ready(Err(e)) => return Err(e),
            Poll::Pending => {
                // Also wake on new items while the socket is full (harmless).
                outbox.lock().unwrap_or_else(PoisonError::into_inner).waker =
                    Some(tcx.waker().clone());
                return Ok(());
            }
        }
    }
}
