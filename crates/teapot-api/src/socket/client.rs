//! Socket client on plain std. Live but unresponsive is "busy", never
//! "absent".
//!
//! Owner: bn-2rt.
//!
//! The CLI is a short-lived process that sends one request and exits, so the
//! client is a blocking `std::os::unix::net::UnixStream` with read and write
//! timeouts: no runtime to build, no worker threads to start, nothing to
//! shut down. Linking teapot-api links asupersync, but nothing of it runs
//! unless a runtime is built, which the client never does.
//!
//! ```text
//! let mut conn = Connection::connect(paths.socket(), &Hello::new(ClientKind::Cli, Some(id)), &ClientConfig::default())?;
//! check_welcome(conn.welcome(), &key, Some(&holder.instance))?;   // discovery does this
//! let envelope = conn.invoke("flows.list", &json!({}), Confirmation::None, &mut items)?;
//! ```
//!
//! bn-1qi wraps a [`Connection`] as its `Backend` (`route.rs`).

use std::io::{self, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;
use thiserror::Error;

use super::handshake::HandshakeError;
use super::protocol::{
    ClientFrame, FrameDecoder, FrameError, Hello, MAX_CLIENT_FRAME, MAX_SERVER_FRAME, RequestFrame,
    ServerFrame, Welcome, decode, encode, gap_advice, reason, result_from_body,
};
use crate::registry::{CommandError, Confirmation, Envelope, ItemSink};

/// Timeouts of the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// Time for the engine to answer the hello. An engine that accepts the
    /// connection but does not answer in this time is reported busy.
    pub handshake_timeout: Duration,
    /// Time a request may go without any frame from the engine; `None`
    /// waits as long as the command runs (`flows tail`, `scan --wait`).
    pub request_timeout: Option<Duration>,
    /// Time a write to the engine may stall.
    pub write_timeout: Duration,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(3),
            request_timeout: None,
            write_timeout: Duration::from_secs(10),
        }
    }
}

/// Connecting to the engine or talking to it failed.
#[derive(Debug, Error)]
pub enum ClientError {
    /// The socket could not be connected to.
    #[error("cannot connect to the engine's control socket {}: {source}", path.display())]
    Connect {
        /// The socket.
        path: PathBuf,
        /// The error (`NotFound`, `ConnectionRefused`, ...).
        source: io::Error,
    },
    /// The engine accepted the connection but did not answer in time.
    #[error(
        "the engine is busy or unresponsive: no answer on {} within {} ms",
        path.display(), waited.as_millis()
    )]
    Busy {
        /// The socket.
        path: PathBuf,
        /// How long the client waited.
        waited: Duration,
    },
    /// The handshake failed the client's checks.
    #[error(transparent)]
    Handshake(#[from] HandshakeError),
    /// The engine refused the connection or the request with an error frame.
    #[error("{0}")]
    Refused(CommandError),
    /// The engine sent bytes that are not a frame.
    #[error("the engine sent a bad frame: {0}")]
    Frame(#[from] FrameError),
    /// The engine sent a frame that does not belong here.
    #[error("the engine broke the protocol: {0}")]
    Protocol(String),
    /// The connection closed before the reply.
    #[error("the engine closed the control connection before replying")]
    Closed,
    /// The sink of a streaming command closed; the request was cancelled by
    /// closing the connection.
    #[error("the receiver of the stream has gone; the command was cancelled")]
    StreamClosed,
    /// A read or write failed.
    #[error("control connection: {0}")]
    Io(#[from] io::Error),
}

impl From<ClientError> for CommandError {
    fn from(error: ClientError) -> Self {
        let message = error.to_string();
        match error {
            ClientError::Refused(e) => e,
            ClientError::Handshake(e) => e.into(),
            ClientError::Connect { .. } => {
                Self::system(reason::ENGINE_UNREACHABLE, message).with_fix("teapot proxy status")
            }
            ClientError::Busy { .. } => {
                Self::system(reason::ENGINE_BUSY, message).with_fix("teapot proxy status")
            }
            ClientError::Frame(_) | ClientError::Protocol(_) => {
                Self::system(reason::MALFORMED_FRAME, message)
            }
            ClientError::StreamClosed => Self::system("stream-closed", message),
            ClientError::Closed | ClientError::Io(_) => {
                Self::system(reason::CONNECTION_LOST, message)
            }
        }
    }
}

/// An open, handshaken connection to an engine.
#[derive(Debug)]
pub struct Connection {
    stream: UnixStream,
    decoder: FrameDecoder,
    welcome: Welcome,
    /// bn-3czy: the welcome as the engine sent it, with its line end.
    welcome_frame: Vec<u8>,
    next_id: u64,
    /// Set once the connection can no longer be used.
    broken: bool,
    deadline: Option<std::time::Instant>,
    max_frame_bytes: usize,
}

/// Size of each read from the engine.
const READ_CHUNK: usize = 64 * 1024;

/// bn-3czy: a client's hello as that client sent it.
///
/// `teapot engine pipe` passes it to the engine unchanged, so the engine
/// sees the client's own kind, build and protocol, and answers it as it
/// would answer the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayedHello {
    /// The frame and its line end.
    frame: Vec<u8>,
    hello: Hello,
}

impl RelayedHello {
    /// Reads a client's first frame (without its line end, as
    /// [`FrameDecoder::next_frame`] gives it).
    ///
    /// # Errors
    ///
    /// [`FrameError::TooLarge`] past [`MAX_CLIENT_FRAME`];
    /// [`FrameError::Malformed`] when it is not a hello frame.
    pub fn parse(frame: &[u8]) -> Result<Self, FrameError> {
        match decode::<ClientFrame>(frame, MAX_CLIENT_FRAME)? {
            ClientFrame::Hello(hello) => {
                let mut frame = frame.to_vec();
                frame.push(b'\n');
                Ok(Self { frame, hello })
            }
            ClientFrame::Request(_) => Err(FrameError::Malformed(
                "the first frame must be a hello".to_owned(),
            )),
        }
    }

    /// The hello.
    #[must_use]
    pub const fn hello(&self) -> &Hello {
        &self.hello
    }
}

/// bn-3czy: a checked connection handed to a relay
/// ([`Connection::into_relay`]).
#[derive(Debug)]
pub struct RelayStart {
    /// The connection, with no timeouts.
    pub stream: UnixStream,
    /// What the engine sent so far, to pass on first.
    pub sent: Vec<u8>,
}

/// An absolute blocking-client deadline `timeout` from now.
#[must_use]
pub fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout)
        .unwrap_or_else(|| now + Duration::from_secs(u64::from(u32::MAX)))
}

/// Time remaining before a blocking-client deadline.
#[must_use]
pub fn remaining_until(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

impl Connection {
    /// Connects to `path` and does the handshake. The caller checks the
    /// welcome ([`super::handshake::check_welcome`]); discovery does.
    ///
    /// # Errors
    ///
    /// [`ClientError::Connect`] when nothing listens; [`ClientError::Busy`]
    /// when the engine does not answer within the handshake timeout; the
    /// engine's refusal; a bad frame.
    pub fn connect(path: &Path, hello: &Hello, config: &ClientConfig) -> Result<Self, ClientError> {
        let frame = encode(&ClientFrame::Hello(hello.clone()), MAX_CLIENT_FRAME)?;
        Self::connect_frame(path, &frame, config)
    }

    /// bn-3czy: [`Self::connect`] with a client's own hello, sent to the
    /// engine as that client sent it (`teapot engine pipe`).
    ///
    /// # Errors
    /// As [`Self::connect`].
    pub fn connect_relayed(
        path: &Path,
        hello: &RelayedHello,
        config: &ClientConfig,
    ) -> Result<Self, ClientError> {
        Self::connect_frame(path, &hello.frame, config)
    }

    fn connect_frame(
        path: &Path,
        hello: &[u8],
        config: &ClientConfig,
    ) -> Result<Self, ClientError> {
        let stream = UnixStream::connect(path).map_err(|source| ClientError::Connect {
            path: path.to_owned(),
            source,
        })?;
        Self::handshake_impl(stream, path, hello, config, None)
    }

    /// Connects and handshakes within the remaining startup time.
    ///
    /// # Errors
    /// As [`Self::connect`], including a full listen backlog.
    pub fn connect_until(
        path: &Path,
        hello: &Hello,
        config: &ClientConfig,
        deadline: Instant,
    ) -> Result<Self, ClientError> {
        let frame = encode(&ClientFrame::Hello(hello.clone()), MAX_CLIENT_FRAME)?;
        Self::connect_frame_until(path, &frame, config, deadline)
    }

    /// bn-3czy: [`Self::connect_until`] with a client's own hello.
    ///
    /// # Errors
    /// As [`Self::connect_until`].
    pub fn connect_relayed_until(
        path: &Path,
        hello: &RelayedHello,
        config: &ClientConfig,
        deadline: Instant,
    ) -> Result<Self, ClientError> {
        Self::connect_frame_until(path, &hello.frame, config, deadline)
    }

    fn connect_frame_until(
        path: &Path,
        hello: &[u8],
        config: &ClientConfig,
        deadline: Instant,
    ) -> Result<Self, ClientError> {
        use rustix::net::{
            AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with,
        };

        let make_socket = || -> io::Result<UnixStream> {
            let address = SocketAddrUnix::new(path)?;
            #[cfg(target_vendor = "apple")]
            let flags = SocketFlags::empty();
            #[cfg(not(target_vendor = "apple"))]
            let flags = SocketFlags::NONBLOCK | SocketFlags::CLOEXEC;
            let socket = socket_with(AddressFamily::UNIX, SocketType::STREAM, flags, None)?;
            let stream = UnixStream::from(socket);
            #[cfg(target_vendor = "apple")]
            {
                rustix::io::fcntl_setfd(&stream, rustix::io::FdFlags::CLOEXEC)?;
                stream.set_nonblocking(true)?;
            }
            connect(&stream, &address)?;
            stream.set_nonblocking(false)?;
            Ok(stream)
        };
        let stream = make_socket().map_err(|source| ClientError::Connect {
            path: path.to_owned(),
            source,
        })?;
        let deadline = deadline.min(deadline_after(config.handshake_timeout));
        Self::handshake_impl(stream, path, hello, config, Some(deadline))
    }

    /// Does the handshake on a connected stream.
    ///
    /// # Errors
    ///
    /// As [`Connection::connect`], without `Connect`.
    pub fn handshake(
        stream: UnixStream,
        path: &Path,
        hello: &Hello,
        config: &ClientConfig,
    ) -> Result<Self, ClientError> {
        let frame = encode(&ClientFrame::Hello(hello.clone()), MAX_CLIENT_FRAME)?;
        Self::handshake_impl(stream, path, &frame, config, None)
    }

    fn handshake_impl(
        stream: UnixStream,
        path: &Path,
        hello: &[u8],
        config: &ClientConfig,
        deadline: Option<Instant>,
    ) -> Result<Self, ClientError> {
        let handshake_timeout = deadline.map_or(config.handshake_timeout, remaining_until);
        stream.set_write_timeout(Some(nonzero(config.write_timeout)))?;
        stream.set_read_timeout(Some(nonzero(config.handshake_timeout)))?;
        let mut conn = Self {
            stream,
            decoder: FrameDecoder::new(MAX_SERVER_FRAME),
            welcome: Welcome {
                protocol: 0,
                build: String::new(),
                project: String::new(),
                instance: String::new(),
                pid: 0,
            },
            welcome_frame: Vec::new(),
            next_id: 1,
            broken: false,
            deadline,
            max_frame_bytes: 0,
        };
        let busy = |e: ClientError| match e {
            ClientError::Io(e) if is_timeout(&e) => ClientError::Busy {
                path: path.to_owned(),
                waited: handshake_timeout,
            },
            other => other,
        };
        conn.write_frame(hello).map_err(|e| busy(e.into()))?;
        let raw = conn.read_frame().map_err(busy)?;
        match decode(&raw, MAX_SERVER_FRAME)? {
            ServerFrame::Welcome(welcome) => {
                conn.welcome = welcome;
                conn.welcome_frame = raw;
                conn.welcome_frame.push(b'\n');
            }
            ServerFrame::Error { exit, body, .. } => {
                return Err(refusal(exit, body));
            }
            other => {
                return Err(ClientError::Protocol(format!(
                    "expected a welcome, got {}",
                    frame_name(&other)
                )));
            }
        }
        conn.deadline = None;
        conn.stream
            .set_write_timeout(Some(nonzero(config.write_timeout)))?;
        conn.stream
            .set_read_timeout(config.request_timeout.map(nonzero))?;
        Ok(conn)
    }

    /// What the engine said about itself.
    #[must_use]
    pub const fn welcome(&self) -> &Welcome {
        &self.welcome
    }

    /// bn-3czy: the stream and what the engine sent on it so far, for a
    /// relay that carries the rest of the conversation byte for byte:
    /// the welcome as the engine sent it (as `encode` writes every frame,
    /// one line of JSON and its line end), then the bytes read after it and
    /// not yet taken as frames (an `error` frame refusing the hello may
    /// follow the welcome). The stream keeps no timeouts. Call it right
    /// after the connection is made and checked, before any request.
    ///
    /// # Errors
    /// The timeouts cannot be cleared.
    pub fn into_relay(self) -> Result<RelayStart, ClientError> {
        self.stream.set_read_timeout(None)?;
        self.stream.set_write_timeout(None)?;
        let mut sent = self.welcome_frame;
        sent.extend(self.decoder.into_buffered());
        Ok(RelayStart {
            stream: self.stream,
            sent,
        })
    }

    /// Runs one command on the engine. Items of a streaming command go to
    /// `items` as they arrive. When the engine reported a gap (this client
    /// fell behind), the result carries a `stream-gap` warning.
    ///
    /// If `items` refuses an item, the connection is closed, which cancels
    /// the command on the engine, and [`ClientError::StreamClosed`] is
    /// returned; the connection cannot be used again.
    ///
    /// # Errors
    ///
    /// The command's own [`CommandError`] as the engine sent it, or a
    /// [`ClientError`] for the connection.
    pub fn invoke(
        &mut self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
        items: &mut dyn ItemSink,
    ) -> Result<Result<Envelope, CommandError>, ClientError> {
        self.invoke_observing(command, args, confirmation, items, &mut |_| {})
    }

    /// bn-1nb: [`Connection::invoke`], also telling `on_gap` about each gap
    /// frame as it arrives (how many items the engine dropped for this slow
    /// client), not only in the final `stream-gap` warning. A stream that
    /// runs until the connection drops (`flows tail`) has no final result,
    /// so this is the only way its reader learns it missed items.
    ///
    /// # Errors
    ///
    /// As [`Connection::invoke`].
    pub fn invoke_observing(
        &mut self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
        items: &mut dyn ItemSink,
        on_gap: &mut dyn FnMut(u64),
    ) -> Result<Result<Envelope, CommandError>, ClientError> {
        if self.broken {
            return Err(ClientError::Closed);
        }
        let result = self.invoke_inner(command, args, confirmation, items, on_gap);
        if result.is_err() {
            self.broken = true;
            let _ = self.stream.shutdown(std::net::Shutdown::Both);
        }
        result
    }

    /// [`Connection::invoke`] with the two kinds of failure folded into one
    /// [`CommandError`], as a CLI backend returns them.
    ///
    /// # Errors
    ///
    /// The command's error, or the connection's as exit 2.
    pub fn call(
        &mut self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
        items: &mut dyn ItemSink,
    ) -> Result<Envelope, CommandError> {
        self.invoke(command, args, confirmation, items)?
    }

    /// Run a call within one absolute deadline, including all reads and writes.
    ///
    /// # Errors
    /// Returns the command error or a timeout/transport error.
    pub fn call_until(
        &mut self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
        items: &mut dyn ItemSink,
        deadline: Instant,
    ) -> Result<Envelope, CommandError> {
        self.call_bounded(command, args, confirmation, items, deadline)
            .map_err(|error| {
                if Instant::now() >= deadline {
                    CommandError::system(
                        "engine-stop-timeout",
                        "the stop deadline elapsed while waiting for the engine",
                    )
                } else {
                    error
                }
            })
    }

    /// Runs a call within an absolute deadline and returns the command or transport error.
    ///
    /// # Errors
    /// Returns a command or transport failure, including a deadline expiry.
    pub fn call_bounded(
        &mut self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
        items: &mut dyn ItemSink,
        deadline: Instant,
    ) -> Result<Envelope, CommandError> {
        let old_read = self.stream.read_timeout().map_err(ClientError::from)?;
        let old_write = self.stream.write_timeout().map_err(ClientError::from)?;
        self.deadline = Some(deadline);
        let result = self.call(command, args, confirmation, items);
        self.deadline = None;
        self.stream
            .set_read_timeout(old_read)
            .map_err(ClientError::from)?;
        self.stream
            .set_write_timeout(old_write)
            .map_err(ClientError::from)?;
        result
    }

    fn apply_deadline(&self) -> io::Result<()> {
        if let Some(deadline) = self.deadline {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|duration| !duration.is_zero())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "request deadline elapsed")
                })?;
            self.stream.set_read_timeout(Some(nonzero(remaining)))?;
            self.stream.set_write_timeout(Some(nonzero(remaining)))?;
        }
        Ok(())
    }

    fn invoke_inner(
        &mut self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
        items: &mut dyn ItemSink,
        on_gap: &mut dyn FnMut(u64),
    ) -> Result<Result<Envelope, CommandError>, ClientError> {
        let id = self.next_id;
        self.next_id += 1;
        let request = ClientFrame::Request(RequestFrame {
            id,
            command: command.to_owned(),
            args: args.clone(),
            confirmation,
        });
        let frame = encode(&request, MAX_CLIENT_FRAME)?;
        self.write_frame(&frame)
            .map_err(|e| self.closed_by_engine(e))?;
        let mut dropped = 0u64;
        loop {
            match self.read()? {
                ServerFrame::Item { id: got, item } if got == id => {
                    if items.send(item).is_err() {
                        return Err(ClientError::StreamClosed);
                    }
                }
                ServerFrame::Gap {
                    id: got,
                    dropped: n,
                } if got == id => {
                    dropped = dropped.saturating_add(n);
                    on_gap(n);
                }
                ServerFrame::Done {
                    id: got,
                    exit,
                    body,
                } if got == id => {
                    let mut result = result_from_body(exit, body);
                    if dropped > 0
                        && let Ok(envelope) = &mut result
                    {
                        envelope.advice.push(gap_advice(dropped));
                    }
                    return Ok(result);
                }
                ServerFrame::Error { exit, body, .. } => return Err(refusal(exit, body)),
                other => {
                    return Err(ClientError::Protocol(format!(
                        "unexpected {} frame during request {id}",
                        frame_name(&other)
                    )));
                }
            }
        }
    }

    fn write_frame(&mut self, mut frame: &[u8]) -> io::Result<()> {
        while !frame.is_empty() {
            self.apply_deadline()?;
            match self.stream.write(frame) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => frame = &frame[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// A write failed because the engine closed the connection. If the engine
    /// said why first (an `engine-stopping` frame sent to a connection that
    /// was waiting for a request, bn-e4pn), that reason is the error, not a
    /// lost connection. The read cannot block: the peer has closed.
    fn closed_by_engine(&mut self, error: io::Error) -> ClientError {
        if !matches!(
            error.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        ) {
            return error.into();
        }
        match self.read() {
            Ok(ServerFrame::Error { exit, body, .. }) => refusal(exit, body),
            _ => error.into(),
        }
    }

    /// Reads the next frame.
    fn read(&mut self) -> Result<ServerFrame, ClientError> {
        let frame = self.read_frame()?;
        Ok(decode(&frame, MAX_SERVER_FRAME)?)
    }

    /// Reads the next frame's bytes, without its line end.
    fn read_frame(&mut self) -> Result<Vec<u8>, ClientError> {
        let mut scratch = vec![0u8; READ_CHUNK];
        loop {
            if let Some(frame) = self.decoder.next_frame()? {
                self.max_frame_bytes = self.max_frame_bytes.max(frame.len());
                return Ok(frame);
            }
            self.apply_deadline()?;
            let n = match self.stream.read(&mut scratch) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            if n == 0 {
                return Err(ClientError::Closed);
            }
            self.decoder.push(&scratch[..n])?;
        }
    }

    /// Largest decoded server-frame payload read on this connection.
    #[must_use]
    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }
}

/// The engine's error frame as a client error.
fn refusal(exit: crate::registry::Exit, body: Value) -> ClientError {
    match result_from_body(exit, body) {
        Err(e) => ClientError::Refused(e),
        Ok(_) => ClientError::Protocol("an error frame without an error".to_owned()),
    }
}

const fn frame_name(frame: &ServerFrame) -> &'static str {
    match frame {
        ServerFrame::Welcome(_) => "welcome",
        ServerFrame::Item { .. } => "item",
        ServerFrame::Gap { .. } => "gap",
        ServerFrame::Done { .. } => "done",
        ServerFrame::Error { .. } => "error",
    }
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// std refuses a zero timeout.
fn nonzero(d: Duration) -> Duration {
    d.max(Duration::from_millis(1))
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    use crate::registry::{ClientKind, NoItems};
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    #[test]
    fn startup_handshake_cannot_spend_the_rest_of_its_default_timeout() {
        let dir = tempfile::tempdir().expect("socket directory");
        let path = dir.path().join("socket");
        let _listener = UnixListener::bind(&path).expect("listen without answering");
        let started = Instant::now();
        let deadline = deadline_after(Duration::from_millis(75));
        let hello = Hello::new(ClientKind::Tui, None);
        let error = Connection::connect_until(&path, &hello, &ClientConfig::default(), deadline)
            .expect_err("welcome stalled");
        assert!(matches!(error, ClientError::Busy { .. }), "{error}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_stalled_status_call_uses_the_existing_startup_deadline() {
        let dir = tempfile::tempdir().expect("socket directory");
        let path = dir.path().join("socket");
        let listener = UnixListener::bind(&path).expect("listen");
        let (done, finished) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("accept");
            let welcome = ServerFrame::Welcome(Welcome {
                protocol: super::super::protocol::PROTOCOL_VERSION,
                build: String::new(),
                project: "test".to_owned(),
                instance: "fixture".to_owned(),
                pid: std::process::id(),
            });
            let frame = encode(&welcome, MAX_SERVER_FRAME).expect("welcome");
            peer.write_all(&frame).expect("send welcome");
            let _ = finished.recv_timeout(Duration::from_secs(3));
        });
        let hello = Hello::new(ClientKind::Tui, None);
        let deadline = deadline_after(Duration::from_millis(500));
        let mut conn = Connection::connect_until(&path, &hello, &ClientConfig::default(), deadline)
            .expect("handshake");
        let started = Instant::now();
        let err = conn
            .call_bounded(
                "proxy.status",
                &serde_json::json!({}),
                Confirmation::None,
                &mut NoItems,
                deadline,
            )
            .expect_err("status stalled");
        assert!(started.elapsed() < Duration::from_secs(2), "{err}");
        done.send(()).expect("release peer");
        server.join().expect("peer");
    }
}

#[cfg(test)]
mod relay_tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// bn-3czy: a relayed hello reaches the engine as the client wrote it
    /// (key order and spacing kept, so it was not decoded and encoded
    /// again), and the relay gets the welcome and the bytes after it as
    /// the engine sent them.
    #[test]
    fn a_relayed_hello_and_the_answer_pass_byte_for_byte() {
        let dir = tempfile::tempdir().expect("socket directory");
        let path = dir.path().join("socket");
        let listener = UnixListener::bind(&path).expect("listen");
        let client_hello = br#"{"client":"tui",  "build":"9.9","protocol":2,"type":"hello"}"#;
        let welcome = encode(
            &ServerFrame::Welcome(Welcome {
                protocol: super::super::protocol::PROTOCOL_VERSION,
                build: "e".to_owned(),
                project: "p".to_owned(),
                instance: "i".to_owned(),
                pid: 7,
            }),
            MAX_SERVER_FRAME,
        )
        .expect("welcome");
        let after = br#"{"type":"error","id":null,"exit":2,"bo"#.to_vec();
        let sent = [welcome.clone(), after.clone()].concat();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("accept");
            let mut got = Vec::new();
            let mut byte = [0u8; 1];
            while !got.ends_with(b"\n") {
                peer.read_exact(&mut byte).expect("hello byte");
                got.push(byte[0]);
            }
            peer.write_all(&sent).expect("answer");
            got
        });
        let hello = RelayedHello::parse(client_hello).expect("a hello");
        assert_eq!(hello.hello().build, "9.9");
        let conn = Connection::connect_relayed(&path, &hello, &ClientConfig::default())
            .expect("handshake");
        assert_eq!(conn.welcome().instance, "i");
        let got = server.join().expect("server");
        assert_eq!(got, [&client_hello[..], b"\n"].concat());
        let start = conn.into_relay().expect("relay");
        assert_eq!(start.sent, [welcome, after].concat());
        assert_eq!(start.stream.read_timeout().expect("timeout"), None);

        let request = br#"{"type":"request","id":1,"command":"proxy.status"}"#;
        assert!(matches!(
            RelayedHello::parse(request),
            Err(FrameError::Malformed(_))
        ));
    }
}
