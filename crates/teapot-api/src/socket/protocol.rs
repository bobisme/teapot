//! The control-socket wire format: newline-delimited JSON frames, sans-io.
//!
//! Owner: bn-2rt.
//!
//! # Framing
//!
//! One frame is one JSON object on one line, ended by `\n` (NDJSON, plan 5.1).
//! Compact `serde_json` output never contains a raw newline (newlines inside
//! strings are escaped), so the line end is an unambiguous frame end. Chosen
//! over a length prefix because:
//!
//! - the plan and the CLI conventions already speak NDJSON, and a person or
//!   an agent can talk to the socket with `socat` and read it with `jq`;
//! - a length prefix buys nothing for JSON, which must be parsed whole anyway,
//!   and the bound on a frame is enforced just as well by counting bytes up to
//!   the newline ([`FrameDecoder`]).
//!
//! Empty lines are ignored. A frame longer than its bound, bytes that are not
//! UTF-8 JSON, or an object that is not one of the frames below is a
//! [`FrameError`]; the server answers it with one [`ServerFrame::Error`] and
//! closes that connection only.
//!
//! # Conversation
//!
//! ```text
//! client                                   engine
//! {"type":"hello","protocol":2,...}   ──▶
//!                                     ◀──  {"type":"welcome","protocol":2,"project":"…","instance":"…",...}
//! {"type":"request","id":1,"command":"flows.tail","args":{}} ──▶
//!                                     ◀──  {"type":"item","id":1,"item":{...}}      (zero or more)
//!                                     ◀──  {"type":"gap","id":1,"dropped":12}       (the client fell behind)
//!                                     ◀──  {"type":"done","id":1,"exit":0,"body":{"flows":[...],"advice":[]}}
//! ```
//!
//! `body` is exactly what the CLI prints with `--json` (the envelope, or the
//! error envelope); `exit` travels beside it because the envelope's JSON does
//! not carry the exit code. Requests on one connection run one at a time.
//! Closing the connection cancels the request that is running.
//!
//! Everything here works on byte slices: no I/O and no runtime, so it can be
//! property-tested and fuzzed directly.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::registry::{ClientKind, CommandError, Confirmation, Envelope, Exit};

/// The protocol version this build speaks.
///
/// Raised on any change to a frame that an older peer would misread. The
/// `hello` and `welcome` frames keep
/// their `type`, `protocol` and `build` fields in every version, so two
/// builds can always tell each other which versions they speak.
///
/// Version 2 makes truthful request and response representation metadata a
/// required semantic contract. A version-1 engine can omit that metadata and
/// describe a rebuilt alternate-transport message as physical wire evidence,
/// so peers must restart rather than mix those versions.
pub const PROTOCOL_VERSION: u32 = 2;

/// This build's version, sent in the handshake for diagnostics.
pub const BUILD_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The largest frame a client may send (a request and its arguments): 1 MiB.
pub const MAX_CLIENT_FRAME: usize = 1 << 20;

/// The largest frame the engine sends (one item or one final envelope):
/// 16 MiB. A result larger than this is replaced by a `result-too-large`
/// error.
pub const MAX_SERVER_FRAME: usize = 16 << 20;

/// A frame from a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ClientFrame {
    /// The first frame on every connection.
    Hello(Hello),
    /// Run one command.
    Request(RequestFrame),
}

/// The client's half of the handshake.
///
/// Unknown fields are ignored here and in [`Welcome`], so a peer of another
/// protocol version can still read the version numbers and explain the
/// mismatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// The protocol version the client speaks.
    pub protocol: u32,
    /// The client's build version.
    pub build: String,
    /// Which front end this is. `engine` is refused: only the engine itself
    /// runs commands as the engine.
    pub client: ClientKind,
    /// The project ID the client expects, if it knows it. The engine refuses
    /// a hello that names another project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

impl Hello {
    /// A hello for this build, from a client of `kind` that expects `project`.
    #[must_use]
    pub fn new(kind: ClientKind, project: Option<String>) -> Self {
        Self {
            protocol: PROTOCOL_VERSION,
            build: BUILD_VERSION.to_owned(),
            client: kind,
            project,
        }
    }
}

/// One command to run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestFrame {
    /// Chosen by the client; echoed on every item, gap and done frame.
    pub id: u64,
    /// Dotted command name.
    pub command: String,
    /// Arguments: a JSON object (`null` or absent is `{}`).
    #[serde(default)]
    pub args: Value,
    /// The confirmation the client collected for a destructive command.
    #[serde(default)]
    pub confirmation: Confirmation,
}

/// A frame from the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ServerFrame {
    /// The engine's half of the handshake. Always the first frame, even when
    /// the engine then refuses the client.
    Welcome(Welcome),
    /// One item of a streaming command.
    Item {
        /// The request.
        id: u64,
        /// The item.
        item: Value,
    },
    /// The client did not read fast enough and `dropped` items were left out
    /// (plan 5.1: the engine never buffers without limit for a client). The
    /// client re-reads from the store.
    Gap {
        /// The request.
        id: u64,
        /// How many items were dropped since the last item sent.
        dropped: u64,
    },
    /// The request finished.
    Done {
        /// The request.
        id: u64,
        /// The exit code (0 to 4).
        exit: Exit,
        /// The envelope, or the error envelope, as `--json` prints it.
        body: Value,
    },
    /// The connection failed (a refused handshake, a bad frame, too many
    /// connections). The engine closes the connection after sending it.
    Error {
        /// The request it concerns, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u64>,
        /// The exit code (1 to 4).
        exit: Exit,
        /// The error envelope.
        body: Value,
    },
}

/// The engine's identity, sent in [`ServerFrame::Welcome`]. A client checks
/// it against the lock file before it sends a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    /// The protocol version the engine speaks.
    pub protocol: u32,
    /// The engine's build version.
    pub build: String,
    /// The project ID the engine serves.
    pub project: String,
    /// The engine instance ID (also written in the project's lock file).
    pub instance: String,
    /// The engine's process ID (in its own PID namespace).
    pub pid: u32,
    /// The project directory the engine holds locked (bn-3n727). An older
    /// engine does not send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<DirectoryId>,
}

/// Which directory it is, by device and inode: a copy differs, and another
/// path to the same directory (a move, a link, a bind mount) does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryId {
    /// Its device.
    pub dev: u64,
    /// Its inode.
    pub ino: u64,
}

impl From<&std::fs::Metadata> for DirectoryId {
    fn from(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
}

impl ServerFrame {
    /// The `done` frame for a finished request.
    #[must_use]
    pub fn done(id: u64, result: &Result<Envelope, CommandError>) -> Self {
        match result {
            Ok(envelope) => Self::Done {
                id,
                exit: envelope.exit,
                body: envelope.to_value(),
            },
            Err(error) => Self::Done {
                id,
                exit: error.exit(),
                body: error.to_envelope().to_value(),
            },
        }
    }

    /// The `error` frame for a failed connection.
    #[must_use]
    pub fn error(id: Option<u64>, error: &CommandError) -> Self {
        Self::Error {
            id,
            exit: error.exit(),
            body: error.to_envelope().to_value(),
        }
    }
}

/// Turns the `exit` and `body` of a `done` or `error` frame back into what
/// the registry returned.
///
/// # Errors
///
/// The [`CommandError`] the engine sent; or a `malformed-frame` error (exit
/// 2) when the body is not an envelope.
pub fn result_from_body(exit: Exit, body: Value) -> Result<Envelope, CommandError> {
    let mut envelope = Envelope::from_value(body).map_err(|e| {
        CommandError::system(
            reason::MALFORMED_FRAME,
            format!("the engine sent a reply that is not an envelope: {e}"),
        )
    })?;
    if let Some(error) = CommandError::from_envelope(&envelope) {
        return Err(error);
    }
    if exit == Exit::Success || exit == Exit::GateFailed {
        envelope.exit = exit;
        Ok(envelope)
    } else {
        Err(CommandError::system(
            reason::MALFORMED_FRAME,
            format!(
                "the engine sent exit {} with a result that is not an error",
                exit.code()
            ),
        ))
    }
}

/// Stable reasons of the socket's own errors.
pub mod reason {
    /// A frame longer than its bound.
    pub const FRAME_TOO_LARGE: &str = "frame-too-large";
    /// Bytes that are not one of the protocol's frames.
    pub const MALFORMED_FRAME: &str = "malformed-frame";
    /// The first frame was not a hello, or a hello came twice.
    pub const HANDSHAKE_EXPECTED: &str = "handshake-expected";
    /// Client and engine speak different protocol versions.
    pub const PROTOCOL_MISMATCH: &str = "protocol-mismatch";
    /// The client expected another project.
    pub const WRONG_PROJECT: &str = "wrong-project";
    /// The engine answering is not the one the lock file names.
    pub const WRONG_ENGINE: &str = "wrong-engine";
    /// A socket client claimed to be the engine.
    pub const CLIENT_KIND_REFUSED: &str = "client-kind-refused";
    /// The engine already serves its maximum number of connections.
    pub const TOO_MANY_CONNECTIONS: &str = "too-many-connections";
    /// No frame arrived within the idle or handshake time.
    pub const IDLE_TIMEOUT: &str = "idle-timeout";
    /// A result too large for one frame.
    pub const RESULT_TOO_LARGE: &str = "result-too-large";
    /// An engine holds the lock but did not answer the handshake or a
    /// request in time. The message says whether the request was sent, so
    /// whether the command may have run (bn-2dth0).
    pub const ENGINE_BUSY: &str = "engine-busy";
    /// An engine holds the lock but its socket cannot be reached.
    pub const ENGINE_UNREACHABLE: &str = "engine-unreachable";
    /// The engine is shutting down and takes no more requests (bn-e4pn).
    pub const ENGINE_STOPPING: &str = "engine-stopping";
    /// The engine stopped itself: its project's store was removed or
    /// replaced (bn-2025i).
    pub const STORE_GONE: &str = "store-gone";
    /// The connection closed in the middle of a request.
    pub const CONNECTION_LOST: &str = "connection-lost";
    /// The socket directory or socket is not safely the user's own.
    pub const SOCKET_UNSAFE: &str = "socket-unsafe";
    /// The socket path is longer than a Unix socket address allows.
    pub const SOCKET_PATH_TOO_LONG: &str = "socket-path-too-long";
}

/// A byte stream could not be split into frames, or a frame did not parse.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FrameError {
    /// A frame (or the unfinished one being read) is longer than `max` bytes.
    #[error("a frame is longer than {max} bytes")]
    TooLarge {
        /// The bound.
        max: usize,
    },
    /// The frame is not valid JSON for this protocol.
    #[error("malformed frame: {0}")]
    Malformed(String),
}

impl FrameError {
    /// The error to send back, or to return to a caller.
    #[must_use]
    pub fn to_command_error(&self) -> CommandError {
        match self {
            Self::TooLarge { .. } => CommandError::usage(reason::FRAME_TOO_LARGE, self.to_string()),
            Self::Malformed(_) => CommandError::usage(reason::MALFORMED_FRAME, self.to_string()),
        }
    }
}

/// Splits a byte stream into newline-ended frames, holding at most a bounded
/// amount.
///
/// Feed it what was read with [`FrameDecoder::push`], then take every whole
/// frame with [`FrameDecoder::next_frame`] before reading more. It holds at
/// most `2 * max + 2` bytes: a push that would exceed that, or an unfinished
/// frame longer than `max`, is [`FrameError::TooLarge`]. After an error the
/// decoder stays failed.
#[derive(Debug, Clone)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    /// Bytes of `buf` already searched for a newline.
    scanned: usize,
    max: usize,
    failed: bool,
}

impl FrameDecoder {
    /// A decoder for frames of at most `max` bytes (not counting the `\n`).
    #[must_use]
    pub const fn new(max: usize) -> Self {
        Self {
            buf: Vec::new(),
            scanned: 0,
            max,
            failed: false,
        }
    }

    /// The frame bound.
    #[must_use]
    pub const fn max(&self) -> usize {
        self.max
    }

    /// Bytes held, whole frames and the unfinished one.
    #[must_use]
    pub const fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Appends bytes read from the peer.
    ///
    /// # Errors
    ///
    /// [`FrameError::TooLarge`] when the decoder would hold more than its
    /// bound (`2 * max + 2` bytes), or after an earlier error.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        let limit = self.max.saturating_mul(2).saturating_add(2);
        if self.failed || self.buf.len().saturating_add(bytes.len()) > limit {
            self.failed = true;
            return Err(FrameError::TooLarge { max: self.max });
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// The next whole frame, without its line end; `None` until one has
    /// arrived. Empty lines are skipped.
    ///
    /// # Errors
    ///
    /// [`FrameError::TooLarge`] when a frame, or the unfinished frame, is
    /// longer than `max`.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        loop {
            if self.failed {
                return Err(FrameError::TooLarge { max: self.max });
            }
            let Some(offset) = memchr_newline(&self.buf[self.scanned..]) else {
                self.scanned = self.buf.len();
                if self.buf.len() > self.max {
                    self.failed = true;
                    return Err(FrameError::TooLarge { max: self.max });
                }
                return Ok(None);
            };
            let end = self.scanned + offset;
            if end > self.max {
                self.failed = true;
                return Err(FrameError::TooLarge { max: self.max });
            }
            let mut frame: Vec<u8> = self.buf.drain(..=end).collect();
            self.scanned = 0;
            frame.pop();
            if frame.last() == Some(&b'\r') {
                frame.pop();
            }
            if !frame.is_empty() {
                return Ok(Some(frame));
            }
        }
    }

    /// True when bytes of an unfinished frame are held (the peer closed in
    /// the middle of one).
    #[must_use]
    pub const fn has_partial(&self) -> bool {
        !self.buf.is_empty()
    }

    /// bn-3czy: the bytes held and not yet taken as frames, as the peer
    /// sent them: what a relay passes on after the frames it read itself.
    #[must_use]
    pub fn into_buffered(self) -> Vec<u8> {
        self.buf
    }
}

fn memchr_newline(bytes: &[u8]) -> Option<usize> {
    bytes.iter().position(|&b| b == b'\n')
}

/// Encodes one frame: compact JSON and a `\n`.
///
/// # Errors
///
/// [`FrameError::TooLarge`] when the encoded frame is longer than `max`;
/// [`FrameError::Malformed`] if the value does not serialize (a map with
/// non-string keys inside an item, which handlers never produce).
pub fn encode<T: Serialize>(frame: &T, max: usize) -> Result<Vec<u8>, FrameError> {
    let mut out = serde_json::to_vec(frame).map_err(|e| FrameError::Malformed(e.to_string()))?;
    if out.len() > max {
        return Err(FrameError::TooLarge { max });
    }
    out.push(b'\n');
    Ok(out)
}

/// Decodes one frame (without its line end).
///
/// # Errors
///
/// [`FrameError::TooLarge`] when longer than `max`; [`FrameError::Malformed`]
/// when it is not one of `T`'s frames.
pub fn decode<'a, T: Deserialize<'a>>(frame: &'a [u8], max: usize) -> Result<T, FrameError> {
    if frame.len() > max {
        return Err(FrameError::TooLarge { max });
    }
    crate::registry::reading_wire(|| serde_json::from_slice(frame))
        .map_err(|e| FrameError::Malformed(short(&e.to_string())))
}

/// bn-w1ky2: the welcome field with which `teapot engine pipe` says that
/// it checks its project before each request.
///
/// The pipe sends it only when `--project` was given as an absolute path.
/// Before it forwards each request, the pipe then checks that the path
/// still names the engine it reached, as it checked at its start. A client keeps
/// a connection for a later call only when its welcome says so. The engine
/// never sends it; an older pipe passes the welcome on without it, and a
/// client of any build reads past it (a welcome's unknown fields are
/// ignored).
pub const PIPE_CHECKS_EACH_REQUEST: &str = "pipe-checks-each-request";

/// bn-w1ky2: the pipe's welcome field for the project directory it reached.
///
/// `teapot engine pipe` names the canonical directory. The TUI names it, absolutely,
/// for every later session of its attach. The engine never sends it.
pub const PIPE_PROJECT_ROOT: &str = "project-root";

/// bn-w1ky2: `welcome` (a welcome frame, without its line end) as the pipe
/// passes it on: with [`PIPE_PROJECT_ROOT`] set to `root` when given, and
/// [`PIPE_CHECKS_EACH_REQUEST`] set when `checks`; without its line end.
///
/// # Errors
///
/// [`FrameError::Malformed`] when it is not a welcome frame.
pub fn pass_welcome_on(
    welcome: &[u8],
    root: Option<&str>,
    checks: bool,
) -> Result<Vec<u8>, FrameError> {
    if !matches!(
        decode::<ServerFrame>(welcome, MAX_SERVER_FRAME)?,
        ServerFrame::Welcome(_)
    ) {
        return Err(FrameError::Malformed("not a welcome".to_owned()));
    }
    let mut value: Value = serde_json::from_slice(welcome)
        .map_err(|e| FrameError::Malformed(short(&e.to_string())))?;
    let Some(object) = value.as_object_mut() else {
        return Err(FrameError::Malformed("not a welcome".to_owned()));
    };
    if let Some(root) = root {
        object.insert(PIPE_PROJECT_ROOT.to_owned(), Value::String(root.to_owned()));
    }
    if checks {
        object.insert(PIPE_CHECKS_EACH_REQUEST.to_owned(), Value::Bool(true));
    }
    serde_json::to_vec(&value).map_err(|e| FrameError::Malformed(e.to_string()))
}

/// bn-w1ky2: the [`PIPE_PROJECT_ROOT`] of `welcome` (a welcome frame, with
/// or without its line end), if it names one.
#[must_use]
pub fn pipe_project_root(welcome: &[u8]) -> Option<String> {
    serde_json::from_slice::<Value>(welcome)
        .ok()?
        .get(PIPE_PROJECT_ROOT)?
        .as_str()
        .map(str::to_owned)
}

/// bn-w1ky2: whether `welcome` (a welcome frame, with or without its line
/// end) carries [`PIPE_CHECKS_EACH_REQUEST`] set to `true`.
#[must_use]
pub fn pipe_checks_each_request(welcome: &[u8]) -> bool {
    serde_json::from_slice::<Value>(welcome).is_ok_and(|v| {
        v.get(PIPE_CHECKS_EACH_REQUEST)
            .and_then(Value::as_bool)
            .unwrap_or(false)
    })
}

/// A parse error message cut to a sensible length (it may quote input).
fn short(message: &str) -> String {
    // bn-13yf: never cut before the record: a long text that could hide a
    // credential is withheld whole.
    teapot_core::redact::cut_for_message(message, 200)
}

/// Advice added to a streamed result when items were dropped.
#[must_use]
pub fn gap_advice(dropped: u64) -> crate::registry::Advice {
    crate::registry::Advice::new(
        crate::registry::AdviceLevel::Warn,
        "stream-gap",
        format!(
            "{dropped} streamed item{} dropped because the client fell behind; re-read them from the store",
            if dropped == 1 { " was" } else { "s were" }
        ),
    )
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    fn hello() -> ClientFrame {
        ClientFrame::Hello(Hello::new(
            ClientKind::Cli,
            Some("0123456789abcdef0123456789abcdef".into()),
        ))
    }

    #[test]
    fn wire_shape_is_stable() {
        let bytes = encode(&hello(), MAX_CLIENT_FRAME).expect("encode");
        assert_eq!(
            String::from_utf8(bytes).expect("utf8"),
            format!(
                "{{\"type\":\"hello\",\"protocol\":2,\"build\":\"{BUILD_VERSION}\",\"client\":\"cli\",\"project\":\"0123456789abcdef0123456789abcdef\"}}\n"
            )
        );
        let request: ClientFrame = decode(
            br#"{"type":"request","id":7,"command":"flows.list"}"#,
            MAX_CLIENT_FRAME,
        )
        .expect("defaults");
        assert_eq!(
            request,
            ClientFrame::Request(RequestFrame {
                id: 7,
                command: "flows.list".into(),
                args: Value::Null,
                confirmation: Confirmation::None,
            })
        );
        let done = ServerFrame::Done {
            id: 7,
            exit: Exit::GateFailed,
            body: json!({"run": 1, "advice": []}),
        };
        assert_eq!(
            encode(&done, MAX_SERVER_FRAME).expect("encode"),
            b"{\"type\":\"done\",\"id\":7,\"exit\":3,\"body\":{\"advice\":[],\"run\":1}}\n"
        );
    }

    #[test]
    fn unknown_frames_and_fields_are_malformed() {
        for bad in [
            &br#"{"type":"shutdown"}"#[..],
            br#"{"type":"request","id":1,"command":"x","extra":1}"#,
            br#"{"type":"request","id":-1,"command":"x"}"#,
            br#"{"type":"request","id":1,"command":"x","confirmation":"maybe"}"#,
            br"[1,2]",
            b"\xff\xfe",
            b"{",
        ] {
            assert!(
                matches!(
                    decode::<ClientFrame>(bad, MAX_CLIENT_FRAME),
                    Err(FrameError::Malformed(_))
                ),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn decoder_splits_lines_and_skips_empty_ones() {
        let mut d = FrameDecoder::new(16);
        d.push(b"\n\r\n{\"a\":1}\r\n{\"b\"").expect("push");
        assert_eq!(d.next_frame().expect("ok"), Some(b"{\"a\":1}".to_vec()));
        assert_eq!(d.next_frame().expect("ok"), None);
        assert!(d.has_partial());
        d.push(b":2}\n").expect("push");
        assert_eq!(d.next_frame().expect("ok"), Some(b"{\"b\":2}".to_vec()));
        assert!(!d.has_partial());
    }

    #[test]
    fn decoder_bounds_frames_and_stays_failed() {
        let mut d = FrameDecoder::new(8);
        d.push(b"123456789").expect("push");
        assert_eq!(d.next_frame(), Err(FrameError::TooLarge { max: 8 }));
        assert_eq!(d.next_frame(), Err(FrameError::TooLarge { max: 8 }));
        assert!(d.push(b"\n").is_err());

        // Exactly max is fine; one more with the newline already there is not.
        let mut d = FrameDecoder::new(8);
        d.push(b"12345678\n").expect("push");
        assert_eq!(d.next_frame().expect("ok"), Some(b"12345678".to_vec()));
        d.push(b"123456789\n").expect("push");
        assert_eq!(d.next_frame(), Err(FrameError::TooLarge { max: 8 }));

        // The total held is bounded even when every frame is small.
        let mut d = FrameDecoder::new(8);
        assert!(d.push(&[b'\n'; 18]).is_ok());
        assert!(d.push(b"x").is_err());
    }

    #[test]
    fn encode_refuses_frames_over_the_bound() {
        let big = ServerFrame::Item {
            id: 1,
            item: json!({"s": "x".repeat(100)}),
        };
        assert_eq!(encode(&big, 50), Err(FrameError::TooLarge { max: 50 }));
    }

    #[test]
    fn results_round_trip_with_their_exit_code() {
        let envelope = Envelope {
            key: "run".into(),
            value: json!({"id": 3}),
            advice: vec![],
            exit: Exit::GateFailed,
        };
        let ServerFrame::Done { exit, body, .. } = ServerFrame::done(1, &Ok(envelope.clone()))
        else {
            panic!("done");
        };
        assert_eq!(result_from_body(exit, body), Ok(envelope));

        let error = CommandError::refused("policy-locked", "locked").with_fix("teapot proxy stop");
        let ServerFrame::Done { exit, body, .. } = ServerFrame::done(1, &Err(error.clone())) else {
            panic!("done");
        };
        assert_eq!(exit, Exit::Refused);
        assert_eq!(result_from_body(exit, body), Err(error));

        let err = result_from_body(Exit::Refused, json!({"x": 1, "advice": []}))
            .expect_err("exit 4 without an error body");
        assert_eq!(err.reason(), reason::MALFORMED_FRAME);
        let err = result_from_body(Exit::Success, json!([])).expect_err("not an envelope");
        assert_eq!(err.reason(), reason::MALFORMED_FRAME);
    }

    fn arb_json() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(|n| json!(n)),
            ".{0,20}".prop_map(Value::String),
        ];
        leaf.prop_recursive(3, 32, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                prop::collection::btree_map(".{0,8}", inner, 0..6)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    fn arb_kind() -> impl Strategy<Value = ClientKind> {
        prop_oneof![
            Just(ClientKind::Cli),
            Just(ClientKind::Tui),
            Just(ClientKind::Lua),
            Just(ClientKind::Socket),
            Just(ClientKind::Engine),
        ]
    }

    fn arb_client_frame() -> impl Strategy<Value = ClientFrame> {
        prop_oneof![
            (
                any::<u32>(),
                ".{0,12}",
                arb_kind(),
                proptest::option::of("[0-9a-f]{32}")
            )
                .prop_map(|(protocol, build, client, project)| ClientFrame::Hello(
                    Hello {
                        protocol,
                        build,
                        client,
                        project,
                    }
                )),
            (
                any::<u64>(),
                "[a-z.]{1,20}",
                arb_json(),
                prop_oneof![
                    Just(Confirmation::None),
                    Just(Confirmation::Yes),
                    Just(Confirmation::Typed)
                ]
            )
                .prop_map(|(id, command, args, confirmation)| {
                    ClientFrame::Request(RequestFrame {
                        id,
                        command,
                        args,
                        confirmation,
                    })
                }),
        ]
    }

    fn arb_server_frame() -> impl Strategy<Value = ServerFrame> {
        let exit = prop_oneof![
            Just(Exit::Success),
            Just(Exit::Usage),
            Just(Exit::System),
            Just(Exit::GateFailed),
            Just(Exit::Refused),
        ];
        prop_oneof![
            (
                any::<u32>(),
                ".{0,12}",
                "[0-9a-f]{32}",
                ".{0,12}",
                any::<u32>(),
                proptest::option::of(any::<(u64, u64)>())
            )
                .prop_map(|(protocol, build, project, instance, pid, directory)| {
                    ServerFrame::Welcome(Welcome {
                        protocol,
                        build,
                        project,
                        instance,
                        pid,
                        directory: directory.map(|(dev, ino)| DirectoryId { dev, ino }),
                    })
                }),
            (any::<u64>(), arb_json()).prop_map(|(id, item)| ServerFrame::Item { id, item }),
            (any::<u64>(), any::<u64>()).prop_map(|(id, dropped)| ServerFrame::Gap { id, dropped }),
            (any::<u64>(), exit.clone(), arb_json())
                .prop_map(|(id, exit, body)| ServerFrame::Done { id, exit, body }),
            (proptest::option::of(any::<u64>()), exit, arb_json())
                .prop_map(|(id, exit, body)| ServerFrame::Error { id, exit, body }),
        ]
    }

    /// Feeds `bytes` to a decoder in chunks of the given sizes and collects
    /// every frame, stopping at the first error.
    fn split(bytes: &[u8], chunks: &[usize], max: usize) -> Result<Vec<Vec<u8>>, FrameError> {
        let mut d = FrameDecoder::new(max);
        let mut out = Vec::new();
        let mut rest = bytes;
        let mut sizes = chunks.iter().cycle();
        while !rest.is_empty() {
            let n = sizes.next().copied().unwrap_or(1).clamp(1, rest.len());
            let (chunk, tail) = rest.split_at(n);
            rest = tail;
            d.push(chunk)?;
            while let Some(frame) = d.next_frame()? {
                out.push(frame);
            }
        }
        Ok(out)
    }

    proptest! {
        #[test]
        fn client_frames_round_trip(frames in prop::collection::vec(arb_client_frame(), 1..6),
                                    chunks in prop::collection::vec(1usize..64, 1..8)) {
            let mut wire = Vec::new();
            for f in &frames {
                let bytes = encode(f, MAX_CLIENT_FRAME).expect("encode");
                // One frame per line, and nothing else ends a line.
                prop_assert_eq!(bytes.iter().position(|&b| b == b'\n'), Some(bytes.len() - 1));
                wire.extend(bytes);
            }
            let got = split(&wire, &chunks, MAX_CLIENT_FRAME).expect("split");
            let decoded: Vec<ClientFrame> = got.iter()
                .map(|f| decode(f, MAX_CLIENT_FRAME).expect("decode"))
                .collect();
            prop_assert_eq!(decoded, frames);
        }

        #[test]
        fn server_frames_round_trip(frames in prop::collection::vec(arb_server_frame(), 1..6),
                                    chunks in prop::collection::vec(1usize..64, 1..8)) {
            let mut wire = Vec::new();
            for f in &frames {
                wire.extend(encode(f, MAX_SERVER_FRAME).expect("encode"));
            }
            let got = split(&wire, &chunks, MAX_SERVER_FRAME).expect("split");
            let decoded: Vec<ServerFrame> = got.iter()
                .map(|f| decode(f, MAX_SERVER_FRAME).expect("decode"))
                .collect();
            prop_assert_eq!(decoded, frames);
        }

        /// Hostile bytes never panic, never yield a frame over the bound, and
        /// never make the decoder hold more than its limit.
        #[test]
        fn hostile_bytes_are_bounded(bytes in prop::collection::vec(any::<u8>(), 0..512),
                                     chunks in prop::collection::vec(1usize..40, 1..6),
                                     max in 1usize..48) {
            let mut d = FrameDecoder::new(max);
            let mut rest = &bytes[..];
            let mut sizes = chunks.iter().cycle();
            'outer: while !rest.is_empty() {
                let n = sizes.next().copied().unwrap_or(1).clamp(1, rest.len());
                let (chunk, tail) = rest.split_at(n);
                rest = tail;
                if d.push(chunk).is_err() {
                    break;
                }
                prop_assert!(d.buffered() <= 2 * max + 2);
                loop {
                    match d.next_frame() {
                        Ok(Some(frame)) => {
                            prop_assert!(frame.len() <= max);
                            prop_assert!(!frame.contains(&b'\n'));
                            let _ = decode::<ClientFrame>(&frame, max);
                            let _ = decode::<ServerFrame>(&frame, max);
                        }
                        Ok(None) => break,
                        Err(_) => break 'outer,
                    }
                }
            }
        }

        /// Arbitrary JSON objects decode to a frame or a typed error, never a
        /// panic.
        #[test]
        fn arbitrary_json_is_a_frame_or_an_error(v in arb_json()) {
            let bytes = serde_json::to_vec(&v).expect("json");
            let _ = decode::<ClientFrame>(&bytes, MAX_CLIENT_FRAME);
            let _ = decode::<ServerFrame>(&bytes, MAX_SERVER_FRAME);
        }
    }

    /// bn-w1ky2: a pipe adds its announcement to the engine's welcome, and
    /// this build, which an older client shares the decoding of, reads the
    /// welcome as before: the field is ignored.
    #[test]
    fn a_welcome_with_the_pipes_announcement_still_decodes() {
        let welcome = Welcome {
            protocol: PROTOCOL_VERSION,
            build: "b".to_owned(),
            project: "p".to_owned(),
            instance: "i".to_owned(),
            pid: 7,
            directory: None,
        };
        let frame =
            encode(&ServerFrame::Welcome(welcome.clone()), MAX_SERVER_FRAME).expect("encoded");
        let frame = &frame[..frame.len() - 1];
        assert!(!pipe_checks_each_request(frame));
        assert_eq!(pipe_project_root(frame), None);
        // skip-guard: test data: a path given to the code under test, never looked up here
        let announced = pass_welcome_on(frame, Some("/srv/p"), true).expect("a welcome");
        assert!(pipe_checks_each_request(&announced));
        // skip-guard: test data: a path given to the code under test, never looked up here
        assert_eq!(pipe_project_root(&announced).as_deref(), Some("/srv/p"));
        assert_eq!(
            decode::<ServerFrame>(&announced, MAX_SERVER_FRAME).expect("decodes"),
            ServerFrame::Welcome(welcome.clone())
        );
        // skip-guard: test data: a path given to the code under test, never looked up here
        let unchecked = pass_welcome_on(frame, Some("/srv/p"), false).expect("a welcome");
        assert!(!pipe_checks_each_request(&unchecked));
        // skip-guard: test data: a path given to the code under test, never looked up here
        assert_eq!(pipe_project_root(&unchecked).as_deref(), Some("/srv/p"));
        assert_eq!(
            decode::<ServerFrame>(&unchecked, MAX_SERVER_FRAME).expect("decodes"),
            ServerFrame::Welcome(welcome)
        );
        let done = encode(
            &ServerFrame::Done {
                id: 1,
                exit: Exit::Success,
                body: serde_json::json!({"result": {}, "advice": []}),
            },
            MAX_SERVER_FRAME,
        )
        .expect("encoded");
        assert!(pass_welcome_on(&done[..done.len() - 1], None, true).is_err());
    }
}
