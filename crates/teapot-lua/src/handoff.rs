//! What crosses between the engine and the hook thread (plan 5.4; spike 3).
//!
//! Engine to Lua: a [`HookCall`], sent with `std::sync::mpsc::SyncSender::try_send`
//! on a bounded queue ([`crate::Limits::hook_queue`]); a full queue is
//! [`HookOutcome::Busy`] at once. Lua to engine: the call's [`ReplyFn`],
//! which the engine makes from an asupersync `oneshot::Sender` and
//! `send_blocking` (no `Cx` needed, does not block). Everything here is
//! owned data: no `Lua` value crosses.
//!
//! The engine evaluates each hook's filter before it sends anything
//! (bn-2430), so a call names the hooks that matched (`hooks`) and the set
//! they belong to (`generation`): a reload in between never makes a flow see
//! half of a script (bn-3vtc).
//!
//! Owner: bn-3pqx (the types). Producers and consumers: bn-2zkj (queue,
//! deadline, late replies), bn-1px3 (reads [`FlowSnapshot`] into Lua
//! objects), bn-1plx (builds [`FlowChange`]), bn-39op and bn-s57n (the
//! engine stage that sends calls and applies changes), bn-2nel (the other
//! hooks), bn-30oe (counts [`HookOutcome`]s). A field another bone needs is
//! a defaulted addition named in its report.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use teapot_core::flow::{Destination, Flow, Request, Response};

use crate::error::ScriptError;
use crate::script::Generation;

/// The id of one hook call or check-state operation. Unique per engine run;
/// a reply or completion whose id is unknown (its wait ended) is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OpId(pub u64);

impl fmt::Display for OpId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The hooks of plan 8.2, as `t.on` names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HookEvent {
    /// Request head parsed, body not read (bn-s57n).
    RequestHeaders,
    /// Buffered request, before intercept and the gate (bn-39op).
    Request,
    /// Response head parsed, body not read (bn-s57n).
    ResponseHeaders,
    /// Buffered response, before intercept and the client (bn-39op).
    Response,
    /// One WebSocket message (bn-2nel).
    WebsocketMessage,
    /// A flow ended in error; read-only (bn-2nel).
    FlowError,
    /// A TLS connection was set up; read-only, may tag (bn-2nel).
    TlsConnect,
    /// The script was loaded; runs once in each state (bn-2nel).
    Start,
    /// The script is being unloaded; runs once in each state (bn-2nel).
    Stop,
}

impl HookEvent {
    /// Every event, in plan order.
    pub const ALL: [Self; 9] = [
        Self::RequestHeaders,
        Self::Request,
        Self::ResponseHeaders,
        Self::Response,
        Self::WebsocketMessage,
        Self::FlowError,
        Self::TlsConnect,
        Self::Start,
        Self::Stop,
    ];

    /// The name `t.on` takes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RequestHeaders => "request_headers",
            Self::Request => "request",
            Self::ResponseHeaders => "response_headers",
            Self::Response => "response",
            Self::WebsocketMessage => "websocket_message",
            Self::FlowError => "flow_error",
            Self::TlsConnect => "tls_connect",
            Self::Start => "start",
            Self::Stop => "stop",
        }
    }

    /// The event called `name`; `None` for an unknown name (bn-2430 lists
    /// [`HookEvent::ALL`] in the load error; bn-26nu suggests the nearest).
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.as_str() == name)
    }

    /// True for the hooks whose call carries a flow and may edit it.
    #[must_use]
    pub const fn edits_flow(self) -> bool {
        matches!(
            self,
            Self::RequestHeaders
                | Self::Request
                | Self::ResponseHeaders
                | Self::Response
                | Self::WebsocketMessage
        )
    }
}

impl fmt::Display for HookEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One registered hook in a loaded set: the script's place in load order
/// and the hook's place among that script's hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HookRef {
    /// Index of the script in the loaded set (load order).
    pub script: u32,
    /// Index of the hook among the script's registrations.
    pub hook: u32,
}

/// A message body as a hook sees it. A body that is not there says why:
/// never an empty string in its place (bn-1px3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BodyState {
    /// The message has no body section.
    None,
    /// The whole body: content-coding removed (`decoded`), and the wire
    /// bytes when they differ (`raw`).
    Buffered {
        /// With content-coding removed; what `:text()` and `:json()` read.
        decoded: Vec<u8>,
        /// The bytes on the wire, when a content-coding was removed.
        raw: Option<Vec<u8>>,
    },
    /// A headers-phase hook: the body has not been read (bn-s57n).
    NotRead,
    /// The body is streamed; body hooks do not run on it.
    Streamed,
    /// Above the buffer limit.
    TooLarge,
    /// The message has not ended: its body, or the rest of it, may still
    /// come (bn-3k31k). Never [`Self::None`], which says there is none.
    Pending,
}

/// Whether a call on a flow in progress asked for what may still change until
/// the flow has ended (bn-3k31k).
///
/// Shared by the call's flow object, which sets it, and whoever made the
/// call, which reads it once the call has ended.
///
/// The read that sets it raises, which spares the rest of the call; a script
/// may catch that, and it stays set. So the caller knows that the result is
/// no verdict on the flow, whatever the script did, and a call that never
/// asked has judged all it wanted to know.
#[derive(Debug, Clone, Default)]
pub struct Asked(Arc<AtomicBool>);

impl Asked {
    /// Notes that the call asked.
    pub fn note(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// True once the call has asked.
    #[must_use]
    pub fn get(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

impl PartialEq for Asked {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Asked {}

/// A flow handed to a hook: the record so far plus the bodies, owned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowSnapshot {
    /// The flow as the engine holds it now (id, origin, parent, tags,
    /// request, response so far, timing).
    pub flow: Flow,
    /// The request body.
    pub request_body: BodyState,
    /// The response body.
    pub response_body: BodyState,
    /// Whether the request is in the confirmed scope.
    pub in_scope: bool,
}

/// A request a hook wants sent instead: line, headers, body, destination.
/// The engine wraps it in its own change type (bn-1plx:
/// `intercept::queue::RequestChange`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestOut {
    /// Line, headers and trailers (its `body` field is ignored).
    pub request: Request,
    /// The body; `None` for no body section. `Content-Length` is corrected
    /// when it is written.
    pub body: Option<Vec<u8>>,
    /// A new destination (a host, port or scheme edit); `None` keeps it.
    /// A destination change is a new request: one unit (plan 6.5).
    pub destination: Option<Destination>,
}

/// A response a hook wants written instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseOut {
    /// Status line, headers and trailers (its `body` field is ignored).
    pub response: Response,
    /// The body; `None` for no body section.
    pub body: Option<Vec<u8>>,
}

/// What a hook asks the engine to do with the flow, besides edits.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FlowAction {
    /// `flow:drop()`: the client gets the same local error as an intercept
    /// drop.
    Drop,
    /// `flow:respond{...}`: answer from teapot; nothing is sent upstream.
    Respond(Box<ResponseOut>),
    /// `flow:intercept()`: pause it in the intercept queue.
    Intercept,
    /// `flow:stream()` in a headers hook (bn-s57n).
    Stream,
}

/// The result of the hooks of one call: what changed. Empty when nothing
/// did, and then the flow stays relayed and byte-identical (bn-1plx).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FlowChange {
    /// The request to send instead.
    pub request: Option<RequestOut>,
    /// The response to write instead.
    pub response: Option<ResponseOut>,
    /// `flow:tag(...)`, in order.
    pub tags: Vec<String>,
    /// `flow.note = ...`, the last one wins.
    pub note: Option<String>,
    /// Drop, respond, intercept or stream.
    pub action: Option<FlowAction>,
    /// The hook that set `action` (the last one that changed it), when the
    /// dispatcher knows: a script drop's reply names its script and line
    /// (bn-39op).
    pub action_by: Option<HookRef>,
    /// bn-a8jf: the name of the script `action_by` belongs to. A call matched
    /// in one set and run in the next (queued across a reload) is matched
    /// again on the hook thread, so `action_by` indexes the set it ran in,
    /// not the one the engine planned it with: the name travels with it.
    pub action_script: Option<String>,
    /// bn-2nel: the payload a `websocket_message` hook gave the message
    /// (`flow.message.payload = ...`), to send instead; `None` keeps it.
    /// The opcode stays the message's own.
    pub message: Option<Vec<u8>>,
    /// bn-9lfc: the scripts whose hook raised an ordinary Lua error in this
    /// call, in order, one error each. Their edits are not in this change;
    /// the later scripts' hooks ran on and their edits are. Empty for a
    /// call in which no hook failed. The engine tags the flow and charges
    /// health for exactly these scripts.
    pub failed: Vec<ScriptError>,
    /// bn-2eis: the scripts of the call the hook thread did not run because
    /// they were disabled when it reached them (by health, the watchdog or
    /// the trust watcher, after the call was planned), in order, each once.
    /// Not a change: a skipped script counts neither a call nor an error,
    /// and the flow goes on without its edits.
    pub skipped: Vec<String>,
}

impl FlowChange {
    /// True when the hooks changed nothing (a skipped script changes
    /// nothing).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.request.is_none()
            && self.response.is_none()
            && self.tags.is_empty()
            && self.note.is_none()
            && self.action.is_none()
            && self.action_by.is_none()
            && self.action_script.is_none()
            && self.message.is_none()
            && self.failed.is_empty()
    }
}

/// One call into the hook state.
pub struct HookCall {
    /// Its id.
    pub op: OpId,
    /// The set the hooks were matched in.
    pub generation: Generation,
    /// Which event.
    pub event: HookEvent,
    /// The hooks whose filter matched, in load order. Each sees the edits
    /// of the ones before (bn-2430).
    pub hooks: Vec<HookRef>,
    /// The flow; `None` for `start` and `stop`.
    pub flow: Option<Box<FlowSnapshot>>,
    /// Where the answer goes.
    pub reply: ReplyFn,
}

impl fmt::Debug for HookCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HookCall")
            .field("op", &self.op)
            .field("generation", &self.generation)
            .field("event", &self.event)
            .field("hooks", &self.hooks)
            .finish_non_exhaustive()
    }
}

/// Sends a hook call's reply back to the waiting engine task.
///
/// Called at most once, on the hook thread. The engine's closure wraps
/// `oneshot::Sender::send_blocking`; a reply after the wait ended goes
/// nowhere.
pub type ReplyFn = Box<dyn FnOnce(HookReply) + Send>;

/// The answer to one [`HookCall`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookReply {
    /// The call's id.
    pub op: OpId,
    /// What happened.
    pub outcome: HookOutcome,
}

/// How a hook call ended. The engine records every outcome but `Done` per
/// script (bn-30oe) and lets the flow go on unedited.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HookOutcome {
    /// The hooks ran; this is what they changed (maybe nothing).
    Done(FlowChange),
    /// A hook failed (error, limit, bad result). Edits of the hooks before
    /// it are kept in `partial` only if the stage decides to (bn-39op).
    Failed {
        /// What went wrong, and in which script.
        error: ScriptError,
        /// What the hooks before the failing one changed.
        partial: FlowChange,
    },
    /// The queue was full; nothing ran.
    Busy,
    /// No reply within the deadline (made by the engine's wait, never sent
    /// by the hook thread).
    TimedOut,
    /// The hook thread stopped before it answered.
    Stopped,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_names_round_trip() {
        for e in HookEvent::ALL {
            assert_eq!(HookEvent::parse(e.as_str()), Some(e));
        }
        assert_eq!(HookEvent::parse("reqeust"), None);
        assert!(HookEvent::Request.edits_flow());
        assert!(!HookEvent::TlsConnect.edits_flow());
    }

    #[test]
    fn an_empty_change_is_empty() {
        assert!(FlowChange::default().is_empty());
        let tagged = FlowChange {
            tags: vec!["x".to_owned()],
            ..FlowChange::default()
        };
        assert!(!tagged.is_empty());
    }
}
