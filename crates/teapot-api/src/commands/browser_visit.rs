//! `browser visit` arguments and results (bn-32o40, bn-34q2l, bn-xvwu9).
//!
//! `teapot browser visit URL` loads one page in a fresh headless Chromium,
//! performs a short fixed list of actions (`navigate`, `click`, `wait`), and
//! reports what happened. It is the victim browser of Scourge's stored-script
//! oracle (`web.stored-script.v1`, Scourge's `docs/adr/browser-observer.md`
//! section 6), and it is usable on its own.
//!
//! # What holds
//!
//! - A fresh profile per call, the browser's sandbox on (the gate of
//!   `teapot browser` and the browser crawl), removed when the call ends.
//! - The browser's traffic goes through a proxy listener of the visit's job,
//!   bound to the chosen session. The listener applies the session (its
//!   cookies and extra headers) to each request, so the browser is given no
//!   credential. Every request is a flow of the project, with the job's ID.
//! - Every request outside the URL's origin (scheme, host and port) is
//!   refused and recorded (`visit-off-origin`), whatever made it: a
//!   navigation, a redirect, a frame or a sub-resource. Scope and the pass
//!   still judge every request inside the origin.
//! - The sentinel (`--binding NAME`): a `DevTools` binding installed before
//!   the first navigation. Each call is reported with its argument and the
//!   calling context as the browser reports it: the world (`page` for a
//!   page's own script, `verifier` for the visit's own isolated world), the
//!   context's origin, its frame's URL, whether that frame is the top frame,
//!   and the time teapot received it. None of these comes from the page.
//! - After the actions, `--call ARG` calls the binding once with `ARG` from
//!   the visit's own isolated world (world `verifier`).
//! - JavaScript dialogs are dismissed at once and listed.
//!
//! The visit is a job of kind [`JOB_KIND`] (`jobs list` shows it, `jobs
//! stop` ends it), and the command waits for it: it is bounded by
//! `--timeout`.
//!
//! Owner: bn-32o40.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::browser::SandboxReport;
use super::crawl::RefusedSeen;
use super::sessions::SessionUsed;
use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example, Redaction, ValueHint};

/// The dotted name of `browser visit`.
pub const NAME: &str = "browser.visit";

/// The kind of a visit's job.
pub const JOB_KIND: &str = "browser-visit";

/// The refusal code of a request outside the visit's origin.
pub const OFF_ORIGIN: &str = "visit-off-origin";

/// The tag a refused off-origin flow carries.
pub const OFF_ORIGIN_TAG: &str = "visit-off-origin";

/// The most actions after the first navigation.
pub const MAX_ACTIONS: usize = 8;

/// The longest `click` selector, in bytes.
pub const MAX_SELECTOR: usize = 256;

/// The longest `wait`, in milliseconds (the shortest is 1).
pub const MAX_WAIT_MS: u64 = 5_000;

/// The longest binding name, in bytes.
pub const MAX_BINDING: usize = 64;

/// The default of `--max-calls`.
pub const DEFAULT_MAX_CALLS: u64 = 32;

/// The largest `--max-calls`.
pub const MAX_MAX_CALLS: u64 = 256;

/// The default of `--max-arg-bytes`.
pub const DEFAULT_MAX_ARG_BYTES: u64 = 1_024;

/// The largest `--max-arg-bytes`.
pub const MAX_MAX_ARG_BYTES: u64 = 8_192;

/// The default of `--timeout`, in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;

/// The largest `--timeout`, in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 120;

/// Dialogs listed in the result; more are counted.
pub const MAX_DIALOGS: usize = 32;

/// Flow IDs listed in the result; more are counted.
pub const MAX_FLOWS: usize = 1_000;

/// The name of the visit's own isolated world, from which `--call` is made.
pub const VERIFIER_WORLD: &str = "teapot-visit-verifier";

/// World names a call can report.
pub mod world {
    /// The page's own script (the frame's main world).
    pub const PAGE: &str = "page";
    /// The visit's own isolated world (`--call`).
    pub const VERIFIER: &str = "verifier";
    /// A context the browser did not describe before the call.
    pub const UNKNOWN: &str = "unknown";
}

/// What became of an action.
pub mod status {
    /// It was done.
    pub const PERFORMED: &str = "performed";
    /// It was tried and failed (`error` says why).
    pub const FAILED: &str = "failed";
    /// It was not tried: the visit had ended (its deadline, the browser
    /// lost, a stop).
    pub const NOT_RUN: &str = "not-run";
}

/// Arguments of `teapot browser visit`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BrowserVisitArgs {
    /// A caller reference for this job. Each originated request is charged
    /// as its own Hallpass debit and can be verified with `jobs lookup`.
    #[serde(default, rename = "ref")]
    pub job_reference: Option<String>,
    /// Group this referenced job in the current `runs show` snapshot.
    /// Requires `--ref`.
    #[serde(default)]
    pub run: Option<String>,
    /// The page to load first (`http` or `https`, in scope). Its origin is
    /// the only one the browser may reach.
    pub url: String,
    /// The session the visit's listener applies to every request: a name,
    /// `anon` or `none`; without it the project default.
    #[serde(default)]
    pub session: Option<String>,
    /// One action after the first navigation, in order, at most 8:
    /// `click=SELECTOR` (CSS, at most 256 bytes), `wait=MS` (1 to 5000) or
    /// `navigate=URL` (the same origin). Repeatable.
    #[serde(default)]
    pub action: Vec<String>,
    /// The sentinel: a binding of this name (a JavaScript identifier, at
    /// most 64 bytes) is installed before the first navigation, and every
    /// call of it is reported with its calling context.
    #[serde(default)]
    pub binding: Option<String>,
    /// After the actions, call the binding once with this argument from the
    /// visit's own isolated world (reported as world `verifier`). Needs
    /// --binding.
    #[serde(default)]
    pub call: Option<String>,
    /// Calls of the binding kept (1 to 256, default 32); later ones are
    /// counted.
    #[serde(default)]
    pub max_calls: Option<u64>,
    /// Bytes of a call's argument kept (1 to 8192, default 1024); a longer
    /// one is cut and counted.
    #[serde(default)]
    pub max_arg_bytes: Option<u64>,
    /// Seconds the whole visit may take (1 to 120, default 60).
    #[serde(default)]
    pub timeout: Option<u64>,
}

/// One action and what became of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VisitAction {
    /// Its place: 0 is the first navigation (the URL), then the actions in
    /// order.
    pub index: u64,
    /// `navigate`, `click` or `wait`.
    pub action: String,
    /// The URL (recorded), the selector or the milliseconds.
    pub value: String,
    /// `performed`, `failed` or `not-run`.
    pub status: String,
    /// Why it failed or was not run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// A navigation: its load event came in time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded: Option<bool>,
}

/// The verifier's own call of the binding (`--call`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerifierCall {
    /// `performed`, `failed` or `not-run`.
    pub status: String,
    /// Why it failed or was not run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The browser reported the call (it is in `calls` with world
    /// `verifier`).
    pub arrived: bool,
}

/// One call of the binding, as the browser reported it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BindingCall {
    /// Its order among the calls received (1 first), dropped ones counted.
    pub seq: u64,
    /// The argument, exactly as the caller passed it, cut to
    /// `--max-arg-bytes` (at a character boundary).
    pub arg: String,
    /// The argument's whole length in bytes.
    pub arg_bytes: u64,
    /// The argument was longer than `--max-arg-bytes` and is cut.
    pub arg_cut: bool,
    /// `page` (a page script, the frame's main world), `verifier` (the
    /// visit's isolated world) or `unknown` (a context the browser had not
    /// described).
    pub world: String,
    /// The calling context's origin, as the browser reported it when it
    /// made the context.
    #[serde(default)]
    pub origin: Option<String>,
    /// The URL of the context's frame when the call arrived (recorded).
    #[serde(default)]
    pub frame_url: Option<String>,
    /// The context's frame is the top frame.
    #[serde(default)]
    pub top: Option<bool>,
    /// When teapot received the call (RFC 3339, nanoseconds).
    pub at: String,
    /// Milliseconds from the start of the visit's first navigation.
    pub at_ms: u64,
}

/// One JavaScript dialog, dismissed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VisitDialog {
    /// `alert`, `confirm`, `prompt` or `beforeunload`.
    pub kind: String,
    /// Its message, at most 256 characters (target text).
    pub message: String,
    /// The URL of the page that opened it (recorded).
    pub url: String,
    /// When teapot received it (RFC 3339).
    pub at: String,
}

/// The caps of the visit and which were reached.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VisitCaps {
    /// `--max-calls`.
    pub max_calls: u64,
    /// `--max-arg-bytes`.
    pub max_arg_bytes: u64,
    /// Calls received past `max_calls`, not listed.
    pub calls_dropped: u64,
    /// Calls whose argument was cut.
    pub args_cut: u64,
    /// Dialogs past the listed ones.
    pub dialogs_dropped: u64,
    /// Flow IDs past the listed ones.
    pub flows_dropped: u64,
    /// Any cap was reached: one of the counts above is not zero.
    pub reached: bool,
}

/// The browser of a visit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VisitBrowser {
    /// The executable.
    pub executable: String,
    /// How it was found.
    pub found_by: String,
    /// Renderer sandbox, read from `/proc` before the first navigation and
    /// again at the end.
    #[serde(default)]
    pub sandbox: Option<SandboxReport>,
    /// The browser was reaped and its profile removed.
    #[serde(default)]
    pub cleaned_up: Option<bool>,
}

/// The result of `teapot browser visit`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BrowserVisit {
    /// The visit's job.
    #[serde(default)]
    pub job: Option<u64>,
    /// `completed` (every action was tried), `failed` (the visit could not
    /// go on: `reason`), or the job's end (`stopped`, `budget`, ...).
    pub state: String,
    /// Why it failed or ended early.
    #[serde(default)]
    pub reason: Option<String>,
    /// In words.
    #[serde(default)]
    pub message: Option<String>,
    /// The first page (recorded).
    pub url: String,
    /// The only origin the browser could reach.
    pub origin: String,
    /// The session the listener applied.
    pub session: Option<SessionUsed>,
    /// When the job started (RFC 3339, nanoseconds): before the browser
    /// was launched.
    #[serde(default)]
    pub started: Option<String>,
    /// When it ended (RFC 3339, nanoseconds): after the browser ended and
    /// every flow was written.
    #[serde(default)]
    pub ended: Option<String>,
    /// Each action: the first navigation, then the list given.
    pub actions: Vec<VisitAction>,
    /// The sentinel's binding name.
    #[serde(default)]
    pub binding: Option<String>,
    /// The verifier's own call (`--call`).
    #[serde(default)]
    pub verifier_call: Option<VerifierCall>,
    /// The binding's calls, in the order received, at most `max_calls`.
    pub calls: Vec<BindingCall>,
    /// All calls received, the dropped ones too.
    pub calls_total: u64,
    /// The dialogs, dismissed, at most 32.
    pub dialogs: Vec<VisitDialog>,
    /// All dialogs.
    pub dialogs_total: u64,
    /// The caps.
    pub caps: VisitCaps,
    /// The IDs of the flows the visit's listener recorded (every request the
    /// browser made, refused ones too), oldest first, at most 1000.
    pub flows: Vec<u64>,
    /// All of them.
    pub flows_total: u64,
    /// Requests that reached the target.
    pub requests: u64,
    /// Requests the listener refused, by code and subject (the first 50).
    pub refused: Vec<RefusedSeen>,
    /// All refused requests (own traffic not counted).
    pub refused_total: u64,
    /// Of those, requests outside the origin (`visit-off-origin`).
    pub off_origin: u64,
    /// The browser's own background calls refused (`browser-own`).
    pub own_traffic: u64,
    /// Responses whose `Set-Cookie` headers were removed before they
    /// reached the browser: the browser never holds a cookie. With a named
    /// session the session learned them first, and the listener applies
    /// them to the visit's later requests.
    #[serde(default)]
    pub cookies_withheld: u64,
    /// The browser.
    pub browser: VisitBrowser,
}

/// `teapot browser visit URL`.
#[derive(Debug)]
pub struct BrowserVisitCommand;

impl Command for BrowserVisitCommand {
    type Args = BrowserVisitArgs;
    type Output = BrowserVisit;
    const SPEC: CommandSpec = CommandSpec::new(
        NAME,
        "Load one page in a fresh browser as a session, act, and report script calls",
        "visit",
    )
    .needs_engine("runs a browser job in a running engine")
    .about(
        "Starts a fresh headless Chromium (its sandbox always on; a fresh profile, removed \
         at the end) whose every request goes through a proxy listener of the visit's job. \
         The listener applies the session (--session, or the project default) to each \
         request: the browser is given no cookie and no header. Every request is a flow of \
         the project with the job's ID, judged by scope and the pass, and every request \
         outside URL's origin (scheme, host and port) is refused and recorded \
         (visit-off-origin), redirects and frames included. The visit loads URL, then \
         runs --action in order, at most 8: click=SELECTOR (CSS, at most 256 bytes; a \
         trusted mouse click at the element's centre), wait=MS (1 to 5000) or \
         navigate=URL (same origin). --binding NAME installs a DevTools binding before \
         the first navigation; each call is reported with its argument and the calling \
         context as the browser reports it, never as the page says: world (page for the \
         page's own script, verifier for teapot's isolated world), origin, frame URL, \
         top frame or not, and the time received. --call ARG calls the binding once from \
         teapot's own isolated world after the actions. Calls past --max-calls and \
         argument bytes past --max-arg-bytes are counted, not kept. JavaScript dialogs \
         are dismissed at once and listed. The whole visit is bounded by --timeout \
         (default 60 s). The result lists each action as performed or failed, the flow \
         IDs, the refused requests, the calls, the dialogs and the caps reached. It is a \
         job (browser-visit): jobs list shows it, jobs stop ends it. Needs a running \
         engine and a Chromium.",
    )
    .mutating()
    .sends()
    .destructive(Destructive::Reversible)
    .columns(&[
        "job",
        "state",
        "reason",
        "url",
        "session",
        "actions",
        "calls",
        "calls_total",
        "dialogs",
        "caps",
        "flows_total",
        "refused_total",
        "off_origin",
    ])
    .ascii_text()
    .args(&[
        ArgHint::flag("ref").value_name("REF"),
        ArgHint::flag("run").value_name("RUN"),
        ArgHint::positional("url")
            .redact(Redaction::Url)
            .hint(ValueHint::Url),
        ArgHint::flag("session").value_name("NAME|anon|none").words(&["anon", "none"]),
        ArgHint::flag("action").value_name("click=SEL|wait=MS|navigate=URL"),
        ArgHint::flag("binding").value_name("NAME"),
        ArgHint::flag("call").value_name("ARG"),
        ArgHint::flag("max_calls").value_name("N"),
        ArgHint::flag("max_arg_bytes").value_name("N"),
        ArgHint::flag("timeout").value_name("SECS"),
    ])
    .examples(&[
        Example::new(
            "Load a page as alice and report what its scripts call",
            "teapot browser visit https://app.example.test/board/7 --session alice --binding s1 --json",
        ),
        Example::new(
            "Click, wait, then call the sentinel from teapot's own world",
            "teapot browser visit https://app.example.test/board/7 --session alice --action click=#show --action wait=500 --binding s1 --call probe-token --json",
        ),
    ])
    .workflow(&[
        Example::new("Put the site in scope", "teapot scope add app.example.test"),
        Example::new(
            "Visit as the victim's session",
            "teapot browser visit https://app.example.test/board/7 --session alice --action wait=500 --binding s1 --call tk-1 --json",
        )
        .output(
            r#"{"visit":{"job":12,"state":"completed","actions":[{"index":0,"action":"navigate","status":"performed",...}],"calls":[{"seq":1,"arg":"tk-1","world":"verifier","origin":"https://app.example.test","top":true,...}],"flows":[301,302],...},"advice":[]}"#,
        ),
        Example::new("See what the browser was served", "teapot flows show 301"),
    ]);
}
