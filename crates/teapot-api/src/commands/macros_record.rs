//! `macros record <name>`, `macros stop`, `macros create <name> --from
//! <ids>`: types (plan 9.8, 13).
//!
//! `record` marks the engine as recording (one at a time; `proxy status`
//! and the TUI show it); `stop` takes the main-listener flows since the
//! mark, drops noise and non-document assets, correlates, writes the file
//! and prints steps, rules and unexplained values; `create --from` does the
//! same from given flows, offline too. Handlers:
//! `teapot-engine::commands::macros_record`, over
//! `teapot-engine::macros::record`.
//!
//! The group's conventions are in the module doc of
//! [`super::macros`]: one positional `name` (`bad-macro-name`, exit 1),
//! macro files from `teapot_store::macros`, no credential value in any
//! output. What this file adds:
//!
//! - **Credentials.** No credential value is ever written into the file or
//!   printed. Every value correlation explains becomes a variable; a cookie
//!   the session's jar carries becomes nothing (the jar sends it); every
//!   other possible credential (a value correlation could not explain, a
//!   cookie, a field or header with a sensitive name) is stored as a
//!   session secret with `--session NAME` and written as
//!   `{{secret:<session>.<name>}}`. Without a session such a macro is not
//!   written: the command exits 1 (`credentials-need-session`) with the
//!   locations (never values) and the fix. `--keep-literals` writes values
//!   that look like no credential (no credential name, not random enough to
//!   be a token, nothing the export redaction would mask) as they are;
//!   anything else still blocks.
//! - **Overwriting.** A macro that exists is replaced only with `--replace`,
//!   which is destructive level 2 (`--yes` off a terminal), like `macros
//!   remove`. The new file is unverified: a changed file clears `verified`.
//! - **State-changing steps.** A step is state-changing unless its method
//!   is `GET`, `HEAD` or `OPTIONS`; the result lists them. Change it by
//!   editing the file (`state_changing = false`).
//!
//! Owner: bn-1752 (M4, notes/m4-layout.md).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example};

/// Most flows after the mark `macros stop` considers; later ones are left
/// out and the result says the recording was cut (`cut: "max-flows"`).
pub const MAX_RECORD_FLOWS: usize = 1000;

/// How long a recording takes flows, in seconds (one hour): flows that
/// start later are left out and the result says the recording was cut
/// (`cut: "time-limit"`). `macros stop` still works after it.
pub const RECORD_TIME_LIMIT_SECS: u32 = 3600;

/// Most flow IDs `macros create --from` takes.
pub const MAX_FROM: usize = 256;

/// Most flow IDs a [`Dropped`] lists.
pub const DROPPED_LISTED: usize = 20;

/// Arguments of `teapot macros record`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct MacrosRecordArgs {
    /// The macro to write at `macros stop`: its file name without `.toml`.
    pub name: String,
    /// The session whose secrets hold the recording's credentials (used by
    /// `macros stop` unless it names another). A stored session's name
    /// (`anon` and `none` are not taken).
    #[serde(default)]
    pub session: Option<String>,
    /// Write values that look like no credential as they are (see the help).
    #[serde(default)]
    pub keep_literals: bool,
}

/// A recording in progress, as `macros record` and `proxy status` show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RecordingView {
    /// The macro it will write.
    pub name: String,
    /// When it started, as RFC 3339 (the engine's clock).
    pub started_at: String,
    /// The last flow ID before the mark: the recording takes later flows.
    pub after_flow: u64,
    /// The session given to `record`, if any.
    pub session: Option<String>,
    /// `--keep-literals` was given to `record`.
    pub keep_literals: bool,
    /// Most flows considered ([`MAX_RECORD_FLOWS`]).
    pub max_flows: u32,
    /// Seconds the recording takes flows ([`RECORD_TIME_LIMIT_SECS`]).
    pub time_limit_secs: u32,
    /// A macro with this name exists: `macros stop` needs `--replace`.
    pub exists: bool,
}

/// `teapot macros record`.
#[derive(Debug)]
pub struct MacrosRecord;

impl Command for MacrosRecord {
    type Args = MacrosRecordArgs;
    type Output = RecordingView;
    const SPEC: CommandSpec = CommandSpec::new(
        "macros.record",
        "Start recording a macro from the browser's requests",
        "recording",
    )
    .needs_engine("marks a running engine as recording, and the recording lives only there")
    .about(
        "Marks the running engine as recording the macro NAME: do the steps of \
         the action in the browser, then run `teapot macros stop`, which turns \
         the requests made since the mark into the macro file. One recording at \
         a time: a second `record` exits 1 and names the one running. Only the \
         browser's own traffic through the proxy listener is taken (never \
         replays, scripts or jobs), at most 1,000 flows and for one hour after \
         the mark; later flows are left out and `stop` says the recording was \
         cut. The recording lives in the engine: `proxy status --json` shows it \
         as `health.macro_recording`, and it is lost when the engine stops. \
         --session names the session whose secrets will hold the credentials \
         the requests carry (see `macros stop`). Needs a running engine.",
    )
    .mutating()
    .args(&[
        ArgHint::positional("name").value_name("NAME"),
        ArgHint::flag("session").value_name("NAME"),
    ])
    .examples(&[
        Example::new("Start recording a checkout", "teapot macros record checkout"),
        Example::new(
            "Keep its credentials in a session",
            "teapot macros record checkout --session alice --json",
        ),
    ])
    .workflow(&[
        Example::new("Start", "teapot macros record checkout --session alice --json").output(
            r#"{"recording":{"name":"checkout","started_at":"...","after_flow":412,"session":"alice","keep_literals":false,"max_flows":1000,"time_limit_secs":3600,"exists":false},"advice":[...]}"#,
        ),
        Example::new("Do the steps in the browser, then", "teapot macros stop"),
    ]);
}

/// Arguments of `teapot macros stop`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is one independent command-line flag"
)]
pub struct MacrosStopArgs {
    /// The session whose secrets hold the credentials; overrides the one
    /// given to `record`. A stored session's name (`anon` and `none` are
    /// not taken).
    #[serde(default)]
    pub session: Option<String>,
    /// Write values that look like no credential as they are.
    #[serde(default)]
    pub keep_literals: bool,
    /// Replace a macro of that name (destructive level 2).
    #[serde(default)]
    pub replace: bool,
    /// Say what would be written, write nothing, and keep recording.
    #[serde(default)]
    pub dry_run: bool,
    /// End the recording and write nothing.
    #[serde(default)]
    pub discard: bool,
}

/// One step of a written macro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RecordedStep {
    /// The step, from 1.
    pub step: u32,
    /// The flow it was made from.
    pub flow: u64,
    /// The method.
    pub method: String,
    /// The URL as written: references by name, never a value.
    pub url: String,
    /// The step changes state on the target (its method is not `GET`,
    /// `HEAD` or `OPTIONS`).
    pub state_changing: bool,
    /// Values read from the response: `<variable> <- <from> <expression>`.
    pub extracts: Vec<String>,
    /// Values put into the request: `<location> = <value template>`.
    pub substitutes: Vec<String>,
    /// The references the step uses, by name, each once.
    pub references: Vec<String>,
}

/// Flows that did not become steps, by reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Dropped {
    /// Why: `static`, `telemetry` and `browser` (the noise class stored at
    /// capture), `asset` (a font, image, style, script or media request by
    /// its fetch destination, extension or response type), `refused` (the
    /// gate refused it), `no-response`, `in-flight`, `websocket`, `tunnel`,
    /// `malformed`, `not-browser` (a replay, script, crawl or job flow).
    pub reason: String,
    /// How many.
    pub count: u32,
    /// The first of them (at most 20).
    pub flows: Vec<u64>,
}

/// A value of a request that no earlier response explains, or that is a
/// credential by its place (a cookie, a sensitive name), and what became of
/// it. Never the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ValueNote {
    /// The step, from 1.
    pub step: u32,
    /// The flow.
    pub flow: u64,
    /// `query`, `form`, `json`, `multipart`, `cookie`, `header`, `path`.
    pub location: String,
    /// The parameter's name (a JSON path, a header name in lower case).
    pub name: String,
    /// Bytes in the value.
    pub bytes: u64,
    /// Why it is here: `not-found` (in no earlier response: typed by the
    /// user, made by script, or a credential), `encoded` (in an earlier
    /// response only encoded: a compute step is needed), `no-rule`,
    /// `no-substitution`, `limit`, `sensitive` (a cookie, a sensitive name,
    /// or a value the redaction masks).
    pub why: String,
    /// What was written: `secret` (a session secret, `{{secret:...}}`),
    /// `session-cookie` or `session-header` (the running session's own),
    /// `jar` (left out: the session's jar sends it), `literal`
    /// (`--keep-literals`), or `blocked` (the macro was not written).
    pub kept: String,
    /// The reference written, when it is one.
    pub reference: Option<String>,
}

/// What `macros stop` and `macros create` wrote, or with `--dry-run` would.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each says one independent fact of the result"
)]
pub struct MacroRecorded {
    /// The macro.
    pub name: String,
    /// Its file.
    pub file: String,
    /// True for a dry run: nothing was written.
    pub dry_run: bool,
    /// True when the file was written.
    pub written: bool,
    /// True when an existing macro was replaced (or would be).
    pub replaced: bool,
    /// The replaced macro was verified; the new file is not.
    pub was_verified: bool,
    /// `stop --discard`: the recording ended and nothing was written.
    pub discarded: bool,
    /// The session whose secrets hold the credentials, if any.
    pub session: Option<String>,
    /// Origins set on the session by this command (it had none, and its
    /// secrets may now go only there).
    pub origins_set: Vec<String>,
    /// Flows considered.
    pub flows: u32,
    /// Why a recording was cut short: `max-flows`, `time-limit`; null
    /// when it was not.
    pub cut: Option<String>,
    /// Flows of the browser the cut left out (0 when not cut): the flow
    /// at the bound and every one after it.
    pub cut_left_out: u32,
    /// Flows that did not become steps, by reason.
    pub dropped: Vec<Dropped>,
    /// The steps.
    pub steps: Vec<RecordedStep>,
    /// The steps (from 1) that change state.
    pub state_changing: Vec<u32>,
    /// How each explained value is reproduced:
    /// `<variable>: step <n> <from> -> step <m> <location> <name>`.
    pub rules: Vec<String>,
    /// The session secrets the macro refers to, as `<session>.<name>`
    /// (stored by this command unless the session held them already).
    pub secrets: Vec<String>,
    /// Cookies put into the session's jar (or that would be), as
    /// `<name> for <origin>`: the macro sends them as
    /// `{{session.cookie.<name>}}`.
    pub cookies: Vec<String>,
    /// Values no rule reproduces, and what became of each.
    pub unexplained: Vec<ValueNote>,
    /// Values that appear only encoded in an earlier response: a `compute`
    /// step is needed for each.
    pub compute_needed: Vec<String>,
}

/// `teapot macros stop`.
#[derive(Debug)]
pub struct MacrosStop;

impl Command for MacrosStop {
    type Args = MacrosStopArgs;
    type Output = MacroRecorded;
    const SPEC: CommandSpec = CommandSpec::new(
        "macros.stop",
        "Stop recording and write the macro",
        "recorded",
    )
    .needs_engine("ends the recording a running engine holds")
    .about(
        "Ends the recording `macros record` started and writes the macro file. \
         The steps are the browser's document and API requests since the mark, \
         in order; noise (static assets, telemetry, the browser's own calls, by \
         the class stored at capture), fonts, images, styles and scripts, \
         requests the gate refused, and requests with no response are left out \
         and counted in `dropped`. Correlation then explains each value a later \
         request sends from an earlier response, as an extract rule and a \
         substitution. No credential value is written: a cookie the session's \
         jar carries is left out, and every value correlation could not \
         explain, every cookie and every field or header with a sensitive name \
         is stored as a secret of --session (default: the one given to \
         `record`) and written as {{secret:<session>.<name>}}. Without a \
         session such a macro is not written: it exits 1 \
         (credentials-need-session) with the locations, never the values, and \
         the recording goes on, so `teapot macros stop --session NAME` can \
         follow. A session with no origin gets the recorded origins (said in \
         `origins_set`); one whose origins do not cover them is refused \
         (session-origin). --keep-literals writes values that look like no \
         credential as they are. A step changes state unless its method is GET, \
         HEAD or OPTIONS. An existing macro is replaced only with --replace \
         (level 2: --yes off a terminal); --dry-run writes nothing and keeps \
         recording; --discard ends it and writes nothing. With no recording \
         (none was started, or the engine restarted since) it exits 1. Needs a \
         running engine.",
    )
    .mutating()
    .destructive(Destructive::Confirm)
    .rows_field("steps")
    .columns(&[
        "step",
        "flow",
        "method",
        "url",
        "state_changing",
        "extracts",
        "substitutes",
    ])
    .ascii_text()
    .bool_words(&[("state_changing", "changes-state", "-")])
    .args(&[ArgHint::flag("session").value_name("NAME")])
    .examples(&[
        Example::new("Write the macro", "teapot macros stop"),
        Example::new(
            "Keep its credentials as secrets of alice",
            "teapot macros stop --session alice --json",
        ),
        Example::new("See what it would write", "teapot macros stop --dry-run"),
    ])
    .workflow(&[
        Example::new("Start", "teapot macros record checkout --session alice"),
        Example::new("Do the steps in the browser, then", "teapot macros stop --json").output(
            r#"{"recorded":{"name":"checkout","file":"...","written":true,"session":"alice","flows":7,"dropped":[{"reason":"asset","count":2,"flows":[414,415]}],"steps":[{"step":1,"flow":413,"method":"GET","url":"https://shop.test/checkout",...}],"state_changing":[2,3],"rules":["csrf_token: step 1 css_selector -> step 2 form csrf_token"],"secrets":["alice.sid"],...},"advice":[...]}"#,
        ),
        Example::new("Read it", "teapot macros show checkout"),
    ]);

    fn destructive(args: &MacrosStopArgs) -> Destructive {
        if args.replace && !args.dry_run && !args.discard {
            Destructive::Confirm
        } else {
            Destructive::Reversible
        }
    }
}

/// Arguments of `teapot macros create`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct MacrosCreateArgs {
    /// The macro: its file name without `.toml`.
    pub name: String,
    /// The flows, as comma-separated IDs or `@last`, `@-n`, `@sel` entries (`401,405,@last`). A
    /// repeated flow is taken once. The steps are in flow order whatever the
    /// order given (later steps use values from earlier answers).
    pub from: String,
    /// The session whose secrets hold the credentials. A stored session's
    /// name (`anon` and `none` are not taken).
    #[serde(default)]
    pub session: Option<String>,
    /// Write values that look like no credential as they are.
    #[serde(default)]
    pub keep_literals: bool,
    /// Replace a macro of that name (destructive level 2).
    #[serde(default)]
    pub replace: bool,
    /// Say what would be written, and write nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// `teapot macros create`.
#[derive(Debug)]
pub struct MacrosCreate;

impl Command for MacrosCreate {
    type Args = MacrosCreateArgs;
    type Output = MacroRecorded;
    const SPEC: CommandSpec = CommandSpec::new(
        "macros.create",
        "Write a macro from captured flows",
        "recorded",
    )
    .about(
        "Writes the macro NAME from the flows --from names (comma-separated \
         IDs, `@last`, `@-n` or `@sel` entries, at most 256 unique flows), as `macros stop` does for a recording: the flows \
         are taken in ID order (the order they were captured), noise and \
         assets are left out and counted, values are correlated, and no \
         credential value is written (see `macros stop`: --session, \
         --keep-literals, --replace). Every ID must be a flow; a flow that \
         would be a step must have a response; the error lists the IDs that \
         do not. The same flows give the same file, byte for byte. Works with \
         or without a running engine; `@sel` needs an attached TUI.",
    )
    .mutating()
    .offline()
    .destructive(Destructive::Confirm)
    .rows_field("steps")
    .columns(&[
        "step",
        "flow",
        "method",
        "url",
        "state_changing",
        "extracts",
        "substitutes",
    ])
    .ascii_text()
    .bool_words(&[("state_changing", "changes-state", "-")])
    .args(&[
        ArgHint::positional("name").value_name("NAME"),
        ArgHint::flag("from").flow_list().value_name("ID|@-n|@sel,..."),
        ArgHint::flag("session").value_name("NAME"),
    ])
    .examples(&[
        Example::new(
            "A macro from three flows",
            "teapot macros create checkout --from 401,405,412",
        ),
        Example::new(
            "See what it would write",
            "teapot macros create checkout --from 401,405,412 --dry-run --json",
        ),
    ])
    .workflow(&[
        Example::new("Find the flows", "teapot flows list 'host:shop.test' noise:none"),
        Example::new(
            "Write the macro",
            "teapot macros create checkout --from 401,405,412 --session alice --json",
        )
        .output(
            r#"{"recorded":{"name":"checkout","file":"...","written":true,"session":"alice","flows":3,"dropped":[],"steps":[...],"state_changing":[2,3],...},"advice":[...]}"#,
        ),
        Example::new("Read it", "teapot macros show checkout"),
    ]);

    fn destructive(args: &MacrosCreateArgs) -> Destructive {
        if args.replace && !args.dry_run {
            Destructive::Confirm
        } else {
            Destructive::Reversible
        }
    }
}
