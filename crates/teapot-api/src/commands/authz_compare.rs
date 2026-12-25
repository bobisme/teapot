//! `authz compare [FILTER] --sessions a,b[,anon]`: types (plan 7, 9.3).
//!
//! A job of kind [`JOB_KIND`]: the flows the filter selects, one
//! representative per endpoint shape (the newest; every flow with `--all`),
//! each sent again as its reference session TWICE (fresh answers, not the
//! stored one, which may be stale) and once as each listed session through
//! the session sender, every candidate answer classified by
//! `teapot_core::authz::classify` against the two references:
//!
//! | Class | What it means |
//! |---|---|
//! | `same` | the candidate got what the reference got: an IDOR when it should not have. Marked, when the candidate is another session, with the code `authz matrix` shows for the cell (`surprise`: `public` when anonymous got the same too, `seen-only-as` when the site map saw it only in other sessions' traffic, else `check`) |
//! | `own-data` | the answers differ only in each session's own identity (a profile page that names who asks, or a "Signed in as" banner around another user's data: masking cannot tell whose the rest is). A hint for review, never a pass: marked `own-data` (`surprise`) like a `same` (`similarity`: before the identities were masked). Cleared only by structured owner evidence (reason `owner-evidence`, `owner`; bn-2xgm). See "Identity" below |
//! | `different` | answered, not the same (`similarity`) |
//! | `denied` | refused (`reason`: `unauthorized`, `forbidden`, `not-found`, `redirect`, `soft-denial`, `logged-out`) |
//! | `blocked` | not judged: a challenge or a refused send (`challenge`, `reference-challenge`, `egress-blocked`, or the refusal's own reason) |
//! | `skipped` | nothing sent for this cell, with the reason ([`reasons`]) |
//!
//! teapot's own active flows (origin `scan`, `fuzz`, `race`, `minimise`:
//! `Origin::ACTIVE`) are left out of the selection before its bound counts
//! them, unless `--all-origins` (bn-3a33): they carry payloads, not the
//! application's own requests.
//!
//! The reference is the session the flow was recorded with, or
//! `--reference`. A reference whose two answers are not both 2xx of one
//! status class is `reference-not-ok` and no candidate is sent for it. Only
//! `GET` and `HEAD` are sent unless `--methods all` (level 2: the
//! confirmation says how many state-changing requests go out per session);
//! the flows skipped are counted (`skipped_state_changing`).
//!
//! # Identity
//!
//! bn-28z2: before the answers are compared, each session's own identity
//! values (user names, e-mail addresses, long user ids) are masked in
//! every answer, both users' values with one sentinel that no compared
//! answer holds (`teapot_core::authz::identity`). Each value is declared
//! (the session's `identity` list, `sessions set NAME --identity`: what the
//! operator asserted, and nothing else) or derived (the JWT claims of the
//! tokens it sends, decoded but never verified, its own "who am I" answers
//! and the literal user-name fields of its login macro, whose body can come
//! from a captured login form the target shaped: what the target could
//! set; `teapot-engine::authz::identity`). Then:
//!
//! - the answers differ only in each user's own declared values:
//!   `own-data`, stored with the reason `declared-identity`. It explains the
//!   cell, it never clears it: equal answers around each viewer's name do
//!   not prove the rest is the viewer's own (`{"viewer":"alice",
//!   "secret":"victim"}` as alice and `{"viewer":"bob","secret":"victim"}`
//!   as bob), so an `own-data` cell is surprising (`surprise` `own-data`,
//!   kept under `authz matrix --surprising`, a finding of the authz scan
//!   check like `same`) and never a control. The answers
//!   must be byte for byte the same once each user's own declared values
//!   (not the values both share, which must sit at the same place, nor a
//!   derived value) are replaced by one sentinel, nothing else normalised;
//!   anything else that differs leaves the ordinary class. When derived
//!   values would have made it own data, the cell keeps its class with the
//!   reason `identity-undeclared`, and the reply says once per session
//!   without a declared identity what to declare, naming the login macro's
//!   literal user-name fields when it has any (names only, never a value;
//!   at most four names, then `and N more`, `many` past 999). A stored
//!   `own-data` row without `declared-identity` (an older run) reads as
//!   written and is surprising too; no stored class is rebuilt from a
//!   similarity;
//! - one user's value is in the other's answer (the candidate's answer
//!   names the reference user, or the reference's answer the candidate):
//!   the cell stays `same` (or `different`) with the reason
//!   `other-identity`, and is `same` when the answers differ only in who
//!   asks. Derived values count here (a conservative leak signal); a value
//!   one session declared and the other only derived is the declaring
//!   session's. Such a cell is surprising whatever its class (`surprise`
//!   `other-identity`; `authz matrix` marks it `L` and keeps it under
//!   `--surprising`). This is looked for whatever the status and the
//!   class: a 500 candidate that holds the reference's identity is
//!   `different` with `other-identity`, and a 401, 403, 404, redirect,
//!   logged-out or challenged answer that does keeps its `denied` or
//!   `blocked` class with the reason `other-identity` in place of its own
//!   (only the class promotion needs equal status classes);
//! - otherwise the class is the one without masking.
//!
//! bn-2xgm: only structured owner evidence clears a cell
//! (`teapot_core::authz::owner`). Where the class would be `same` or
//! `own-data` and each answer names its own session (and neither the
//! other), every answer must be whole JSON with exactly one object outside
//! a top-level viewer envelope (`user`, `viewer`, `me`, `session`,
//! `account`, ...) whose fields hold the candidate's own declared value in
//! its answer and the reference's at the same path in every reference
//! answer (a derived value never proves an owner: `identity-derived`),
//! and at least two protected fields (leaves strictly outside the envelope
//! and the whole owner object, not named as an id or a clock, not a flag
//! such as a boolean or
//! a role, the same in every reference answer) must differ. Then the cell is `own-data` with the reason
//! `owner-evidence`, not surprising, no finding and no control; its row's
//! `owner` holds the owner object's path, its following fields' paths and
//! the counts of protected fields compared and changed. Otherwise `owner`
//! says why there is no evidence (`envelope-only`, `identity-derived`,
//! `protected-unchanged`, `few-changes`, `owner-not-object`, `owner-is-root`,
//! `container-collision`, `duplicate-member`, `identity-outside-owner`,
//! `not-json`, `several-owner-paths`,
//! `identity-truncated`, `ambiguous`, ...) and the cell keeps its class and its review signal. Paths and
//! counts only, never a value and never a key: a path shows only the
//! structure, every object key as `[key]` (`$.data.owner` is
//! `$[key][key]`), an identity key as `["{identity}"]`, array indices as
//! they are. The store keeps the reason only.
//!
//! A binary answer is never masked: a binary second or further reference
//! is left out of the identity check, and a binary reference or candidate
//! makes it partial (or `other-identity` when the other
//! session's value is in a text answer). When the masking or the masked
//! comparison is incomplete (a cap, a body longer than the 1 MiB read, a
//! body not captured or not decoded whole, answers that hold every
//! sentinel tried), the cell keeps its class
//! without masking and is flagged `identity_partial`, beside its own
//! reason (`other-identity` when a leak was found before the cut),
//! whatever its class: a denied, logged-out or challenged answer whose
//! pass was cut keeps its own reason (review cr-2htawl of bn-28z2: the
//! flag only adds a review signal), and is surprising (a cut pass clears
//! nothing; review cr-uxh733). So is a cell with a session whose identity
//! was cut while it was derived.
//!
//! A session with no known value is judged as before. No value is ever
//! shown, stored or logged.
//!
//! # Units
//!
//! Per representative flow: 2 (the references) plus one per candidate
//! session (the reference session itself is not a candidate). `--dry-run`
//! prints that count beside the units left under the pass ceiling and the
//! job's request budget, and sends nothing. `--max-requests N` is the job's
//! budget; a refused send costs no unit.
//!
//! # Waiting
//!
//! Without `--wait` the job starts and the command answers at once with the
//! job id (`jobs list` follows it, `authz matrix` reads its rows as they are
//! stored, one flow at a time). With `--wait` it answers when the job ends,
//! with up to 2,000 stored rows, one per flow and session. Ctrl-C ends the
//! wait and the comparison keeps running in the engine.
//!
//! # Exit codes
//!
//! | Exit | When |
//! |---|---|
//! | 0 | the comparison ran (whatever the classes: findings are M5), or `--dry-run` |
//! | 1 | usage: no `--sessions`, a bad name or session, `--methods all` without `--yes` off a terminal |
//! | 2 | `--wait` and the job was stopped (`teapot stop`, `jobs stop`) or failed: the rows stored so far are kept |
//! | 4 | the whole run was refused (the window, a pass stop) |
//!
//! Handlers: `teapot-engine::commands::authz_compare`; the job is
//! `teapot-engine::authz`.
//!
//! Owner: bn-yur1 (M4, notes/m4-layout.md). `authz matrix` is
//! `authz_matrix.rs` (bn-10kq).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::crawl::ReasonCount;
use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example, Redaction};

/// The dotted name.
pub const NAME: &str = "authz.compare";

/// The kind of the job (`jobs.kind`).
pub const JOB_KIND: &str = "authz-compare";

/// The tag on every flow the comparison sends: such flows are never
/// selected as references by a later comparison.
pub const TAG: &str = "authz-compare";

/// Sessions `--sessions` may name at most.
pub const MAX_SESSIONS: usize = 8;

/// Representative flows one comparison takes at most; more are counted in
/// `not_taken`.
pub const MAX_FLOWS: usize = 500;

/// Flows the selection reads at most to find the representatives.
pub const MAX_SCANNED: usize = 20_000;

/// Rows a `--wait` result lists at most (the rest are in `authz_results`).
pub const MAX_ROWS: usize = 2_000;

/// Reason codes of a `skipped` (or `blocked`) cell (kebab-case, stable).
pub mod reasons {
    /// The flow was recorded with no session and `--reference` was not
    /// given.
    pub const NO_REFERENCE_SESSION: &str = "no-reference-session";
    /// The reference's two answers were not both 2xx of one status class:
    /// no candidate was sent.
    pub const REFERENCE_NOT_OK: &str = "reference-not-ok";
    /// A state-changing method, skipped under `--methods get`.
    pub const STATE_CHANGING: &str = "state-changing";
    /// The session's origins do not cover the flow's destination: nothing
    /// sent.
    pub const SESSION_ORIGIN: &str = "session-origin";
    /// The session is paused (before or during the run): nothing sent.
    pub const SESSION_PAUSED: &str = "session-paused";
    /// The job ended (stopped, a budget) before this cell was sent.
    pub const JOB_ENDED: &str = "job-ended";
    /// A stop cut this cell's send in flight.
    pub const STOPPED: &str = "stopped";
    /// The job stopped work on the host (blocked answers in a row).
    pub const HOST_BLOCKED: &str = "host-blocked";
    /// The job found the target down (connect failures in a row, `[jobs]
    /// max-connect-failures`) and sent it nothing more (bn-3m6r).
    pub const HOST_UNREACHABLE: &str = "host-unreachable";
    /// The answer did not complete (an unknown outcome, a broken
    /// connection): never sent again.
    pub const NO_ANSWER: &str = "no-answer";
    /// The flow cannot be sent again (no destination, no request line, a
    /// body that is not stored whole).
    pub const UNSENDABLE: &str = "unsendable";
    /// On a `same` or `different` cell: one user's identity is in the
    /// other's answer (bn-28z2).
    ///
    /// The candidate's answer holds the reference session's own user name,
    /// e-mail address or id, or a reference answer the candidate's. Such a
    /// cell is surprising whatever its class (the code
    /// `teapot_core::authz::Surprise::OtherIdentity`, the same word).
    pub const OTHER_IDENTITY: &str = teapot_core::authz::Surprise::OtherIdentity.as_str();
    /// On a `same` or `different` cell: the identity check was incomplete.
    ///
    /// A mask reached its cap in some answer, an answer was longer than the
    /// 1 MiB read or not captured or decoded whole, or the masked comparison
    /// was cut, so the cell keeps its class without masking (never `own-data`).
    /// `other-identity` wins when a leak was found before the cut.
    pub const IDENTITY_PARTIAL: &str = "identity-partial";
    /// On an `own-data` cell: declared identities explained it (review
    /// cr-uxh733 of bn-28z2). Every `own-data` cell is surprising, with
    /// this reason or without it (an older run).
    pub const DECLARED_IDENTITY: &str = teapot_core::authz::OWN_DATA_PROOF;
    /// On an `own-data` cell: structured owner evidence cleared it
    /// (bn-2xgm). The row's `owner` says which owner object followed the
    /// identity and how many protected fields changed. Such a cell is not
    /// surprising.
    pub const OWNER_EVIDENCE: &str = teapot_core::authz::OWNER_EVIDENCE;
    /// On a `same` or `different` cell: own data nothing declared proves.
    ///
    /// The answers differ only in each
    /// session's own values, but some of those values were derived (a
    /// token's claims, a "who am I" answer), not declared, so nothing
    /// proves `own-data`. Declare the identities with `sessions set NAME
    /// --identity`.
    pub const IDENTITY_UNDECLARED: &str = "identity-undeclared";
}

/// Which methods are sent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Methods {
    /// `GET` and `HEAD` only.
    #[default]
    Get,
    /// Every method: state-changing requests go out again (level 2).
    All,
}

/// Arguments of `teapot authz compare`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent command-line switches, each a flag of the CLI"
)]
pub struct AuthzCompareArgs {
    /// A caller reference for this comparison job. Each originated request
    /// is its own Hallpass debit, verified with `jobs lookup`.
    #[serde(default, rename = "ref")]
    pub job_reference: Option<String>,
    /// Group this referenced job in the current `runs show` snapshot.
    /// Requires `--ref`.
    #[serde(default)]
    pub run: Option<String>,
    /// Filter terms selecting the flows (`host:app.example.test`,
    /// `shape:s1-...`); every term must match. The flows this command sent
    /// itself are never selected, nor teapot's active flows unless
    /// `--all-origins`.
    #[serde(default)]
    pub filter: Vec<String>,
    /// The sessions to send as, comma-separated (`alice,bob,anon`); `anon`
    /// sends with no credentials. At most 8.
    pub sessions: String,
    /// The session the references are sent as. Default: the session each
    /// flow was recorded with (a flow with none is skipped).
    #[serde(default)]
    pub reference: Option<String>,
    /// `get` (default): only GET and HEAD are sent. `all`: every method,
    /// state-changing ones included (level 2).
    #[serde(default)]
    pub methods: Methods,
    /// Every selected flow, not one per endpoint shape.
    #[serde(default)]
    pub all: bool,
    /// Also select teapot's own active flows (origin scan, fuzz, race or
    /// minimise). Without it they are left out: they carry payloads, not
    /// the application's own requests.
    #[serde(default)]
    pub all_origins: bool,
    /// The job's request budget; default `[jobs] max-requests`.
    #[serde(default)]
    pub max_requests: Option<u64>,
    /// Answer when the job ends with up to 2,000 stored rows. Without it
    /// the command answers at once with the job id. Ctrl-C ends the wait
    /// and the job keeps running.
    #[serde(default)]
    pub wait: bool,
    /// Count the flows, the requests and the units left; send nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// One flow and session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CompareRow {
    /// The selected flow the requests were built from.
    pub flow: u64,
    /// Its endpoint shape key.
    pub shape_key: String,
    /// The method.
    pub method: String,
    /// The path and query (escaped, at most 200 characters).
    pub path: String,
    /// The reference session; null when there is none.
    pub reference: Option<String>,
    /// The candidate session (`anon` for no credentials).
    pub session: String,
    /// `same`, `own-data`, `different`, `denied`, `blocked` or `skipped`.
    pub class: String,
    /// Why denied, blocked or skipped: a code; whatever the class,
    /// `other-identity` when one user's identity is in the other's answer;
    /// null otherwise.
    pub reason: Option<String>,
    /// The identity check was incomplete (a cap, a cut answer, a session
    /// identity cut while it was derived): a review flag beside the class
    /// and the reason, never in their place (review cr-2htawl of bn-28z2).
    #[serde(default)]
    pub identity_partial: bool,
    /// The candidate's status; null without an answer.
    pub status: Option<u16>,
    /// The candidate's body length in bytes; null without an answer.
    pub length: Option<u64>,
    /// The body similarity, 0 to 1, for `different` and `own-data`; null
    /// otherwise.
    pub similarity: Option<f64>,
    /// True when what varies between the two references was masked first.
    pub masked: bool,
    /// The reference flows sent.
    pub references: Vec<u64>,
    /// The candidate flow sent; null when nothing was sent or capture is
    /// off.
    pub candidate: Option<u64>,
    /// For `same`, `own-data` and `different`: the command that shows the
    /// difference (`teapot flows diff <reference> <candidate>`).
    pub diff: Option<crate::registry::CommandLine>,
    /// On a `same` of a session other than the reference, a cell with the
    /// reason `other-identity`, or one flagged `identity_partial`: the code of `surprise`, then what it
    /// means (`check: another session got the same answer`); null
    /// otherwise.
    pub note: Option<String>,
    /// Why the cell is surprising: `other-identity`, `own-data`,
    /// `identity-partial`, `public`, `seen-only-as` or `check`, the word `authz matrix` shows for the same
    /// cell (bn-32pm); null when it is not.
    pub surprise: Option<teapot_core::authz::Surprise>,
    /// bn-2xgm: on a cell whose class would be `same` or `own-data` and
    /// whose answers each name their own session: the structured owner
    /// evidence (`evidence: found`, the owner object's `path`, its
    /// following `fields`, and how many `protected` fields were compared
    /// and `changed`: the cell is `own-data` with the reason
    /// `owner-evidence`, and cleared) or why there is none (`evidence:
    /// missing` and a `reason` code: the cell keeps its class and its
    /// review signal). Paths and counts only, never a value; null when the
    /// question did not arise or the row was not judged in this run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<teapot_core::authz::OwnerCheck>,
}

/// Cells per class.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClassCounts {
    /// `same`.
    pub same: u64,
    /// `own-data`.
    #[serde(default)]
    pub own_data: u64,
    /// `different`.
    pub different: u64,
    /// `denied`.
    pub denied: u64,
    /// `blocked`.
    pub blocked: u64,
    /// `skipped`.
    pub skipped: u64,
    /// Cells of any class whose identity check was partial
    /// (`identity_partial`: a cap, a cut answer, or a session's identity cut
    /// while it was derived); each needs a review (review cr-2htawl of
    /// bn-28z2).
    #[serde(default)]
    pub identity_partial: u64,
}

/// What `authz compare` did, or with `--dry-run` would do.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AuthzCompared {
    /// The job; null with `--dry-run`.
    pub job: Option<u64>,
    /// `planned` (`--dry-run`), `running` (without `--wait`), or the job's
    /// end state: `completed`, `stopped`, `budget`, `refused-limit`,
    /// `pass-stop`, `failed`.
    pub state: String,
    /// Nothing was sent.
    pub dry_run: bool,
    /// The candidate sessions, as given.
    pub sessions: Vec<String>,
    /// `--reference`; null: each flow's own session.
    pub reference: Option<String>,
    /// `get` or `all`.
    pub methods: Methods,
    /// Flows the filter matched (of those read: at most 20,000).
    pub matched: u64,
    /// Representative flows taken (one per shape, or every flow with
    /// `--all`).
    pub flows: u64,
    /// Representatives past the most one comparison takes (500).
    pub not_taken: u64,
    /// Flows skipped because their method changes state (`--methods get`).
    pub skipped_state_changing: u64,
    /// Flows skipped because they have no reference session.
    pub skipped_no_reference: u64,
    /// Flows left out because the store does not hold the body their request
    /// had: it had not ended, its flow broke off, or an import lacks it.
    #[serde(default)]
    pub skipped_body_unknown: u64,
    /// Flows compared whose request may have had a body: their flow broke off
    /// and does not say. They are sent without one.
    #[serde(default)]
    pub body_not_known: u64,
    /// State-changing requests the run sends per candidate session
    /// (`--methods all`; 0 otherwise).
    pub state_changing_per_session: u64,
    /// Units: the requests the job sent that count against a pass
    /// `requests` ceiling, whether or not the pass has one (with
    /// `--dry-run`: the requests the comparison needs, 2 per flow plus one
    /// per candidate session).
    pub units: u64,
    /// Units of the pass's `requests` ceiling left; null when the pass has
    /// no `requests` ceiling (units are not metered).
    pub units_left: Option<u64>,
    /// The job's request budget.
    pub max_requests: u64,
    /// Whether `units` fits the ceiling left; null when not metered.
    pub within_ceiling: Option<bool>,
    /// Requests sent (with `--wait`; 0 otherwise).
    pub sent: u64,
    /// Cells per class (with `--wait`).
    pub counts: ClassCounts,
    /// The skipped cells by reason (with `--wait`).
    #[serde(default)]
    pub skipped_reasons: Vec<ReasonCount>,
    /// The counts in one line (`2 same, 1 denied, ...`).
    pub summary: String,
    /// One row per flow and session (with `--wait`; at most 2,000).
    pub rows: Vec<CompareRow>,
}

/// `teapot authz compare`.
#[derive(Debug)]
pub struct AuthzCompare;

impl Command for AuthzCompare {
    type Args = AuthzCompareArgs;
    type Output = AuthzCompared;
    const SPEC: CommandSpec = CommandSpec::new(
        NAME,
        "Replay captured requests as other sessions and classify each answer",
        "comparison",
    )
    .needs_engine("runs as a job in a running engine, which sends the requests")
    .about(
        "Selects the flows FILTER matches (one per endpoint shape, the newest, unless --all) and runs a job (`jobs list`; kind `authz-compare`). \
         teapot's own active flows (origin scan, fuzz, race, minimise: payloads, not the application's requests) are left out unless --all-origins. \
         Each flow's request is sent TWICE as its reference session (the session it was recorded with, or --reference), \
         then once as each session of --sessions (`anon`: no credentials) through the session sender, which removes the recorded \
         Cookie and Authorization and applies the session's own (its CSRF tokens too), under each session's origins. \
         Each answer is classified against the two references: same (the candidate got what the reference got: an IDOR when it should not), \
         own-data (the answers differ only in each session's own declared user name, e-mail or id: `sessions set NAME --identity`), different, denied (401, 403, 404, a redirect away, a short refusal, logged out), blocked (a challenge, a refused send) or skipped \
         (a paused session, a destination outside the session's origins, a reference that did not answer 2xx). \
         What varies between the two references (a timestamp, a request id) is masked first, and so is each session's own identity \
         (from its tokens, its login macro and its own who-am-I answers; never shown): one user's identity in the other's answer \
         stays same or different with the reason other-identity, and is marked other-identity (a leak) whatever its class. \
         An own-data cell is a hint for review unless structured owner evidence clears it (reason owner-evidence: one owner \
         object outside a viewer envelope follows each declared identity in JSON and protected fields outside the envelope and \
         the owner object, other than flags, changed; the row's owner shows the paths and counts, or why there is none). \
         By default only GET and HEAD go out and nothing asks for a confirmation: the level-2 line below is about `--methods all` only, \
         which sends state-changing requests again (off a terminal it needs --yes; the confirmation says how many are sent per session). Each flow costs 2 units plus one per session; --dry-run prints that count beside the \
         units left and sends nothing; --max-requests is the job's budget. \
         Without --wait it answers at once with the job id. With --wait it answers when the job ends with up to 2,000 stored rows, one per flow and session with the class, \
         status, length and, for same and different, the `teapot flows diff` command. Ctrl-C ends the wait; the comparison keeps running. \
         Results are stored for `authz matrix`; \
         rows hold codes, statuses and lengths, never response text or a credential value. \
         Exit 0 whatever the classes; exit 2 with --wait when the job was stopped; exit 4 when the run is refused. Needs a running engine.",
    )
    .mutating()
    // Not `.sends()`: its sessions are named by its own flags (--sessions,
    // --reference), so it takes no --session; listed in the EXEMPT table of
    // `teapot-engine::commands::session_flag` with that reason.
    .destructive(Destructive::Confirm)
    .rows_field("rows")
    .columns(&[
        "flow", "method", "path", "session", "class", "status", "length", "reason", "note", "diff",
    ])
    .ascii_text()
    .args(&[
        ArgHint::flag("ref").value_name("REF"),
        ArgHint::flag("run").value_name("RUN"),
        ArgHint::positional("filter").value_name("FILTER").redact(Redaction::Filter),
        ArgHint::flag("sessions").value_name("SESSIONS"),
        ArgHint::flag("reference").value_name("SESSION"),
        ArgHint::flag("max_requests").value_name("N"),
    ])
    .examples(&[
        Example::new(
            "What a comparison would send and cost",
            "teapot authz compare 'host:app.example.test' --sessions bob,anon --dry-run",
        ),
        Example::new(
            "Compare as bob and as nobody, and wait for the rows",
            "teapot authz compare 'host:app.example.test' --sessions bob,anon --wait",
        ),
        Example::new(
            "Flows recorded with no session, against alice",
            "teapot authz compare 'path:/api/' --reference alice --sessions bob --wait",
        ),
    ])
    .workflow(&[
        Example::new(
            "The endpoints to compare (browse as one user first)",
            "teapot sitemap show",
        ),
        Example::new(
            "Count the requests",
            "teapot authz compare 'host:app.example.test' --sessions bob,anon --dry-run --json",
        ),
        Example::new(
            "Run it and read the rows",
            "teapot authz compare 'host:app.example.test' --sessions bob,anon --wait --json",
        )
        .output(
            r#"{"comparison":{"job":12,"state":"completed","dry_run":false,"sessions":["bob","anon"],"reference":null,"methods":"get","matched":9,"flows":4,"not_taken":0,"skipped_state_changing":1,"skipped_no_reference":0,"state_changing_per_session":0,"units":16,"units_left":84,"max_requests":10000,"within_ceiling":true,"sent":16,"counts":{"same":1,"different":1,"denied":5,"blocked":0,"skipped":1},"summary":"1 same, 1 different, 5 denied, 0 blocked, 1 skipped","rows":[{"flow":41,"shape_key":"s1-...","method":"GET","path":"/api/orders/1003","reference":"alice","session":"bob","class":"same","reason":null,"status":200,"length":131,"similarity":1.0,"masked":true,"references":[57,58],"candidate":59,"diff":"teapot flows diff 57 59","note":"check: another session got the same answer"}, ...]},"advice":[...]}"#,
        ),
        Example::new("Look at an IDOR", "teapot flows diff 57 59"),
    ]);

    fn destructive(args: &AuthzCompareArgs) -> Destructive {
        if args.dry_run || args.methods == Methods::Get {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}
