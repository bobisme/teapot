//! `params discover FLOW --class CLASSES`: types (plan 9.13, 7.1).
//!
//! Finds query parameters, body fields, headers and cookies the application
//! reads but never advertises, on one recorded flow. A job of kind
//! [`JOB_KIND`] adds many candidate names at once to a copy of the flow's
//! request, each with the run's harmless marker as its value, and compares
//! each answer with a baseline of the unmodified request (the scanner's
//! baseline-aware comparison, `teapot_core::baseline`). A batch whose
//! answer changed is halved until the name responsible is found.
//!
//! # The run
//!
//! 1. **Candidates** (`teapot_core::param_candidates`): the bundled word
//!    list, every name of the parameter inventory and names in captured
//!    scripts, at most `--max-candidates`. A name the request already has in
//!    that place is never sent (no existing value is overwritten), nor one
//!    the session sends, nor (headers) a hop-by-hop or framing header
//!    (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `TE`,
//!    `Upgrade`, `Cookie`, ...) or the browser identity a clearance sets
//!    (`User-Agent`, `Sec-CH-UA`, `Sec-CH-UA-*`). Every value sent in a
//!    candidate is the marker: no session or clearance value replaces it
//!    (CSRF tracking leaves the candidate names alone).
//! 2. **Controls**: the unmodified request [`CONTROLS`] times. When they do
//!    not agree (their statuses or body kinds differ, or one control is not
//!    the same as a baseline of the others), every class is inconclusive
//!    (`unstable-baseline`) and no batch is sent.
//! 3. **Batches** of at most `--batch-size` names (and 4 KiB added, within
//!    the codec's start-line and head limits), in candidate order. Only a
//!    batch whose answer differs is split, into halves by candidate order,
//!    to `--max-depth` halvings.
//! 4. **A name is found** only when it changes the answer alone, and again
//!    on one confirmation sent right after. A changed batch whose halves are
//!    both the same is inconclusive (`interaction`); one at `--max-depth` is
//!    inconclusive (`max-depth`); a name whose confirmation is the same is
//!    inconclusive (`unconfirmed`). No name is claimed that was not
//!    isolated.
//!
//! # Outcomes, per class
//!
//! `found` (with the names), `inconclusive` (with a reason for each group of
//! names) or `none` (every batch was the same as the baseline). A challenge
//! (or a host the job stopped after challenges) ends the run: what was not
//! judged is `challenged`. A stop, the pass, the job's budget, a refused
//! send or an answer that did not come whole end it too: what was not judged
//! is inconclusive with that reason (`stopped`, `pass-stop`, ...).
//!
//! # Units and the estimate
//!
//! [`ParamsDiscovered::estimate`] is the worst case, computed before the job
//! starts: the controls, then for each batch every node of its halving tree
//! down to single names (or `--max-depth`) and a confirmation of each name.
//! It is the job's request budget. Each send is one unit, admitted by the
//! job like any job send (scope, the pass, the window, the per-host limiter,
//! stop, audit), so the units a run spends ([`ParamsDiscovered::units`]) are
//! at most the estimate, a stop or a pass stop included. `--dry-run`
//! prints the estimate beside the units the pass has left and sends nothing.
//!
//! # The send path
//!
//! Every request goes to the flow's own destination, through the session
//! sender, with origin `params-discover` and the tag [`TAG`]; it follows no
//! redirect, link or other target an answer names. Probe flows are not
//! observations: the site map does not fold them, so candidate names never
//! show in `params list` or `sitemap show` as seen.
//!
//! Each step of the run is exactly one request: the session sender fetches
//! no CSRF source page, runs no login and retries nothing around it (no
//! backend switch, no clearance solve, no relogin), so the answer judged is
//! the one that request got. The request is the flow's as a replay starts
//! from it: a flow of clearance provenance goes without its captured cookie
//! and browser identity, and only a live clearance adds them.
//!
//! # The session
//!
//! A run does not refresh its session. A spent CSRF token or an expired
//! login goes as it is, and the answers are judged as they come: when that
//! makes the controls disagree, every class is `unstable-baseline`, never a
//! find. When it may be stale, refresh it first: `teapot sessions check
//! NAME` says whether it is logged out, `teapot sessions capture NAME` logs
//! it in again.
//!
//! # Determinism
//!
//! The marker comes from `--seed` (default: a random seed, given in
//! [`ParamsDiscovered::seed`]). The same seed and the same target give the
//! same marker, the same [`ParamsDiscovered::trace`], the same
//! [`ParamsDiscovered::evidence`] and the same units. Flow ids are kept out
//! of both.
//!
//! # Discovered parameters and leads (bn-1m2s)
//!
//! A name is *discovered* only when it is found: isolated alone and
//! confirmed (module doc, "The run", step 4). A blocked, stopped or
//! inconclusive name is listed under `inconclusive` with its reason and is
//! never a discovered parameter, in the result, in `jobs show`, in `params
//! list` or as a lead.
//!
//! Each found name is one lead of rule `params.discovered`
//! (`teapot leads list --rule params.discovered`), merged by the endpoint
//! shape key of the request that carried the name (the key the site map
//! gives traffic that carries it), the point id of the name and its
//! location: the same name found again, by a later run or on another flow
//! of the endpoint, updates that lead (its job, its time, its evidence
//! flows) and never raises a second one. Traffic that later carries the
//! name lands on the same endpoint, so `params list` shows one row, with
//! the observed counts and the discovery together. At most
//! [`MAX_LEADS_RAISED`] leads are raised by one run; the rest are counted in
//! `leads_not_raised`. A name that holds a secret is shown as `[REDACTED]`
//! and raises no lead. A name whose request the shape reading did not take
//! whole raises none either (`not_raised`: `shape-incomplete`): its key
//! would stand for another shape too.
//!
//! The evidence is the reference flow, the controls' flows and the flows
//! that sent the name alone and again to confirm it (`teapot flows show
//! ID`), and the outcome: flow IDs and words, never a page's text or a
//! value a response or the candidate list held. The lead's texts pass the
//! redaction every lead's do, and exports mask them as they mask any lead.
//! The lists in the result hold at most [`MAX_LISTED`] names and lead IDs,
//! each with its whole count (`found_total`, `leads_total`).
//!
//! # Refusals before a send
//!
//! | Reason | When | Exit |
//! |---|---|---|
//! | `bad-class` | `--class` names no class, or `path` or `ambient` | 1 |
//! | `bad-batch-size`, `bad-max-depth`, `bad-max-candidates` | out of range | 1 |
//! | `state-changing` | the method is not GET or HEAD and `--methods all` was not given | 1 |
//! | `body-incomplete` | the request body was only partly captured or was lost, or the request had not ended | 4 |
//! | `no-body`, `unsupported-body`, `json-not-object` | `body` on a request without a urlencoded or JSON object body | 1 |
//! | `uneditable-body` | `body` on a coded body that does not decode, or not whole (a limit cuts it), or that a probe cannot be built on | 1 |
//! | `unbuildable` | a probe of another class cannot be built | 1 |
//! | `session-owns-cookies` | `cookie` with a named or anonymous session, which sends its own `Cookie` field | 1 |
//! | `clearance-owns-cookies` | `cookie` on a host a clearance is active for, which sets its own cookies there | 1 |
//! | `no-room` | the request leaves no room for one more name in that place | 1 |
//! | `no-candidates` | a class has no candidate left to send | 1 |
//!
//! # Exit codes
//!
//! | Exit | When |
//! |---|---|
//! | 0 | the run ended with every class judged (found, inconclusive or none), or `--dry-run` |
//! | 1 | usage (table above), `--methods all` without `--yes` off a terminal |
//! | 2 | no engine |
//! | 3 | the run ended early (a stop, the pass, the budget, a refused send, a challenge, an answer not whole): the result is printed and says what was not judged |
//! | 4 | `body-incomplete`, or the job could not start (scope, the pass, the window) |
//!
//! Handlers: `teapot-engine::commands::params_discover`; the job is
//! `teapot-engine::params_discover`.
//!
//! Owner: bn-2bvs (M6.5, notes/m6-5-layout.md).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use teapot_core::baseline::{Change, Summary};

pub use super::authz_compare::Methods;
use super::sessions::SessionUsed;
use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example, Kept, Redaction};

/// The dotted name.
pub const NAME: &str = "params.discover";

/// The kind of the job (`jobs.kind`).
pub const JOB_KIND: &str = "params-discover";

/// The tag on every flow the job sends.
pub const TAG: &str = "params-discover";

/// The classes `--class` takes.
pub const CLASSES: &[&str] = &["query", "body", "header", "cookie"];

/// Answers to the unmodified request sent before any batch.
pub const CONTROLS: u64 = 3;

/// The rule id of the lead each found name raises (`teapot_core::leads`).
pub const LEAD_RULE: &str = "params.discovered";

/// Leads one run raises at most.
pub const MAX_LEADS_RAISED: usize = 200;

/// Names or lead IDs one list of the result holds at most; the whole count
/// is beside it.
pub const MAX_LISTED: usize = 32;

/// Reason words of this command (kebab-case, stable).
pub mod reasons {
    /// `--class` is empty or names a class that takes no hidden names.
    pub const BAD_CLASS: &str = "bad-class";
    /// `--batch-size` out of range.
    pub const BAD_BATCH_SIZE: &str = "bad-batch-size";
    /// `--max-depth` out of range.
    pub const BAD_MAX_DEPTH: &str = "bad-max-depth";
    /// `--max-candidates` out of range.
    pub const BAD_MAX_CANDIDATES: &str = "bad-max-candidates";
    /// The method changes state and `--methods all` was not given.
    pub const STATE_CHANGING: &str = "state-changing";
    /// A class has no candidate left to send.
    pub const NO_CANDIDATES: &str = "no-candidates";
    /// The run ended before every class was judged.
    pub const INCOMPLETE: &str = "incomplete";
    /// The names found were not written as leads: the store writer failed
    /// or was not running. The result still lists them.
    pub const LEADS_FAILED: &str = "leads-failed";
}

/// Why a name found has no lead (`Found::not_raised`, kebab-case, stable).
pub mod not_raised {
    /// The request that carries the name was not read whole as a shape.
    ///
    /// Or the shape does not list the name where it was added, though its
    /// class is part of the shape (an unreadable request, a limit cut the
    /// analysis): no identity is trusted, so no lead merges on it.
    pub const SHAPE_INCOMPLETE: &str = "shape-incomplete";
    /// The name, the host or the path holds text the lead rules would
    /// change (a secret): a lead would not name it faithfully.
    pub const TEXT_CHANGED: &str = "text-changed";
    /// More names than one run raises, or the open leads are capped.
    pub const LEAD_CAP: &str = "lead-cap";
    /// The lead writer failed (`leads-failed`).
    pub const WRITE_FAILED: &str = "write-failed";
}

/// Arguments of `teapot params discover`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ParamsDiscoverArgs {
    /// The reference flow: an ID, `@last`, `@-n` or `@sel`.
    pub flow: String,
    /// Where to look, comma-separated: `query`, `body`, `header`, `cookie`.
    pub class: String,
    /// Most names in one batch (1 to 128); default 32.
    #[serde(default)]
    pub batch_size: Option<u32>,
    /// Most halvings of a changed batch (0 to 16); default 7, which reaches
    /// single names in a batch of any size.
    #[serde(default)]
    pub max_depth: Option<u32>,
    /// Most candidate names over every class (1 to 10000); default 2000,
    /// room for the whole bundled list in every class.
    #[serde(default)]
    pub max_candidates: Option<u64>,
    /// The seed of the marker; default a random one, given in the result.
    #[serde(default)]
    pub seed: Option<u64>,
    /// `get` (default): only a GET or HEAD request. `all`: any method; every
    /// probe repeats the request (level 2).
    #[serde(default)]
    pub methods: Methods,
    /// `NAME`: send as that session (its cookies and headers go with every
    /// probe and are never candidates; the run does not refresh it, so
    /// refresh a stale one first). `anon`: with no credentials. `none`: the
    /// flow as recorded. Default: the project default, else none.
    #[serde(default)]
    pub session: Option<String>,
    /// Print the candidates, batches and the worst-case estimate beside the
    /// units left; send nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// Names a class does not send, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Skipped {
    /// `existing` (the request has it there), `session` (the session sends
    /// it), `framing-header` (a hop-by-hop or framing header),
    /// `clearance-identity` (a header a clearance sets: `User-Agent`,
    /// `Sec-CH-UA`, `Sec-CH-UA-*`) or `too-large` (no room for it).
    pub reason: String,
    /// How many.
    pub count: u64,
    /// The first few, in candidate order.
    pub names: Vec<String>,
}

/// A name found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Found {
    /// The name, as sent.
    pub name: String,
    /// Where it came from: `bundled`, `observed`, `script`.
    pub sources: Vec<String>,
    /// The flow that sent it alone, then the confirmation's.
    pub flows: Vec<u64>,
    /// The point id of the name (`p1:query:debug`): where it goes, the same
    /// text the lead and the edit language use.
    pub point: String,
    /// The lead that records it (`teapot leads show ID`); null when none was
    /// raised (`leads_not_raised`; `not_raised` says why).
    pub lead: Option<u64>,
    /// Why no lead was raised (`not_raised::SHAPE_INCOMPLETE` and the
    /// others); null when there is one. The name is still found.
    pub not_raised: Option<String>,
}

/// Names not judged, or not claimed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Inconclusive {
    /// `unstable-baseline`, `interaction`, `max-depth`, `unconfirmed`,
    /// `challenged`, or the reason the run ended (`stopped`, `pass-stop`,
    /// `budget`, `send-refused`, `outcome-unknown`, `session-paused`,
    /// `unbuildable`).
    pub reason: String,
    /// How many names.
    pub count: u64,
    /// The first few, in candidate order.
    pub names: Vec<String>,
}

/// One class's part of the run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClassResult {
    /// `query`, `body`, `header` or `cookie`.
    pub class: String,
    /// Where its names go: `query`, `form`, `json`, `header`, `cookie`.
    pub slot: String,
    /// `found`, `inconclusive`, `none`; `planned` with `--dry-run`.
    pub outcome: String,
    /// Names it sends.
    pub candidates: u64,
    /// Its batches.
    pub batches: u64,
    /// The worst case of its batches (controls not included).
    pub estimate: u64,
    /// Names left out before any send.
    pub skipped: Vec<Skipped>,
    /// Names found, in the order found, at most 32.
    pub found: Vec<Found>,
    /// Names found, whole count.
    pub found_total: u64,
    /// Names not judged or not claimed, by reason.
    pub inconclusive: Vec<Inconclusive>,
}

/// Where the candidates came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CandidateSources {
    /// The bundled word list: name and version.
    pub word_list: String,
    /// Candidates over every class, before the names a class skips.
    pub total: u64,
    /// A cap left names out.
    pub capped: bool,
    /// Inventory names read.
    pub observed_read: u64,
    /// More inventory names were there than were read.
    pub observed_cut: bool,
    /// Captured scripts read whole.
    pub scripts_read: u64,
    /// Captured scripts not read (binary, oversized, malformed, truncated,
    /// lost when their flow broke off, past a cap).
    pub scripts_skipped: u64,
    /// Scripts not read because they had not ended: run again when they have
    /// to try the names in them.
    #[serde(default)]
    pub scripts_open: u64,
    /// Names the name rule refused (never kept or shown).
    pub refused: u64,
}

/// One send, as the trace lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TraceStep {
    /// Its number in the run, from 1.
    pub n: u64,
    /// `control`, `batch`, `half` or `confirm`.
    pub kind: String,
    /// The class; null for a control.
    pub class: Option<String>,
    /// Halvings below its top batch.
    pub depth: u32,
    /// Its first candidate's index in the class.
    pub first: u64,
    /// Its names.
    pub count: u64,
    /// `sample` (a control), `same`, `different`, `blocked`, or
    /// `not-answered` (the run ended on it).
    pub verdict: String,
}

/// What a found name changed, from its confirmation (region names, never
/// values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Evidence {
    /// The class.
    pub class: String,
    /// The name.
    pub name: String,
    /// The confirmation's status.
    pub status: Option<u16>,
    /// The regions that changed outside what varies on its own.
    pub changes: Vec<Change>,
    /// More regions changed than listed.
    pub more: bool,
}

/// What `params discover` did, or with `--dry-run` would do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ParamsDiscovered {
    /// The job; null with `--dry-run`.
    pub job: Option<u64>,
    /// `planned` (`--dry-run`), or the job's end state: `completed`,
    /// `stopped`, `pass-stop`, `budget`, `failed`.
    pub state: String,
    /// Nothing was sent.
    pub dry_run: bool,
    /// The reference flow.
    pub flow: u64,
    /// Its method.
    pub method: String,
    /// Its path and query, as captured (at most 200 characters).
    pub path: String,
    /// The session it was sent as and where that choice came from.
    pub session: SessionUsed,
    /// The seed of the marker.
    pub seed: u64,
    /// `flag` (`--seed`) or `random`.
    pub seed_source: String,
    /// The value every candidate carries.
    pub marker: String,
    /// Most names in one batch.
    pub batch_size: u32,
    /// Most halvings of a changed batch.
    pub max_depth: u32,
    /// Answers to the unmodified request sent first.
    pub controls: u64,
    /// The worst case: the most requests the run can send (module doc), and
    /// the job's request budget.
    pub estimate: u64,
    /// Sends that count against a ceiling (each one unit): with `--dry-run`
    /// the estimate; after a run, the sends made (at most the estimate).
    pub units: u64,
    /// Units of the pass's `requests` ceiling left; null when the pass has
    /// no `requests` ceiling.
    pub units_left: Option<u64>,
    /// Whether `units` fits the ceiling left; null when not metered.
    pub within_ceiling: Option<bool>,
    /// Requests written.
    pub sent: u64,
    /// `completed` (every class judged) or why the run ended early
    /// (`stopped`, `pass-stop`, `budget`, `send-refused`, `challenged`,
    /// `outcome-unknown`, `session-paused`, `unbuildable`); null with
    /// `--dry-run`.
    pub end: Option<String>,
    /// What the controls' baseline saw (region names, never values); null
    /// with `--dry-run` or when no control came back.
    pub baseline: Option<Summary>,
    /// Each class, in `--class` order.
    pub classes: Vec<ClassResult>,
    /// Where the candidates came from.
    pub candidates: CandidateSources,
    /// Every send in order (no flow ids: the same seed gives the same
    /// trace).
    pub trace: Vec<TraceStep>,
    /// What each found name changed, in the order they were found, at most
    /// 32.
    pub evidence: Vec<Evidence>,
    /// The leads the run raised or updated, one for each name found, at
    /// most 32 (`leads_total` is the whole count).
    pub leads: Vec<u64>,
    /// Leads raised or updated, whole count.
    pub leads_total: u64,
    /// Names found whose lead was not raised: past the run's limit, past
    /// the open leads' cap, a name that holds a secret, or a request the
    /// shape reading did not take whole.
    pub leads_not_raised: u64,
    /// One line: `query: found debug; header: none`.
    pub summary: String,
}

/// `teapot params discover`.
#[derive(Debug)]
pub struct ParamsDiscover;

impl Command for ParamsDiscover {
    type Args = ParamsDiscoverArgs;
    type Output = ParamsDiscovered;
    const SPEC: CommandSpec = CommandSpec::new(
        NAME,
        "Find hidden query parameters, body fields, headers and cookies of one flow",
        "discovered",
    )
    .needs_engine("runs as a job in a running engine, which sends the requests")
    .about(
        "Runs a job (`jobs list`; kind `params-discover`) that adds many candidate names at once to a copy of the flow's \
         request, each with the run's harmless marker as its value, and halves only the batches whose answer changed until \
         the name responsible is found. Candidates come from the bundled word list, every name of the parameter inventory \
         and names in captured scripts (at most --max-candidates); a name the request already has there is never sent, so \
         no existing value is overwritten, nor one the session sends, nor a hop-by-hop or framing header (Host, \
         Content-Length, Transfer-Encoding, Connection, TE, Upgrade, Cookie and the like). --class query|body|header|cookie, \
         comma-separated; body takes only a urlencoded or JSON object body the flow already has. The unmodified request is \
         sent 3 times first: when those controls do not agree, every class is inconclusive (unstable-baseline) and no batch \
         is sent. Each answer is compared with their baseline (the scanner's baseline-aware comparison). A name is found only \
         when it changes the answer alone and again on one confirmation; a changed batch whose halves do not change is \
         inconclusive (interaction), one at --max-depth inconclusive (max-depth), a name whose confirmation does not change \
         inconclusive (unconfirmed). Each class ends found, inconclusive (with a reason) or none. The estimate is the worst \
         case for the candidates, --batch-size and --max-depth, computed before the job starts and used as its request \
         budget; each send is one unit, admitted by the job like any job send (scope, the pass, the window, the per-host rate, \
         stop, audit), so a run never spends more; --dry-run prints it beside the units left and sends nothing. Every request \
         goes to the flow's own destination and follows no redirect or link. A challenge ends the run (challenged); a stop, \
         the pass or a refused send ends it too (exit 3, the result still printed), and what was not judged says why. The \
         marker comes from --seed (default random, given in the result): the same seed gives the same trace, evidence and \
         units. Probe flows are tagged params-discover and the site map folds none of their parameters, so `params list` \
         never shows a candidate as seen. A request that is not GET or HEAD is refused (state-changing) unless --methods \
         all: every probe repeats it (level 2, off a terminal it needs --yes). Each name found is one lead (rule \
         params.discovered; `teapot leads list --rule params.discovered`) on its endpoint, with the reference, control \
         and probe flows and the outcome as evidence, never a page's text or a value: running it again, or traffic that \
         later carries the name, updates that lead and never raises a second one; `params list` marks the name \
         discovered and links the lead, and `jobs show ID` lists the names found and the leads. A name that was \
         blocked, stopped or inconclusive is listed with its reason and is never called discovered. Lists hold at most \
         32 names or leads, beside the whole count. Needs a running engine.",
    )
    .mutating()
    .sends()
    .destructive(Destructive::Confirm)
    .columns(&["job", "state", "estimate", "units", "summary"])
    .ascii_text()
    .args(&[
        ArgHint::positional("flow").flow().value_name("FLOW"),
        ArgHint::flag("class").value_name("CLASSES").kept(Kept::WordList(CLASSES)),
        ArgHint::flag("batch_size").value_name("N"),
        ArgHint::flag("max_depth").value_name("N"),
        ArgHint::flag("max_candidates").value_name("N"),
        // A number that makes the marker: no part of a request.
        ArgHint::flag("seed").value_name("N").redact(Redaction::Kept),
        ArgHint::flag("session").value_name("NAME|anon|none").words(&["anon", "none"]),
    ])
    .examples(&[
        Example::new(
            "The candidates and the most it would send",
            "teapot params discover 412 --class query,header --dry-run",
        ),
        Example::new(
            "Hidden query parameters, the same marker every time",
            "teapot params discover 412 --class query --seed 7",
        ),
        Example::new(
            "Hidden fields of a POST form or JSON body",
            "teapot params discover 415 --class body --methods all --yes",
        ),
    ])
    .workflow(&[
        Example::new("A reference flow", "teapot flows list host:api.example.com --limit 5"),
        Example::new("Count the requests", "teapot params discover 412 --class query --dry-run --json"),
        Example::new("Run it", "teapot params discover 412 --class query --json").output(
            r#"{"discovered":{"job":9,"state":"completed","dry_run":false,"flow":412,"method":"GET","path":"/app/report?period=daily","session":{"name":null,"source":"none"},"seed":7,"seed_source":"flag","marker":"tpq3k9x0m2aa","batch_size":32,"max_depth":7,"controls":3,"estimate":1220,"units":19,"units_left":null,"within_ceiling":null,"sent":19,"end":"completed","baseline":{...},"classes":[{"class":"query","slot":"query","outcome":"found","candidates":406,"batches":13,"estimate":1217,"skipped":[{"reason":"existing","count":1,"names":["period"]}],"found":[{"name":"debug","sources":["bundled"],"flows":[430,431],"point":"p1:query:debug","lead":7,"not_raised":null}],"found_total":1,"inconclusive":[]}],"candidates":{...},"trace":[...],"evidence":[{"class":"query","name":"debug","status":200,"changes":[...],"more":false}],"leads":[7],"leads_total":1,"leads_not_raised":0,"summary":"query: found debug"},"advice":[...]}"#,
        ),
        Example::new("The confirmation", "teapot flows show 431"),
        Example::new("The lead that records it", "teapot leads show 7"),
        Example::new("Marked in the inventory", "teapot params list --name debug"),
    ]);

    fn destructive(args: &ParamsDiscoverArgs) -> Destructive {
        if args.dry_run || args.methods == Methods::Get {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}
