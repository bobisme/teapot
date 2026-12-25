//! Cross-flow lead rules.
//!
//! Plan 9.6, in the engine (notes/m5-plan-fixes.md, fix 6 and question 4):
//! two rules that need more than one flow, so a per-flow Lua rule cannot
//! hold them. They read the store and the site map and send nothing; their
//! leads go to the leads engine ([`super::Leads::raise`]) as
//! [`LeadSource::Cross`], so they are ranked, merged and dismissed like
//! any other lead.
//!
//! | Rule id | Weight | Says |
//! |---|---|---|
//! | [`SESSION_RULE`] | 6 | a parameter takes different values in two sessions on one endpoint: a place where one session may reach what another owns. Follow-up: `authz compare` of the endpoint's plain-word prefix as those sessions |
//! | [`BUNDLE_RULE`] | 4 | a script names same-origin endpoints that have no request in the site map. Follow-up: `requests send GET` of the first plain-word prefix |
//!
//! # What a lead holds
//!
//! The endpoint shape, the parameter NAME and its location, the kind of
//! difference (whole numbers, UUIDs, text), counts. Never a value from the
//! wire: not the two values that differ, not a cookie, a token, an id, a
//! session name or a path taken from a script. A follow-up holds only the
//! host (letters, digits, `.`, `-`), a path prefix of plain words (letters,
//! `_`, `-`, or a version like `v2`), and session names that pass the same
//! test. Cookie and header parameters are never compared.
//!
//! # Where it runs
//!
//! [`Cross::run`] is called by the passive follower (`crate::checks::passive`)
//! on every pass of its loop, which is also the pass after each batch of
//! flows. A pass with nothing new costs two indexed reads (the site map
//! watermark and the newest flow id). It never goes past the **site map
//! watermark**, so it runs "after the site map follower": a flow is looked
//! at once, after the follower has folded it. The follower folds the flows
//! of an `authz compare` like any other, so the pass after a compare sees
//! them; shapes that already have `authz_results` rows are not raised again
//! (the follow-up has been done).
//!
//! # When a flow is read
//!
//! What a session sent is read as soon as the flow's response head is in and
//! its request has ended; a script when its body has. The walk goes on past a
//! flow that is not there yet (held at intercept with no response, a script
//! still arriving) and reads it when it is (`super::unended`, bn-3k31k).
//!
//! # Cost of one run
//!
//! Bounded by constants, whatever a site or a client sends:
//!
//! | Bound | Value | Past it |
//! |---|---|---|
//! | flow ids walked | [`MAX_WALK`] 20,000 | the cursor stops there; the next run goes on |
//! | flows read (a session's, or a script) | [`MAX_FLOWS`] 100 | the cursor stops after the last one read |
//! | request bodies read | at most one per flow read, at most the shape module's cap | cut |
//! | script bytes read | [`MAX_SCRIPT_BYTES`] 2 MiB | cut: the script names what its first 2 MiB name |
//! | candidates kept per script | [`MAX_CANDIDATES`] 256 | counted in `dropped.urls` |
//! | scripts waiting to be judged | [`MAX_PENDING`] 64 | the oldest is dropped, its candidates counted in `dropped.urls` |
//! | scripts judged per run | [`MAX_JUDGED`] 8, each at most 256 site-map lookups | the rest wait |
//! | endpoints tracked | [`MAX_ENDPOINTS`] 2,000 | oldest single-session endpoint evicted, or counted in `dropped.endpoints` |
//! | parameters per endpoint | [`MAX_PARAMS`] 32 | counted in `dropped.params` |
//! | sessions per parameter | [`MAX_SESSIONS`] 8 | counted in `dropped.sessions` |
//! | values per session and parameter | [`MAX_VALUES`] 8 (their hashes) | counted in `dropped.values` |
//! | leads raised per run | [`MAX_RAISE`] 64 | the rest wait for the next run |
//!
//! Multi-session endpoints are protected from eviction. If all 2,000 slots
//! are protected, later endpoints are dropped and counted: multi-session
//! traffic can pin the table. `teapot leads status` reports the current
//! engine's tracked, single-session, evicted and dropped counts. The counts
//! start at zero on restart and are recomputed from stored flows. The status
//! exposes only aggregate counts.
//!
//! Each flow row is read once per engine start: the cursor is in memory, and
//! a lead already in the store (by its merge key) is not raised again, so a
//! restart does not raise a lead twice either and `seen` is not inflated.
//! The leads engine's own cap ([`super::MAX_LEADS`]) still applies and is
//! counted in `capped`.
//!
//! # Scripts are judged when the site map has caught up
//!
//! A crawl asks for a script first and its endpoints after. A script is
//! kept as a list of candidate endpoints and judged when the site map has
//! folded every flow, against the site map as it is then, so a crawl that
//! does follow the script's calls raises nothing. (A site that never stops
//! sending keeps at most [`MAX_PENDING`] scripts waiting, newest first.)
//!
//! Owner: bn-mnn6 (M5, notes/m5-layout.md).

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{Hash as _, Hasher as _};
use std::sync::{Arc, Mutex, PoisonError};

use teapot_core::discover::{self, Url, Via};
use teapot_core::findings::{Endpoint, lead_key};
use teapot_core::flow::{FlowId, Origin};
use teapot_core::points::PointClass;
use teapot_core::scope::Scope;
use teapot_core::shape::{self, Input, Location};
use teapot_lua::api::lead::{LeadOut, LeadPoint};
use teapot_store::leads as store;
use teapot_store::project::ProjectDir;
use teapot_store::query::{BodyRead, FlowReader, MAX_BODY_READ};
use teapot_store::record::MessageKind;

use super::unended::{ENDED, HEAD_IN, Seen, Unended};
use super::{LeadOrigin, LeadSource, Leads, LeadsError, RaiseInput};

/// The id of the rule for a parameter that takes different values in
/// different sessions.
pub const SESSION_RULE: &str = "cross.session-values";

/// The id of the rule for endpoints a script names and nobody requested.
pub const BUNDLE_RULE: &str = "cross.bundle-endpoints";

/// Weight of [`SESSION_RULE`] (1 to 10).
pub const SESSION_WEIGHT: u8 = 6;

/// Weight of [`BUNDLE_RULE`] (1 to 10).
pub const BUNDLE_WEIGHT: u8 = 4;

/// Flow ids one run walks past at most.
pub const MAX_WALK: u64 = 20_000;
/// Flows one run reads at most.
pub const MAX_FLOWS: usize = 100;
/// Bytes of a script one run reads.
pub const MAX_SCRIPT_BYTES: usize = 2 * 1024 * 1024;
/// Candidate endpoints kept per script.
pub const MAX_CANDIDATES: usize = 256;
/// Scripts kept waiting to be judged.
pub const MAX_PENDING: usize = 64;
/// Scripts judged per run.
pub const MAX_JUDGED: usize = 8;
/// Endpoints whose parameters are tracked.
pub const MAX_ENDPOINTS: usize = 2_000;
/// Parameters tracked per endpoint.
pub const MAX_PARAMS: usize = 32;
/// Sessions tracked per parameter.
pub const MAX_SESSIONS: usize = 8;
/// Values (hashes) tracked per session and parameter.
pub const MAX_VALUES: usize = 8;
/// Leads one run raises at most.
pub const MAX_RAISE: usize = 64;

/// The longest name kept for a parameter, in bytes.
const MAX_NAME: usize = 64;

/// The response types that are scripts.
const SCRIPT_TYPES: &str = "'text/javascript','application/javascript','application/x-javascript',\
     'application/ecmascript','text/ecmascript','application/x-ecmascript'";

/// The same list, for the rows.
const SCRIPT_LIST: &[&str] = &[
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "application/ecmascript",
    "text/ecmascript",
    "application/x-ecmascript",
];

/// What a run did not do because of a bound: counted, never silent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Dropped {
    /// Admission attempts dropped when every slot was protected at [`MAX_ENDPOINTS`].
    pub endpoints: u64,
    /// Parameters past [`MAX_PARAMS`].
    pub params: u64,
    /// Sessions past [`MAX_SESSIONS`].
    pub sessions: u64,
    /// Values past [`MAX_VALUES`].
    pub values: u64,
    /// Script candidates past [`MAX_CANDIDATES`] (or that were not one
    /// endpoint of the script's origin).
    pub urls: u64,
}

impl Dropped {
    /// Endpoint drops are already recorded by `track_endpoint`.
    const fn add_non_endpoint(&mut self, other: Self) {
        self.params += other.params;
        self.sessions += other.sessions;
        self.values += other.values;
        self.urls += other.urls;
    }
}

/// What one [`Cross::run`] did: the cost, in rows and lookups.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Flow ids the walk went past (at most [`MAX_WALK`]).
    pub walked: u64,
    /// Flow rows read (at most [`MAX_FLOWS`]).
    pub flows: usize,
    /// Bodies read (a request body of a session's flow, a script).
    pub bodies: usize,
    /// Site-map and `authz_results` lookups.
    pub lookups: usize,
    /// Leads the leads engine took (new or merged).
    pub raised: usize,
    /// Leads not raised because the store already holds them.
    pub known: usize,
    /// New leads the leads engine dropped at its own cap.
    pub capped: usize,
    /// Single-session endpoints evicted to admit new endpoints.
    pub evicted_endpoints: u64,
    /// What the bounds dropped in this run.
    pub dropped: Dropped,
}

/// Why a run stopped. Nothing here holds a value from a flow.
#[derive(Debug, thiserror::Error)]
pub enum CrossError {
    /// The store could not be read.
    #[error("the store could not be read: {0}")]
    Read(String),
    /// The leads engine refused (the writer is gone or busy: try again at
    /// the next run).
    #[error(transparent)]
    Leads(#[from] LeadsError),
}

/// One endpoint a script named, as a template of the site map.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Candidate {
    /// The path template (a literal) or the path prefix (`prefix`).
    path: String,
    /// The script gave only the start of the path (a template literal, a
    /// route with `:param` segments).
    prefix: bool,
    /// The plain-word prefix of the path as the script wrote it, for the
    /// follow-up.
    words: Option<String>,
}

/// A script waiting to be judged.
#[derive(Debug, Clone)]
struct Bundle {
    flow: FlowId,
    endpoint: Endpoint,
    candidates: BTreeSet<Candidate>,
    /// Candidates the script named past the cap or off its origin.
    dropped: u64,
}

/// What each session sent for one parameter.
#[derive(Debug, Default)]
struct Values {
    by_session: BTreeMap<String, BTreeSet<u64>>,
    first_flow: BTreeMap<String, FlowId>,
    /// Which kinds of value were seen ([`KIND_NUMBER`] and the others).
    kinds: u8,
}

const KIND_NUMBER: u8 = 1;
const KIND_UUID: u8 = 2;
const KIND_TEXT: u8 = 4;

impl Values {
    /// True when two sessions sent a value and their sets are not one set.
    fn differs(&self) -> bool {
        let mut sets = self.by_session.values().filter(|s| !s.is_empty());
        let Some(first) = sets.next() else {
            return false;
        };
        sets.any(|other| other != first)
    }

    const fn kind(&self) -> &'static str {
        match self.kinds {
            KIND_NUMBER => "whole numbers",
            KIND_UUID => "UUIDs",
            KIND_TEXT => "text",
            _ => "mixed values",
        }
    }
}

/// One tracked endpoint.
#[derive(Debug)]
struct Tracked {
    endpoint: Endpoint,
    params: BTreeMap<(&'static str, String), Values>,
    /// None after a second session has been observed; such entries are protected.
    single_session: Option<SingleSession>,
}

#[derive(Debug)]
struct SingleSession {
    name: String,
    last_flow: FlowId,
}

#[derive(Debug, Default)]
struct State {
    reader: Option<FlowReader>,
    /// Flows at or below this id have been walked.
    cursor: u64,
    /// Those of them that did not have all the rules read yet.
    unended: Unended,
    /// bn-3li3: flows at or below this id have had both rules' pass: walked,
    /// every changed parameter judged (and its lead raised), and no script
    /// of theirs still waiting to be judged ([`Cross::settled`]).
    settled: u64,
    endpoints: HashMap<String, Tracked>,
    /// One entry per single-session endpoint, ordered by most recent flow.
    single_lru: BTreeSet<(u64, String)>,
    evicted_endpoints: u64,
    /// `(shape key, location, name)` whose values changed since they were
    /// last judged.
    dirty: BTreeSet<(String, &'static str, String)>,
    /// Parameters already raised or found in the store.
    done: HashSet<(String, &'static str, String)>,
    pending: VecDeque<Bundle>,
    totals: Dropped,
}

/// The cross-flow rules over one project. One per engine; cheap to share.
pub struct Cross {
    project: ProjectDir,
    state: Mutex<State>,
}

/// A value-free snapshot of endpoint admission since this worker started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CapacityStatus {
    /// Endpoint shapes currently tracked.
    pub tracked: usize,
    /// Tracked shapes eligible for eviction.
    pub single_session: usize,
    /// Single-session shapes evicted to make room.
    pub evicted: u64,
    /// Admission attempts dropped because all tracked shapes were protected.
    pub dropped: u64,
}

impl std::fmt::Debug for Cross {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cross").finish_non_exhaustive()
    }
}

/// One flow row the walk selected.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts of one flow, as its row says them"
)]
struct Row {
    id: i64,
    session: Option<String>,
    script: bool,
    scheme: String,
    host: String,
    port: u16,
    method: String,
    path: String,
    query: Option<String>,
    req_type: Option<String>,
    req_size: i64,
    /// The flow ended.
    ended: bool,
    /// Its response head is in and its request has ended.
    head_in: bool,
}

fn text<E: std::fmt::Display>(e: &E) -> CrossError {
    CrossError::Read(e.to_string())
}

fn hash(value: &str) -> u64 {
    let mut h = DefaultHasher::new();
    value.hash(&mut h);
    h.finish()
}

fn kind_of(value: &str) -> u8 {
    let uuid = value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        });
    if uuid {
        KIND_UUID
    } else if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        KIND_NUMBER
    } else {
        KIND_TEXT
    }
}

/// A word that is safe in a lead and in a command: letters, digits, `_`,
/// `.` and `-`, 1 to [`MAX_NAME`] bytes.
pub(super) fn safe_word(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// A host that is safe in a command (a name or an IPv4 address).
fn safe_host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

/// A parameter name that may appear in a lead's point: printable ASCII
/// without spaces or quotes, at most [`MAX_NAME`] bytes.
fn point_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'[' | b']' | b'$')
        })
}

/// The follow-up that compares `endpoint` as the sessions `which`
/// (`a,b`): `teapot authz compare host:H path:P --sessions a,b`, each word
/// quoted by `shell::word`.
fn compare_follow_up(endpoint: &Endpoint, which: &str) -> String {
    let mut filter = vec![format!("host:{}", endpoint.host)];
    filter.extend(words_prefix(&endpoint.template).map(|p| format!("path:{p}")));
    format!(
        "teapot authz compare {} --sessions {}",
        teapot_api::shell::line(&filter),
        teapot_api::shell::word(which)
    )
}

/// The leading segments of `path` that are plain words (letters, `_`, `-`,
/// or a version like `v2`): never an id, a token or a name taken from a
/// page. At most 8 segments; `None` when the first is not one.
pub(super) fn words_prefix(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        let plain = seg.len() <= 32
            && ((seg.as_bytes()[0].is_ascii_alphabetic()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'-')))
                || (seg.starts_with('v')
                    && seg.len() > 1
                    && seg[1..].bytes().all(|b| b.is_ascii_digit())));
        if !plain || parts.len() >= 8 {
            break;
        }
        parts.push(seg);
    }
    (!parts.is_empty()).then(|| format!("/{}", parts.join("/")))
}

fn is_asset(path: &str) -> bool {
    const EXT: &[&str] = &[
        "css", "js", "mjs", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif",
        "woff", "woff2", "ttf", "eot", "otf", "mp3", "mp4", "webm", "pdf",
    ];
    path.rsplit('/')
        .next()
        .and_then(|last| last.rsplit_once('.'))
        .is_some_and(|(_, ext)| EXT.iter().any(|e| e.eq_ignore_ascii_case(ext)))
}

fn host_for_url(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn point_class(location: &str) -> PointClass {
    match location {
        "path" => PointClass::Path,
        "query" => PointClass::Query,
        _ => PointClass::Body,
    }
}

impl Cross {
    /// The rules over `project` (a read-only reader is opened on the first
    /// run).
    #[must_use]
    pub fn new(project: ProjectDir) -> Self {
        Self {
            project,
            state: Mutex::new(State::default()),
        }
    }

    /// bn-3li3: every flow at or below this id has had both rules' pass:
    /// it was walked, the parameters it changed were judged and their leads
    /// raised, and a script it held has been judged. Never past the site
    /// map's watermark (the walk is not). `leads list --wait` waits on it
    /// (`super::progress`).
    #[must_use]
    pub fn settled(&self) -> u64 {
        self.lock().settled
    }

    /// What the bounds have dropped since the start, all runs together.
    #[must_use]
    pub fn dropped(&self) -> Dropped {
        self.lock().totals
    }

    /// A consistent, value-free snapshot of the capacity counters.
    #[must_use]
    pub fn capacity_status(&self) -> CapacityStatus {
        let state = self.lock();
        CapacityStatus {
            tracked: state.endpoints.len(),
            single_session: state.single_lru.len(),
            evicted: state.evicted_endpoints,
            dropped: state.totals.endpoints,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs both rules on what is new, and hands the leads to `leads`
    /// (module docs, "Where it runs" and "Cost of one run"). `scope`: only
    /// flows in scope count. Nothing is sent. Completed rows and their
    /// bound losses are retained even when the run returns an error.
    ///
    /// # Errors
    ///
    /// [`CrossError::Read`] when the store cannot be read;
    /// [`CrossError::Leads`] when the leads engine refused (the writer is
    /// gone or busy): the state keeps what was not raised, and the next run
    /// raises it.
    pub fn run(&self, leads: &Leads, scope: Arc<Scope>) -> Result<Outcome, CrossError> {
        let mut state = self.lock();
        let mut reader = match state.reader.take() {
            Some(r) => r,
            None => FlowReader::open(&self.project).map_err(|e| text(&e))?,
        };
        reader.set_scope(scope);
        let result = step(&mut state, &reader, leads);
        state.reader = Some(reader);
        result
    }
}

fn step(state: &mut State, reader: &FlowReader, leads: &Leads) -> Result<Outcome, CrossError> {
    let mut out = Outcome::default();
    let conn = reader.connection();
    let (bound, newest): (i64, i64) = conn
        .query_row(
            "SELECT (SELECT watermark FROM sitemap_state WHERE singleton = 1), \
                    (SELECT coalesce(max(id), 0) FROM flows)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| text(&e))?;
    let bound = u64::try_from(bound).unwrap_or(0);
    let newest = u64::try_from(newest).unwrap_or(0);
    let walk_result = walk(state, reader, bound, &mut out);
    // The walk retains completed rows even when a later read fails. Keep
    // their losses under the same lock before returning or judging leads.
    state.totals.add_non_endpoint(out.dropped);
    walk_result?;
    let caught_up = state.cursor >= bound && bound >= newest;
    raise_sessions(state, reader, leads, &mut out)?;
    judge_bundles(state, reader, leads, caught_up, &mut out)?;
    settle(state);
    Ok(out)
}

/// bn-3li3: moves [`State::settled`] after a run that raised what it could.
/// A parameter left dirty (past [`MAX_RAISE`]) holds it where it was; a
/// script still waiting to be judged holds it below that script's flow.
fn settle(state: &mut State) {
    if !state.dirty.is_empty() {
        return;
    }
    let waiting = state
        .pending
        .iter()
        .map(|b| b.flow.0.saturating_sub(1))
        .min();
    let to = waiting.map_or(state.cursor, |w| w.min(state.cursor));
    state.settled = state.settled.max(to);
}

const ROWS_SQL: &str = "SELECT f.id, f.session, f.res_content_type, f.scheme, f.host, f.port, \
     f.method, f.path, f.query, f.req_content_type, coalesce(f.req_size, 0), \
     <ENDED>, <HEAD_IN> \
     FROM flows AS f \
     WHERE f.id > ?1 AND f.id <= ?2 AND f.host IS NOT NULL AND f.method IS NOT NULL \
       AND f.path IS NOT NULL \
       AND f.origin NOT IN (<ACTIVE>) \
       AND (f.session IS NOT NULL OR f.res_content_type IN (<SCRIPTS>) \
            OR NOT (<ENDED> OR <HEAD_IN>)) \
       AND NOT EXISTS (SELECT 1 FROM flow_tags AS t WHERE t.flow_id = f.id \
                         AND t.tag IN ('browser-own', 'authz-compare')) \
     ORDER BY f.id LIMIT ?3";

/// [`ROWS_SQL`] with how far a flow has come and its lists (a flow with no
/// response yet may turn out to be a script): the script media types, and every active
/// origin ([`Origin::ACTIVE`]: teapot's own probes are not traffic to learn
/// from; bn-2bvs's `params-discover` carries guessed names).
fn rows_sql() -> String {
    let active: Vec<String> = Origin::ACTIVE
        .iter()
        .map(|o| format!("'{}'", o.as_str()))
        .collect();
    ROWS_SQL
        .replace("<SCRIPTS>", SCRIPT_TYPES)
        .replace("<ACTIVE>", &active.join(", "))
        .replace("<ENDED>", ENDED)
        .replace("<HEAD_IN>", HEAD_IN)
}

/// The walk's rows above `from`, up to `to`.
fn read_rows(reader: &FlowReader, from: u64, to: u64) -> Result<Vec<Row>, CrossError> {
    let sql = rows_sql();
    let conn = reader.connection();
    let mut stmt = conn.prepare_cached(&sql).map_err(|e| text(&e))?;
    let limit = i64::try_from(MAX_FLOWS).unwrap_or(i64::MAX);
    let from = i64::try_from(from).unwrap_or(i64::MAX);
    let to = i64::try_from(to).unwrap_or(i64::MAX);
    let mapped = stmt
        .query_map([from, to, limit], |r| {
            let res_type: Option<String> = r.get(2)?;
            let port: i64 = r.get(5)?;
            Ok(Row {
                id: r.get(0)?,
                session: r.get(1)?,
                script: res_type
                    .as_deref()
                    .is_some_and(|t| SCRIPT_LIST.contains(&t)),
                scheme: r.get(3)?,
                host: r.get(4)?,
                port: u16::try_from(port).unwrap_or(0),
                method: r.get(6)?,
                path: r.get(7)?,
                query: r.get(8)?,
                req_type: r.get(9)?,
                req_size: r.get(10)?,
                ended: r.get(11)?,
                head_in: r.get(12)?,
            })
        })
        .map_err(|e| text(&e))?;
    mapped.collect::<Result<Vec<_>, _>>().map_err(|e| text(&e))
}

/// Folds in what there is of the flow of `row`, and keeps the flow when
/// there is more to come. `head_read`: what a session sent in it was folded
/// in before.
fn fold(
    state: &mut State,
    reader: &FlowReader,
    row: &Row,
    head_read: bool,
    nodes: &mut HashMap<String, Option<Endpoint>>,
    out: &mut Outcome,
) -> Result<(), CrossError> {
    let Some(flow) = FlowId::from_rowid(row.id) else {
        return Ok(());
    };
    if reader.id_in_scope(flow).map_err(|e| text(&e))? == Some(true) {
        if !(row.ended || row.head_in) {
            state.unended.keep(flow.0, false);
            return Ok(());
        }
        if let Some(session) = row.session.as_deref().filter(|_| !head_read) {
            session_flow(state, reader, row, flow, session, nodes, out)?;
        }
        if row.script && !row.ended {
            state.unended.keep(flow.0, true);
            return Ok(());
        }
        if row.script {
            script_flow(state, reader, row, flow, out);
        }
    } else if !row.ended {
        state.unended.keep_unplaced(flow.0, row.head_in);
        return Ok(());
    }
    state.unended.remove(flow.0);
    Ok(())
}

/// Reads the next flows up to the site map watermark and folds them in, and
/// those it passed before that have come further.
fn walk(
    state: &mut State,
    reader: &FlowReader,
    bound: u64,
    out: &mut Outcome,
) -> Result<(), CrossError> {
    let mut nodes: HashMap<String, Option<Endpoint>> = HashMap::new();
    for (id, seen) in state.unended.next_turn() {
        match read_rows(reader, id.saturating_sub(1), id)?.first() {
            Some(row) if !seen.due(row.ended, row.head_in) => {}
            Some(row) => fold(state, reader, row, seen == Seen::Head, &mut nodes, out)?,
            None => state.unended.remove(id),
        }
    }
    if state.cursor >= bound {
        return Ok(());
    }
    let from = state.cursor;
    let to = bound.min(from.saturating_add(MAX_WALK));
    let rows = read_rows(reader, from, to)?;
    out.flows = rows.len();
    // A full page: the walk stopped at its last row; else it reached `to`.
    let reached = if rows.len() >= MAX_FLOWS {
        rows.last()
            .map_or(to, |r| u64::try_from(r.id).unwrap_or(to))
    } else {
        to
    };
    out.walked = reached.saturating_sub(from);
    for row in &rows {
        fold(state, reader, row, false, &mut nodes, out)?;
        // A failed read of a later row must not replay an admission or touch.
        state.cursor = u64::try_from(row.id).unwrap_or(state.cursor);
    }
    state.cursor = reached;
    Ok(())
}

fn target_of(row: &Row) -> String {
    row.query
        .as_ref()
        .map_or_else(|| row.path.clone(), |q| format!("{}?{q}", row.path))
}

/// The site-map node of `shape_key` when it is not out of scope; its
/// endpoint.
///
/// bn-46z5: the node is not required to have been seen in two sessions.
/// The site map folds flows one by one and the walk reads each flow once,
/// so the first session's flows on an endpoint are usually walked while
/// the node lists that session only (always so when a tester browses as
/// one user and later as another). Their values must be kept for the
/// second session's flows to be compared with; [`Values::differs`] is what
/// asks for two sessions.
fn node_of(
    reader: &FlowReader,
    shape_key: &str,
    out: &mut Outcome,
) -> Result<Option<Endpoint>, CrossError> {
    out.lookups += 1;
    let conn = reader.connection();
    let mut stmt = conn
        .prepare_cached(
            "SELECT scheme, host, port, method, template FROM sitemap_nodes \
             WHERE shape_key = ?1 AND coalesce(in_scope, 1) = 1",
        )
        .map_err(|e| text(&e))?;
    let mut rows = stmt
        .query_map([shape_key], |r| {
            let port: i64 = r.get(2)?;
            Ok(Endpoint {
                shape_key: shape_key.to_owned(),
                scheme: r.get(0)?,
                host: r.get(1)?,
                port: u16::try_from(port).unwrap_or(0),
                method: r.get(3)?,
                template: r.get(4)?,
            })
        })
        .map_err(|e| text(&e))?;
    rows.next().transpose().map_err(|e| text(&e))
}

/// Admit or touch an endpoint in logarithmic time and bounded space.
fn track_endpoint(
    state: &mut State,
    key: &str,
    endpoint: &Endpoint,
    session: &str,
    flow: FlowId,
    out: &mut Outcome,
) -> bool {
    if let Some(tracked) = state.endpoints.get_mut(key) {
        if let Some(single) = &mut tracked.single_session {
            state
                .single_lru
                .remove(&(single.last_flow.0, key.to_owned()));
            if single.name == session {
                single.last_flow = flow;
                state.single_lru.insert((flow.0, key.to_owned()));
            } else {
                tracked.single_session = None;
            }
        }
        return true;
    }
    if state.endpoints.len() >= MAX_ENDPOINTS {
        let Some((_, victim)) = state.single_lru.pop_first() else {
            out.dropped.endpoints += 1;
            state.totals.endpoints += 1;
            return false;
        };
        if let Some(old) = state.endpoints.remove(&victim) {
            for (location, name) in old.params.keys() {
                state
                    .dirty
                    .remove(&(victim.clone(), *location, name.clone()));
            }
        }
        out.evicted_endpoints += 1;
        state.evicted_endpoints += 1;
    }
    state.endpoints.insert(
        key.to_owned(),
        Tracked {
            endpoint: endpoint.clone(),
            params: BTreeMap::new(),
            single_session: Some(SingleSession {
                name: session.to_owned(),
                last_flow: flow,
            }),
        },
    );
    state.single_lru.insert((flow.0, key.to_owned()));
    true
}

/// Records the parameters of one session's flow.
fn session_flow(
    state: &mut State,
    reader: &FlowReader,
    row: &Row,
    flow: FlowId,
    session: &str,
    nodes: &mut HashMap<String, Option<Endpoint>>,
    out: &mut Outcome,
) -> Result<(), CrossError> {
    let target = target_of(row);
    let mut body = Vec::new();
    let wants_body = row.req_size > 0
        && row.req_type.as_deref().is_some_and(|t| {
            t.contains("json") || t.contains("x-www-form-urlencoded") || t.contains("multipart")
        });
    if wants_body {
        out.bodies += 1;
        let read = BodyRead {
            decode: true,
            max_bytes: (shape::MAX_BODY + 1).min(MAX_BODY_READ),
        };
        if let Ok(Some(got)) = reader.read_body(flow, MessageKind::Request, read) {
            body = got.bytes;
        }
    }
    let mut input = Input::new(
        row.method.as_bytes(),
        &row.scheme,
        &row.host,
        row.port,
        target.as_bytes(),
    )
    .with_body(&body);
    input.content_type = row.req_type.as_deref().map(str::as_bytes);
    let analysis = shape::analyze(&input);
    let key = analysis.shape.key().as_str().to_owned();
    if !nodes.contains_key(&key) {
        let node = if state.endpoints.contains_key(&key) {
            state.endpoints.get(&key).map(|t| t.endpoint.clone())
        } else {
            node_of(reader, &key, out)?
        };
        nodes.insert(key.clone(), node);
    }
    let Some(Some(endpoint)) = nodes.get(&key) else {
        return Ok(());
    };
    // The fallible row reads are complete before admission mutates state.
    if !track_endpoint(state, &key, endpoint, session, flow, out) {
        return Ok(());
    }
    let Some(tracked) = state.endpoints.get_mut(&key) else {
        return Ok(());
    };
    for p in &analysis.params {
        let location = match p.location {
            Location::Path => "path",
            Location::Query => "query",
            Location::Form => "form",
            Location::Json => "json",
            Location::Multipart => "multipart",
            // Cookies and headers carry credentials: never compared.
            _ => continue,
        };
        let name = if p.location == Location::Path {
            p.name
                .strip_prefix('{')
                .and_then(|n| n.split_once('}'))
                .map_or_else(|| p.name.clone(), |(n, _)| n.to_owned())
        } else {
            p.shape_name.clone()
        };
        if !point_name(&name) {
            continue;
        }
        let slot = (location, name);
        if !tracked.params.contains_key(&slot) && tracked.params.len() >= MAX_PARAMS {
            out.dropped.params += 1;
            continue;
        }
        let values = tracked.params.entry(slot.clone()).or_default();
        if !values.by_session.contains_key(session) && values.by_session.len() >= MAX_SESSIONS {
            out.dropped.sessions += 1;
            continue;
        }
        let set = values.by_session.entry(session.to_owned()).or_default();
        let h = hash(&p.value);
        if set.contains(&h) {
            continue;
        }
        if set.len() >= MAX_VALUES {
            out.dropped.values += 1;
            continue;
        }
        set.insert(h);
        values.kinds |= kind_of(&p.value);
        values.first_flow.entry(session.to_owned()).or_insert(flow);
        state.dirty.insert((key.clone(), slot.0, slot.1));
    }
    Ok(())
}

/// Notes the endpoints a script names, to judge them later.
fn script_flow(state: &mut State, reader: &FlowReader, row: &Row, flow: FlowId, out: &mut Outcome) {
    let host = host_for_url(&row.host);
    let Ok(base) = Url::parse(&format!("{}://{host}:{}{}", row.scheme, row.port, row.path)) else {
        return;
    };
    out.bodies += 1;
    let read = BodyRead {
        decode: true,
        max_bytes: MAX_SCRIPT_BYTES.min(MAX_BODY_READ),
    };
    let Ok(Some(got)) = reader.read_body(flow, MessageKind::Response, read) else {
        return;
    };
    let script = String::from_utf8_lossy(&got.bytes);
    let (candidates, dropped) = candidates_of(&base, &script);
    out.dropped.urls += dropped;
    if candidates.is_empty() {
        return;
    }
    let Some(input) = Input::from_url(row.method.as_bytes(), &base) else {
        return;
    };
    let shape = shape::analyze(&input).shape;
    let endpoint = Endpoint {
        shape_key: shape.key().as_str().to_owned(),
        scheme: row.scheme.clone(),
        host: shape.host().to_owned(),
        port: row.port,
        method: shape.method().to_owned(),
        template: shape.template().to_owned(),
    };
    if state.pending.len() >= MAX_PENDING
        && let Some(old) = state.pending.pop_front()
    {
        out.dropped.urls += u64::try_from(old.candidates.len()).unwrap_or(u64::MAX);
    }
    state.pending.push_back(Bundle {
        flow,
        endpoint,
        candidates,
        dropped,
    });
}

/// The endpoints of `base`'s own origin that `script` names, as site-map
/// templates or prefixes: at most [`MAX_CANDIDATES`], and how many were
/// named past that (or past the discovery's own cap).
fn candidates_of(base: &Url, script: &str) -> (BTreeSet<Candidate>, u64) {
    let found = discover::from_script(base, script);
    let mut candidates = BTreeSet::new();
    let mut dropped = 0u64;
    for f in &found.found {
        let Ok(url) = Url::parse(&f.url) else {
            continue;
        };
        let same_origin = url.scheme() == base.scheme()
            && url.host_str() == base.host_str()
            && url.port_or_known_default() == base.port_or_known_default();
        let path = url.path();
        if !same_origin
            || matches!(f.via, Via::SourceMapSource)
            || path == "/"
            || path == base.path()
            || is_asset(path)
        {
            continue;
        }
        // A template literal's static start reaches here as a path ending in
        // `/` (also in a call argument): the endpoint is somewhere under it.
        let prefix = f.templated || matches!(f.via, Via::TemplatePrefix) || path.ends_with('/');
        let candidate = if prefix {
            let mut kept = Vec::new();
            for seg in path.split('/').filter(|s| !s.is_empty()) {
                if seg.starts_with([':', '{', '[', '$']) || seg.contains('*') {
                    break;
                }
                kept.push(seg);
            }
            if kept.is_empty() {
                continue;
            }
            Candidate {
                path: format!("/{}", kept.join("/")),
                prefix: true,
                words: words_prefix(path),
            }
        } else {
            let Some(input) = Input::from_url(b"GET", &url) else {
                continue;
            };
            Candidate {
                path: shape::analyze(&input).shape.template().to_owned(),
                prefix: false,
                words: words_prefix(path),
            }
        };
        if candidate.path.len() > 512 {
            dropped += 1;
            continue;
        }
        if candidates.len() >= MAX_CANDIDATES && !candidates.contains(&candidate) {
            dropped += 1;
            continue;
        }
        candidates.insert(candidate);
    }
    dropped += u64::from(found.truncated);
    (candidates, dropped)
}

/// Judges the dirty parameters and raises a lead for each that differs.
fn raise_sessions(
    state: &mut State,
    reader: &FlowReader,
    leads: &Leads,
    out: &mut Outcome,
) -> Result<(), CrossError> {
    let keys: Vec<_> = state.dirty.iter().cloned().collect();
    let mut raised_now = 0usize;
    for key in keys {
        if raised_now >= MAX_RAISE {
            break;
        }
        let (shape_key, location, name) = &key;
        let Some(tracked) = state.endpoints.get(shape_key) else {
            state.dirty.remove(&key);
            continue;
        };
        let Some(values) = tracked.params.get(&(*location, name.clone())) else {
            state.dirty.remove(&key);
            continue;
        };
        if state.done.contains(&key) || !values.differs() {
            state.dirty.remove(&key);
            continue;
        }
        // A shape that was compared already has its answer.
        out.lookups += 1;
        let compared: bool = reader
            .connection()
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM authz_results WHERE shape_key = ?1)",
                [shape_key.as_str()],
                |r| r.get(0),
            )
            .map_err(|e| text(&e))?;
        if compared {
            state.dirty.remove(&key);
            continue;
        }
        let point = LeadPoint {
            class: point_class(location),
            name: name.clone(),
        };
        let lead_id = format!("{}:{}", point.class.as_str(), point.name);
        let known = store::get_by_key(
            reader.connection(),
            &lead_key(SESSION_RULE, shape_key, Some(&lead_id)),
        )
        .map_err(|e| text(&e))?
        .is_some();
        if known {
            out.known += 1;
            state.done.insert(key.clone());
            state.dirty.remove(&key);
            continue;
        }
        let sessions: Vec<&str> = values
            .by_session
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(s, _)| s.as_str())
            .collect();
        let names: Vec<&str> = sessions.iter().copied().filter(|s| safe_word(s)).collect();
        let which = if names.len() >= 2 {
            format!("{},{}", names[0], names[1])
        } else {
            "anon".to_owned()
        };
        let endpoint = tracked.endpoint.clone();
        let follow_up = safe_host(&endpoint.host).then(|| compare_follow_up(&endpoint, &which));
        let lead = LeadOut {
            title: format!("`{name}` takes different values in different sessions"),
            detail: format!(
                "{} sessions sent different values ({}) for the {location} parameter `{name}` \
                 on this endpoint. If the value picks what is returned, one session may be \
                 able to reach what another owns: compare the answers.",
                sessions.len(),
                values.kind()
            ),
            point: Some(point),
            follow_up,
        };
        let flows: Vec<FlowId> = values.first_flow.values().copied().take(2).collect();
        let input = RaiseInput {
            origin: LeadOrigin {
                endpoint: &endpoint,
                rule: SESSION_RULE,
                weight: SESSION_WEIGHT,
                source: LeadSource::Cross,
            },
            leads: std::slice::from_ref(&lead),
            flows: &flows,
        };
        let done = leads.raise(&input)?;
        out.raised += done.raised.len();
        out.capped += done.capped;
        raised_now += 1;
        state.done.insert(key.clone());
        state.dirty.remove(&key);
    }
    Ok(())
}

/// Whether the site map has a request on `host:port` at `candidate`.
fn requested(
    reader: &FlowReader,
    host: &str,
    port: u16,
    candidate: &Candidate,
    out: &mut Outcome,
) -> Result<bool, CrossError> {
    out.lookups += 1;
    let found: bool = reader
        .connection()
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM sitemap_nodes WHERE host = ?1 AND port = ?2 \
               AND (template = ?3 OR (?4 AND template >= ?3 || '/' AND template < ?3 || '0')))",
            (
                host,
                i64::from(port),
                candidate.path.as_str(),
                candidate.prefix,
            ),
            |r| r.get(0),
        )
        .map_err(|e| text(&e))?;
    Ok(found)
}

/// Judges waiting scripts (all of them once the site map has caught up, the
/// oldest when too many wait) and raises a lead for each with an endpoint
/// that has no request.
fn judge_bundles(
    state: &mut State,
    reader: &FlowReader,
    leads: &Leads,
    caught_up: bool,
    out: &mut Outcome,
) -> Result<(), CrossError> {
    let mut judged = 0usize;
    while judged < MAX_JUDGED && caught_up {
        let Some(bundle) = state.pending.front() else {
            break;
        };
        let bundle = bundle.clone();
        let mut missing: Vec<&Candidate> = Vec::new();
        for c in &bundle.candidates {
            if !requested(reader, &bundle.endpoint.host, bundle.endpoint.port, c, out)? {
                missing.push(c);
            }
        }
        let rule_key = lead_key(BUNDLE_RULE, &bundle.endpoint.shape_key, None);
        let known = !missing.is_empty()
            && store::get_by_key(reader.connection(), &rule_key)
                .map_err(|e| text(&e))?
                .is_some();
        if known {
            out.known += 1;
        } else if !missing.is_empty() {
            let host = &bundle.endpoint.host;
            let port = bundle.endpoint.port;
            let default_port = matches!(
                (bundle.endpoint.scheme.as_str(), port),
                ("http", 80) | ("https", 443)
            );
            let follow_up = if safe_host(host) {
                missing.iter().find_map(|c| c.words.clone()).map(|p| {
                    let authority = if default_port {
                        host.clone()
                    } else {
                        format!("{host}:{port}")
                    };
                    format!(
                        "teapot requests send GET {}",
                        teapot_api::shell::word(&format!(
                            "{}://{authority}{p}",
                            bundle.endpoint.scheme
                        ))
                    )
                })
            } else {
                None
            }
            .or_else(|| Some(format!("teapot flows show {}", bundle.flow)));
            let more = if bundle.dropped > 0 {
                format!(
                    " The script names more than were kept ({} dropped).",
                    bundle.dropped
                )
            } else {
                String::new()
            };
            let lead = LeadOut {
                title: "A script names endpoints that were never requested".to_owned(),
                detail: format!(
                    "{} of the {} endpoints this script names have no request in the site \
                     map.{more} Request them to see what they do.",
                    missing.len(),
                    bundle.candidates.len()
                ),
                point: None,
                follow_up,
            };
            let input = RaiseInput {
                origin: LeadOrigin {
                    endpoint: &bundle.endpoint,
                    rule: BUNDLE_RULE,
                    weight: BUNDLE_WEIGHT,
                    source: LeadSource::Cross,
                },
                leads: std::slice::from_ref(&lead),
                flows: &[bundle.flow],
            };
            let done = leads.raise(&input)?;
            out.raised += done.raised.len();
            out.capped += done.capped;
        }
        state.pending.pop_front();
        judged += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    /// bn-2bvs: the walk reads no flow of any active origin, the list taken
    /// from [`Origin::ACTIVE`] so a new one (`params-discover`) is never
    /// missed.
    #[test]
    fn the_walk_skips_every_active_origin() {
        let sql = rows_sql();
        assert!(
            !sql.contains("<ACTIVE>") && !sql.contains("<SCRIPTS>"),
            "{sql}"
        );
        for origin in Origin::ACTIVE {
            assert!(
                sql.contains(&format!("'{}'", origin.as_str())),
                "{origin:?}"
            );
        }
        assert!(sql.contains("'params-discover'"));
    }

    #[test]
    fn endpoint_capacity_evicts_oldest_single_and_protects_multiple_sessions() {
        let endpoint = Endpoint {
            shape_key: String::new(),
            scheme: "https".into(),
            host: "example.com".into(),
            port: 443,
            method: "GET".into(),
            template: "/".into(),
        };
        let mut state = State::default();
        let mut out = Outcome::default();
        for i in 0..MAX_ENDPOINTS {
            assert!(track_endpoint(
                &mut state,
                &i.to_string(),
                &endpoint,
                "a",
                FlowId(u64::try_from(i).expect("index fits") + 1),
                &mut out
            ));
        }
        // Touch the oldest and protect the next oldest with a second session.
        assert!(track_endpoint(
            &mut state,
            "0",
            &endpoint,
            "a",
            FlowId(2001),
            &mut out
        ));
        assert!(track_endpoint(
            &mut state,
            "1",
            &endpoint,
            "b",
            FlowId(2002),
            &mut out
        ));
        state
            .endpoints
            .get_mut("2")
            .expect("tracked")
            .params
            .insert(("query", "p".to_owned()), Values::default());
        let victim_param = ("2".to_owned(), "query", "p".to_owned());
        state.dirty.insert(victim_param.clone());
        assert!(track_endpoint(
            &mut state,
            "new",
            &endpoint,
            "a",
            FlowId(2003),
            &mut out
        ));
        assert!(!state.endpoints.contains_key("2"));
        assert!(!state.dirty.contains(&victim_param));
        assert!(state.endpoints.contains_key("0") && state.endpoints.contains_key("1"));
        assert_eq!((out.evicted_endpoints, out.dropped.endpoints), (1, 0));
        assert_eq!(state.endpoints.len(), MAX_ENDPOINTS);
        assert_eq!(state.single_lru.len(), MAX_ENDPOINTS - 1);

        // A flood of second sessions makes every slot protected. New shapes
        // are then dropped rather than evicting evidence of multiple sessions.
        let keys: Vec<_> = state.endpoints.keys().cloned().collect();
        for (offset, key) in keys.into_iter().enumerate() {
            assert!(track_endpoint(
                &mut state,
                &key,
                &endpoint,
                "b",
                FlowId(2004 + u64::try_from(offset).expect("index fits")),
                &mut out
            ));
        }
        assert!(state.single_lru.is_empty());
        for (flow, session) in [(4004, "a"), (4005, "b")] {
            assert!(!track_endpoint(
                &mut state,
                "overflow",
                &endpoint,
                session,
                FlowId(flow),
                &mut out
            ));
        }
        assert_eq!((out.evicted_endpoints, out.dropped.endpoints), (1, 2));
        assert_eq!(state.endpoints.len(), MAX_ENDPOINTS);
        assert_eq!(state.evicted_endpoints, 1);
        assert_eq!(state.totals.endpoints, 2);
        let cross = Cross {
            project: ProjectDir::new("."),
            state: Mutex::new(state),
        };
        assert_eq!(
            cross.capacity_status(),
            CapacityStatus {
                tracked: MAX_ENDPOINTS,
                single_session: 0,
                evicted: 1,
                dropped: 2,
            }
        );
    }

    #[test]
    fn words_only_prefixes() {
        assert_eq!(
            words_prefix("/app/api/orders/1003").as_deref(),
            Some("/app/api/orders")
        );
        assert_eq!(words_prefix("/v2/users/{id}").as_deref(), Some("/v2/users"));
        assert_eq!(words_prefix("/1003/orders"), None);
        assert_eq!(words_prefix("/api/tok3n_abc123/x").as_deref(), Some("/api"));
        assert_eq!(words_prefix("/"), None);
    }

    #[test]
    fn safe_words_and_hosts() {
        assert!(safe_host("127.0.0.1"));
        assert!(safe_host("shop.example"));
        assert!(!safe_host("a b"));
        assert!(!safe_host("[::1]"));
        assert!(!safe_host("a;rm"));
        assert!(safe_word("alice_2"));
        assert!(!safe_word("al ice"));
        assert!(!safe_word(""));
    }

    #[test]
    fn a_difference_needs_two_sessions_with_unequal_values() {
        let mut v = Values::default();
        v.by_session.insert("a".into(), BTreeSet::from([1]));
        assert!(!v.differs());
        v.by_session.insert("b".into(), BTreeSet::from([1]));
        assert!(!v.differs());
        v.by_session.insert("c".into(), BTreeSet::from([2]));
        assert!(v.differs());
    }

    #[test]
    fn kinds_of_values() {
        assert_eq!(kind_of("1003"), KIND_NUMBER);
        assert_eq!(kind_of("123e4567-e89b-12d3-a456-426614174000"), KIND_UUID);
        assert_eq!(kind_of("abc"), KIND_TEXT);
        assert_eq!(kind_of(""), KIND_TEXT);
    }

    fn base() -> Url {
        Url::parse("http://127.0.0.1:8080/static/app.js").expect("url")
    }

    fn word(mut i: usize) -> String {
        let mut s = String::new();
        for _ in 0..5 {
            s.push(char::from(b'a' + u8::try_from(i % 26).unwrap_or(0)));
            i /= 26;
        }
        s
    }

    #[test]
    fn a_script_with_100000_endpoints_keeps_256_and_counts_the_rest() {
        let mut script = String::new();
        for i in 0..100_000 {
            writeln!(script, "fetch('/api/{}');", word(i)).expect("a string");
        }
        let (kept, dropped) = candidates_of(&base(), &script);
        assert_eq!(kept.len(), MAX_CANDIDATES);
        assert!(dropped > 0, "the rest is counted, not silent");
    }

    #[test]
    fn candidates_are_templates_prefixes_and_the_scripts_own_origin() {
        let script = "fetch('/api/orders/1003');\n\
             fetch(`/api/users/${id}`);\n\
             fetch('http://elsewhere.example/api/x');\n\
             fetch('/static/logo.png');\n\
             fetch('/');\n";
        let (kept, _) = candidates_of(&base(), script);
        let paths: Vec<(&str, bool)> = kept.iter().map(|c| (c.path.as_str(), c.prefix)).collect();
        assert_eq!(
            paths,
            vec![("/api/orders/{id}", false), ("/api/users", true)]
        );
    }

    #[test]
    fn assets_are_not_endpoints() {
        assert!(is_asset("/static/app.js"));
        assert!(is_asset("/a/b/logo.PNG"));
        assert!(!is_asset("/app/api/orders"));
    }
}
