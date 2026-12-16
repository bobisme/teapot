//! The engine's sessions in memory, and their write-behind to `project.db`.
//!
//! See the module above ("Concurrency and persistence") for the rules this
//! file keeps. In short: one [`Sessions`] per engine holds every loaded
//! [`Session`] behind one lock, held only for pure operations (a jar
//! lookup, a `Set-Cookie` learned, a header list copied), never across an
//! await or any I/O. Learning records each cookie it set or removed as a
//! [`JarChange`]; a flusher thread merges the waiting changes into the
//! stored row through the store writer ([`WriterPersist`]), off the send
//! path, so the row stays the truth for everything a command writes. A
//! second lock (the I/O gate) orders the flusher's writes against
//! [`Sessions::invalidate`]'s re-reads. Owner: bn-wef0.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use teapot_core::cookie::{Cookie, CookieRequest, Jar};
use teapot_core::flow::{Destination, Headers, Request, Response, Scheme};
use teapot_core::session::{CsrfState, Secret, Session, SessionName, SessionRef};
use teapot_store::budget::CaptureHandle;
use teapot_store::sessions::RowLife;
use time::OffsetDateTime;

use crate::clock::SharedClock;

/// One cookie as learning left it, by identity (name, domain, path): set
/// to `cookie`, or gone (`None`). The value is a [`Secret`] inside the
/// cookie: `Debug` does not show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JarChange {
    /// The cookie's name.
    pub name: String,
    /// Its domain.
    pub domain: String,
    /// Its path.
    pub path: String,
    /// The cookie now, or `None` when it was removed (deleted or expired).
    pub cookie: Option<Cookie>,
}

impl JarChange {
    fn is(&self, cookie: &Cookie) -> bool {
        cookie.name == self.name && cookie.domain == self.domain && cookie.path == self.path
    }
}

type CookieKey = (String, String, String);

/// bn-20g8: the credentials of `session` (extra headers and cookies, never
/// its CSRF tokens), apart from the cookies in `skip`, as sorted text.
fn credentials(session: &Session, skip: &BTreeSet<CookieKey>) -> Vec<String> {
    let mut out: Vec<String> = session
        .headers()
        .iter()
        .map(|h| {
            format!(
                "h\0{}\0{}",
                h.name().to_ascii_lowercase(),
                h.value().expose_secret()
            )
        })
        .collect();
    out.extend(
        session
            .jar
            .iter()
            .filter(|c| !skip.contains(&key(c)))
            .map(|c| {
                format!(
                    "c\0{}\0{}\0{}\0{}",
                    c.name,
                    c.domain,
                    c.path,
                    c.value.expose_secret()
                )
            }),
    );
    out.sort();
    out
}

fn key(cookie: &Cookie) -> CookieKey {
    (
        cookie.name.clone(),
        cookie.domain.clone(),
        cookie.path.clone(),
    )
}

fn changes_of(pending: &BTreeMap<CookieKey, Option<Cookie>>) -> Vec<JarChange> {
    pending
        .iter()
        .map(|((name, domain, path), cookie)| JarChange {
            name: name.clone(),
            domain: domain.clone(),
            path: path.clone(),
            cookie: cookie.clone(),
        })
        .collect()
}

/// `jar` with `changes` applied: each changed identity replaced or
/// removed, every other cookie kept. A result over the jar's bounds keeps
/// `jar` as it was, and the log says so.
#[must_use]
pub fn merge_jar(jar: &Jar, changes: &[JarChange]) -> Jar {
    if changes.is_empty() {
        return jar.clone();
    }
    let mut cookies: Vec<Cookie> = jar
        .iter()
        .filter(|c| !changes.iter().any(|change| change.is(c)))
        .cloned()
        .collect();
    cookies.extend(changes.iter().filter_map(|c| c.cookie.clone()));
    Jar::from_cookies(cookies).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "sessions: learned cookies do not fit the stored jar; it is kept as stored");
        jar.clone()
    })
}

/// Where a session's changes are written and read back from (the store
/// writer in the engine; tests give their own).
pub trait Persist: Send + Sync {
    /// Writes `session` whole: adding the row when `create`, else only
    /// when it exists. `Ok(false)` when there was no row to change.
    ///
    /// bn-20g8: the engine's store writes an existing row only while it is
    /// the life `session` was taken from (`teapot_store::sessions::RowLife`),
    /// and answers `Ok(false)` otherwise.
    ///
    /// # Errors
    ///
    /// Why nothing was written, with no value in it; the change stays
    /// waiting and is tried again with the next change and at stop.
    fn save(&self, session: &Session, create: bool) -> Result<bool, String>;

    /// Merges `changes` into the stored jar of `name` ([`merge_jar`]) and
    /// moves its `last_used_at` forward to `last_used`, in one
    /// transaction; nothing else in the row is touched. `Ok(false)` when
    /// there is no row (it was removed): nothing is written.
    ///
    /// # Errors
    ///
    /// As [`Persist::save`].
    fn learned(
        &self,
        name: &SessionName,
        changes: &[JarChange],
        last_used: Option<OffsetDateTime>,
    ) -> Result<bool, String>;

    /// bn-1143: [`Persist::learned`], and with `csrf` the session's CSRF
    /// tokens written whole in the same transaction (tokens are only ever
    /// changed by sends, so the whole set is the newest). The default
    /// writes the cookies only.
    ///
    /// bn-20g8: `life` is the row life the change was taken from. The store
    /// writes nothing, and answers `Ok(false)`, when the stored row is
    /// another life (re-created, or a new life written from outside the
    /// engine): a write queued before a capture never puts the old jar or a
    /// token of the old life back. The default ignores it.
    ///
    /// # Errors
    ///
    /// As [`Persist::save`].
    fn learned_with_csrf(
        &self,
        name: &SessionName,
        life: RowLife,
        changes: &[JarChange],
        csrf: Option<&CsrfState>,
        last_used: Option<OffsetDateTime>,
    ) -> Result<bool, String> {
        let _ = (csrf, life);
        self.learned(name, changes, last_used)
    }

    /// Removes `name`'s row (`teapot_store::sessions::remove`).
    ///
    /// # Errors
    ///
    /// As [`Persist::save`].
    fn remove(&self, name: &SessionName) -> Result<(), String>;

    /// Reads `name`'s row with its declared fields filled; `None` when
    /// there is none.
    ///
    /// # Errors
    ///
    /// Why it could not be read.
    fn load(&self, name: &SessionName) -> Result<Option<Session>, String>;

    /// Reads the project default (`[sessions] default`).
    ///
    /// # Errors
    ///
    /// Why it could not be read.
    fn default_session(&self) -> Result<Option<SessionRef>, String>;
}

/// [`Persist`] through the store writer's own connection.
///
/// The one writer stays the only writer (bn-pfv), as `t.store` does
/// (`crate::lua::access`). Each call waits at most about 30 s for the
/// writer (`CaptureHandle::run_on_writer`) and fails when capture is not
/// running.
pub struct WriterPersist {
    capture: CaptureHandle,
    /// `config.toml`, for the declared fields of a session read back.
    config: PathBuf,
}

impl WriterPersist {
    /// Writes through `capture`; declarations are read from `config`.
    #[must_use]
    pub const fn new(capture: CaptureHandle, config: PathBuf) -> Self {
        Self { capture, config }
    }

    fn declared(&self) -> Result<teapot_store::config::sessions::Sessions, String> {
        teapot_store::config::Config::load(&self.config)
            .and_then(|config| config.section::<teapot_store::config::sessions::Sessions>())
            .map_err(|e| e.to_string())
    }
}

impl fmt::Debug for WriterPersist {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WriterPersist")
    }
}

impl Persist for WriterPersist {
    fn save(&self, session: &Session, create: bool) -> Result<bool, String> {
        let session = session.clone();
        self.capture
            .run_on_writer(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(
                    teapot_store::sessions::save_behind(conn, &session, create),
                )
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
    }

    fn learned(
        &self,
        name: &SessionName,
        changes: &[JarChange],
        last_used: Option<OffsetDateTime>,
    ) -> Result<bool, String> {
        let name = name.clone();
        let changes = changes.to_vec();
        self.capture
            .run_on_writer(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(
                    teapot_store::sessions::update(conn, &name, |row| {
                        row.jar = merge_jar(&row.jar, &changes);
                        if last_used > row.last_used_at {
                            row.last_used_at = last_used;
                        }
                    }),
                )
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
    }

    fn learned_with_csrf(
        &self,
        name: &SessionName,
        life: RowLife,
        changes: &[JarChange],
        csrf: Option<&CsrfState>,
        last_used: Option<OffsetDateTime>,
    ) -> Result<bool, String> {
        let name = name.clone();
        let changes = changes.to_vec();
        let csrf = csrf.cloned();
        self.capture
            .run_on_writer(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(
                    teapot_store::sessions::update_behind(conn, &name, life, |row| {
                        row.jar = merge_jar(&row.jar, &changes);
                        if let Some(csrf) = csrf {
                            row.csrf = csrf;
                        }
                        if last_used > row.last_used_at {
                            row.last_used_at = last_used;
                        }
                    }),
                )
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
    }

    fn remove(&self, name: &SessionName) -> Result<(), String> {
        let name = name.clone();
        self.capture
            .run_on_writer(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(
                    teapot_store::sessions::remove(conn, &name),
                )
            })
            .map_err(|e| e.to_string())?
            .map(drop)
            .map_err(|e| e.to_string())
    }

    fn load(&self, name: &SessionName) -> Result<Option<Session>, String> {
        let wanted = name.clone();
        let row = self
            .capture
            .run_on_writer_to_completion(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(
                    teapot_store::sessions::load(conn, &wanted),
                )
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let Some(mut session) = row else {
            return Ok(None);
        };
        match self.declared() {
            Ok(declared) => {
                if let Err(e) = declared.apply_to(&mut session) {
                    tracing::warn!(session = %name, error = %e, "sessions: the declaration was not applied");
                }
            }
            Err(e) => {
                tracing::warn!(session = %name, error = %e, "sessions: config.toml could not be read; the session is used without its declaration");
            }
        }
        Ok(Some(session))
    }

    fn default_session(&self) -> Result<Option<SessionRef>, String> {
        // bn-17hn: `[sessions] default`, as `sessions use` wrote it.
        self.declared().map(|declared| declared_default(&declared))
    }
}

/// What a job listener's session does to the flows on it
/// ([`Sessions::bind_listener`], read by the session stage).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerUse {
    /// Apply the session to each request and learn from each response.
    Apply,
    /// Only learn from the responses: the client keeps its own cookies
    /// (the crawl browser, which gets the session's cookies through CDP,
    /// bn-11yf).
    LearnOnly,
    /// bn-3pp4: learn from the responses, and put the session's extra
    /// headers on each request to one of its origins (the origin rule,
    /// asked for each request); the client keeps its own cookies. The
    /// crawl browser of a session with headers: the value is added here,
    /// in the proxy, and never reaches the browser.
    Headers,
}

/// bn-3pp4: what a [`ListenerUse::Headers`] listener did with the session's
/// headers: names and counts, never a value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListenerHeaders {
    /// The session's extra header names, as declared.
    pub names: Vec<String>,
    /// Requests that got the headers (each to one of the session's origins).
    pub applied: u64,
    /// Of those, requests that already carried one of the names (the page
    /// set it): its value was replaced by the session's, and the flow is
    /// tagged [`HEADER_REPLACED_TAG`].
    pub replaced: u64,
    /// Requests to a destination outside the session's origins: sent
    /// without the headers (tagged `session-origin`).
    pub withheld: u64,
    /// Requests to one of the session's origins refused after the origin
    /// rejected the headers.
    pub refused: u64,
    /// The first `401` to a request that carried the headers: after it,
    /// nothing more is sent to the session's origins on this listener.
    pub rejected: Option<HeaderRejected>,
}

/// Longest URL a listener's evidence keeps, in bytes.
const MAX_LISTENER_URL: usize = 512;

/// bn-irhh0: `url` recorded whole (its user information and secret values
/// masked), and only then cut to [`MAX_LISTENER_URL`] bytes. A cut first
/// could leave `user:secret` without the `@` that marks it, and the later
/// recording would not see it.
fn recorded_cut(url: &str) -> String {
    teapot_core::redact::RecordedUrl::record_cut(url, MAX_LISTENER_URL)
        .as_str()
        .to_owned()
}

/// bn-3pp4: the answer that rejected the session's headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderRejected {
    /// The URL asked for, recorded whole and then cut at 512 bytes
    /// ([`recorded_cut`]).
    pub url: String,
    /// Its status (`401`).
    pub status: u16,
}

/// bn-3pp4: the tag of a flow whose header (one of the session's names) the
/// page had set itself, replaced by the session's value.
pub const HEADER_REPLACED_TAG: &str = "session-header-replaced";

/// bn-3pp4: what [`Sessions::apply_listener_headers`] did to one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderEdit {
    /// The headers went on (`replaced`: the request carried one already).
    Applied {
        /// A header of the request under one of the names was replaced.
        replaced: bool,
    },
    /// Not one of the session's origins: the request is unchanged.
    Withheld,
    /// The origin rejected the headers earlier: refuse the request.
    Rejected,
    /// The session or the binding is gone.
    Gone,
}

/// The logged-out answers of a job listener's session seen on that
/// listener (bn-11yf: the browser crawl ends on the first): the first
/// one's evidence and the count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerLoggedOut {
    /// The page's URL, recorded whole and then cut at 512 bytes
    /// ([`recorded_cut`]).
    pub url: String,
    /// Its status.
    pub status: Option<u16>,
    /// The rule that matched, as written.
    pub rule: String,
    /// How many document answers matched.
    pub count: u64,
}

/// A job listener's session.
#[derive(Debug, Clone)]
pub struct Binding {
    /// The session.
    pub session: SessionRef,
    /// Apply and learn, or learn only.
    pub use_: ListenerUse,
}

/// Token versions kept per session ([`Sessions::tokens_since`]); an older
/// one is dropped, and a reader that had not read it is told so.
pub const MAX_TOKEN_HISTORY: usize = 32;

/// Review cr-2htawl of bn-28z2 (round 20): every token version a session
/// has had, so `authz compare` reads each token even when a later one
/// replaced it in the jar before it looked. Kept per session name, across
/// a removal and a read back: the version of a name never goes back and
/// is never given twice. Removing a session (round 21) purges its token
/// values (each `Secret` is zeroed as it is dropped) and keeps only the
/// count: every version it held counts as dropped, so a reader that had
/// not read one is told it was lost.
#[derive(Default)]
struct TokenHistory {
    /// The last version given (0: none yet).
    version: u64,
    /// The newest versions, oldest first: each with the token-bearing
    /// header and cookie values the session had then (header values
    /// first, as they are sent).
    entries: VecDeque<(u64, Vec<Secret>)>,
    /// The newest version dropped to keep [`MAX_TOKEN_HISTORY`] (0: none).
    dropped: u64,
}

/// What a session's token history holds past a version
/// ([`Sessions::tokens_since`]).
#[derive(Debug, Default)]
pub struct TokensSince {
    /// The newest version of the name (the one to ask past next time).
    pub version: u64,
    /// Each version's token values past the one asked, oldest first.
    pub tokens: Vec<Vec<Secret>>,
    /// A version past the one asked was dropped to keep the bound: what it
    /// held is not known.
    pub lost: bool,
    /// The session is in memory now.
    pub present: bool,
}

/// One session and what of it waits to be written.
struct Entry {
    session: Session,
    /// Bumped by every change that must reach the store.
    version: u64,
    /// The last version written.
    saved: u64,
    /// Used since it was last written (`last_used_at` only: written at
    /// stop or with the next change, never on its own).
    touched: bool,
    /// The cookies learned and not written yet, by identity.
    pending: BTreeMap<CookieKey, Option<Cookie>>,
    /// A whole-session write waits ([`Sessions::insert`] or
    /// [`Sessions::update`]); `Some(true)` adds the row.
    whole: Option<bool>,
    /// bn-1143: the CSRF tokens changed since they were last written.
    csrf: bool,
    /// bn-20g8: which life of the name this is: a session removed and made
    /// again under the same name gets another.
    incarnation: u64,
}

/// bn-20g8: what a send knows of its session when it is prepared.
///
/// The life of the name and the login generation. CSRF tokens are learned
/// from its answers only while both still hold
/// ([`Sessions::learn_csrf_if_generation`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    pub(crate) incarnation: u64,
    pub(crate) generation: u64,
}

impl Entry {
    const fn loaded(session: Session, incarnation: u64) -> Self {
        Self {
            incarnation,
            session,
            version: 0,
            saved: 0,
            touched: false,
            pending: BTreeMap::new(),
            whole: None,
            csrf: false,
        }
    }

    const fn dirty(&self) -> bool {
        self.version > self.saved
    }

    fn changes(&self) -> Vec<JarChange> {
        changes_of(&self.pending)
    }

    /// Puts back changes taken for a write that failed, under any made
    /// since (newer wins).
    fn restore(
        &mut self,
        taken: BTreeMap<CookieKey, Option<Cookie>>,
        whole: Option<bool>,
        csrf: bool,
    ) {
        for (key, cookie) in taken {
            self.pending.entry(key).or_insert(cookie);
        }
        self.csrf |= csrf;
        if let Some(create) = whole {
            self.whole = Some(create || self.whole == Some(true));
        }
    }
}

/// One write the flusher makes.
enum Write {
    Whole {
        session: Box<Session>,
        create: bool,
    },
    Learned {
        name: SessionName,
        /// bn-20g8: the row life the change was taken from.
        life: RowLife,
        changes: Vec<JarChange>,
        /// bn-1143: the CSRF tokens, when they changed.
        csrf: Option<CsrfState>,
        last_used: Option<OffsetDateTime>,
    },
}

impl Write {
    const fn name(&self) -> &SessionName {
        match self {
            Self::Whole { session, .. } => &session.name,
            Self::Learned { name, .. } => name,
        }
    }
}

/// A write taken from an entry, with what to put back if it fails.
struct Taken {
    write: Write,
    version: u64,
    pending: BTreeMap<CookieKey, Option<Cookie>>,
    whole: Option<bool>,
    csrf: bool,
}

#[derive(Default)]
struct State {
    sessions: BTreeMap<SessionName, Entry>,
    /// Each session name's token versions ([`TokenHistory`]); kept when the
    /// session leaves memory.
    tokens: BTreeMap<SessionName, TokenHistory>,
    /// Rows to delete, in order, before any save.
    removed: Vec<SessionName>,
    /// Extra header names any session sends or declares, lower case:
    /// what `anon` strips besides `Cookie` and `Authorization`.
    declared: BTreeSet<String>,
    /// The project default (`[sessions] default`, bn-4rt6).
    default: Option<SessionRef>,
    /// Job listeners and the session each carries.
    listeners: BTreeMap<SocketAddr, Binding>,
    /// bn-11yf: the logged-out answers seen on each bound job listener.
    listener_logged_out: BTreeMap<SocketAddr, ListenerLoggedOut>,
    /// bn-3pp4: what each [`ListenerUse::Headers`] listener did.
    listener_headers: BTreeMap<SocketAddr, ListenerHeaders>,
    persist: Option<Arc<dyn Persist>>,
    /// A write failed: wait for the next change before trying again.
    held: bool,
    stopping: bool,
    writes: u64,
    failures: u64,
    /// Lives of session names given out so far.
    incarnations: u64,
}

impl State {
    /// The next [`Entry::incarnation`] (per registry, so runs repeat).
    const fn next_incarnation(&mut self) -> u64 {
        self.incarnations += 1;
        self.incarnations
    }

    fn has_work(&self) -> bool {
        !self.removed.is_empty() || self.sessions.values().any(Entry::dirty)
    }

    fn claim(&mut self, session: &Session) {
        for header in session.headers() {
            self.declared.insert(header.name().to_ascii_lowercase());
        }
    }

    /// Appends `name`'s token values as a new version when they differ
    /// from its last one (review cr-2htawl of bn-28z2): called under the
    /// lock by every change of a session in memory, so no token version is
    /// ever missed between two reads.
    /// Purges `name`'s token values (module doc of [`TokenHistory`]): the
    /// session left memory because it was removed. The count stays, and
    /// every version given so far counts as dropped.
    fn purge_tokens(&mut self, name: &SessionName) {
        if let Some(history) = self.tokens.get_mut(name) {
            history.entries.clear();
            history.entries.shrink_to_fit();
            history.dropped = history.version;
        }
    }

    fn note_tokens(&mut self, name: &SessionName) {
        let Some(entry) = self.sessions.get(name) else {
            return;
        };
        let values = crate::authz::identity::token_values(&entry.session);
        let history = self.tokens.entry(name.clone()).or_default();
        let last = history
            .entries
            .back()
            .map_or(&[][..], |(_, v)| v.as_slice());
        if last == values.as_slice() {
            return;
        }
        history.version += 1;
        history.entries.push_back((history.version, values));
        while history.entries.len() > MAX_TOKEN_HISTORY {
            if let Some((version, _)) = history.entries.pop_front() {
                history.dropped = version;
            }
        }
    }

    fn failed(&mut self, why: &str) {
        self.failures += 1;
        self.held = true;
        tracing::error!(error = %why, "sessions: a session change was not written; it is tried again with the next change and at stop");
    }
}

struct Inner {
    clock: SharedClock,
    state: Mutex<State>,
    /// The I/O gate: held across each round of writes and across an
    /// invalidation's read and swap, always taken before `state`.
    io: Mutex<()>,
    wake: Condvar,
    flusher: Mutex<Option<JoinHandle<()>>>,
    /// The number of bound listeners, read without the lock by the stage
    /// for every relayed flow.
    bound: AtomicUsize,
    /// bn-1143: one turn per session for the sends that carry a CSRF token
    /// (`csrf.rs`, "One send at a time").
    csrf_turns: Mutex<BTreeMap<SessionName, Arc<asupersync::sync::Mutex<()>>>>,
    /// bn-30ze: the task that holds each session's CSRF turn now (`csrf.rs`,
    /// "Lock order"): the turn is not re-entrant, so a task that asks for a
    /// turn it holds would wait for itself.
    csrf_holders: Mutex<BTreeMap<SessionName, asupersync::types::TaskId>>,
    /// bn-20g8: see [`Sessions::set_before_learn_hook`].
    before_learn: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// bn-2pcb: compiled logged-out rules and logged-out events, per
    /// session (`super::logged_out`).
    logged_out: super::logged_out::Tracker,
}

/// The engine's sessions (module docs). Clones share them.
#[derive(Clone)]
pub struct Sessions {
    inner: Arc<Inner>,
}

impl fmt::Debug for Sessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock();
        let names: Vec<&str> = state.sessions.keys().map(SessionName::as_str).collect();
        f.debug_struct("Sessions")
            .field("sessions", &names)
            .field("listeners", &state.listeners.len())
            .finish_non_exhaustive()
    }
}

/// Counts for status and tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionsStatus {
    /// Sessions in memory.
    pub sessions: usize,
    /// Sessions changed since their last write, plus rows waiting to be
    /// removed.
    pub waiting: usize,
    /// Writes done (saves and removals).
    pub writes: u64,
    /// Writes and re-reads that failed (each one is also logged).
    pub failures: u64,
}

impl Sessions {
    /// No sessions, kept in memory only until [`Self::persist_with`].
    #[must_use]
    pub fn new(clock: SharedClock) -> Self {
        Self {
            inner: Arc::new(Inner {
                clock,
                state: Mutex::new(State::default()),
                io: Mutex::new(()),
                wake: Condvar::new(),
                flusher: Mutex::new(None),
                bound: AtomicUsize::new(0),
                csrf_turns: Mutex::new(BTreeMap::new()),
                csrf_holders: Mutex::new(BTreeMap::new()),
                before_learn: Mutex::new(None),
                logged_out: super::logged_out::Tracker::default(),
            }),
        }
    }

    /// bn-2pcb: the logged-out rules and events (`super::logged_out`).
    pub(crate) fn logged_out(&self) -> &super::logged_out::Tracker {
        &self.inner.logged_out
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn io(&self) -> MutexGuard<'_, ()> {
        self.inner.io.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn now(&self) -> OffsetDateTime {
        self.inner.clock.now_utc()
    }

    /// Puts sessions read from the store into memory, as written (not
    /// waiting for a write).
    pub fn load(&self, sessions: impl IntoIterator<Item = Session>) {
        let mut state = self.lock();
        for session in sessions {
            state.claim(&session);
            let name = session.name.clone();
            let incarnation = state.next_incarnation();
            state
                .sessions
                .insert(name.clone(), Entry::loaded(session, incarnation));
            state.note_tokens(&name);
        }
    }

    /// Fills the declared fields (login macro, logged-out rule) from
    /// `[sessions.<name>]` and notes every declared header name, which
    /// `anon` strips too.
    pub fn declare(&self, declared: &teapot_store::config::sessions::Sessions) {
        let mut state = self.lock();
        for table in declared.named.values() {
            for name in &table.headers {
                state.declared.insert(name.to_ascii_lowercase());
            }
        }
        for entry in state.sessions.values_mut() {
            if let Err(e) = declared.apply_to(&mut entry.session) {
                tracing::warn!(session = %entry.session.name, error = %e, "sessions: the declaration was not applied");
            }
        }
        let names: Vec<SessionName> = state.sessions.keys().cloned().collect();
        for name in &names {
            state.note_tokens(name);
        }
    }

    /// Writes changes through `persist` from now on ([`Self::flush`], or
    /// the flusher thread once [`Self::start_flusher`] ran), and reads
    /// from it on [`Self::invalidate`].
    pub fn persist_with(&self, persist: Arc<dyn Persist>) {
        self.lock().persist = Some(persist);
    }

    /// Starts the flusher thread: it writes each change as soon as it is
    /// made, the changes made during one write folded into the next.
    pub fn start_flusher(&self) {
        let sessions = self.clone();
        match std::thread::Builder::new()
            .name("sessions".to_owned())
            .spawn(move || sessions.flush_loop())
        {
            Ok(handle) => {
                *self
                    .inner
                    .flusher
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(handle);
            }
            Err(e) => {
                tracing::error!(error = %e, "sessions: the writer thread did not start; changes are written at stop");
            }
        }
    }

    /// Adds `session`, or replaces the one of that name, and writes it
    /// whole, adding its row. For a change the engine makes itself; a
    /// command that writes the row calls [`Self::invalidate`] instead.
    pub fn insert(&self, session: Session) {
        let mut state = self.lock();
        state.claim(&session);
        state.removed.retain(|n| *n != session.name);
        let name = session.name.clone();
        let version = state.sessions.get(&name).map_or(0, |e| e.version);
        let saved = state.sessions.get(&name).map_or(0, |e| e.saved);
        // A replacement is the same life of the name.
        let existing = state.sessions.get(&name).map(|e| e.incarnation);
        let incarnation = existing.unwrap_or_else(|| state.next_incarnation());
        state.sessions.insert(
            name.clone(),
            Entry {
                version: version + 1,
                saved,
                whole: Some(true),
                ..Entry::loaded(session, incarnation)
            },
        );
        state.note_tokens(&name);
        state.held = false;
        drop(state);
        self.inner.wake.notify_all();
    }

    /// Changes `name` with `edit` and writes it whole (only while its row
    /// exists); `None` when there is no such session. For a change the
    /// engine makes itself (pausing a session).
    pub fn update<T>(&self, name: &SessionName, edit: impl FnOnce(&mut Session) -> T) -> Option<T> {
        let mut state = self.lock();
        let now = self.now();
        let entry = state.sessions.get_mut(name)?;
        let out = edit(&mut entry.session);
        entry.session.updated_at = now;
        entry.version += 1;
        entry.whole = Some(entry.whole == Some(true));
        let session = entry.session.clone();
        state.claim(&session);
        state.note_tokens(name);
        state.held = false;
        drop(state);
        self.inner.wake.notify_all();
        Some(out)
    }

    /// Removes `name` from memory and its row from the store; false when
    /// there was none.
    #[must_use = "false means there was no such session"]
    pub fn remove(&self, name: &SessionName) -> bool {
        let mut state = self.lock();
        let had = state.sessions.remove(name).is_some();
        if had {
            state.removed.push(name.clone());
            state.held = false;
        }
        state.purge_tokens(name);
        drop(state);
        self.inner.wake.notify_all();
        had
    }

    /// The store changed `name` (`None`: the project default): a command
    /// wrote the row (bn-4rt6, `SessionHost::changed`). Reads it back so
    /// the next send uses what was written:
    ///
    /// - the row as stored, its declaration filled, with every cookie
    ///   learned and not written yet put back on top (they are written
    ///   with the next write, merged into the row);
    /// - no row: the session leaves memory with what it had waiting, and
    ///   a send that names it is refused (`session-unknown`);
    /// - a read that fails: the session leaves memory too (a send refuses
    ///   rather than use what may be stale), the failure is counted in
    ///   [`SessionsStatus::failures`] and logged.
    ///
    /// It waits for a write in flight, and a write never runs between its
    /// read and its swap (the I/O gate), so a cookie learned meanwhile is
    /// neither lost nor written twice. Blocking: call it off the runtime's
    /// workers, as the commands do with the store.
    pub fn invalidate(&self, name: Option<&SessionName>) {
        let _io = self.io();
        let Some(persist) = self.lock().persist.clone() else {
            return;
        };
        let Some(name) = name else {
            match persist.default_session() {
                Ok(default) => self.lock().default = default,
                Err(why) => {
                    self.lock().failures += 1;
                    tracing::error!(error = %why, "sessions: the project default could not be read again; the one in force is kept");
                }
            }
            return;
        };
        let read = persist.load(name);
        let mut state = self.lock();
        match read {
            Ok(Some(mut session)) => {
                state.claim(&session);
                // bn-20g8: a row whose credentials (headers, cookies) differ
                // from what the engine has, apart from the cookies it learned
                // and has not written yet, was replaced from outside (capture,
                // `--replace`, an edit, an import): a new life of the session.
                // A row whose login generation moved past the engine's was
                // written as a new life (`teapot_store::sessions::save_new_life`:
                // a capture or import), even with the same credential bytes.
                let replaced = state.sessions.get(name).is_some_and(|entry| {
                    let pending: BTreeSet<CookieKey> = entry.pending.keys().cloned().collect();
                    session.login_generation > entry.session.login_generation
                        || credentials(&session, &pending) != credentials(&entry.session, &pending)
                });
                let life = replaced.then(|| state.next_incarnation());
                if let Some(entry) = state.sessions.get_mut(name) {
                    session.jar = merge_jar(&session.jar, &entry.changes());
                    // The login generation never goes back: stamps hold it.
                    session.login_generation =
                        session.login_generation.max(entry.session.login_generation);
                    if let Some(life) = life {
                        // New life: every token is spent, and the tokens
                        // learned and not written yet are not merged in.
                        session.csrf.spend_all();
                        entry.incarnation = life;
                        entry.csrf = true;
                        entry.version += 1;
                    } else if entry.csrf {
                        // bn-1143: tokens learned and not written yet win too.
                        session.csrf = entry.session.csrf.clone();
                    }
                    if entry.session.last_used_at > session.last_used_at {
                        session.last_used_at = entry.session.last_used_at;
                    }
                    entry.session = session;
                    entry.whole = None;
                } else {
                    let incarnation = state.next_incarnation();
                    state
                        .sessions
                        .insert(name.clone(), Entry::loaded(session, incarnation));
                }
                state.note_tokens(name);
                drop(state);
                if replaced {
                    self.inner.wake.notify_all();
                }
            }
            Ok(None) => {
                state.sessions.remove(name);
                state.removed.retain(|n| n != name);
                // Deleted from the store (`sessions remove`): its tokens go.
                state.purge_tokens(name);
                drop(state);
            }
            Err(why) => {
                state.sessions.remove(name);
                state.failures += 1;
                drop(state);
                tracing::error!(session = %name, error = %why, "sessions: a changed session could not be read again; sends that name it are refused until it can");
            }
        }
    }

    /// Reads `name` with `read`; `None` when there is no such session.
    pub fn with<T>(&self, name: &SessionName, read: impl FnOnce(&Session) -> T) -> Option<T> {
        self.lock().sessions.get(name).map(|e| read(&e.session))
    }

    /// [`Self::with`], and the token version of what `read` saw (under the
    /// same lock: the two always agree; [`Self::tokens_since`]).
    pub fn with_token_version<T>(
        &self,
        name: &SessionName,
        read: impl FnOnce(&Session) -> T,
    ) -> Option<(T, u64)> {
        let state = self.lock();
        let version = state.tokens.get(name).map_or(0, |h| h.version);
        state
            .sessions
            .get(name)
            .map(|e| (read(&e.session), version))
    }

    /// `name`'s token versions past `since` (review cr-2htawl of bn-28z2,
    /// round 20). A session's token version is its own count: a new one
    /// each time a change of the session in memory (a learned or removed
    /// cookie, a login, a write that replaced it, a read back from the
    /// store) changes its token-bearing header or cookie values, appended
    /// with those values under the same lock as the change. The count goes
    /// on across a removal and a read back; it never goes back. At most
    /// [`MAX_TOKEN_HISTORY`] versions are kept; [`TokensSince::lost`] says
    /// one past `since` was dropped. A removal (or a read back that finds
    /// the row deleted) purges every value: none is returned after it, and
    /// every version given before it counts as dropped.
    #[must_use]
    pub fn tokens_since(&self, name: &SessionName, since: u64) -> TokensSince {
        let state = self.lock();
        let present = state.sessions.contains_key(name);
        state.tokens.get(name).map_or_else(
            || TokensSince {
                present,
                ..TokensSince::default()
            },
            |history| TokensSince {
                version: history.version,
                tokens: history
                    .entries
                    .iter()
                    .filter(|(v, _)| *v > since)
                    .map(|(_, values)| values.clone())
                    .collect(),
                lost: history.dropped > since,
                present,
            },
        )
    }

    /// The session names, in order.
    #[must_use]
    pub fn names(&self) -> Vec<SessionName> {
        self.lock().sessions.keys().cloned().collect()
    }

    /// Sets the project default (`[sessions] default`, `sessions use`,
    /// bn-4rt6): what a sending command uses when it names no session.
    pub fn set_default(&self, session: Option<SessionRef>) {
        self.lock().default = session;
    }

    /// The project default, if any. A command passes `--session` when
    /// given, else this (bn-2ife).
    #[must_use]
    pub fn default_session(&self) -> Option<SessionRef> {
        self.lock().default.clone()
    }

    /// Binds a job listener (bn-241n) to `session`: the session stage
    /// applies it to the flows that arrive on `listener` (or only learns,
    /// [`ListenerUse::LearnOnly`]). The main listener is never bound, so
    /// relayed traffic is never edited by a session.
    pub fn bind_listener(&self, listener: SocketAddr, session: SessionRef, use_: ListenerUse) {
        let mut state = self.lock();
        state.listener_logged_out.remove(&listener);
        state.listener_headers.remove(&listener);
        if use_ == ListenerUse::Headers
            && let SessionRef::Named(name) = &session
        {
            let names = state.sessions.get(name).map_or_else(Vec::new, |e| {
                e.session
                    .headers()
                    .iter()
                    .map(|h| h.name().to_owned())
                    .collect()
            });
            state.listener_headers.insert(
                listener,
                ListenerHeaders {
                    names,
                    ..ListenerHeaders::default()
                },
            );
        }
        state.listeners.insert(listener, Binding { session, use_ });
        self.inner
            .bound
            .store(state.listeners.len(), Ordering::Release);
    }

    /// Unbinds a job listener (the job ended).
    pub fn unbind_listener(&self, listener: SocketAddr) {
        let mut state = self.lock();
        state.listeners.remove(&listener);
        state.listener_logged_out.remove(&listener);
        state.listener_headers.remove(&listener);
        self.inner
            .bound
            .store(state.listeners.len(), Ordering::Release);
    }

    /// bn-3pp4: true when `name` is a session with extra headers and at
    /// least one origin they may go to: a crawl browser as `name` gets
    /// them from its job listener ([`ListenerUse::Headers`]).
    #[must_use]
    pub fn sends_headers(&self, name: &SessionName) -> bool {
        self.with(name, |s| !s.headers().is_empty() && !s.origins().is_empty())
            .unwrap_or(false)
    }

    /// bn-3pp4: what the [`ListenerUse::Headers`] listener `listener` did
    /// with its session's headers while it was bound.
    #[must_use]
    pub fn listener_headers(&self, listener: SocketAddr) -> Option<ListenerHeaders> {
        self.lock().listener_headers.get(&listener).cloned()
    }

    /// bn-3pp4: puts `name`'s extra headers on a request to `destination`
    /// that arrived on the [`ListenerUse::Headers`] listener `listener`,
    /// by the origin rule (`Session::sends_credentials_to`, asked for this
    /// request's own destination). Cookies are not touched: the client
    /// keeps its own. A header the request already carries under one of
    /// the names is replaced and reported ([`HeaderEdit::Applied`] with
    /// `replaced`); a destination outside the origins gets nothing and
    /// keeps its headers as they are ([`HeaderEdit::Withheld`]); after the
    /// origin rejected the headers, a request to the origins is refused
    /// ([`HeaderEdit::Rejected`]). As in [`Sessions::apply`], the values
    /// are copied under the lock and put into the header list after it.
    pub(crate) fn apply_listener_headers(
        &self,
        listener: SocketAddr,
        name: &SessionName,
        headers: &mut Headers,
        destination: &Destination,
    ) -> HeaderEdit {
        let now = self.now();
        let (host, port) = (origin_host(destination), destination.port);
        let scheme = scheme_word(destination.scheme);
        let mut state = self.lock();
        let State {
            sessions,
            listener_headers,
            ..
        } = &mut *state;
        let (Some(entry), Some(seen)) =
            (sessions.get_mut(name), listener_headers.get_mut(&listener))
        else {
            return HeaderEdit::Gone;
        };
        if !entry.session.sends_credentials_to(scheme, &host, port) {
            seen.withheld = seen.withheld.saturating_add(1);
            return HeaderEdit::Withheld;
        }
        if seen.rejected.is_some() {
            seen.refused = seen.refused.saturating_add(1);
            return HeaderEdit::Rejected;
        }
        let values: Vec<(String, Secret)> = entry
            .session
            .headers()
            .iter()
            .map(|h| (h.name().to_owned(), h.value().clone()))
            .collect();
        let replaced = values.iter().any(|(n, _)| headers.contains(n.as_bytes()));
        seen.applied = seen.applied.saturating_add(1);
        if replaced {
            seen.replaced = seen.replaced.saturating_add(1);
        }
        entry.session.last_used_at = Some(now);
        entry.touched = true;
        drop(state);
        // The one place a header value goes on a listener's request: the
        // pipeline writes the request's bytes from this list.
        for (n, value) in values {
            headers.remove_all(n.as_bytes());
            headers.push(n.as_str(), value.expose_secret());
        }
        HeaderEdit::Applied { replaced }
    }

    /// bn-3pp4: true when a request to `destination` on the
    /// [`ListenerUse::Headers`] listener `listener` carried (or would
    /// carry) the session's headers.
    pub(crate) fn listener_sends_headers_to(
        &self,
        listener: SocketAddr,
        name: &SessionName,
        destination: &Destination,
    ) -> bool {
        let (host, port) = (origin_host(destination), destination.port);
        let scheme = scheme_word(destination.scheme);
        let state = self.lock();
        state.listener_headers.contains_key(&listener)
            && state
                .sessions
                .get(name)
                .is_some_and(|e| e.session.sends_credentials_to(scheme, &host, port))
    }

    /// bn-3pp4: the origin answered `status` (401) at `url` to a request
    /// that carried the session's headers on `listener`: the first is kept,
    /// and from now on the listener refuses requests to the origins.
    pub(crate) fn listener_header_rejected(&self, listener: SocketAddr, url: &str, status: u16) {
        let mut state = self.lock();
        if let Some(seen) = state.listener_headers.get_mut(&listener)
            && seen.rejected.is_none()
        {
            seen.rejected = Some(HeaderRejected {
                url: recorded_cut(url),
                status,
            });
        }
    }

    /// Records a logged-out document answer on the bound `listener`
    /// (bn-11yf; the session stage calls it): the first one's evidence is
    /// kept, later ones are counted. Nothing for a listener not bound.
    pub(crate) fn listener_saw_logged_out(
        &self,
        listener: SocketAddr,
        url: &str,
        status: Option<u16>,
        rule: &str,
    ) {
        let mut state = self.lock();
        if !state.listeners.contains_key(&listener) {
            return;
        }
        state
            .listener_logged_out
            .entry(listener)
            .and_modify(|seen| seen.count = seen.count.saturating_add(1))
            .or_insert_with(|| ListenerLoggedOut {
                url: recorded_cut(url),
                status,
                rule: rule.to_owned(),
                count: 1,
            });
    }

    /// The logged-out answers seen on the job listener `listener` while it
    /// was bound (bn-11yf).
    #[must_use]
    pub fn listener_logged_out(&self, listener: SocketAddr) -> Option<ListenerLoggedOut> {
        self.lock().listener_logged_out.get(&listener).cloned()
    }

    /// The binding of `listener`, if any. Takes no lock while no listener
    /// is bound (every relayed flow asks).
    pub(crate) fn binding(&self, listener: Option<SocketAddr>) -> Option<Binding> {
        if self.inner.bound.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.lock().listeners.get(&listener?).cloned()
    }

    /// Counts.
    #[must_use]
    pub fn status(&self) -> SessionsStatus {
        let state = self.lock();
        SessionsStatus {
            sessions: state.sessions.len(),
            waiting: state.removed.len() + state.sessions.values().filter(|e| e.dirty()).count(),
            writes: state.writes,
            failures: state.failures,
        }
    }

    /// Checks that `session` can send: `Ok(None)` for `anon`, the name for
    /// a named session that is active.
    pub(crate) fn check(&self, session: &SessionRef) -> Result<Option<SessionName>, Refusal> {
        let SessionRef::Named(name) = session else {
            return Ok(None);
        };
        let state = self
            .lock()
            .sessions
            .get(name)
            .map(|entry| entry.session.state.clone());
        match state {
            None => Err(Refusal::Unknown),
            Some(teapot_core::session::SessionState::Paused { reason, evidence }) => {
                Err(Refusal::Paused { reason, evidence })
            }
            Some(_) => Ok(Some(name.clone())),
        }
    }

    /// The header names `anon` strips: `Cookie`, `Authorization` and every
    /// extra header name of every session, lower case.
    pub(crate) fn anon_strips(&self) -> Vec<String> {
        let state = self.lock();
        let mut names: BTreeSet<String> = state.declared.clone();
        drop(state);
        names.insert("cookie".to_owned());
        names.insert("authorization".to_owned());
        names.into_iter().collect()
    }

    /// Applies `name` to `headers` of a request to `destination` with
    /// `target` (module docs, "What a send gets"). The lock is held while
    /// the jar is read and the values are copied; the values are put into
    /// the header list after it is released. Returns the header names
    /// withheld by the origin rule; `None` when the session is gone.
    pub(crate) fn apply(
        &self,
        name: &SessionName,
        headers: &mut Headers,
        target: &[u8],
        destination: &Destination,
    ) -> Option<Vec<String>> {
        let now = self.now();
        let cookie_request = cookie_request(target, destination);
        let (host, port) = (origin_host(destination), destination.port);
        let scheme = scheme_word(destination.scheme);
        let mut state = self.lock();
        let entry = state.sessions.get_mut(name)?;
        let cookie = cookie_request
            .as_ref()
            .and_then(|r| entry.session.jar.cookie_header_for(r, now));
        let send_headers = entry.session.sends_credentials_to(scheme, &host, port);
        let extra: Vec<(String, Option<Secret>)> = entry
            .session
            .headers()
            .iter()
            .map(|h| (h.name().to_owned(), send_headers.then(|| h.value().clone())))
            .collect();
        entry.session.last_used_at = Some(now);
        entry.touched = true;
        drop(state);

        // The bytes of the request are built from these headers next
        // (`replay::prepare_request`, or the pipeline's writer for the
        // stage): the one place a session's values are exposed.
        headers.remove_all(b"cookie");
        if let Some(cookie) = cookie {
            headers.push("Cookie", cookie.expose_secret());
        }
        let mut withheld = Vec::new();
        for (name, value) in extra {
            headers.remove_all(name.as_bytes());
            match value {
                Some(value) => headers.push(name.as_str(), value.expose_secret()),
                None => withheld.push(name),
            }
        }
        Some(withheld)
    }

    /// Learns the `Set-Cookie`s of `response` to a request with `target`
    /// at `destination` into `name`'s jar (the cookie module's rules), and
    /// notes each cookie it set or removed for the next write.
    pub(crate) fn learn(
        &self,
        name: &SessionName,
        target: &[u8],
        response: &Response,
        destination: &Destination,
    ) -> teapot_core::cookie::LearnReport {
        if !response.headers.contains(b"set-cookie") {
            return teapot_core::cookie::LearnReport::default();
        }
        let Some(request) = cookie_request(target, destination) else {
            return teapot_core::cookie::LearnReport::default();
        };
        let now = self.now();
        let mut state = self.lock();
        let Some(entry) = state.sessions.get_mut(name) else {
            return teapot_core::cookie::LearnReport::default();
        };
        let before: Vec<Cookie> = entry.session.jar.iter().cloned().collect();
        let report = entry.session.jar.learn(&response.headers, &request, now);
        let changed = report.stored + report.deleted > 0;
        if changed {
            for cookie in &entry.session.jar {
                if !before.contains(cookie) {
                    entry.pending.insert(key(cookie), Some(cookie.clone()));
                }
            }
            for gone in &before {
                if !entry.session.jar.iter().any(|c| key(c) == key(gone)) {
                    entry.pending.insert(key(gone), None);
                }
            }
            entry.session.updated_at = now;
            entry.version += 1;
            state.note_tokens(name);
            state.held = false;
        }
        drop(state);
        if changed {
            self.inner.wake.notify_all();
        }
        report
    }

    /// bn-20g8: what a send prepared now at login generation `generation`
    /// knows of `name`; `None` when there is no such session.
    pub(crate) fn stamp(&self, name: &SessionName, generation: u64) -> Option<Stamp> {
        self.lock().sessions.get(name).map(|e| Stamp {
            incarnation: e.incarnation,
            generation,
        })
    }

    /// bn-20g8: [`Stamp`] of `name` as it is now, with its stored login
    /// generation (what a job listener's exchange goes with).
    #[doc(hidden)]
    #[must_use]
    pub fn stamp_now(&self, name: &SessionName) -> Option<Stamp> {
        self.lock().sessions.get(name).map(|e| Stamp {
            incarnation: e.incarnation,
            generation: e.session.login_generation,
        })
    }

    /// bn-20g8: the one way tokens are learned. Under one registry lock:
    /// the session still exists, is the life of the name `at` was taken
    /// from, and is still at login generation `at.generation`; only then is
    /// `edit` applied (as [`Self::csrf`]). `None` when any of that fails
    /// (an answer of an older generation, or of a removed or recreated
    /// session, teaches nothing). A login's [`Self::login_completed`] takes
    /// the same lock, so the two cannot interleave.
    pub(crate) fn learn_csrf_if_generation<T>(
        &self,
        name: &SessionName,
        at: Stamp,
        edit: impl FnOnce(&mut Session, OffsetDateTime) -> (T, bool),
    ) -> Option<T> {
        let hook = self
            .inner
            .before_learn
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook();
        }
        let now = self.now();
        let mut state = self.lock();
        let entry = state.sessions.get_mut(name)?;
        if entry.incarnation != at.incarnation || entry.session.login_generation != at.generation {
            return None;
        }
        let (out, changed) = edit(&mut entry.session, now);
        if changed {
            entry.csrf = true;
            entry.session.updated_at = now;
            entry.version += 1;
            state.held = false;
        }
        drop(state);
        if changed {
            self.inner.wake.notify_all();
        }
        Some(out)
    }

    /// A hook run before every token learning takes the registry lock: a
    /// test pauses there, between an answer and its storage, to complete a
    /// login. Never set in production.
    #[doc(hidden)]
    pub fn set_before_learn_hook(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self
            .inner
            .before_learn
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = hook;
    }

    /// bn-20g8: a login finished: the session's login generation is
    /// `generation` and every token it holds is spent, in one registry
    /// operation (no answer of an older generation is learned between the
    /// two). `false` when there is no such session.
    #[doc(hidden)]
    #[must_use = "false means there was no such session"]
    pub fn login_completed(&self, name: &SessionName, generation: u64) -> bool {
        let mut state = self.lock();
        let now = self.now();
        let Some(entry) = state.sessions.get_mut(name) else {
            return false;
        };
        entry.session.login_generation = generation;
        entry.session.csrf.spend_all();
        entry.session.updated_at = now;
        entry.version += 1;
        entry.csrf = true;
        entry.whole = Some(entry.whole == Some(true));
        let session = entry.session.clone();
        state.claim(&session);
        state.held = false;
        drop(state);
        self.inner.wake.notify_all();
        true
    }

    /// bn-1143: runs `edit` on `name` under the lock (pure and short; it
    /// changes nothing but `csrf`) with the time now. When it says it
    /// changed the tokens they are written behind the send path, as learned
    /// cookies are. `None` when there is no such session.
    pub(crate) fn csrf<T>(
        &self,
        name: &SessionName,
        edit: impl FnOnce(&mut Session, OffsetDateTime) -> (T, bool),
    ) -> Option<T> {
        let now = self.now();
        let mut state = self.lock();
        let entry = state.sessions.get_mut(name)?;
        let (out, changed) = edit(&mut entry.session, now);
        if changed {
            entry.csrf = true;
            entry.session.updated_at = now;
            entry.version += 1;
            state.held = false;
        }
        drop(state);
        if changed {
            self.inner.wake.notify_all();
        }
        Some(out)
    }

    /// bn-1143: the turn of `name` that sends carrying a CSRF token take
    /// one at a time. Turns of sessions no longer in memory and not held
    /// are dropped here, so the map stays as small as the sessions.
    pub(crate) fn csrf_turn(&self, name: &SessionName) -> Arc<asupersync::sync::Mutex<()>> {
        let known: BTreeSet<SessionName> = self.lock().sessions.keys().cloned().collect();
        let mut turns = self
            .inner
            .csrf_turns
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        turns.retain(|n, turn| known.contains(n) || Arc::strong_count(turn) > 1);
        Arc::clone(
            turns
                .entry(name.clone())
                .or_insert_with(|| Arc::new(asupersync::sync::Mutex::new(()))),
        )
    }

    /// bn-30ze: the task that holds `name`'s CSRF turn, if one does.
    pub(crate) fn csrf_turn_holder(&self, name: &SessionName) -> Option<asupersync::types::TaskId> {
        self.inner
            .csrf_holders
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .copied()
    }

    /// bn-30ze: records that `holder` took `name`'s CSRF turn, or (`None`)
    /// that its holder let it go.
    pub(crate) fn csrf_turn_held_by(
        &self,
        name: &SessionName,
        holder: Option<asupersync::types::TaskId>,
    ) {
        let mut holders = self
            .inner
            .csrf_holders
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match holder {
            Some(task) => {
                holders.insert(name.clone(), task);
            }
            None => {
                holders.remove(name);
            }
        }
    }

    /// Writes every change made so far, on this thread.
    pub fn flush(&self) {
        self.write_pending(false);
    }

    /// Stops the flusher thread and writes what is left, `last_used_at`
    /// included (engine teardown, after the connections and before capture
    /// drains). Waits for the write in flight and then for its own writes:
    /// each waits at most about 30 s for the store writer
    /// ([`WriterPersist`]), and the first that fails ends the round, is
    /// counted in [`SessionsStatus::failures`] and logged. Changes made
    /// after it stay in memory.
    pub fn stop(&self) {
        self.lock().stopping = true;
        self.inner.wake.notify_all();
        let handle = self
            .inner
            .flusher
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        self.lock().held = false;
        self.write_pending(true);
    }

    fn flush_loop(&self) {
        loop {
            let mut state = self.lock();
            while !state.stopping && (state.held || !state.has_work()) {
                state = self
                    .inner
                    .wake
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            if state.stopping {
                return;
            }
            drop(state);
            self.write_pending(false);
        }
    }

    /// Takes what waits to be written (with `touched`, every session used
    /// since its last write too), under the lock.
    fn take(state: &mut State, touched: bool) -> Vec<Taken> {
        state
            .sessions
            .values_mut()
            .filter(|e| e.dirty() || (touched && e.touched))
            .map(|e| {
                e.touched = false;
                let pending = std::mem::take(&mut e.pending);
                let whole = e.whole.take();
                let csrf = std::mem::take(&mut e.csrf);
                let write = match whole {
                    Some(create) => Write::Whole {
                        session: Box::new(e.session.clone()),
                        create,
                    },
                    None => Write::Learned {
                        name: e.session.name.clone(),
                        life: RowLife::of(&e.session),
                        changes: changes_of(&pending),
                        csrf: csrf.then(|| e.session.csrf.clone()),
                        last_used: e.session.last_used_at,
                    },
                };
                Taken {
                    write,
                    version: e.version,
                    pending,
                    whole,
                    csrf,
                }
            })
            .collect()
    }

    /// Writes the waiting removals, then each waiting session, holding the
    /// I/O gate and with the state lock released while writing. A session
    /// changed during the write stays waiting: only the version that was
    /// written is marked written. A row found gone takes the session out
    /// of memory (it was removed by a command), so a late write never
    /// brings it back.
    fn write_pending(&self, touched: bool) {
        let _io = self.io();
        let mut state = self.lock();
        let Some(persist) = state.persist.clone() else {
            return;
        };
        let removed = std::mem::take(&mut state.removed);
        let taken = Self::take(&mut state, touched);
        drop(state);

        let mut failed: Option<String> = None;
        let mut writes = 0_u64;
        let mut kept: Vec<SessionName> = Vec::new();
        for name in removed {
            if failed.is_some() {
                kept.push(name);
                continue;
            }
            match persist.remove(&name) {
                Ok(()) => writes += 1,
                Err(e) => {
                    failed = Some(e);
                    kept.push(name);
                }
            }
        }
        let mut results: Vec<(Taken, Option<bool>)> = Vec::with_capacity(taken.len());
        for item in taken {
            if failed.is_some() {
                results.push((item, None));
                continue;
            }
            let result = match &item.write {
                Write::Whole { session, create } => persist.save(session, *create),
                Write::Learned {
                    name,
                    life,
                    changes,
                    csrf,
                    last_used,
                } => persist.learned_with_csrf(name, *life, changes, csrf.as_ref(), *last_used),
            };
            match result {
                Ok(found) => {
                    writes += 1;
                    results.push((item, Some(found)));
                }
                Err(e) => {
                    failed = Some(e);
                    results.push((item, None));
                }
            }
        }

        let mut state = self.lock();
        state.writes += writes;
        for (item, result) in results {
            let name = item.write.name().clone();
            let Some(entry) = state.sessions.get_mut(&name) else {
                continue;
            };
            match result {
                Some(true) => entry.saved = entry.saved.max(item.version),
                Some(false) => {
                    if entry.whole != Some(true) {
                        state.sessions.remove(&name);
                        tracing::info!(session = %name, "sessions: the session's row is gone or is another life (bn-20g8); it leaves memory");
                    }
                }
                None => entry.restore(item.pending, item.whole, item.csrf),
            }
        }
        if !kept.is_empty() {
            kept.append(&mut state.removed);
            state.removed = kept;
        }
        if let Some(why) = failed {
            state.failed(&why);
        }
    }
}

/// Why a session cannot send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// No such session.
    Unknown,
    /// The session is paused.
    Paused {
        /// Why.
        reason: String,
        /// The flows that showed it.
        evidence: Vec<teapot_core::flow::FlowId>,
    },
}

/// `http` or `https`.
pub(super) const fn scheme_word(scheme: Scheme) -> &'static str {
    match scheme {
        Scheme::Https => "https",
        _ => "http",
    }
}

// bn-17hn: the project default of the `[sessions]` declarations.
/// The project default session that `declared` names (`[sessions]
/// default`, `sessions use`). `anon`, a name that is not a session name,
/// or no key: none, so a send goes as written.
#[must_use]
pub fn declared_default(declared: &teapot_store::config::sessions::Sessions) -> Option<SessionRef> {
    declared
        .default
        .as_deref()
        .and_then(|text| SessionRef::parse(text).ok())
        .filter(|session| matches!(session, SessionRef::Named(_)))
}

/// The destination's host as on the wire (an IPv6 address in brackets).
pub(super) fn origin_host(destination: &Destination) -> String {
    if destination.host.contains(':') {
        format!("[{}]", destination.host)
    } else {
        destination.host.clone()
    }
}

/// The path of a request target (origin-form, or the path of an
/// absolute-form target); `/` when there is none.
fn target_path(target: &[u8]) -> &[u8] {
    if target.starts_with(b"/") {
        return target;
    }
    let lower = target.get(..8).map(<[u8]>::to_ascii_lowercase);
    let rest = match lower.as_deref() {
        Some(p) if p.starts_with(b"http://") => &target[7..],
        Some(p) if p.starts_with(b"https://") => &target[8..],
        _ => return b"/",
    };
    rest.iter()
        .position(|&b| b == b'/' || b == b'?')
        .map_or(&b"/"[..], |at| match rest[at] {
            b'/' => &rest[at..],
            _ => b"/",
        })
}

/// What the jar needs of a request to `destination` with `target`.
fn cookie_request(target: &[u8], destination: &Destination) -> Option<CookieRequest> {
    let authority = format!("{}:{}", origin_host(destination), destination.port);
    CookieRequest::new(
        scheme_word(destination.scheme),
        authority.as_bytes(),
        target_path(target),
    )
    .ok()
}

/// The request target of `request` (`/` when it has no request line).
pub fn target_of(request: &Request) -> &[u8] {
    request
        .line
        .as_ref()
        .map_or(b"/", |l| l.target.0.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_of_targets() {
        assert_eq!(target_path(b"/a/b?x=1"), b"/a/b?x=1");
        assert_eq!(target_path(b"http://h.example/p/q?x"), b"/p/q?x");
        assert_eq!(target_path(b"HTTPS://h.example:8443/p"), b"/p");
        assert_eq!(target_path(b"http://h.example"), b"/");
        assert_eq!(target_path(b"http://h.example?q"), b"/");
        assert_eq!(target_path(b"*"), b"/");
        assert_eq!(target_path(b""), b"/");
    }

    // bn-17hn: the project default, as the engine reads it at start.
    #[test]
    fn the_declared_default_is_a_named_session_or_none() {
        let with = |text: Option<&str>| {
            declared_default(&teapot_store::config::sessions::Sessions {
                default: text.map(str::to_owned),
                ..Default::default()
            })
        };
        assert_eq!(
            with(Some("alice")),
            Some(SessionRef::Named(SessionName::new("alice").expect("name")))
        );
        assert_eq!(with(None), None);
        assert_eq!(with(Some("anon")), None);
        assert_eq!(with(Some("a b")), None);
    }

    #[test]
    fn origin_hosts_bracket_v6() {
        let d = |host: &str| Destination {
            scheme: Scheme::Https,
            host: host.to_owned(),
            port: 443,
        };
        assert_eq!(origin_host(&d("::1")), "[::1]");
        assert_eq!(origin_host(&d("a.test")), "a.test");
        assert!(cookie_request(b"/", &d("::1")).is_some());
        assert!(cookie_request(b"/", &d("a.test")).is_some());
    }

    #[test]
    fn a_merge_replaces_and_removes_by_identity_and_keeps_the_rest() {
        let now = OffsetDateTime::from_unix_timestamp(1_728_000_000).expect("a time");
        let at = CookieRequest::new("http", b"a.test", b"/").expect("request");
        let mut stored = Jar::new();
        for line in ["a=1; Path=/", "b=1; Path=/", "c=1; Path=/"] {
            stored
                .set_cookie(line.as_bytes(), &at, now)
                .expect("cookie");
        }
        let mut learned = Jar::new();
        learned
            .set_cookie(b"a=2; Path=/", &at, now)
            .expect("cookie");
        let a2 = learned.iter().next().cloned();
        let gone = |name: &str| JarChange {
            name: name.to_owned(),
            domain: "a.test".to_owned(),
            path: "/".to_owned(),
            cookie: None,
        };
        let changes = vec![
            JarChange {
                cookie: a2,
                ..gone("a")
            },
            gone("b"),
        ];
        let merged = merge_jar(&stored, &changes);
        let mut seen: Vec<(String, String)> = merged
            .iter()
            .map(|c| (c.name.clone(), c.value.expose_secret().to_owned()))
            .collect();
        seen.sort();
        assert_eq!(
            seen,
            vec![
                ("a".to_owned(), "2".to_owned()),
                ("c".to_owned(), "1".to_owned())
            ]
        );
        assert_eq!(merge_jar(&stored, &[]), stored);
    }
}
