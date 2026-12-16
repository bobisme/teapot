//! Session state.
//!
//! In `project.db` (plan 6.6, 9.3, 13): the live part of each
//! session (`sessions`: jar, extra headers with values, CSRF state, paused
//! state and evidence, login generation) and credential values
//! (`session_secrets`, referenced by name from macros and config as
//! `{{secret:<session>.<name>}}`). Both tables are schema version 6
//! (`sql/v6_m4.sql`); `sessions.origins` (where the headers, tokens and
//! secrets may go, `teapot_core::session` "Where credentials may go") is
//! version 7 (`sql/v7_m4_origins.sql`). Nothing here is ever written to `config.toml` or a
//! macro file; the declared part of a session is
//! `crate::config::sessions`.
//!
//! Values are stored whole: `project.db` and its side files are owner-only
//! (0600 in a 0700 directory, `crate::project`), and the store is complete
//! (plan 6.6). What leaves the project masks them. The errors here never
//! carry a value: a row that does not decode is reported by session, column
//! and position only (a `serde_json` message can quote the input).
//!
//! The functions take the connection that writes, as `crate::annotate`
//! does: the engine runs them on the writer's connection, a CLI with no
//! engine on one it opened under the engine lock. Reads work on a read-only
//! connection. `anon` has no row (the table refuses it too).
//!
//! Bounds: [`MAX_SESSIONS`] rows (one jar each), and per session the
//! bounds of `teapot_core::session` and `teapot_core::cookie`, checked on
//! save and again on load.
//!
//! Owner: bn-39r3 (M4, notes/m4-layout.md).

use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use teapot_core::cookie::{Cookie, Jar, JarError, SameSite};
use teapot_core::flow::FlowId;
pub use teapot_core::session::MAX_SESSIONS;
use teapot_core::session::{
    CsrfState, CsrfToken, ExtraHeader, MAX_SECRET_LEN, MAX_SECRETS, OriginPattern, Secret,
    SecretName, Session, SessionError, SessionName, SessionState,
};
use time::OffsetDateTime;

/// A session row could not be read or written.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SessionStoreError {
    /// `create` of a name that has a row.
    #[error("session {0} already exists")]
    Exists(String),
    /// No row for the session.
    #[error("session {0} does not exist")]
    NotFound(String),
    /// [`MAX_SESSIONS`] rows exist already.
    #[error("a project holds at most {MAX_SESSIONS} sessions")]
    TooManySessions,
    /// [`MAX_SECRETS`] secrets exist for the session already.
    #[error("a session holds at most {MAX_SECRETS} secrets")]
    TooManySecrets,
    /// A secret over [`MAX_SECRET_LEN`] bytes.
    #[error("a secret is at most {MAX_SECRET_LEN} bytes")]
    SecretTooLong,
    /// A stored row does not decode or breaks a bound. No value is quoted.
    #[error("the stored {column} of session {session} is not valid ({why})")]
    Corrupt {
        /// The session.
        session: String,
        /// The column.
        column: &'static str,
        /// What is wrong, with no part of the value.
        why: String,
    },
    /// A time outside the range the store keeps (1677 to 2262).
    #[error("a session time is outside the range the store keeps")]
    TimeOutOfRange,
    /// The session breaks a rule of the model.
    #[error(transparent)]
    Session(#[from] SessionError),
    /// SQLite failed; nothing was changed.
    #[error("project database: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

type Result<T> = std::result::Result<T, SessionStoreError>;

/// What `sessions list` shows of a session: no values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    /// The name.
    pub name: SessionName,
    /// `active` or `paused`, with the reason and evidence.
    pub state: SessionState,
    /// Cookies in the jar (expired ones not yet removed included).
    pub cookies: usize,
    /// Names of the extra headers that have a value.
    pub headers: Vec<String>,
    /// Where the headers, tokens and secrets may go.
    pub origins: Vec<OriginPattern>,
    /// CSRF tokens tracked.
    pub csrf_tokens: usize,
    /// Names of the credential secrets.
    pub secrets: Vec<SecretName>,
    /// Logins run so far.
    pub login_generation: u64,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Live state last changed.
    pub updated_at: OffsetDateTime,
    /// Last send, if any.
    pub last_used_at: Option<OffsetDateTime>,
}

// ---- Row encoding --------------------------------------------------------

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CookieRow {
    name: String,
    value: String,
    domain: String,
    host_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    setting_host: Option<String>,
    path: String,
    expires: Option<i64>,
    secure: bool,
    http_only: bool,
    same_site: String,
    created_at: i64,
    last_access_at: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CsrfRow {
    value: String,
    source: String,
    seen_at: i64,
    /// bn-1143: the source page (empty when unknown); absent in rows
    /// written before it.
    #[serde(default)]
    url: String,
    /// bn-1143: handed to a send and not given again since.
    #[serde(default)]
    spent: bool,
}

fn to_ns(at: OffsetDateTime) -> Result<i64> {
    i64::try_from(at.unix_timestamp_nanos()).map_err(|_| SessionStoreError::TimeOutOfRange)
}

fn from_ns(ns: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ns)).ok()
}

fn json<T: Serialize>(value: &T) -> Result<String> {
    // Serializing these plain rows cannot fail; map it anyway, value-free.
    serde_json::to_string(value).map_err(|_| SessionStoreError::Corrupt {
        session: String::new(),
        column: "row",
        why: "cannot encode".to_owned(),
    })
}

struct Encoded {
    jar: String,
    headers: String,
    csrf: String,
    state: &'static str,
    paused_reason: Option<String>,
    paused_evidence: String,
    login_generation: i64,
    created_at: i64,
    updated_at: i64,
    last_used_at: Option<i64>,
    origins: String,
}

fn encode(session: &Session) -> Result<Encoded> {
    let jar = session
        .jar
        .iter()
        .map(|c| {
            Ok(CookieRow {
                name: c.name.clone(),
                value: c.value.expose_secret().to_owned(),
                domain: c.domain.clone(),
                host_only: c.host_only,
                setting_host: c.setting_host.clone(),
                path: c.path.clone(),
                expires: c.expires.map(to_ns).transpose()?,
                secure: c.secure,
                http_only: c.http_only,
                same_site: c.same_site.as_str().to_owned(),
                created_at: to_ns(c.created_at)?,
                last_access_at: to_ns(c.last_access_at)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let headers: Vec<(&str, &str)> = session
        .headers()
        .iter()
        .map(|h| (h.name(), h.value().expose_secret()))
        .collect();
    let csrf = session
        .csrf
        .iter()
        .map(|(name, token)| {
            Ok((
                name.to_owned(),
                CsrfRow {
                    value: token.value.expose_secret().to_owned(),
                    source: token.source.clone(),
                    seen_at: to_ns(token.seen_at)?,
                    url: token.url.clone(),
                    spent: token.spent,
                },
            ))
        })
        .collect::<Result<std::collections::BTreeMap<_, _>>>()?;
    let (paused_reason, evidence) = match &session.state {
        SessionState::Active => (None, Vec::new()),
        SessionState::Paused { reason, evidence } => (Some(reason.clone()), evidence.clone()),
    };
    Ok(Encoded {
        jar: json(&jar)?,
        headers: json(&headers)?,
        csrf: json(&csrf)?,
        state: session.state.as_str(),
        paused_reason,
        paused_evidence: json(&evidence)?,
        login_generation: i64::try_from(session.login_generation).map_err(|_| {
            SessionStoreError::Corrupt {
                session: session.name.to_string(),
                column: "login_generation",
                why: "over i64::MAX".to_owned(),
            }
        })?,
        created_at: to_ns(session.created_at)?,
        updated_at: to_ns(session.updated_at)?,
        last_used_at: session.last_used_at.map(to_ns).transpose()?,
        origins: json(&session.origins())?,
    })
}

/// One text column of a `sessions` row exactly as [`create`], [`save`] and
/// [`save_new_life`] write it (bn-1yqm review th-3inyd0).
#[derive(Debug, Clone)]
pub struct PersistedColumn {
    /// The column's name.
    pub column: &'static str,
    /// Its text as written.
    pub text: String,
    /// True when the text is JSON (`jar`, `headers`, `csrf`,
    /// `paused_evidence`, `origins`).
    pub json: bool,
}

/// Every text column of the row `session` is written as.
///
/// It comes from the same encoder the writes use: whatever field a session
/// gains is in it. A new life ([`save_new_life`]) changes only the generation and marks CSRF
/// tokens spent, which hold no text.
///
/// # Errors
///
/// As the writes' encoding (a time out of range).
pub fn persisted_row(session: &Session) -> Result<Vec<PersistedColumn>> {
    let e = encode(session)?;
    let text = |column, text: String, json| PersistedColumn { column, text, json };
    let mut out = vec![
        text("name", session.name.to_string(), false),
        text("state", e.state.to_owned(), false),
        text("paused_evidence", e.paused_evidence, true),
        text("jar", e.jar, true),
        text("headers", e.headers, true),
        text("csrf", e.csrf, true),
        text("origins", e.origins, true),
    ];
    if let Some(reason) = e.paused_reason {
        out.push(text("paused_reason", reason, false));
    }
    Ok(out)
}

/// The raw columns of a row.
struct Raw {
    name: String,
    state: String,
    paused_reason: Option<String>,
    paused_evidence: String,
    jar: String,
    headers: String,
    csrf: String,
    login_generation: i64,
    created_at: i64,
    updated_at: i64,
    last_used_at: Option<i64>,
    origins: String,
}

const COLUMNS: &str = "name, state, paused_reason, paused_evidence, jar, headers, csrf, \
                       login_generation, created_at, updated_at, last_used_at, origins";

fn raw(row: &rusqlite::Row<'_>) -> rusqlite::Result<Raw> {
    Ok(Raw {
        name: row.get(0)?,
        state: row.get(1)?,
        paused_reason: row.get(2)?,
        paused_evidence: row.get(3)?,
        jar: row.get(4)?,
        headers: row.get(5)?,
        csrf: row.get(6)?,
        login_generation: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
        last_used_at: row.get(10)?,
        origins: row.get(11)?,
    })
}

impl Raw {
    fn corrupt(&self, column: &'static str, why: impl Into<String>) -> SessionStoreError {
        SessionStoreError::Corrupt {
            session: teapot_core::redact::cut_for_message(&self.name, 64),
            column,
            why: why.into(),
        }
    }

    /// Decodes JSON, reporting only where it failed.
    fn parse<T: for<'de> Deserialize<'de>>(&self, column: &'static str, text: &str) -> Result<T> {
        serde_json::from_str(text).map_err(|e| {
            self.corrupt(
                column,
                format!(
                    "JSON does not fit at line {} column {}",
                    e.line(),
                    e.column()
                ),
            )
        })
    }

    fn time(&self, column: &'static str, ns: i64) -> Result<OffsetDateTime> {
        from_ns(ns).ok_or_else(|| self.corrupt(column, "time out of range"))
    }

    fn decode(self) -> Result<Session> {
        let name = SessionName::new(&self.name).map_err(|_| self.corrupt("name", "bad name"))?;
        let mut session = Session::new(name, self.time("created_at", self.created_at)?);
        session.updated_at = self.time("updated_at", self.updated_at)?;
        session.last_used_at = self
            .last_used_at
            .map(|ns| self.time("last_used_at", ns))
            .transpose()?;
        session.login_generation = u64::try_from(self.login_generation)
            .map_err(|_| self.corrupt("login_generation", "negative"))?;

        let rows: Vec<CookieRow> = self.parse("jar", &self.jar)?;
        let mut cookies =
            Vec::with_capacity(rows.len().min(teapot_core::cookie::MAX_COOKIES_PER_JAR));
        for row in rows {
            let same_site = SameSite::from_word(&row.same_site)
                .ok_or_else(|| self.corrupt("jar", "unknown same_site word"))?;
            cookies.push(Cookie {
                name: row.name,
                value: Secret::new(row.value),
                domain: row.domain,
                host_only: row.host_only,
                setting_host: row.setting_host,
                path: row.path,
                expires: row.expires.map(|ns| self.time("jar", ns)).transpose()?,
                secure: row.secure,
                http_only: row.http_only,
                same_site,
                created_at: self.time("jar", row.created_at)?,
                last_access_at: self.time("jar", row.last_access_at)?,
            });
        }
        session.jar =
            Jar::from_cookies(cookies).map_err(|e: JarError| self.corrupt("jar", e.to_string()))?;

        let headers: Vec<(String, String)> = self.parse("headers", &self.headers)?;
        for (name, value) in headers {
            let header = ExtraHeader::new(&name, Secret::new(value))
                .map_err(|e| self.corrupt("headers", e.to_string()))?;
            session
                .set_header(header)
                .map_err(|e| self.corrupt("headers", e.to_string()))?;
        }

        let csrf: std::collections::BTreeMap<String, CsrfRow> = self.parse("csrf", &self.csrf)?;
        let mut state = CsrfState::new();
        for (name, row) in csrf {
            let token = CsrfToken {
                value: Secret::new(row.value),
                source: row.source,
                seen_at: self.time("csrf", row.seen_at)?,
                url: row.url,
                spent: row.spent,
            };
            state
                .set(&name, token)
                .map_err(|e| self.corrupt("csrf", e.to_string()))?;
        }
        session.csrf = state;

        // Older releases permitted broad wildcards. Drop only patterns that
        // the suffix policy now refuses so valid origins survive the upgrade.
        let mut origins = Vec::new();
        for text in self.parse::<Vec<String>>("origins", &self.origins)? {
            match OriginPattern::parse(&text) {
                Ok(origin) => origins.push(origin),
                Err(err) if err.is_legacy_unsafe_wildcard() => {}
                Err(_) => return Err(self.corrupt("origins", "invalid origin pattern")),
            }
        }
        session
            .set_origins(origins)
            .map_err(|e| self.corrupt("origins", e.to_string()))?;

        session.state = match self.state.as_str() {
            "active" => SessionState::Active,
            "paused" => {
                let ids: Vec<u64> = self.parse("paused_evidence", &self.paused_evidence)?;
                SessionState::paused(
                    self.paused_reason.as_deref().unwrap_or_default(),
                    ids.into_iter().map(FlowId).collect(),
                )
                .map_err(|e| self.corrupt("paused_evidence", e.to_string()))?
            }
            _ => return Err(self.corrupt("state", "unknown state word")),
        };
        Ok(session)
    }
}

// ---- Rows ----------------------------------------------------------------

fn count(conn: &Connection) -> Result<usize> {
    let n: i64 = conn.query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))?;
    Ok(usize::try_from(n).unwrap_or(usize::MAX))
}

/// True when `name` has a row.
///
/// # Errors
///
/// SQLite errors.
pub fn exists(conn: &Connection, name: &SessionName) -> Result<bool> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM sessions WHERE name = ?1")?
        .exists([name.as_str()])?)
}

fn write(conn: &Connection, session: &Session, insert: bool) -> Result<()> {
    let e = encode(session)?;
    let sql = if insert {
        "INSERT INTO sessions (name, state, paused_reason, paused_evidence, jar, headers, csrf, \
         login_generation, created_at, updated_at, last_used_at, origins) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)"
    } else {
        "UPDATE sessions SET state = ?2, paused_reason = ?3, paused_evidence = ?4, jar = ?5, \
         headers = ?6, csrf = ?7, login_generation = ?8, created_at = ?9, updated_at = ?10, \
         last_used_at = ?11, origins = ?12 WHERE name = ?1"
    };
    conn.prepare_cached(sql)?.execute(params![
        session.name.as_str(),
        e.state,
        e.paused_reason,
        e.paused_evidence,
        e.jar,
        e.headers,
        e.csrf,
        e.login_generation,
        e.created_at,
        e.updated_at,
        e.last_used_at,
        e.origins,
    ])?;
    Ok(())
}

/// Adds a new session row with `session`'s live state.
///
/// # Errors
///
/// [`SessionStoreError::Exists`], [`SessionStoreError::TooManySessions`],
/// SQLite errors.
pub fn create(conn: &mut Connection, session: &Session) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if exists(&tx, &session.name)? {
        return Err(SessionStoreError::Exists(session.name.to_string()));
    }
    if count(&tx)? >= MAX_SESSIONS {
        return Err(SessionStoreError::TooManySessions);
    }
    write(&tx, session, true)?;
    tx.commit()?;
    Ok(())
}

/// Writes `session`'s live state, adding the row when there is none. The
/// declared fields (`login`, `logged_out`) are not stored here.
///
/// # Errors
///
/// [`SessionStoreError::TooManySessions`] for a new row past the bound,
/// SQLite errors.
pub fn save(conn: &mut Connection, session: &Session) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let insert = !exists(&tx, &session.name)?;
    if insert && count(&tx)? >= MAX_SESSIONS {
        return Err(SessionStoreError::TooManySessions);
    }
    write(&tx, session, insert)?;
    tx.commit()?;
    Ok(())
}

/// Makes `session` a new life of a row stored at `stored_generation`.
///
/// The login generation becomes one past both, so a running engine that
/// reads the row again sees it move past its own and starts a new lifetime
/// (in-flight learning is refused) even when the credential bytes did not
/// change; and every CSRF token is spent, so the first state-changing send
/// of the new life, in this engine or one started later, fetches its source.
pub fn begin_new_life(session: &mut Session, stored_generation: u64) {
    session.login_generation = stored_generation
        .max(session.login_generation)
        .saturating_add(1);
    session.csrf.spend_all();
}

/// Writes `session` as a new life of the row.
///
/// For a write from outside the engine's own send path (bn-20g8: a capture,
/// `--replace`, an import). See [`begin_new_life`] for what changes; it is
/// applied in the same transaction as the read of the stored generation, so
/// the row never holds a fresh token of the old life, whether or not an
/// engine is running to read it again. Returns the generation written.
///
/// # Errors
///
/// As [`save`].
pub fn save_new_life(conn: &mut Connection, session: &Session) -> Result<u64> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let stored = load(&tx, &session.name)?;
    let insert = stored.is_none();
    if insert && count(&tx)? >= MAX_SESSIONS {
        return Err(SessionStoreError::TooManySessions);
    }
    let mut session = session.clone();
    begin_new_life(&mut session, stored.map_or(0, |s| s.login_generation));
    write(&tx, &session, insert)?;
    tx.commit()?;
    Ok(session.login_generation)
}

/// Changes an existing row in one transaction.
///
/// `edit` gets the stored live state, and what it leaves is written.
/// `Ok(false)` when there is no row
/// (it was removed): nothing is written, so a late write never brings a
/// removed session back. The engine's write-behind uses it (bn-wef0), so a
/// command's write to the same row between two of its writes is kept.
///
/// # Errors
///
/// As [`load`] and [`save`].
pub fn update(
    conn: &mut Connection,
    name: &SessionName,
    edit: impl FnOnce(&mut Session),
) -> Result<bool> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(mut session) = load(&tx, name)? else {
        return Ok(false);
    };
    edit(&mut session);
    write(&tx, &session, false)?;
    tx.commit()?;
    Ok(true)
}

/// Which life of a row a write-behind copy was taken from (bn-20g8).
///
/// A row's life is its `created_at` (a removed and re-created row is
/// another life) and its login generation (a new life written from outside
/// the engine, [`save_new_life`], moves it forward). The engine's
/// write-behind may only write to the life its copy was taken from: a
/// copy queued before a capture, an import or a re-creation must never put
/// the old row, or a CSRF token of the old life, back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowLife {
    /// The row's `created_at` when the copy was taken.
    pub created_at: OffsetDateTime,
    /// The login generation of the copy.
    pub login_generation: u64,
}

impl RowLife {
    /// The life `session` belongs to.
    #[must_use]
    pub const fn of(session: &Session) -> Self {
        Self {
            created_at: session.created_at,
            login_generation: session.login_generation,
        }
    }

    /// Whether `stored` is still this life: the same row, at no newer
    /// login generation.
    #[must_use]
    pub fn holds(self, stored: &Session) -> bool {
        stored.created_at == self.created_at && stored.login_generation <= self.login_generation
    }
}

/// [`save`] for a write-behind copy of `session` (bn-20g8).
///
/// Writes only when the stored row is the life the copy was taken from
/// ([`RowLife::holds`]), or, with `create`, when there is no row. `Ok(false)`
/// when nothing was written: the row is gone, or it is another life (then
/// the copy is stale and must leave the engine's memory).
///
/// # Errors
///
/// As [`save`].
pub fn save_behind(conn: &mut Connection, session: &Session, create: bool) -> Result<bool> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let stored = load(&tx, &session.name)?;
    match &stored {
        Some(row) if !RowLife::of(session).holds(row) => return Ok(false),
        None if !create => return Ok(false),
        _ => {}
    }
    let insert = stored.is_none();
    if insert && count(&tx)? >= MAX_SESSIONS {
        return Err(SessionStoreError::TooManySessions);
    }
    write(&tx, session, insert)?;
    tx.commit()?;
    Ok(true)
}

/// [`update`] for a write-behind change taken from the row's `life`
/// (bn-20g8): `Ok(false)`, and nothing written, when there is no row or the
/// stored row is another life ([`RowLife::holds`]).
///
/// # Errors
///
/// As [`update`].
pub fn update_behind(
    conn: &mut Connection,
    name: &SessionName,
    life: RowLife,
    edit: impl FnOnce(&mut Session),
) -> Result<bool> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(mut session) = load(&tx, name)? else {
        return Ok(false);
    };
    if !life.holds(&session) {
        return Ok(false);
    }
    edit(&mut session);
    write(&tx, &session, false)?;
    tx.commit()?;
    Ok(true)
}

/// Reads a session's live state; `login` and `logged_out` are `None` (fill
/// them with `config::sessions::Sessions::apply_to`).
///
/// # Errors
///
/// [`SessionStoreError::Corrupt`] for a row that does not decode or breaks
/// a bound, SQLite errors.
pub fn load(conn: &Connection, name: &SessionName) -> Result<Option<Session>> {
    let raw = conn
        .prepare_cached(&format!("SELECT {COLUMNS} FROM sessions WHERE name = ?1"))?
        .query_row([name.as_str()], raw)
        .optional()?;
    raw.map(Raw::decode).transpose()
}

/// Every session, by name, with no values.
///
/// # Errors
///
/// As [`load`].
pub fn list(conn: &Connection) -> Result<Vec<SessionSummary>> {
    let raws: Vec<Raw> = conn
        .prepare_cached(&format!("SELECT {COLUMNS} FROM sessions ORDER BY name"))?
        .query_map([], raw)?
        .collect::<rusqlite::Result<_>>()?;
    raws.into_iter()
        .map(|raw| {
            let session = raw.decode()?;
            let secrets = secret_names(conn, &session.name)?;
            Ok(SessionSummary {
                cookies: session.jar.len(),
                headers: session
                    .headers()
                    .iter()
                    .map(|h| h.name().to_owned())
                    .collect(),
                origins: session.origins().to_vec(),
                csrf_tokens: session.csrf.len(),
                secrets,
                login_generation: session.login_generation,
                created_at: session.created_at,
                updated_at: session.updated_at,
                last_used_at: session.last_used_at,
                state: session.state,
                name: session.name,
            })
        })
        .collect()
}

/// When flow `id` was sent, or `None` when it is not in the store: the
/// time a paused session's evidence shows it logged out (`sessions list`).
///
/// # Errors
///
/// SQLite errors.
pub fn flow_sent_at(conn: &Connection, id: FlowId) -> Result<Option<OffsetDateTime>> {
    let nanos: Option<i64> = conn
        .prepare_cached("SELECT started_at FROM flows WHERE id = ?1")?
        .query_row([i64::try_from(id.0).unwrap_or(i64::MAX)], |row| row.get(0))
        .optional()?;
    Ok(nanos.and_then(|n| OffsetDateTime::from_unix_timestamp_nanos(i128::from(n)).ok()))
}

/// Removes a session and its secrets; true when there was a row.
///
/// # Errors
///
/// SQLite errors.
pub fn remove(conn: &mut Connection, name: &SessionName) -> Result<bool> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "DELETE FROM session_secrets WHERE session = ?1",
        [name.as_str()],
    )?;
    let n = tx.execute("DELETE FROM sessions WHERE name = ?1", [name.as_str()])?;
    tx.commit()?;
    Ok(n > 0)
}

// ---- Secrets -------------------------------------------------------------

/// Stores a credential value under `session`.`name`, replacing an older
/// one.
///
/// # Errors
///
/// [`SessionStoreError::NotFound`] when the session has no row,
/// [`SessionStoreError::TooManySecrets`], [`SessionStoreError::SecretTooLong`],
/// SQLite errors.
pub fn set_secret(
    conn: &mut Connection,
    session: &SessionName,
    name: &SecretName,
    value: &Secret,
    now: OffsetDateTime,
) -> Result<()> {
    if value.len() > MAX_SECRET_LEN {
        return Err(SessionStoreError::SecretTooLong);
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !exists(&tx, session)? {
        return Err(SessionStoreError::NotFound(session.to_string()));
    }
    let present = tx
        .prepare_cached("SELECT 1 FROM session_secrets WHERE session = ?1 AND name = ?2")?
        .exists([session.as_str(), name.as_str()])?;
    let held: i64 = tx.query_row(
        "SELECT count(*) FROM session_secrets WHERE session = ?1",
        [session.as_str()],
        |r| r.get(0),
    )?;
    if !present && usize::try_from(held).unwrap_or(usize::MAX) >= MAX_SECRETS {
        return Err(SessionStoreError::TooManySecrets);
    }
    tx.execute(
        "INSERT INTO session_secrets (session, name, value, created_at) VALUES (?1, ?2, ?3, ?4) \
         ON CONFLICT (session, name) DO UPDATE SET value = excluded.value, created_at = excluded.created_at",
        params![
            session.as_str(),
            name.as_str(),
            value.expose_secret().as_bytes(),
            to_ns(now)?
        ],
    )?;
    tx.commit()?;
    Ok(())
}

/// The credential value `session`.`name` (`{{secret:<session>.<name>}}`).
///
/// # Errors
///
/// [`SessionStoreError::Corrupt`] for a value that is not UTF-8, SQLite
/// errors.
pub fn secret(
    conn: &Connection,
    session: &SessionName,
    name: &SecretName,
) -> Result<Option<Secret>> {
    let bytes: Option<Vec<u8>> = conn
        .prepare_cached("SELECT value FROM session_secrets WHERE session = ?1 AND name = ?2")?
        .query_row([session.as_str(), name.as_str()], |r| r.get(0))
        .optional()?;
    bytes
        .map(|b| {
            String::from_utf8(b)
                .map(Secret::new)
                .map_err(|_| SessionStoreError::Corrupt {
                    session: session.to_string(),
                    column: "session_secrets.value",
                    why: "not UTF-8".to_owned(),
                })
        })
        .transpose()
}

/// The names of `session`'s secrets, sorted (no values).
///
/// # Errors
///
/// SQLite errors; a stored name that is not valid is
/// [`SessionStoreError::Corrupt`].
pub fn secret_names(conn: &Connection, session: &SessionName) -> Result<Vec<SecretName>> {
    let names: Vec<String> = conn
        .prepare_cached("SELECT name FROM session_secrets WHERE session = ?1 ORDER BY name")?
        .query_map([session.as_str()], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    names
        .iter()
        .map(|n| {
            SecretName::new(n).map_err(|_| SessionStoreError::Corrupt {
                session: session.to_string(),
                column: "session_secrets.name",
                why: "bad name".to_owned(),
            })
        })
        .collect()
}

/// Removes `session`.`name`; true when it was there.
///
/// # Errors
///
/// SQLite errors.
pub fn remove_secret(conn: &Connection, session: &SessionName, name: &SecretName) -> Result<bool> {
    Ok(conn.execute(
        "DELETE FROM session_secrets WHERE session = ?1 AND name = ?2",
        [session.as_str(), name.as_str()],
    )? > 0)
}

#[cfg(test)]
mod tests;
