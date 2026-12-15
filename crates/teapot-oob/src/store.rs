//! The data directory and its SQLite store (notes/oob-layout.md, sections
//! 1 to 4).
//!
//! - `--data DIR` is made mode 0700 (an existing one is tightened to it) and
//!   must be a real directory owned by this user. Every file in it is 0600:
//!   the database is made 0600 before SQLite opens it, and SQLite gives its
//!   `-wal` and `-shm` files the database's mode.
//! - `serve` holds an exclusive `flock` on `DIR/serve.lock` while it runs
//!   ([`ServeLock`]), so a second `serve` on the same directory refuses. The
//!   `client` commands do not take it: SQLite serialises their writes with
//!   the server's, and the server reads the clients on every API request, so
//!   a removed client is refused at once.
//! - Each interaction is written in its own transaction (`synchronous =
//!   FULL`) before the listener answers.
//! - A label is bound to the client id that minted it. Client ids are never
//!   reused (`AUTOINCREMENT`), so a client added again under a removed
//!   client's name sees none of the old labels. The labels of a removed
//!   client stay known: their interactions are still stored, and no client
//!   can read them.
//! - Bounds: at most `per_label` interactions per label and `cap` bytes in
//!   all. Every row a remote client can make (an interaction, a minted
//!   label, an unmatched source) is charged against the cap by one gate,
//!   [`Ledger`]; past either bound the write is counted and refused, never
//!   evicted. A request with no known label is counted per source address
//!   and only the first [`UNMATCHED_KEEP`] bytes of the first one from each
//!   address are kept, for at most [`UNMATCHED_SOURCES`] addresses.
//! - A source is verified when it came over TCP (HTTP, HTTPS, DNS over
//!   TCP): the handshake shows the peer receives at that address. A UDP
//!   datagram's source is a claim anyone can forge. Each interaction keeps
//!   which it is (`source_verified`), and an unverified source makes no
//!   unmatched row (bn-1at0, review th-3ducdw).

use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rusqlite::types::Value;
use rusqlite::{
    Connection, OptionalExtension as _, Params, Transaction, TransactionBehavior, params,
};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::cert::ApiCert;
use crate::label::Label;
use crate::secret::{self, Hash};
use crate::ulid::{Monotonic, Ulid};
use crate::wire;

/// The database file in the data directory.
pub const DB_FILE: &str = "oob.db";

/// The lock file `serve` holds.
pub const LOCK_FILE: &str = "serve.lock";

/// Bytes of an unmatched request kept, from the first one per address.
pub const UNMATCHED_KEEP: usize = 4 * 1024;

/// Source addresses whose first unmatched request is kept.
pub const UNMATCHED_SOURCES: u64 = 4096;

/// Most bytes of a client name.
pub const MAX_CLIENT_NAME: usize = 64;

/// How long SQLite waits for its own lock before a statement fails (a
/// store error, counted in health's `store.errors`).
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Bytes counted for a row beside its byte fields.
const ROW_OVERHEAD: u64 = 128;

/// The persistent counter of interactions refused at the per-label cap.
pub const PER_LABEL: &str = "per-label";

/// The persistent counter of writes refused at the store cap: interactions,
/// mints and new unmatched sources alike.
pub const STORE_BYTES: &str = "store-bytes";

const SCHEMA: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    secret_hash BLOB NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE labels (
    label TEXT PRIMARY KEY,
    client_id INTEGER NOT NULL,
    purpose TEXT,
    created_at INTEGER NOT NULL,
    stored INTEGER NOT NULL DEFAULT 0,
    dropped INTEGER NOT NULL DEFAULT 0,
    size INTEGER NOT NULL
);
CREATE INDEX labels_client ON labels (client_id);
CREATE TABLE interactions (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    client_id INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    source TEXT NOT NULL,
    local TEXT NOT NULL,
    method BLOB NOT NULL,
    target BLOB NOT NULL,
    host BLOB,
    head BLOB NOT NULL,
    head_truncated INTEGER NOT NULL,
    body BLOB NOT NULL,
    body_truncated INTEGER NOT NULL,
    raw BLOB NOT NULL,
    raw_sha256 BLOB NOT NULL,
    size INTEGER NOT NULL,
    sni TEXT,
    dns_name TEXT,
    dns_type INTEGER,
    dns_class INTEGER,
    dns_transport TEXT,
    note TEXT,
    no_request INTEGER NOT NULL DEFAULT 0,
    source_verified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX interactions_client ON interactions (client_id, id);
CREATE INDEX interactions_label ON interactions (label, id);
CREATE TABLE unmatched (
    source TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    first_at INTEGER NOT NULL,
    first_raw BLOB NOT NULL,
    size INTEGER NOT NULL
);
CREATE TABLE counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
PRAGMA user_version = 4;
";

/// From version 1 (bn-gwy8) to 2 (bn-bze7): the HTTPS and DNS fields of an
/// interaction, and the matching note. Every column is added empty, so the
/// rows already there keep their sizes.
const MIGRATE_V2: &str = "
ALTER TABLE interactions ADD COLUMN sni TEXT;
ALTER TABLE interactions ADD COLUMN dns_name TEXT;
ALTER TABLE interactions ADD COLUMN dns_type INTEGER;
ALTER TABLE interactions ADD COLUMN dns_class INTEGER;
ALTER TABLE interactions ADD COLUMN dns_transport TEXT;
ALTER TABLE interactions ADD COLUMN note TEXT;
PRAGMA user_version = 2;
";

/// From version 2 to 3 (bn-qmt1): the flag of an HTTPS handshake that
/// carried a label in its SNI and was followed by no request. The rows
/// already there are requests, so they take 0 and keep their sizes.
const MIGRATE_V3: &str = "
ALTER TABLE interactions ADD COLUMN no_request INTEGER NOT NULL DEFAULT 0;
PRAGMA user_version = 3;
";

/// From version 3 to 4 (bn-1at0): whether the source address is verified
/// ([`Record::source_verified`]). The rows already there take the same
/// rule from what they hold: HTTP and HTTPS came over TCP, and so did a DNS
/// query whose transport is `tcp`; any other row (DNS over UDP) is not.
const MIGRATE_V4: &str = "
ALTER TABLE interactions ADD COLUMN source_verified INTEGER NOT NULL DEFAULT 0;
UPDATE interactions SET source_verified = 1
    WHERE protocol IN ('http', 'https') OR (protocol = 'dns' AND dns_transport = 'tcp');
PRAGMA user_version = 4;
";

/// Why the store could not do something.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// A file system call failed.
    #[error("{path}: {source}")]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        #[source]
        source: io::Error,
    },
    /// The data directory is not a directory (a symlink, for one).
    #[error("{0} is not a directory")]
    NotADirectory(PathBuf),
    /// A file of the data directory is not a regular file.
    #[error("{0} is not a regular file")]
    NotAFile(PathBuf),
    /// The data directory belongs to another user.
    #[error("{path} belongs to user {owner}, not to you (user {me})")]
    NotOwned {
        /// The path.
        path: PathBuf,
        /// Its owner.
        owner: u32,
        /// This process's user.
        me: u32,
    },
    /// No data directory exists, and this command does not make one.
    #[error(
        "{0} holds no out-of-band data; `teapot oob client add` or `teapot oob serve` makes it"
    )]
    Missing(PathBuf),
    /// Another `serve` holds the directory.
    #[error("another `teapot oob serve` uses {0}; one server per data directory")]
    Locked(PathBuf),
    /// SQLite failed.
    #[error("the out-of-band store: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// The database is of another version or not ours.
    #[error("{0} is not a teapot out-of-band store of this version")]
    Version(PathBuf),
    /// The stored certificate is unreadable.
    #[error("the API certificate in the store is unreadable")]
    Certificate,
    /// rcgen could not make the certificate.
    #[error("cannot make the API certificate: {0}")]
    Generate(#[from] rcgen::Error),
    /// No randomness.
    #[error("the operating system gave no random bytes")]
    Random,
    /// The client name is taken.
    #[error("a client named {0} exists already")]
    ClientExists(String),
    /// The client name is not allowed.
    #[error("a client name is 1 to 64 of a-z, 0-9, `-` and `_`")]
    BadClientName,
}

fn io_error(path: &Path, source: io::Error) -> StoreError {
    StoreError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Checks a client name: 1 to [`MAX_CLIENT_NAME`] of `a-z`, `0-9`, `-`
/// and `_`.
///
/// # Errors
///
/// [`StoreError::BadClientName`].
pub fn check_client_name(name: &str) -> Result<(), StoreError> {
    let allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_';
    if name.is_empty() || name.len() > MAX_CLIENT_NAME || !name.bytes().all(allowed) {
        return Err(StoreError::BadClientName);
    }
    Ok(())
}

/// The exclusive lock of one `serve`, held until dropped.
#[derive(Debug)]
pub struct ServeLock {
    _file: File,
}

impl ServeLock {
    /// Takes the lock of `dir` (which must exist), or refuses.
    ///
    /// # Errors
    ///
    /// [`StoreError::Locked`] when another `serve` holds it, or the I/O
    /// error.
    pub fn take(dir: &Path) -> Result<Self, StoreError> {
        let path = dir.join(LOCK_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(|e| io_error(&path, e))?;
        check_file(&path)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(StoreError::Locked(dir.to_owned())),
            Err(std::fs::TryLockError::Error(e)) => Err(io_error(&path, e)),
        }
    }
}

/// Makes `dir` 0700 (or tightens it) and checks it is a real directory of
/// this user.
fn private_dir(dir: &Path) -> Result<(), StoreError> {
    match DirBuilder::new().recursive(true).mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_error(dir, e)),
    }
    let meta = dir.symlink_metadata().map_err(|e| io_error(dir, e))?;
    if !meta.file_type().is_dir() {
        return Err(StoreError::NotADirectory(dir.to_owned()));
    }
    owned(dir, meta.uid())?;
    restrict(dir, meta.permissions().mode(), 0o700)
}

fn owned(path: &Path, owner: u32) -> Result<(), StoreError> {
    let me = rustix::process::getuid().as_raw();
    if owner == me {
        Ok(())
    } else {
        Err(StoreError::NotOwned {
            path: path.to_owned(),
            owner,
            me,
        })
    }
}

/// A regular file of this user, tightened to 0600.
fn check_file(path: &Path) -> Result<(), StoreError> {
    let meta = path.symlink_metadata().map_err(|e| io_error(path, e))?;
    if !meta.file_type().is_file() {
        return Err(StoreError::NotAFile(path.to_owned()));
    }
    owned(path, meta.uid())?;
    restrict(path, meta.permissions().mode(), 0o600)
}

fn restrict(path: &Path, mode: u32, want: u32) -> Result<(), StoreError> {
    if mode & 0o7777 == want {
        return Ok(());
    }
    std::fs::set_permissions(path, Permissions::from_mode(want)).map_err(|e| io_error(path, e))
}

/// The fixed bounds the store enforces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// Interactions stored per label.
    pub per_label: u64,
    /// Bytes stored in all.
    pub cap: u64,
}

/// How an interaction arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// The `--http` listener.
    Http,
    /// The `--https` listener (bn-bze7).
    Https,
    /// The `--dns` listener (bn-bze7).
    Dns,
}

impl Protocol {
    /// `http`, `https` or `dns`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Dns => "dns",
        }
    }
}

/// The question of a DNS interaction (bn-bze7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsFields {
    /// The query name as received, in master-file form
    /// ([`crate::dns::Name::presentation`]).
    pub name: String,
    /// The type.
    pub qtype: u16,
    /// The class.
    pub qclass: u16,
    /// UDP or TCP.
    pub transport: crate::dns::Transport,
}

/// One request to record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The label it carried.
    pub label: Label,
    /// When its first byte arrived.
    pub received_at: OffsetDateTime,
    /// The sender.
    pub source: SocketAddr,
    /// The listener.
    pub local: SocketAddr,
    /// The method, as sent.
    pub method: Vec<u8>,
    /// The target, as sent.
    pub target: Vec<u8>,
    /// The first `Host` value, if any.
    pub host: Option<Vec<u8>>,
    /// The head as received (bounded).
    pub head: Vec<u8>,
    /// The head was cut or never ended.
    pub head_truncated: bool,
    /// The body, chunk framing removed (bounded).
    pub body: Vec<u8>,
    /// The body was cut or its end not found.
    pub body_truncated: bool,
    /// Exactly the bytes read for this request (for DNS: the message).
    pub raw: Vec<u8>,
    /// How it arrived.
    pub protocol: Protocol,
    /// For HTTPS: the TLS server name, if one was sent.
    pub sni: Option<String>,
    /// For DNS: the question.
    pub dns: Option<DnsFields>,
    /// What matching noticed (the path's label differs from the `Host`'s).
    pub note: Option<String>,
    /// For HTTPS (bn-qmt1): a TLS handshake whose SNI carried the label,
    /// on a connection that sent no request. The request fields and `raw`
    /// are empty.
    pub no_request: bool,
}

impl Record {
    /// The source came over TCP (bn-1at0): HTTP, HTTPS, or DNS over TCP
    /// ([`crate::dns::Transport::verifies_source`]). False for DNS over
    /// UDP, and for a DNS record without its question.
    #[must_use]
    pub fn source_verified(&self) -> bool {
        match self.protocol {
            Protocol::Http | Protocol::Https => true,
            Protocol::Dns => self
                .dns
                .as_ref()
                .is_some_and(|d| d.transport.verifies_source()),
        }
    }

    fn size(&self) -> u64 {
        let bytes = self.raw.len()
            + self.head.len()
            + self.body.len()
            + self.method.len()
            + self.target.len()
            + self.host.as_ref().map_or(0, Vec::len)
            + self.sni.as_ref().map_or(0, String::len)
            + self.dns.as_ref().map_or(0, |d| d.name.len() + 8)
            + self.note.as_ref().map_or(0, String::len);
        u64::try_from(bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(ROW_OVERHEAD)
    }
}

/// What became of a [`Record`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// Stored under this id.
    Stored(Ulid),
    /// The label was never minted.
    UnknownLabel,
    /// The label holds its most interactions already.
    LabelFull,
    /// The store holds its most bytes already.
    StoreFull,
}

/// What became of a mint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Minted {
    /// The new label.
    Label(Label),
    /// The store holds its most bytes already; nothing was written.
    StoreFull,
}

/// What became of a request with no known label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tallied {
    /// Counted; its source is kept (now or before).
    Counted,
    /// A new source, kept with only the first [`UNMATCHED_KEEP`] bytes of
    /// its request.
    KeptCut,
    /// A new source, not kept: [`UNMATCHED_SOURCES`] are kept already.
    SourcesFull,
    /// A new source, not kept: the store holds its most bytes already.
    StoreFull,
    /// Not kept or counted per source: its source is unverified (a UDP
    /// datagram's, which anyone can forge), so it makes no row.
    Unverified,
}

/// The one gate for writes a remote client can trigger.
///
/// Invariant: every persistent row a remote client can make (an interaction,
/// a minted label, a kept unmatched source) is added by [`Ledger::insert`],
/// which charges the row's size against the store cap inside the same
/// IMMEDIATE transaction, before the INSERT. Past the cap the row is not
/// written and the refusal is counted under [`STORE_BYTES`] in that
/// transaction; nothing is evicted. Other remote writes go through
/// [`Ledger::update`] and [`Ledger::count`]: they change fixed-size fields of
/// rows already charged, or a counter from a fixed set, and add no row. The
/// charge reaches [`Store`]'s total only when the transaction commits.
///
/// Local operator paths do not pass through it and are not charged: the
/// schema and the API certificate (`Store::open`), `client add` and `client
/// remove`. The test `only_the_ledger_and_operator_paths_write` holds the
/// list of every function that writes.
struct Ledger<'a> {
    tx: Transaction<'a>,
    used: &'a mut u64,
    cap: u64,
    charged: u64,
}

impl<'a> Ledger<'a> {
    fn begin(conn: &'a mut Connection, used: &'a mut u64, cap: u64) -> Result<Self, StoreError> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Ok(Self {
            tx,
            used,
            cap,
            charged: 0,
        })
    }

    /// One row or none, read inside the transaction.
    fn read<T>(
        &self,
        sql: &str,
        params: impl Params,
        row: impl FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Option<T>, StoreError> {
        Ok(self.tx.query_row(sql, params, row).optional()?)
    }

    /// Charges `size` bytes, then adds one row with `sql`. False, with
    /// nothing added and the refusal counted, when the charge would pass
    /// the cap.
    fn insert(&mut self, size: u64, sql: &str, params: impl Params) -> Result<bool, StoreError> {
        let after = self.used.saturating_add(self.charged).saturating_add(size);
        if after > self.cap {
            self.count(STORE_BYTES)?;
            return Ok(false);
        }
        self.charged = self.charged.saturating_add(size);
        self.tx.execute(sql, params)?;
        Ok(true)
    }

    /// Changes fixed-size fields of rows already charged; adds no row.
    fn update(&self, sql: &str, params: impl Params) -> Result<usize, StoreError> {
        Ok(self.tx.execute(sql, params)?)
    }

    /// Adds one to the persistent counter `name`.
    fn count(&self, name: &str) -> Result<(), StoreError> {
        self.tx.execute(
            "INSERT INTO counters (name, value) VALUES (?1, 1)
             ON CONFLICT (name) DO UPDATE SET value = value + 1",
            [name],
        )?;
        Ok(())
    }

    fn commit(self) -> Result<(), StoreError> {
        let Self {
            tx, used, charged, ..
        } = self;
        tx.commit()?;
        *used = used.saturating_add(charged);
        Ok(())
    }
}

/// A client as `client list` shows it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ClientRow {
    /// Its name.
    pub name: String,
    /// When it was added (RFC 3339).
    pub created_at: String,
    /// Labels it minted.
    pub labels: u64,
}

/// What `GET /v1/interactions` asks for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Query {
    /// Only this label.
    pub label: Option<Label>,
    /// Received at or after.
    pub since: Option<OffsetDateTime>,
    /// Received before.
    pub until: Option<OffsetDateTime>,
    /// Ids above this one.
    pub after: Option<Ulid>,
    /// Most rows.
    pub limit: usize,
}

/// The raw bytes of an interaction and their stored SHA-256.
pub type RawExport = (Vec<u8>, Vec<u8>);

/// The out-of-band store.
pub struct Store {
    conn: Connection,
    dir: PathBuf,
    ids: Monotonic,
    bytes: u64,
    interactions: u64,
    unmatched_sources: u64,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("dir", &self.dir)
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

fn micros(at: OffsetDateTime) -> i64 {
    i64::try_from(at.unix_timestamp_nanos() / 1000).unwrap_or(i64::MAX)
}

fn from_micros(us: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(us) * 1000)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// RFC 3339 in UTC with six fractional digits.
#[must_use]
pub fn rfc3339(at: OffsetDateTime) -> String {
    let at = at.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
        at.microsecond()
    )
}

fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

impl Store {
    /// Opens the store in `dir`; with `create`, makes the directory, the
    /// database and the API certificate first when they are missing.
    ///
    /// # Errors
    ///
    /// [`StoreError`]: the directory or a file is not safe, the database is
    /// not ours, SQLite failed, or no certificate could be made.
    pub fn open(dir: &Path, create: bool) -> Result<Self, StoreError> {
        let db = dir.join(DB_FILE);
        if create {
            private_dir(dir)?;
        } else {
            match dir.symlink_metadata() {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(StoreError::Missing(dir.to_owned()));
                }
                Err(e) => return Err(io_error(dir, e)),
                Ok(_) => private_dir(dir)?,
            }
            if !db.exists() {
                return Err(StoreError::Missing(dir.to_owned()));
            }
        }
        let fresh = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&db)
        {
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
            Err(e) => return Err(io_error(&db, e)),
        };
        check_file(&db)?;
        let mut conn = Connection::open(&db)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        match version {
            0 => {
                let tables: i64 = conn.query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type = 'table'",
                    [],
                    |r| r.get(0),
                )?;
                if tables != 0 || (!fresh && !create) {
                    return Err(StoreError::Version(db));
                }
                conn.execute_batch(&format!("BEGIN IMMEDIATE; {SCHEMA} COMMIT;"))?;
            }
            1..=3 => {
                // Again inside the write lock: another process may have
                // migrated meanwhile.
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let now: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
                if now == 1 {
                    tx.execute_batch(MIGRATE_V2)?;
                }
                if now == 1 || now == 2 {
                    tx.execute_batch(MIGRATE_V3)?;
                }
                if (1..=3).contains(&now) {
                    tx.execute_batch(MIGRATE_V4)?;
                }
                tx.commit()?;
            }
            4 => {}
            _ => return Err(StoreError::Version(db)),
        }
        let mut store = Self {
            conn,
            dir: dir.to_owned(),
            ids: Monotonic::default(),
            bytes: 0,
            interactions: 0,
            unmatched_sources: 0,
        };
        store.ensure_cert()?;
        store.load_totals()?;
        // The -wal and -shm files take the database's mode; check them.
        for extra in ["-wal", "-shm"] {
            let path = dir.join(format!("{DB_FILE}{extra}"));
            if path.exists() {
                check_file(&path)?;
            }
        }
        Ok(store)
    }

    /// The data directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn ensure_cert(&mut self) -> Result<(), StoreError> {
        if self.meta("api_cert_der")?.is_some() {
            return Ok(());
        }
        let cert = ApiCert::generate()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Another process may have made it meanwhile: keep the first.
        tx.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES ('api_cert_der', ?1)",
            params![cert.cert_der],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES ('api_key_der', ?1)",
            params![cert.key_der],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn meta(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    fn load_totals(&mut self) -> Result<(), StoreError> {
        let (count, bytes, max): (i64, i64, Option<String>) = self.conn.query_row(
            "SELECT count(*), coalesce(sum(size), 0), max(id) FROM interactions",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let (sources, unmatched_bytes): (i64, i64) = self.conn.query_row(
            "SELECT count(*), coalesce(sum(size), 0) FROM unmatched",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let label_bytes: i64 =
            self.conn
                .query_row("SELECT coalesce(sum(size), 0) FROM labels", [], |r| {
                    r.get(0)
                })?;
        self.interactions = to_u64(count);
        self.bytes = to_u64(bytes)
            .saturating_add(to_u64(unmatched_bytes))
            .saturating_add(to_u64(label_bytes));
        self.unmatched_sources = to_u64(sources);
        self.ids = Monotonic::above(max.as_deref().and_then(Ulid::parse));
        Ok(())
    }

    /// The API certificate.
    ///
    /// # Errors
    ///
    /// [`StoreError::Certificate`] when it is missing.
    pub fn api_cert(&self) -> Result<ApiCert, StoreError> {
        let cert_der = self.meta("api_cert_der")?.ok_or(StoreError::Certificate)?;
        let key_der = self.meta("api_key_der")?.ok_or(StoreError::Certificate)?;
        Ok(ApiCert { cert_der, key_der })
    }

    /// Adds a client; returns its secret, which is not stored.
    ///
    /// # Errors
    ///
    /// [`StoreError::BadClientName`], [`StoreError::ClientExists`],
    /// [`StoreError::Random`] or SQLite's error.
    pub fn add_client(&mut self, name: &str, now: OffsetDateTime) -> Result<String, StoreError> {
        check_client_name(name)?;
        let (secret, hash) = secret::generate().ok_or(StoreError::Random)?;
        let added = self.conn.execute(
            "INSERT OR IGNORE INTO clients (name, secret_hash, created_at) VALUES (?1, ?2, ?3)",
            params![name, hash.as_slice(), micros(now)],
        )?;
        if added == 0 {
            return Err(StoreError::ClientExists(name.to_owned()));
        }
        Ok(secret)
    }

    /// Every client, by name.
    ///
    /// # Errors
    ///
    /// SQLite's error.
    pub fn clients(&self) -> Result<Vec<ClientRow>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT c.name, c.created_at, (SELECT count(*) FROM labels l WHERE l.client_id = c.id)
             FROM clients c ORDER BY c.name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ClientRow {
                name: r.get(0)?,
                created_at: rfc3339(from_micros(r.get(1)?)),
                labels: to_u64(r.get(2)?),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Removes a client; false when there was none of that name. Its labels
    /// stay bound to its id, which is never given out again.
    ///
    /// # Errors
    ///
    /// SQLite's error.
    pub fn remove_client(&mut self, name: &str) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .execute("DELETE FROM clients WHERE name = ?1", [name])?
            == 1)
    }

    /// The id of the client whose secret is `presented`, compared in
    /// constant time with every client's hash.
    ///
    /// # Errors
    ///
    /// SQLite's error.
    pub fn authenticate(&self, presented: &[u8]) -> Result<Option<i64>, StoreError> {
        let presented = secret::hash(presented);
        let mut stmt = self
            .conn
            .prepare_cached("SELECT id, secret_hash FROM clients")?;
        let rows = stmt.query_map([], |r| {
            let id: i64 = r.get(0)?;
            let stored: Vec<u8> = r.get(1)?;
            Ok((id, stored))
        })?;
        let mut clients: Vec<(i64, Hash)> = Vec::new();
        for row in rows {
            let (id, stored) = row?;
            if let Ok(hash) = <Hash>::try_from(stored.as_slice()) {
                clients.push((id, hash));
            }
        }
        Ok(secret::find(clients, &presented))
    }

    /// Mints a fresh label for `client`, charged against `cap` like any
    /// other remote write ([`Ledger`]): the label row and its purpose.
    ///
    /// # Errors
    ///
    /// [`StoreError::Random`] or SQLite's error.
    pub fn mint(
        &mut self,
        client: i64,
        purpose: Option<&str>,
        now: OffsetDateTime,
        cap: u64,
    ) -> Result<Minted, StoreError> {
        let mut ledger = Ledger::begin(&mut self.conn, &mut self.bytes, cap)?;
        // 128 random bits do not collide, but a label is never reused, so a
        // collision is tried again rather than trusted.
        for _ in 0..4 {
            let label = Label::random().ok_or(StoreError::Random)?;
            let text = label.to_string();
            let taken =
                ledger.read("SELECT 1 FROM labels WHERE label = ?1", [&text], |_| Ok(()))?;
            if taken.is_some() {
                continue;
            }
            let bytes = text.len() + purpose.map_or(0, str::len);
            let size = u64::try_from(bytes)
                .unwrap_or(u64::MAX)
                .saturating_add(ROW_OVERHEAD);
            let added = ledger.insert(
                size,
                "INSERT INTO labels (label, client_id, purpose, created_at, size)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![text, client, purpose, micros(now), to_i64(size)],
            )?;
            ledger.commit()?;
            if !added {
                return Ok(Minted::StoreFull);
            }
            return Ok(Minted::Label(label));
        }
        Err(StoreError::Random)
    }

    /// True when `client` minted `label`.
    ///
    /// # Errors
    ///
    /// SQLite's error.
    pub fn owns(&self, client: i64, label: Label) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT 1 FROM labels WHERE label = ?1 AND client_id = ?2")?
            .exists(params![label.to_string(), client])?)
    }

    /// Records one interaction in its own transaction (module docs).
    ///
    /// # Errors
    ///
    /// [`StoreError::Random`] or SQLite's error.
    pub fn record(&mut self, record: &Record, bounds: Bounds) -> Result<Recorded, StoreError> {
        let label = record.label.to_string();
        let size = record.size();
        let mut ledger = Ledger::begin(&mut self.conn, &mut self.bytes, bounds.cap)?;
        let known: Option<(i64, i64)> = ledger.read(
            "SELECT client_id, stored FROM labels WHERE label = ?1",
            [&label],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let Some((client, stored)) = known else {
            return Ok(Recorded::UnknownLabel);
        };
        if to_u64(stored) >= bounds.per_label {
            ledger.count(PER_LABEL)?;
            return dropped(ledger, &label, Recorded::LabelFull);
        }
        let millis =
            u64::try_from(record.received_at.unix_timestamp_nanos() / 1_000_000).unwrap_or(0);
        let id = self.ids.next(millis).ok_or(StoreError::Random)?;
        let digest: [u8; 32] = Sha256::digest(&record.raw).into();
        let added = ledger.insert(
            size,
            "INSERT INTO interactions (id, label, client_id, received_at, protocol, source, local,
                method, target, host, head, head_truncated, body, body_truncated, raw, raw_sha256,
                size, sni, dns_name, dns_type, dns_class, dns_transport, note, no_request,
                source_verified)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25)",
            params![
                id.to_string(),
                label,
                client,
                micros(record.received_at),
                record.protocol.as_str(),
                record.source.to_string(),
                record.local.to_string(),
                record.method,
                record.target,
                record.host,
                record.head,
                record.head_truncated,
                record.body,
                record.body_truncated,
                record.raw,
                digest.as_slice(),
                to_i64(size),
                record.sni,
                record.dns.as_ref().map(|d| d.name.as_str()),
                record.dns.as_ref().map(|d| d.qtype),
                record.dns.as_ref().map(|d| d.qclass),
                record.dns.as_ref().map(|d| d.transport.as_str()),
                record.note,
                record.no_request,
                record.source_verified(),
            ],
        )?;
        if !added {
            return dropped(ledger, &label, Recorded::StoreFull);
        }
        ledger.update(
            "UPDATE labels SET stored = stored + 1 WHERE label = ?1",
            [&label],
        )?;
        ledger.commit()?;
        self.interactions += 1;
        Ok(Recorded::Stored(id))
    }

    /// Counts a request from `source` that carried no known label, keeping
    /// the first [`UNMATCHED_KEEP`] bytes of the first one per address,
    /// charged against `cap` ([`Ledger`]), for at most
    /// [`UNMATCHED_SOURCES`] addresses.
    ///
    /// Only a verified source (`verified`, [`Record::source_verified`]) is
    /// counted here. An unverified one is [`Tallied::Unverified`] and
    /// writes nothing: a forged UDP source would otherwise take a row, and
    /// [`UNMATCHED_SOURCES`] forged ones every row, so that no genuine
    /// source's first request were kept (review th-3ducdw).
    ///
    /// # Errors
    ///
    /// SQLite's error.
    pub fn unmatched(
        &mut self,
        source: IpAddr,
        verified: bool,
        raw: &[u8],
        now: OffsetDateTime,
        cap: u64,
    ) -> Result<Tallied, StoreError> {
        if !verified {
            return Ok(Tallied::Unverified);
        }
        let source = source.to_canonical().to_string();
        let mut ledger = Ledger::begin(&mut self.conn, &mut self.bytes, cap)?;
        let counted = ledger.update(
            "UPDATE unmatched SET count = count + 1 WHERE source = ?1",
            [&source],
        )?;
        if counted == 1 {
            ledger.commit()?;
            return Ok(Tallied::Counted);
        }
        if self.unmatched_sources >= UNMATCHED_SOURCES {
            return Ok(Tallied::SourcesFull);
        }
        let first = raw.get(..UNMATCHED_KEEP).unwrap_or(raw);
        let size = u64::try_from(first.len())
            .unwrap_or(u64::MAX)
            .saturating_add(ROW_OVERHEAD);
        let added = ledger.insert(
            size,
            "INSERT INTO unmatched (source, count, first_at, first_raw, size) VALUES (?1, 1, ?2, ?3, ?4)",
            params![source, micros(now), first, to_i64(size)],
        )?;
        ledger.commit()?;
        if !added {
            return Ok(Tallied::StoreFull);
        }
        self.unmatched_sources += 1;
        Ok(if first.len() < raw.len() {
            Tallied::KeptCut
        } else {
            Tallied::Counted
        })
    }

    /// One page of `client`'s interactions, oldest first.
    ///
    /// # Errors
    ///
    /// SQLite's error.
    pub fn page(&self, client: i64, query: &Query) -> Result<wire::ListedPage, StoreError> {
        let mut sql = String::from(
            "SELECT id, label, received_at, protocol, source, local, method, target, host, head,
                head_truncated, body, body_truncated, length(raw), raw_sha256, sni, dns_name,
                dns_type, dns_class, dns_transport, note, no_request, source_verified
             FROM interactions WHERE client_id = ?",
        );
        let mut args: Vec<Value> = vec![Value::Integer(client)];
        if let Some(label) = query.label {
            sql.push_str(" AND label = ?");
            args.push(Value::Text(label.to_string()));
        }
        if let Some(since) = query.since {
            sql.push_str(" AND received_at >= ?");
            args.push(Value::Integer(micros(since)));
        }
        if let Some(until) = query.until {
            sql.push_str(" AND received_at < ?");
            args.push(Value::Integer(micros(until)));
        }
        if let Some(after) = query.after {
            sql.push_str(" AND id > ?");
            args.push(Value::Text(after.to_string()));
        }
        sql.push_str(" ORDER BY id LIMIT ?");
        args.push(Value::Integer(to_i64(query.limit as u64 + 1)));
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args), |r| {
            let text = |b: Vec<u8>| String::from_utf8_lossy(&b).into_owned();
            let digest: Vec<u8> = r.get(14)?;
            let dns = match r.get::<_, Option<String>>(16)? {
                Some(name) => {
                    let qtype: u16 = r.get(17)?;
                    Some(wire::DnsQuestion {
                        name,
                        qtype,
                        type_name: crate::dns::type_name(qtype),
                        qclass: r.get(18)?,
                        transport: r.get::<_, Option<String>>(19)?.unwrap_or_default(),
                    })
                }
                None => None,
            };
            let interaction = wire::Interaction {
                id: r.get(0)?,
                label: r.get(1)?,
                received_at: rfc3339(from_micros(r.get(2)?)),
                protocol: r.get(3)?,
                source: r.get(4)?,
                local: r.get(5)?,
                method: text(r.get(6)?),
                target: text(r.get(7)?),
                host: r.get::<_, Option<Vec<u8>>>(8)?.map(text),
                head: STANDARD.encode(r.get::<_, Vec<u8>>(9)?),
                head_truncated: r.get(10)?,
                body: STANDARD.encode(r.get::<_, Vec<u8>>(11)?),
                body_truncated: r.get(12)?,
                raw_len: to_u64(r.get(13)?),
                raw_sha256: crate::hex(&digest),
                sni: r.get(15)?,
                dns,
                note: r.get(20)?,
            };
            Ok(wire::Listed {
                interaction,
                no_request: r.get(21)?,
                source_verified: r.get(22)?,
            })
        })?;
        let mut interactions = rows.collect::<Result<Vec<_>, _>>()?;
        let next_after = if interactions.len() > query.limit {
            interactions.truncate(query.limit);
            interactions.last().map(|i| i.interaction.id.clone())
        } else {
            None
        };
        Ok(wire::ListedPage {
            interactions,
            next_after,
        })
    }

    /// The raw bytes of `client`'s interaction `id` and their stored
    /// SHA-256; `None` when there is no such interaction of this client.
    ///
    /// # Errors
    ///
    /// SQLite's error.
    pub fn raw(&self, client: i64, id: Ulid) -> Result<Option<RawExport>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT raw, raw_sha256 FROM interactions WHERE id = ?1 AND client_id = ?2",
                params![id.to_string(), client],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// What the store holds, for health.
    ///
    /// # Errors
    ///
    /// SQLite's error.
    pub fn usage(&self, cap: u64) -> Result<wire::StoreUse, StoreError> {
        let labels: i64 = self
            .conn
            .query_row("SELECT count(*) FROM labels", [], |r| r.get(0))?;
        Ok(wire::StoreUse {
            bytes: self.bytes,
            cap,
            interactions: self.interactions,
            labels: to_u64(labels),
            // The server's count, which health fills in.
            errors: 0,
        })
    }

    /// Distinct unmatched source addresses kept.
    #[must_use]
    pub const fn unmatched_sources(&self) -> u64 {
        self.unmatched_sources
    }

    /// A persistent counter.
    ///
    /// # Errors
    ///
    /// SQLite's error.
    pub fn counter(&self, name: &str) -> Result<u64, StoreError> {
        let v: Option<i64> = self
            .conn
            .query_row("SELECT value FROM counters WHERE name = ?1", [name], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(v.map_or(0, to_u64))
    }
}

/// Counts an interaction refused for `label` and commits.
fn dropped(ledger: Ledger<'_>, label: &str, outcome: Recorded) -> Result<Recorded, StoreError> {
    ledger.update(
        "UPDATE labels SET dropped = dropped + 1 WHERE label = ?1",
        [label],
    )?;
    ledger.commit()?;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http_record(label: Label, now: OffsetDateTime) -> Record {
        Record {
            label,
            received_at: now,
            source: "127.0.0.2:5353".parse().expect("addr"),
            local: "127.0.0.1:80".parse().expect("addr"),
            method: b"GET".to_vec(),
            target: b"/".to_vec(),
            host: None,
            head: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            head_truncated: false,
            body: Vec::new(),
            body_truncated: false,
            raw: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            protocol: Protocol::Http,
            sni: None,
            dns: None,
            note: None,
            no_request: false,
        }
    }

    fn dns_record(label: Label, now: OffsetDateTime, transport: crate::dns::Transport) -> Record {
        Record {
            label,
            method: Vec::new(),
            target: Vec::new(),
            head: Vec::new(),
            raw: vec![0; 12],
            protocol: Protocol::Dns,
            dns: Some(DnsFields {
                name: format!("{label}.oob.test"),
                qtype: 1,
                qclass: 1,
                transport,
            }),
            ..http_record(label, now)
        }
    }

    /// A bn-gwy8 (version 1), bn-bze7 (version 2) or bn-qmt1 (version 3)
    /// store opens as version 4, its rows kept: a row from before reads as
    /// a request (`no_request` false), its source verified unless it is a
    /// DNS query over UDP (bn-1at0), and a handshake-only row can be stored.
    #[test]
    fn version_1_2_and_3_stores_are_migrated() {
        use crate::dns::Transport;
        for from in [1_i64, 2, 3] {
            let dir = tempfile::tempdir().expect("tempdir");
            let data = dir.path().join("oob");
            let now = OffsetDateTime::now_utc();
            let mut store = Store::open(&data, true).expect("store");
            store.add_client("a", now).expect("client");
            let Minted::Label(label) = store.mint(1, None, now, u64::MAX).expect("mint") else {
                panic!("store full");
            };
            let bounds = Bounds {
                per_label: 10,
                cap: u64::MAX,
            };
            let mut old = vec![http_record(label, now)];
            // Version 1 had no DNS listener.
            if from >= 2 {
                old.push(dns_record(label, now, Transport::Udp));
                old.push(dns_record(label, now, Transport::Tcp));
            }
            for record in &old {
                assert!(matches!(
                    store.record(record, bounds),
                    Ok(Recorded::Stored(_))
                ));
            }
            drop(store);
            let conn = Connection::open(data.join(DB_FILE)).expect("db");
            let mut dropped = vec!["source_verified"];
            if from <= 2 {
                dropped.push("no_request");
            }
            if from == 1 {
                dropped.extend([
                    "sni",
                    "dns_name",
                    "dns_type",
                    "dns_class",
                    "dns_transport",
                    "note",
                ]);
            }
            for column in dropped {
                conn.execute_batch(&format!("ALTER TABLE interactions DROP COLUMN {column}"))
                    .expect("drop");
            }
            conn.pragma_update(None, "user_version", from)
                .expect("version");
            drop(conn);
            let mut store = Store::open(&data, false).expect("migrated");
            let version: i64 = store
                .conn
                .pragma_query_value(None, "user_version", |r| r.get(0))
                .expect("version");
            assert_eq!(version, 4, "from {from}");
            let record = Record {
                local: "127.0.0.1:443".parse().expect("addr"),
                method: Vec::new(),
                target: Vec::new(),
                head: Vec::new(),
                raw: Vec::new(),
                protocol: Protocol::Https,
                sni: Some(format!("{label}.oob.test")),
                no_request: true,
                ..http_record(label, now)
            };
            assert!(matches!(
                store.record(&record, bounds),
                Ok(Recorded::Stored(_))
            ));
            let page = store
                .page(
                    1,
                    &Query {
                        limit: 10,
                        ..Query::default()
                    },
                )
                .expect("page");
            let got: Vec<_> = page
                .interactions
                .iter()
                .map(|i| {
                    (
                        i.interaction.protocol.as_str(),
                        i.interaction.dns.as_ref().map(|d| d.transport.as_str()),
                        i.no_request,
                        i.source_verified,
                    )
                })
                .collect();
            let mut want = vec![("http", None, false, true)];
            if from >= 2 {
                want.push(("dns", Some("udp"), false, false));
                want.push(("dns", Some("tcp"), false, true));
            }
            want.push(("https", None, true, true));
            assert_eq!(got, want, "from {from}");
        }
    }

    /// Review th-3ducdw: forged UDP sources cannot take the unmatched
    /// table. Any number of unverified sources make no row; a genuine (TCP)
    /// source's first request is still kept after them, and counted again
    /// by address.
    #[test]
    fn unverified_sources_make_no_unmatched_row() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(&dir.path().join("oob"), true).expect("store");
        let now = OffsetDateTime::now_utc();
        for i in 0..=UNMATCHED_SOURCES {
            let forged = IpAddr::from(u32::try_from(0xc633_6400 + i).expect("ip").to_be_bytes());
            assert_eq!(
                store
                    .unmatched(forged, false, b"forged", now, u64::MAX)
                    .ok(),
                Some(Tallied::Unverified)
            );
        }
        assert_eq!(store.unmatched_sources(), 0);
        let rows: i64 = store
            .conn
            .query_row("SELECT count(*) FROM unmatched", [], |r| r.get(0))
            .expect("count");
        assert_eq!(rows, 0);
        let genuine: IpAddr = "203.0.113.9".parse().expect("ip");
        for _ in 0..2 {
            assert_eq!(
                store
                    .unmatched(genuine, true, b"GET / HTTP/1.1\r\n\r\n", now, u64::MAX)
                    .ok(),
                Some(Tallied::Counted)
            );
        }
        // The same address over UDP still makes nothing, not even a count.
        assert_eq!(
            store
                .unmatched(genuine, false, b"forged", now, u64::MAX)
                .ok(),
            Some(Tallied::Unverified)
        );
        let (count, first): (i64, Vec<u8>) = store
            .conn
            .query_row(
                "SELECT count, first_raw FROM unmatched WHERE source = ?1",
                [genuine.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("row");
        assert_eq!(
            (count, first.as_slice()),
            (2, &b"GET / HTTP/1.1\r\n\r\n"[..])
        );
        assert_eq!(store.unmatched_sources(), 1);
    }

    /// Every function in this file that writes to the database. Remote
    /// writes go through [`super::Ledger`] only; the rest are the local
    /// operator paths its docs name. A new writer must be added here, and so
    /// must decide which it is.
    #[test]
    fn only_the_ledger_and_operator_paths_write() {
        let source = include_str!("store.rs");
        let production = source
            .split("#[cfg(test)]\nmod tests")
            .next()
            .unwrap_or_default();
        let mut writers = Vec::new();
        let mut current = "";
        for line in production.lines() {
            let line = line.trim_start();
            for start in ["pub fn ", "fn ", "pub const fn ", "const fn "] {
                if let Some(rest) = line.strip_prefix(start) {
                    current = rest.split(['(', '<']).next().unwrap_or_default();
                }
            }
            let touches = [".execute(", "execute_batch(", ".prepare("]
                .iter()
                .any(|needle| line.contains(needle) && !line.contains("prepare_cached"));
            if touches && !writers.contains(&current) {
                writers.push(current);
            }
        }
        writers.sort_unstable();
        let mut known = [
            "open",          // operator: the schema
            "ensure_cert",   // operator: the API certificate
            "add_client",    // operator: client add
            "clients",       // read only (a prepared SELECT)
            "remove_client", // operator: client remove
            "insert",        // Ledger: the one charged row write
            "update",        // Ledger: fixed-size fields
            "count",         // Ledger: counters
            "page",          // read only (a prepared SELECT)
        ];
        known.sort_unstable();
        assert_eq!(writers, known);
    }
}
