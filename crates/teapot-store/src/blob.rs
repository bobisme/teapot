//! Blob store: captured bytes (bodies, WebSocket payloads, certificate chains),
//! content-addressed by BLAKE3 and stored once per hash however many messages
//! share them (plan 6.6).
//!
//! # Where bytes live
//!
//! - Up to [`INLINE_MAX`] (256 KiB): inline in the `blobs` row.
//! - Larger: a file `.teapot/blobs/<2 hex>/<62 hex>`, the hash's first two hex
//!   digits naming a fan-out directory (at most 256 of them) and the other 62
//!   naming the file. The row's `inline` column is NULL.
//!
//! # The invariant
//!
//! **A committed `blobs` row implies complete, correct bytes**: inline in the
//! row, or in a regular file at the hash's path, whose contents hash to the
//! row's key and whose length is the row's `size`. A crash at any point leaves
//! either no row, or a row and its whole file. Never a row without its file.
//!
//! It holds because of the write order, which the types enforce:
//!
//! 1. [`BlobWriter`] streams the body into memory, and once it outgrows the
//!    inline limit into a temporary file `blobs/tmp-<32 hex>` (created new, mode
//!    0600), hashing as it goes. [`BlobWriter::finish`] gives a [`PendingBlob`].
//! 2. [`BlobStore::make_durable`] takes a batch of pending blobs: it syncs every
//!    temporary file, renames each to its hash path (or, when that file already
//!    exists with the right size, keeps the existing one and removes the
//!    temporary: an existing hash is never rewritten), then syncs each fan-out
//!    directory that gained or kept an entry, and `blobs/` itself when a fan-out
//!    directory was created. Only then does it return a [`DurableBatch`].
//! 3. [`DurableBatch::insert`] inserts the `blobs` rows, in the caller's
//!    transaction, beside the rows that refer to them. Nothing else inserts
//!    `blobs` rows, and a `DurableBatch` can only come from step 2.
//!
//! A crash before step 3's commit leaves at most a temporary file or an
//! unreferenced blob file; start-up recovery (`crate::recovery`) removes both.
//! Syncs are per batch, so the writer (bn-2m6) batches them with its 50 ms
//! commit: one `make_durable` per commit.
//!
//! # Completeness
//!
//! A body may be huge or never end. The writer keeps at most the capture limit
//! ([`DEFAULT_CAPTURE_LIMIT`], 20 MiB) and only counts the rest, so
//! [`Captured::captured_len`] < [`Captured::observed_len`] and the completeness
//! is `truncated`. A body that ends early is stored as what arrived, marked
//! `interrupted`. Memory use is bounded by the inline limit plus one write
//! buffer, whatever the body's size.
//!
//! # Hostile project directories
//!
//! A project may come from someone else (plan 13). Paths are only ever built
//! from a 32-byte hash (never from text in the database); symbolic links under
//! `blobs/` are never followed (every file is checked with `lstat`, then opened
//! and checked again by device and inode, and every directory with `lstat`);
//! only names of exactly the expected hex form are touched.
//!
//! # Garbage collection
//!
//! [`BlobStore::collect_garbage`] deletes rows that nothing refers to
//! ([`UNREFERENCED_SQL`]) and then their files. When it runs is the disk
//! budget's decision (bn-ndu); backup pauses it (bn-287). It takes `&mut
//! BlobStore`, as `make_durable` does, and a [`DurableBatch`] borrows the store
//! until it is inserted, so a collection can never fall between "the file is
//! there, skip writing it" and "insert the row".
//!
//! Owner: bn-2qj.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions};
use std::io::{self, BufWriter, Read, Seek as _, SeekFrom, Write as _};
use std::marker::PhantomData;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior};
use teapot_core::flow::{Body, BodyHash, BodyRef, Completeness, Delivery};

use crate::progress::step;
use crate::project::ProjectDir;

/// Bodies up to this many bytes are stored inline in the `blobs` row; larger
/// ones are files (plan 6.6: "bodies over 256 KB").
pub const INLINE_MAX: u64 = 256 * 1024;

/// The default per-body capture limit (plan 6.6: "the 20 MB default cap").
/// Bytes beyond it are counted, not stored.
pub const DEFAULT_CAPTURE_LIMIT: u64 = 20 * 1024 * 1024;

/// The largest inline row [`BlobStore::open_blob`] will load. Inline rows are
/// at most [`INLINE_MAX`] when teapot writes them; a hostile database must not
/// make a read allocate without a bound.
pub const INLINE_READ_MAX: u64 = 16 * 1024 * 1024;

/// Size of the buffer between a [`BlobWriter`] and its temporary file, and of
/// the read buffer when re-hashing.
const IO_BUFFER: usize = 64 * 1024;

/// Hex digits in a fan-out directory name.
pub(crate) const FANOUT_DIGITS: usize = 2;
/// Hex digits in a blob file name (the rest of the 64).
pub(crate) const FILE_DIGITS: usize = 62;
/// Temporary files are `tmp-` and 32 hex digits, directly in `blobs/`.
pub(crate) const TEMP_PREFIX: &str = "tmp-";
const TEMP_DIGITS: usize = 32;

/// Where [`BlobStore`] puts the line between inline and file, and how much of a
/// body it keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobConfig {
    /// Captured bodies up to this length are inline.
    pub inline_max: u64,
    /// Bytes of one body kept; the rest are counted (`truncated`).
    pub capture_limit: u64,
}

impl Default for BlobConfig {
    fn default() -> Self {
        Self {
            inline_max: INLINE_MAX,
            capture_limit: DEFAULT_CAPTURE_LIMIT,
        }
    }
}

/// A step of the write order at which a crash can be simulated
/// ([`BlobStore::set_fault_hook`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FaultPoint {
    /// Temporary files written, not yet synced.
    BeforeFileSync,
    /// Temporary files synced, not yet renamed.
    BeforeRename,
    /// Renamed to their hash names, directories not yet synced.
    BeforeDirSync,
    /// Directories synced; no row inserted yet. The window between rename and
    /// commit.
    BeforeRows,
}

impl FaultPoint {
    /// Every point, in write order.
    pub const ALL: [Self; 4] = [
        Self::BeforeFileSync,
        Self::BeforeRename,
        Self::BeforeDirSync,
        Self::BeforeRows,
    ];
}

/// Called at each [`FaultPoint`]; returning `true` stops the write there as a
/// crash would: [`BlobError::Fault`] is returned and nothing is cleaned up.
pub type FaultHook = Arc<dyn Fn(FaultPoint) -> bool + Send + Sync>;

/// How a body ended, as the capture path saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyEnd {
    /// The framing said the body was over. Completeness is `complete`, or
    /// `truncated` when more was observed than the capture limit kept.
    Complete,
    /// The body ended early (peer closed or reset, teapot stopped).
    /// Completeness is `interrupted`, whether or not the limit was also
    /// reached: the stored prefix is less than the body either way, and
    /// `interrupted` says the observed length is not the whole body either.
    Interrupted,
}

/// What was captured of one body: its key and lengths. Recorded on the
/// message beside the hash (`messages.body_*`, `ws_messages.payload_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Captured {
    /// BLAKE3 hash of the captured bytes.
    pub hash: BodyHash,
    /// Bytes stored.
    pub captured_len: u64,
    /// Bytes seen on the wire, stored or not.
    pub observed_len: u64,
    /// Whether the stored bytes are the whole body.
    pub completeness: Completeness,
}

impl Captured {
    /// The flow model's body for these bytes.
    #[must_use]
    pub const fn to_body(&self, delivery: Delivery) -> Body {
        Body {
            content: BodyRef::Hash(self.hash),
            captured_len: self.captured_len,
            observed_len: Some(self.observed_len),
            completeness: self.completeness,
            delivery,
        }
    }
}

/// Why a blob could not be written or read. Every variant about one blob names
/// its hash.
#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    /// No `blobs` row has this hash.
    #[error("blob {hash}: not in the store")]
    NoRow {
        /// The hash asked for.
        hash: BodyHash,
    },
    /// The row says the bytes are a file, and the file is not there.
    #[error("blob {hash}: file {} is missing", path.display())]
    Missing {
        /// The hash.
        hash: BodyHash,
        /// Where the file should be.
        path: PathBuf,
    },
    /// The bytes are not the ones the row describes.
    #[error("blob {hash}: corrupt: {corruption}")]
    Corrupt {
        /// The hash.
        hash: BodyHash,
        /// What is wrong.
        corruption: Corruption,
    },
    /// A path under `blobs/` that must be a regular file or a directory is a
    /// symbolic link or something else. It is never followed.
    #[error("{} is not a {expected}; refusing to use it", path.display())]
    NotRegular {
        /// The path.
        path: PathBuf,
        /// "regular file" or "directory".
        expected: &'static str,
    },
    /// A file system operation failed.
    #[error("{}: {source}", path.display())]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
    /// No random name for a temporary file.
    #[error("cannot generate a temporary blob name: {0}")]
    Random(String),
    /// SQLite failed.
    #[error("blob store database: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A simulated crash ([`BlobStore::set_fault_hook`]).
    #[error("simulated stop at {0:?}")]
    Fault(FaultPoint),
}

/// How a blob's bytes differ from its row.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Corruption {
    /// The file or inline value has the wrong length.
    #[error("{found} bytes stored, the row says {expected}")]
    Size {
        /// The row's size.
        expected: u64,
        /// What is there.
        found: u64,
    },
    /// The bytes hash to something else.
    #[error("the bytes hash to {found}")]
    Hash {
        /// The hash of the bytes that are there.
        found: BodyHash,
    },
    /// An inline row larger than [`INLINE_READ_MAX`].
    #[error("an inline value of {0} bytes is larger than teapot writes")]
    InlineTooLarge(u64),
    /// The row's key is not 32 bytes.
    #[error("a row's hash is {0} bytes, not 32")]
    BadKey(usize),
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> BlobError + '_ {
    move |source| BlobError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Whether [`BlobStore::open_blob`] re-hashes the bytes before returning them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verify {
    /// Check only that the file is there with the right length.
    Length,
    /// Also hash the bytes and compare (reads a file twice).
    Rehash,
}

/// The blob directory of one project, and the one place that writes or
/// collects blobs.
///
/// One per engine, owned by the writer thread: [`Self::make_durable`] and
/// [`Self::collect_garbage`] take `&mut self`, so they are serialised. Readers
/// make their own with [`Self::open`] (creating one writes nothing).
pub struct BlobStore {
    dir: PathBuf,
    /// What `dir` goes through after [`Self::hold_dir`].
    held: Option<Arc<File>>,
    config: BlobConfig,
    fault: Option<FaultHook>,
}

impl fmt::Debug for BlobStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobStore")
            .field("dir", &self.dir)
            .field("config", &self.config)
            .field("fault", &self.fault.is_some())
            .finish_non_exhaustive()
    }
}

impl BlobStore {
    /// The blob store of `project`. Writes nothing; `blobs/` is created by
    /// [`ProjectDir::acquire`]. A missing `blobs/` is allowed (a read-only copy
    /// with no large bodies): reads of file blobs then fail with
    /// [`BlobError::Missing`] and writes with [`BlobError::Io`].
    ///
    /// # Errors
    ///
    /// [`BlobError::NotRegular`] when `blobs/` exists and is not a directory
    /// (a symbolic link included).
    pub fn open(project: &ProjectDir, config: BlobConfig) -> Result<Self, BlobError> {
        let dir = project.blobs_dir();
        match dir.symlink_metadata() {
            Ok(meta) if !meta.file_type().is_dir() => {
                return Err(BlobError::NotRegular {
                    path: dir,
                    expected: "directory",
                });
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&dir)(e)),
        }
        Ok(Self {
            dir,
            held: None,
            config,
            fault: None,
        })
    }

    /// Keeps to the `blobs/` that is there now, by its handle (bn-2025i): when
    /// another store takes its place, nothing is written or collected there.
    ///
    /// # Errors
    ///
    /// [`BlobError::Io`] when it cannot be opened.
    pub(crate) fn hold_dir(&mut self) -> Result<(), BlobError> {
        let held = File::open(&self.dir).map_err(io_err(&self.dir))?;
        // The dot: the directory itself, not the link to it.
        self.dir = PathBuf::from(format!("/proc/self/fd/{}/.", held.as_raw_fd()));
        self.held = Some(Arc::new(held));
        Ok(())
    }

    /// The `blobs/` directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The inline threshold and capture limit.
    #[must_use]
    pub const fn config(&self) -> BlobConfig {
        self.config
    }

    /// Installs a hook called at each step of the write order. For crash tests
    /// (here and bn-3g8): the hook returns `true` to stop at that step as a
    /// crash would, leaving every file where it is.
    pub fn set_fault_hook(&mut self, hook: FaultHook) {
        self.fault = Some(hook);
    }

    /// The file a file-backed blob is stored in: `blobs/<2 hex>/<62 hex>`.
    #[must_use]
    pub fn path_of(&self, hash: &BodyHash) -> PathBuf {
        let (fanout, file) = split_hex(hash);
        self.dir.join(fanout).join(file)
    }

    /// Starts capturing one body. Owned, so it can live as long as the body
    /// does; dropping it unfinished discards what it wrote.
    #[must_use]
    pub fn writer(&self) -> BlobWriter {
        BlobWriter {
            dir: self.dir.clone(),
            held: self.held.clone(),
            config: self.config,
            hasher: blake3::Hasher::new(),
            captured: 0,
            observed: 0,
            sink: Sink::Memory(Vec::new()),
        }
    }

    /// Step 2 of the write order: makes a batch of pending blobs durable under
    /// their hash names, so their rows may be committed.
    ///
    /// Each temporary file is synced and renamed to its hash path. When a
    /// regular file of the right length is already there, it is kept (synced,
    /// not rewritten) and the temporary removed; a file of the wrong length or
    /// a symbolic link at that name is replaced by the rename (which never
    /// follows it). Then every touched fan-out directory is synced, and
    /// `blobs/` when a fan-out directory was created.
    ///
    /// # Errors
    ///
    /// I/O errors (the batch's temporary files are removed), or
    /// [`BlobError::Fault`] from the fault hook (nothing is removed).
    pub fn make_durable(
        &mut self,
        pending: Vec<PendingBlob>,
    ) -> Result<DurableBatch<'_>, BlobError> {
        let mut blobs = Vec::with_capacity(pending.len());
        let mut files = Vec::new();
        for blob in pending {
            match blob.data {
                Data::Inline(bytes) => blobs.push(DurableBlob {
                    hash: blob.captured.hash,
                    size: blob.captured.captured_len,
                    inline: Some(bytes),
                }),
                Data::File(temp) => files.push((blob.captured, temp)),
            }
        }
        let result = self.persist_files(&mut files);
        if matches!(result, Err(BlobError::Fault(_))) {
            for (_, temp) in &mut files {
                temp.disarm();
            }
        }
        result?;
        blobs.extend(files.into_iter().map(|(captured, _)| DurableBlob {
            hash: captured.hash,
            size: captured.captured_len,
            inline: None,
        }));
        Ok(DurableBatch {
            blobs,
            _store: PhantomData,
        })
    }

    fn stop_at(&self, point: FaultPoint) -> Result<(), BlobError> {
        match &self.fault {
            Some(hook) if hook(point) => Err(BlobError::Fault(point)),
            _ => Ok(()),
        }
    }

    fn persist_files(&self, files: &mut [(Captured, TempFile)]) -> Result<(), BlobError> {
        if files.is_empty() {
            return self.stop_at(FaultPoint::BeforeRows);
        }
        self.stop_at(FaultPoint::BeforeFileSync)?;
        for (_, temp) in files.iter_mut() {
            temp.sync()?;
            step();
        }
        self.stop_at(FaultPoint::BeforeRename)?;
        let mut dirty = BTreeSet::new();
        let mut top_dirty = false;
        for (captured, temp) in files.iter_mut() {
            let (fanout, name) = split_hex(&captured.hash);
            let fanout_dir = self.dir.join(fanout);
            top_dirty |= ensure_dir(&fanout_dir)?;
            let target = fanout_dir.join(name);
            if existing_matches(&target, captured.captured_len)? {
                temp.remove()?;
            } else {
                fs::rename(&temp.path, &target).map_err(io_err(&target))?;
                temp.disarm();
            }
            dirty.insert(fanout_dir);
            step();
        }
        self.stop_at(FaultPoint::BeforeDirSync)?;
        for dir in &dirty {
            sync_dir(dir)?;
            step();
        }
        if top_dirty {
            sync_dir(&self.dir)?;
        }
        self.stop_at(FaultPoint::BeforeRows)
    }

    /// Writes one pending blob and commits its row on its own. For callers
    /// outside the writer's batching (tests, tools); the writer uses
    /// [`Self::make_durable`] and [`DurableBatch::insert`] inside its commit.
    ///
    /// # Errors
    ///
    /// As [`Self::make_durable`], and SQLite errors.
    pub fn store(
        &mut self,
        conn: &mut Connection,
        pending: PendingBlob,
        created_at: i64,
    ) -> Result<Captured, BlobError> {
        let captured = pending.captured;
        let batch = self.make_durable(vec![pending])?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        batch.insert(&tx, created_at)?;
        tx.commit()?;
        Ok(captured)
    }

    /// Opens a stored blob for reading, inline or file alike.
    ///
    /// # Errors
    ///
    /// [`BlobError::NoRow`], [`BlobError::Missing`], [`BlobError::Corrupt`]
    /// (wrong length; with [`Verify::Rehash`] also wrong hash),
    /// [`BlobError::NotRegular`] for a symbolic link, and I/O or SQLite
    /// errors. Never an empty reader in place of missing bytes.
    pub fn open_blob(
        &self,
        conn: &Connection,
        hash: &BodyHash,
        verify: Verify,
    ) -> Result<BlobReader, BlobError> {
        let row: Option<(i64, Option<i64>)> = conn
            .query_row(
                "SELECT size, length(inline) FROM blobs WHERE hash = ?1",
                [&hash.0[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((size, inline_len)) = row else {
            return Err(BlobError::NoRow { hash: *hash });
        };
        let size = u64::try_from(size).unwrap_or(0);
        let corrupt = |corruption| BlobError::Corrupt {
            hash: *hash,
            corruption,
        };
        if let Some(len) = inline_len {
            let len = u64::try_from(len).unwrap_or(0);
            if len > INLINE_READ_MAX {
                return Err(corrupt(Corruption::InlineTooLarge(len)));
            }
            if len != size {
                return Err(corrupt(Corruption::Size {
                    expected: size,
                    found: len,
                }));
            }
            let bytes: Vec<u8> = conn.query_row(
                "SELECT inline FROM blobs WHERE hash = ?1",
                [&hash.0[..]],
                |r| r.get(0),
            )?;
            if verify == Verify::Rehash {
                let found = BodyHash(*blake3::hash(&bytes).as_bytes());
                if found != *hash {
                    return Err(corrupt(Corruption::Hash { found }));
                }
            }
            return Ok(BlobReader {
                hash: *hash,
                len: size,
                remaining: size,
                inner: Inner::Inline(io::Cursor::new(bytes)),
            });
        }

        let path = self.path_of(hash);
        let (mut file, meta) = match self.open_stored(&path)? {
            Opened::File(file, meta) => (file, meta),
            Opened::Missing => return Err(BlobError::Missing { hash: *hash, path }),
            Opened::NotRegular => {
                return Err(BlobError::NotRegular {
                    path,
                    expected: "regular file",
                });
            }
        };
        if meta.len() != size {
            return Err(corrupt(Corruption::Size {
                expected: size,
                found: meta.len(),
            }));
        }
        if verify == Verify::Rehash {
            let found = hash_reader((&mut file).take(size)).map_err(io_err(&path))?;
            if found != *hash {
                return Err(corrupt(Corruption::Hash { found }));
            }
            file.seek(SeekFrom::Start(0)).map_err(io_err(&path))?;
        }
        Ok(BlobReader {
            hash: *hash,
            len: size,
            remaining: size,
            inner: Inner::File(file),
        })
    }

    /// Opens the file at `path` (a hash path) without following a symbolic
    /// link at it or at its fan-out directory.
    fn open_stored(&self, path: &Path) -> Result<Opened, BlobError> {
        for dir in [Some(self.dir.as_path()), path.parent()]
            .into_iter()
            .flatten()
        {
            match dir.symlink_metadata() {
                Ok(meta) if meta.file_type().is_dir() => {}
                Ok(_) => return Ok(Opened::NotRegular),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Opened::Missing),
                Err(e) => return Err(io_err(dir)(e)),
            }
        }
        open_no_follow(path).map_err(io_err(path))
    }

    /// Deletes up to `max` rows that nothing refers to ([`UNREFERENCED_SQL`]),
    /// commits, and then removes their files. A blob shared by several
    /// messages stays while any of them does. A crash after the commit leaves
    /// files with no row, which start-up recovery removes; a file is never
    /// removed while its row exists.
    ///
    /// Call from the thread that owns this store (the writer), under the
    /// engine lock. bn-ndu decides when; bn-287 pauses it during a backup.
    ///
    /// # Errors
    ///
    /// SQLite errors (nothing is deleted), or I/O errors removing a file (the
    /// rows are already gone; the file is left for recovery).
    pub fn collect_garbage(
        &mut self,
        conn: &mut Connection,
        max: u32,
    ) -> Result<GcReport, BlobError> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let victims: Vec<(Vec<u8>, i64, bool)> = {
            let mut stmt = tx.prepare(UNREFERENCED_SQL)?;
            let rows = stmt.query_map([max], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<Result<_, _>>()?
        };
        let mut report = GcReport::default();
        let mut files = Vec::new();
        {
            let mut delete = tx.prepare("DELETE FROM blobs WHERE hash = ?1")?;
            for (key, size, is_file) in &victims {
                delete.execute([key])?;
                report.rows_deleted += 1;
                report.bytes_freed += u64::try_from(*size).unwrap_or(0);
                if *is_file && let Ok(bytes) = <[u8; 32]>::try_from(key.as_slice()) {
                    files.push(BodyHash(bytes));
                }
            }
        }
        tx.commit()?;
        for hash in files {
            let path = self.path_of(&hash);
            match self.open_stored(&path)? {
                Opened::File(..) => {
                    fs::remove_file(&path).map_err(io_err(&path))?;
                    report.files_removed += 1;
                    step();
                }
                Opened::Missing | Opened::NotRegular => {}
            }
        }
        Ok(report)
    }
}

/// Rows of `blobs` that no message body, WebSocket payload or certificate
/// chain refers to: `(hash, size, is_file)`, at most `?1` of them. Uses the
/// partial indexes on each referring column.
pub const UNREFERENCED_SQL: &str = "\
SELECT b.hash, b.size, b.inline IS NULL FROM blobs AS b
WHERE NOT EXISTS (SELECT 1 FROM messages AS m WHERE m.body_hash = b.hash)
  AND NOT EXISTS (SELECT 1 FROM ws_messages AS w WHERE w.payload_hash = b.hash)
  AND NOT EXISTS (SELECT 1 FROM ws_messages AS w WHERE w.received_hash = b.hash)
  AND NOT EXISTS (SELECT 1 FROM flows AS f WHERE f.server_chain_hash = b.hash)
LIMIT ?1";

/// What [`BlobStore::collect_garbage`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GcReport {
    /// Rows deleted.
    pub rows_deleted: u64,
    /// Files removed.
    pub files_removed: u64,
    /// Sum of the deleted rows' sizes.
    pub bytes_freed: u64,
}

/// Captures one body: hashes it incrementally, keeps up to the capture limit,
/// counts the rest. Memory use is at most the inline limit plus a 64 KiB
/// write buffer, whatever the body's length.
pub struct BlobWriter {
    dir: PathBuf,
    held: Option<Arc<File>>,
    config: BlobConfig,
    hasher: blake3::Hasher,
    captured: u64,
    observed: u64,
    sink: Sink,
}

impl fmt::Debug for BlobWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobWriter")
            .field("captured", &self.captured)
            .field("observed", &self.observed)
            .field("spilled", &matches!(self.sink, Sink::File(_)))
            .finish_non_exhaustive()
    }
}

enum Sink {
    Memory(Vec<u8>),
    File(TempFile),
}

impl BlobWriter {
    /// Adds the next chunk of the body. Bytes past the capture limit are
    /// counted and dropped.
    ///
    /// # Errors
    ///
    /// I/O errors creating or writing the temporary file. The writer should
    /// then be dropped, which removes the file.
    pub fn write(&mut self, chunk: &[u8]) -> Result<(), BlobError> {
        let len = chunk.len() as u64;
        self.observed = self.observed.saturating_add(len);
        let room = self.config.capture_limit.saturating_sub(self.captured);
        let keep = usize::try_from(room.min(len)).unwrap_or(chunk.len());
        let Some(kept) = chunk.get(..keep).filter(|k| !k.is_empty()) else {
            return Ok(());
        };
        self.hasher.update(kept);
        self.captured += kept.len() as u64;
        match &mut self.sink {
            Sink::Memory(buf) if self.captured <= self.config.inline_max => {
                buf.extend_from_slice(kept);
            }
            Sink::Memory(buf) => {
                let mut temp = TempFile::create(&self.dir, self.held.clone())?;
                temp.write(buf)?;
                temp.write(kept)?;
                self.sink = Sink::File(temp);
            }
            Sink::File(temp) => temp.write(kept)?,
        }
        Ok(())
    }

    /// Bytes kept so far.
    #[must_use]
    pub const fn captured_len(&self) -> u64 {
        self.captured
    }

    /// Bytes seen so far.
    #[must_use]
    pub const fn observed_len(&self) -> u64 {
        self.observed
    }

    /// A copy of the bytes kept so far from offset `from`, at most `max` of
    /// them: what the writer keeps of a body that is still arriving (bn-2xer,
    /// `crate::writer`, "Live bodies"). Empty when `from` is at or past the
    /// end. Writing may go on afterwards.
    ///
    /// # Errors
    ///
    /// I/O errors flushing or reading the temporary file.
    pub fn read_captured(&mut self, from: u64, max: usize) -> Result<Vec<u8>, BlobError> {
        let len = self.captured.saturating_sub(from).min(max as u64);
        let len = usize::try_from(len).unwrap_or(max);
        match &mut self.sink {
            Sink::Memory(buf) => Ok(usize::try_from(from)
                .ok()
                .and_then(|start| buf.get(start..start.saturating_add(len)))
                .map_or_else(Vec::new, <[u8]>::to_vec)),
            Sink::File(temp) => temp.read_at(from, len),
        }
    }

    /// Ends the body. The result is not stored yet: pass it to
    /// [`BlobStore::make_durable`].
    ///
    /// # Errors
    ///
    /// I/O errors flushing the temporary file.
    pub fn finish(self, end: BodyEnd) -> Result<PendingBlob, BlobError> {
        let completeness = match end {
            BodyEnd::Interrupted => Completeness::Interrupted,
            BodyEnd::Complete if self.observed > self.captured => Completeness::Truncated,
            BodyEnd::Complete => Completeness::Complete,
        };
        let captured = Captured {
            hash: BodyHash(*self.hasher.finalize().as_bytes()),
            captured_len: self.captured,
            observed_len: self.observed,
            completeness,
        };
        let data = match self.sink {
            Sink::Memory(bytes) => Data::Inline(bytes),
            Sink::File(mut temp) => {
                temp.flush()?;
                Data::File(temp)
            }
        };
        Ok(PendingBlob { captured, data })
    }
}

/// A finished body whose bytes are not yet durable under its hash. Dropping
/// it removes its temporary file.
#[derive(Debug)]
pub struct PendingBlob {
    captured: Captured,
    data: Data,
}

impl PendingBlob {
    /// The body's hash and lengths.
    #[must_use]
    pub const fn captured(&self) -> &Captured {
        &self.captured
    }

    /// True when the bytes will be stored inline.
    #[must_use]
    pub const fn is_inline(&self) -> bool {
        matches!(self.data, Data::Inline(_))
    }
}

#[derive(Debug)]
enum Data {
    Inline(Vec<u8>),
    File(TempFile),
}

/// Blobs whose bytes are durable: their rows may now be inserted. Borrows the
/// store until [`Self::insert`], so no garbage collection can run in between.
#[derive(Debug)]
#[must_use = "the blobs have no rows until `insert` is called"]
pub struct DurableBatch<'s> {
    blobs: Vec<DurableBlob>,
    _store: PhantomData<&'s mut BlobStore>,
}

#[derive(Debug)]
struct DurableBlob {
    hash: BodyHash,
    size: u64,
    inline: Option<Vec<u8>>,
}

impl DurableBatch<'_> {
    /// Step 3 of the write order: inserts the rows, in the caller's
    /// transaction (which also inserts the rows that refer to them). A hash
    /// already present keeps its row.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn insert(self, conn: &Connection, created_at: i64) -> Result<(), BlobError> {
        let mut stmt = conn.prepare_cached(
            "INSERT INTO blobs (hash, size, inline, created_at) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (hash) DO NOTHING",
        )?;
        for blob in &self.blobs {
            let size = i64::try_from(blob.size).unwrap_or(i64::MAX);
            stmt.execute((&blob.hash.0[..], size, blob.inline.as_deref(), created_at))?;
            step();
        }
        Ok(())
    }

    /// Number of blobs in the batch.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.blobs.len()
    }

    /// True when the batch is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.blobs.is_empty()
    }
}

/// A stored blob being read. Yields exactly the row's `size` bytes; a file
/// that shrinks underneath gives an `UnexpectedEof` error naming the hash,
/// never a short body.
#[derive(Debug)]
pub struct BlobReader {
    hash: BodyHash,
    len: u64,
    remaining: u64,
    inner: Inner,
}

#[derive(Debug)]
enum Inner {
    Inline(io::Cursor<Vec<u8>>),
    File(File),
}

impl BlobReader {
    /// The blob's length.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// True for the empty blob.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The blob's hash.
    #[must_use]
    pub const fn hash(&self) -> &BodyHash {
        &self.hash
    }
}

impl Read for BlobReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let buf = &mut buf[..want];
        let n = match &mut self.inner {
            Inner::Inline(cursor) => cursor.read(buf)?,
            Inner::File(file) => file.read(buf)?,
        };
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("blob {}: {} bytes short", self.hash, self.remaining),
            ));
        }
        self.remaining -= n as u64;
        step();
        Ok(n)
    }
}

/// A temporary file in `blobs/`, removed on drop unless renamed (or disarmed
/// by a simulated crash).
#[derive(Debug)]
struct TempFile {
    path: PathBuf,
    /// Keeps the handle `path` may go through open.
    _held: Option<Arc<File>>,
    out: BufWriter<File>,
    armed: bool,
}

impl TempFile {
    fn create(dir: &Path, held: Option<Arc<File>>) -> Result<Self, BlobError> {
        let mut random = [0u8; TEMP_DIGITS / 2];
        getrandom::fill(&mut random).map_err(|e| BlobError::Random(e.to_string()))?;
        let mut name = String::with_capacity(TEMP_PREFIX.len() + TEMP_DIGITS);
        name.push_str(TEMP_PREFIX);
        push_hex(&mut name, &random);
        let path = dir.join(name);
        // create_new: O_EXCL, which also refuses a symbolic link at the name.
        // Readable too: the writer reads back a body still arriving
        // (`BlobWriter::read_captured`).
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(io_err(&path))?;
        // The umask can only remove bits; make it exactly 0600 regardless.
        file.set_permissions(Permissions::from_mode(0o600))
            .map_err(io_err(&path))?;
        Ok(Self {
            path,
            _held: held,
            out: BufWriter::with_capacity(IO_BUFFER, file),
            armed: true,
        })
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), BlobError> {
        self.out.write_all(bytes).map_err(io_err(&self.path))
    }

    fn flush(&mut self) -> Result<(), BlobError> {
        self.out.flush().map_err(io_err(&self.path))
    }

    /// `len` bytes from `offset`, after flushing what is buffered.
    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, BlobError> {
        use std::os::unix::fs::FileExt as _;
        self.flush()?;
        let mut buf = vec![0; len];
        self.out
            .get_ref()
            .read_exact_at(&mut buf, offset)
            .map_err(io_err(&self.path))?;
        Ok(buf)
    }

    fn sync(&mut self) -> Result<(), BlobError> {
        self.flush()?;
        self.out.get_ref().sync_all().map_err(io_err(&self.path))
    }

    fn remove(&mut self) -> Result<(), BlobError> {
        self.armed = false;
        fs::remove_file(&self.path).map_err(io_err(&self.path))
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// The result of opening a file under `blobs/` without following links.
pub(crate) enum Opened {
    File(File, Metadata),
    Missing,
    NotRegular,
}

/// Opens `path` for reading only if it is a regular file, not a symbolic link:
/// `lstat` first, then the opened file's device and inode must match, so a
/// link swapped in between is caught too.
pub(crate) fn open_no_follow(path: &Path) -> io::Result<Opened> {
    let before = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Opened::Missing),
        Err(e) => return Err(e),
    };
    if !before.file_type().is_file() {
        return Ok(Opened::NotRegular);
    }
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Opened::Missing),
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.dev() != before.dev() || meta.ino() != before.ino() {
        return Ok(Opened::NotRegular);
    }
    Ok(Opened::File(file, meta))
}

/// True when `target` is already a regular file of `size` bytes (it is then
/// synced, in case the process that renamed it stopped before syncing). A
/// directory at the name is an error; anything else is to be replaced.
fn existing_matches(target: &Path, size: u64) -> Result<bool, BlobError> {
    match target.symlink_metadata() {
        Ok(meta) if meta.file_type().is_dir() => Err(BlobError::NotRegular {
            path: target.to_owned(),
            expected: "regular file",
        }),
        Ok(meta) if meta.file_type().is_file() && meta.len() == size => {
            match open_no_follow(target).map_err(io_err(target))? {
                Opened::File(file, meta) if meta.len() == size => {
                    file.sync_all().map_err(io_err(target))?;
                    Ok(true)
                }
                _ => Ok(false),
            }
        }
        Ok(_) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err(target)(e)),
    }
}

/// Creates `dir` (a fan-out directory) mode 0700, or checks the existing one
/// is a real directory. True when it was created.
fn ensure_dir(dir: &Path) -> Result<bool, BlobError> {
    let created = match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(io_err(dir)(e)),
    };
    let meta = dir.symlink_metadata().map_err(io_err(dir))?;
    if !meta.file_type().is_dir() {
        return Err(BlobError::NotRegular {
            path: dir.to_owned(),
            expected: "directory",
        });
    }
    if created && meta.permissions().mode() & 0o7777 != 0o700 {
        fs::set_permissions(dir, Permissions::from_mode(0o700)).map_err(io_err(dir))?;
    }
    Ok(created)
}

/// Makes `dir`'s entries durable.
fn sync_dir(dir: &Path) -> Result<(), BlobError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io_err(dir))
}

/// The fan-out directory name and file name of a hash.
pub(crate) fn split_hex(hash: &BodyHash) -> (String, String) {
    let mut hex = hash.to_hex();
    let file = hex.split_off(FANOUT_DIGITS);
    (hex, file)
}

/// True when `name` is exactly `digits` lower-case hex digits.
pub(crate) fn is_hex(name: &str, digits: usize) -> bool {
    name.len() == digits && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// True when `name` is exactly a temporary file name this module makes.
pub(crate) fn is_temp_name(name: &str) -> bool {
    name.strip_prefix(TEMP_PREFIX)
        .is_some_and(|rest| is_hex(rest, TEMP_DIGITS))
}

/// The hash a fan-out directory and file name spell, when both are of the
/// exact form.
pub(crate) fn hash_from_names(fanout: &str, file: &str) -> Option<BodyHash> {
    if !is_hex(fanout, FANOUT_DIGITS) || !is_hex(file, FILE_DIGITS) {
        return None;
    }
    let mut hex = String::with_capacity(64);
    hex.push_str(fanout);
    hex.push_str(file);
    hex.parse().ok()
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
}

/// BLAKE3 of everything `reader` yields, in bounded memory.
pub(crate) fn hash_reader(mut reader: impl Read) -> io::Result<BodyHash> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; IO_BUFFER];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                step();
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(BodyHash(*hasher.finalize().as_bytes()))
}

#[cfg(test)]
pub(crate) mod tests;
