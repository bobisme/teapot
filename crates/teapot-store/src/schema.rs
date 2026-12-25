//! Versioned migrations.
//!
//! The schema version is SQLite's `PRAGMA user_version`: 0 for a database
//! with nothing in it, `n` after migration `n`. Migrations are forward-only:
//! each one runs in its own `BEGIN IMMEDIATE` transaction together with the
//! version bump, so a crash leaves the database at `n` or at `n + 1`, never in
//! between. A database newer than this build refuses to open.
//!
//! Version 1 is `sql/v1_core.sql` (bn-2my) followed by `sql/v1_fts.sql` (bn-2r0);
//! M1 shipped with it. Version 2 is `sql/v2_fts_detail.sql` (bn-3m0n: the
//! text index at FTS5 `detail = column`, indexed again from the data). A
//! change is a new entry at the end of [`MIGRATIONS`] and never an edit of an
//! old one.
//! Version 3 is `sql/v3_live_bodies.sql` (bn-2xer: pieces of bodies still
//! arriving).
//! Version 4 is `sql/v4_noise.sql` (bn-272e: the noise class of a flow).
//! Version 5 is `sql/v5_script_store.sql` (bn-1gbx: `t.store` of Lua
//! scripts, [`crate::script_store`]).
//! Version 6 is `sql/v6_m4.sql` (bn-1d7b: jobs, sessions, the site map,
//! parameters and authorization results; notes/m4-layout.md).
//! Version 7 is `sql/v7_m4_origins.sql` (bn-39r3: `sessions.origins`,
//! `sitemap_nodes.operation`).
//! Version 8 is `sql/v8_m5.sql` (bn-2qw2: findings, leads, endpoint tests,
//! fuzz results, the passive watermark, `flows.shape_key`, `params_group`;
//! notes/m5-layout.md).
//! Version 9 is `sql/v9_m6.sql`: shared M6 fields and tables.
//! Version 10 is `sql/v10_header_index.sql`: a shared header dictionary and
//! rebuilt URL index, preserving the body index.
//! Version 11 is `sql/v11_run_groups.sql` (bn-u4h5): caller run grouping on
//! referenced sends and jobs.
//! Version 12 is `sql/v12_authz_identity_partial.sql` (bn-28z2, review
//! cr-2htawl): the `authz_results.identity_partial` review flag (0 for the
//! rows already stored).
//! Version 13 is `sql/v13_api_docs.sql` (bn-3hnr, notes/m6-5-layout.md):
//! `api_documents`, `api_operations` and `api_parameters`, the API
//! descriptions `teapot api import` reads.
//! Version 14 is `sql/v14_run_baselines.sql` (bn-i3c1, notes/m6-5-layout.md):
//! `run_baselines` and `run_baseline_items`, the CI run baselines `teapot
//! baselines` saves and imports.
//! Version 15 is `sql/v15_oob.sql` (bn-a4rr, plan 9.12): `oob_labels` and
//! `oob_interactions`, the out-of-band labels this project minted and the
//! interactions `teapot oob poll` copied ([`crate::oob`]).
//! Version 16 is `sql/v16_oob_blind.sql` (bn-283t, plan 9.12): a check's
//! label keeps the caller's egress, the two clocks of the mint and the
//! finding a match records; `oob_sends` and `oob_verdicts` hold the sends
//! that carried it and the verdict on each of its interactions.
//! Version 17 is `sql/v17_oob_controls.sql` (bn-76hd, plan 9.12): the
//! verdict words of the path-fetch control and the window (`path-fetch`,
//! `control`, `no-control`, `after-window`), and `own-egress` renamed
//! `source-excluded`; `oob_verdicts` is made again with its rows.
//! Version 18 is `sql/v18_oob_fields.sql` (bn-gg3q, plan 9.12): the
//! interaction fields the server gives besides the HTTP request (the SNI,
//! the DNS question, the note, the handshake flags, whether the source is
//! verified) and a label's other callback names.
//! Version 19 is `sql/v19_oob_doubt.sql` (bn-9ys7f, plan 9.12): the
//! server's two times of a mint (`arrived_ns`, `replied_ns`) and a finding's
//! `doubt` (a path-fetch control called after the finding was decided),
//! a control label's `late_checked_ns` (its points' findings were searched
//! once) and the `oob_labels_control` index the search reads.
//! Version 20 is `sql/v20_oob_write_time.sql` (bn-bpe4, plan 9.12): a
//! blind send's write time (`oob_sends.written_ns`, NULL when unknown) and
//! the verdict word `write-unknown`; `oob_verdicts` is made again with its
//! rows.
//! Version 21 is `sql/v21_oob_doubt_source.sql` (bn-25qzi, plan 9.12):
//! a control's `doubt_source` (the interaction of its first `control`
//! verdict; filled from a v20 store's earliest) and the
//! `oob_labels_unpropagated` index of the called controls never searched.
//! Version 22 is `sql/v22_oob_identity.sql` (bn-3gsw1, plan 9.12): the
//! blind scans' identity brackets (`oob_sends.identity`, one per send that
//! carried a label) and a finding's doubt reasons `session-drift`,
//! `identity-probe-failed` and `identity-unread`; `findings.doubt` is made
//! again with its values.
//! Version 23 is `sql/v23_oob_write_began.sql` (bn-2xo4j, plan 9.12): a
//! blind send's write began time (`oob_sends.began_ns`), beside
//! `written_ns`, its end. A CHECK makes a send have both or neither; the
//! upgrade gives every send that has a `written_ns` that time as its
//! `began_ns`, the bound v22 judged before-send by (review cr-2z6m5q).
//! Version 24 is `sql/v24_body_text_full.sql` (bn-3mos,
//! notes/m6-5-fts-design.md): `body_text` at FTS5 `detail = full`, so a body
//! needle is an exact phrase. Its Rust step ([`Migration::rebuild`],
//! `crate::index::rebuild_body_text`) writes every indexed body's chunks
//! again from its blob in the same transaction, after checking the disk
//! budget ([`Context::space`]); until that transaction commits, the database
//! stays at version 23 with its old index.
//! Version 25 is `sql/v25_graphql_fields.sql` (bn-2nui7):
//! `sitemap_nodes.graphql_fields`, the root fields (`query user`) a GraphQL
//! node's requests selected, so an imported field is seen by the field a
//! request selected and not by its operation's name. A node stored before
//! it keeps NULL.
//! Version 26 is `sql/v26_ws_compression.sql` (bn-3s5la):
//! `ws_messages.compression` and `wire_len`, how a message was compressed on
//! the wire. A message stored before it keeps NULL: not known.
//! Version 27 is `sql/v27_passive_waiting.sql` (bn-3k31k): the flows the
//! passive runner has passed but not judged to the end.
//!
//! Migrations run only under the engine lock (plan 5.1): see
//! [`crate::project::ProjectDir::acquire`]. Every connection checks the result
//! with [`check`]: the version must be [`LATEST`] and the schema objects must
//! be exactly the ones the migrations make, so a project directory from
//! someone else cannot bring its own triggers or views (plan 13).
//!
//! Owner: bn-2my.

use std::sync::OnceLock;

use rusqlite::{Connection, Transaction, TransactionBehavior};

use crate::blob::BlobStore;

/// One migration: the SQL that takes the schema from `version - 1` to
/// `version`.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    /// The version after this migration.
    pub version: u32,
    /// SQL statements, run in order as one batch each.
    pub sql: &'static [&'static str],
    /// Rust work in the same transaction (version 24 fills the body text
    /// index again from the blobs). When set, it runs the SQL itself, when
    /// it is ready to (after measuring what the SQL drops).
    pub rebuild: Option<Rebuild>,
}

/// A migration's Rust step: runs inside the migration's transaction, before
/// the version bump, and runs the migration's SQL (`sql`, one batch each).
pub type Rebuild =
    fn(&Transaction<'_>, &Context<'_>, sql: &[&'static str]) -> Result<(), SchemaError>;

/// What a migration's Rust step may use besides the database.
///
/// The project's blobs, its disk budget and where to say how far it got.
/// [`migrate`] gives none (a database with no project, as in tests), so it
/// refuses a version 24 upgrade of a database with indexed body text
/// ([`SchemaError::NeedsBlobs`]); `ProjectDir::acquire` gives the blobs and
/// the budget, and the engine a progress report.
#[derive(Clone, Copy, Default)]
pub struct Context<'a> {
    /// The project's blob store, to read bodies stored as files.
    pub blobs: Option<&'a BlobStore>,
    /// The disk as measured before migrating, with the budget's limits.
    pub space: Option<Space>,
    /// Told what is being done: at the start of each migration, and how far
    /// a rebuild has got every few seconds and at its end.
    pub progress: Option<&'a dyn Fn(Progress)>,
}

impl std::fmt::Debug for Context<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("blobs", &self.blobs)
            .field("space", &self.space)
            .field("progress", &self.progress.is_some())
            .finish()
    }
}

/// What an upgrade of the project store is doing (bn-38jzk).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// The migration to `version` began. Its SQL can read a whole table.
    Migration {
        /// The version being made.
        version: u32,
        /// The version the upgrade ends at.
        last: u32,
    },
    /// Version 24 fills the body text index.
    Bodies {
        /// Bodies done.
        done: u64,
        /// Bodies in all.
        total: u64,
    },
    /// The upgrade is committed and moves from the WAL to the database file.
    Checkpoint,
}

impl std::fmt::Display for Progress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("upgrading the project store: ")?;
        match self {
            Self::Migration { version, last } => write!(f, "schema {version} of {last}"),
            Self::Bodies { done, total } => {
                write!(
                    f,
                    "rebuilding the body text index, {done} of {total} bodies"
                )
            }
            Self::Checkpoint => f.write_str("writing it to the database file"),
        }
    }
}

/// The disk before a migration, and the budget ([`crate::config::budget`])
/// it must stay within.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Space {
    /// Bytes the store uses (database, WAL, blobs).
    pub store_bytes: u64,
    /// Bytes free on the store's filesystem.
    pub free_bytes: u64,
    /// `budget.max-store-mib`, in bytes.
    pub max_store: u64,
    /// `budget.min-free-mib`, in bytes.
    pub min_free: u64,
}

/// Every migration, in order. Entry `i` has version `i + 1`.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        sql: &[
            include_str!("../sql/v1_core.sql"),
            include_str!("../sql/v1_fts.sql"),
        ],
        rebuild: None,
    },
    Migration {
        version: 2,
        sql: &[include_str!("../sql/v2_fts_detail.sql")],
        rebuild: None,
    },
    Migration {
        version: 3,
        sql: &[include_str!("../sql/v3_live_bodies.sql")],
        rebuild: None,
    },
    // M3 (notes/m3-layout.md): two bones add a migration. Whichever merges
    // first takes version 4; the other takes 5 after syncing (rename its
    // file and its `version`). Add yours under your own slot.
    // bn-272e: the flows noise column; old flows are classified once by the
    // engine at start-up (`writer::noise::backfill`), not in SQL.
    Migration {
        version: 4,
        sql: &[include_str!("../sql/v4_noise.sql")],
        rebuild: None,
    },
    // bn-1gbx: the script_store table (`vN_script_store.sql`).
    Migration {
        version: 5,
        sql: &[include_str!("../sql/v5_script_store.sql")],
        rebuild: None,
    },
    // M4 (notes/m4-layout.md): bn-1d7b wrote version 6 for every M4 table. A
    // bone that needs a further change takes the next version after syncing
    // (a new file and entry, never an edit of v6) and says so.
    // bn-1d7b: jobs, flows.job, sessions, session_secrets, sitemap_state,
    // sitemap_nodes, params, authz_results (tests/schema_m4.rs).
    Migration {
        version: 6,
        sql: &[include_str!("../sql/v6_m4.sql")],
        rebuild: None,
    },
    // bn-39r3 (lead decision): sessions.origins and sitemap_nodes.operation,
    // the one v7 file of M4 (tests/schema_v7.rs).
    Migration {
        version: 7,
        sql: &[include_str!("../sql/v7_m4_origins.sql")],
        rebuild: None,
    },
    // M5 (notes/m5-layout.md): bn-2qw2 wrote version 8 for every M5 table and
    // column. No M5 bone adds a version: one that needs a change edits
    // v8_m5.sql, only before the first release carrying version 8.
    // bn-2qw2: findings, finding_evidence, leads, lead_flows, lead_dismissals,
    // endpoint_tests, fuzz_results, passive_state, flows.shape_key,
    // sitemap_state.shape_backfill, params_group (tests/schema_m5.rs).
    // bn-1gah: send_refs (`requests send --ref`), added before any release
    // carried version 8.
    Migration {
        version: 8,
        sql: &[include_str!("../sql/v8_m5.sql")],
        rebuild: None,
    },
    // M6 (notes/m6-layout.md, bn-24ce): its single schema migration.
    Migration {
        version: 9,
        sql: &[include_str!("../sql/v9_m6.sql")],
        rebuild: None,
    },
    Migration {
        version: 10,
        sql: &[include_str!("../sql/v10_header_index.sql")],
        rebuild: None,
    },
    Migration {
        version: 11,
        sql: &[include_str!("../sql/v11_run_groups.sql")],
        rebuild: None,
    },
    // bn-28z2 (review cr-2htawl): authz_results.identity_partial.
    Migration {
        version: 12,
        sql: &[include_str!("../sql/v12_authz_identity_partial.sql")],
        rebuild: None,
    },
    // bn-3hnr (notes/m6-5-layout.md): api_documents, api_operations,
    // api_parameters (tests/schema_v13.rs).
    Migration {
        version: 13,
        sql: &[include_str!("../sql/v13_api_docs.sql")],
        rebuild: None,
    },
    // bn-i3c1 (notes/m6-5-layout.md): run_baselines, run_baseline_items
    // (tests/schema_v14.rs).
    Migration {
        version: 14,
        sql: &[include_str!("../sql/v14_run_baselines.sql")],
        rebuild: None,
    },
    // bn-a4rr (plan 9.12): oob_labels, oob_interactions (tests/schema_v15.rs).
    Migration {
        version: 15,
        sql: &[include_str!("../sql/v15_oob.sql")],
        rebuild: None,
    },
    // bn-283t (plan 9.12): the blind checks' label columns, oob_sends,
    // oob_verdicts (tests/schema_v16.rs).
    Migration {
        version: 16,
        sql: &[include_str!("../sql/v16_oob_blind.sql")],
        rebuild: None,
    },
    // bn-76hd (plan 9.12): the controls' and window's verdict words
    // (tests/schema_v17.rs).
    Migration {
        version: 17,
        sql: &[include_str!("../sql/v17_oob_controls.sql")],
        rebuild: None,
    },
    // bn-gg3q (plan 9.12): every interaction field and callback name the
    // server gives (tests/schema_v18.rs).
    Migration {
        version: 18,
        sql: &[include_str!("../sql/v18_oob_fields.sql")],
        rebuild: None,
    },
    // bn-9ys7f (plan 9.12): the mint's server times and a finding's doubt
    // (tests/schema_v19.rs).
    Migration {
        version: 19,
        sql: &[include_str!("../sql/v19_oob_doubt.sql")],
        rebuild: None,
    },
    // bn-bpe4 (plan 9.12): a blind send's write time and the verdict word
    // `write-unknown` (tests/schema_v20.rs).
    Migration {
        version: 20,
        sql: &[include_str!("../sql/v20_oob_write_time.sql")],
        rebuild: None,
    },
    // bn-25qzi (plan 9.12): a control's doubt source and the index of the
    // controls never searched (tests/schema_v21.rs).
    Migration {
        version: 21,
        sql: &[include_str!("../sql/v21_oob_doubt_source.sql")],
        rebuild: None,
    },
    // bn-3gsw1 (plan 9.12): the identity brackets and their doubt reasons
    // (tests/schema_v22.rs).
    Migration {
        version: 22,
        sql: &[include_str!("../sql/v22_oob_identity.sql")],
        rebuild: None,
    },
    // bn-2xo4j (plan 9.12): when a blind send's write began
    // (tests/schema_v23.rs).
    Migration {
        version: 23,
        sql: &[include_str!("../sql/v23_oob_write_began.sql")],
        rebuild: None,
    },
    // bn-3mos (notes/m6-5-fts-design.md): the body text index at FTS5
    // `detail = full`, filled again from the blobs (tests/schema_v24.rs).
    Migration {
        version: 24,
        sql: &[include_str!("../sql/v24_body_text_full.sql")],
        rebuild: Some(crate::index::rebuild_body_text),
    },
    // bn-2nui7: sitemap_nodes.graphql_fields, the root fields a GraphQL
    // node's requests selected (tests/schema_v25.rs).
    Migration {
        version: 25,
        sql: &[include_str!("../sql/v25_graphql_fields.sql")],
        rebuild: None,
    },
    // bn-3s5la: ws_messages.compression and wire_len, how a WebSocket
    // message was compressed as received (tests/schema_v26.rs).
    Migration {
        version: 26,
        sql: &[include_str!("../sql/v26_ws_compression.sql")],
        rebuild: None,
    },
    // bn-3k31k: passive_waiting, the flows to judge when they end.
    Migration {
        version: 27,
        sql: &[include_str!("../sql/v27_passive_waiting.sql")],
        rebuild: None,
    },
];

/// The schema version this build writes and reads.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the migration list is far shorter than u32::MAX"
)]
pub const LATEST: u32 = MIGRATIONS.len() as u32;

/// Why a schema could not be migrated or checked.
#[derive(Debug, thiserror::Error)]
pub enum SchemaError {
    /// The database was written by a newer teapot.
    #[error(
        "the project database is at schema version {found}, newer than this teapot ({latest}); upgrade teapot"
    )]
    TooNew {
        /// Version in the file.
        found: u32,
        /// Newest version this build knows.
        latest: u32,
    },
    /// The database is older than this build and was opened without the engine
    /// lock, so it cannot be migrated here.
    #[error(
        "the project database is at schema version {found} and needs migrating to {latest}; start the engine for this project once (`teapot proxy start`) to migrate it"
    )]
    NeedsMigration {
        /// Version in the file.
        found: u32,
        /// Version this build needs.
        latest: u32,
    },
    /// The database holds schema objects the migrations do not make, or lacks
    /// some they do: it was edited, or did not come from teapot.
    #[error("the project database schema is not teapot's: {detail}")]
    Unexpected {
        /// The first difference found.
        detail: String,
    },
    /// A migration list that does not count 1, 2, 3, ...
    #[error("migration list is out of order at version {0}")]
    BadList(u32),
    /// A migration that rebuilds an index from the blobs was run on a
    /// database alone ([`migrate`], [`apply`]), without the project's blob
    /// store. Nothing was changed: run it through `ProjectDir::acquire`.
    #[error(
        "upgrading the project database to schema version {version} rebuilds the body text index from the project's blobs, which this caller did not give; nothing was changed. Start the engine for the project (`teapot proxy start`) to upgrade it"
    )]
    NeedsBlobs {
        /// The version that needs them.
        version: u32,
    },
    /// A migration that rebuilds an index needs more disk than the budget
    /// leaves. Nothing was changed.
    #[error(
        "upgrading the project database to schema version {version} rebuilds the body text index and needs about {needed} bytes of disk, but the budget leaves {available} (budget.min-free-mib, budget.max-store-mib); nothing was changed. Free disk space or raise the limits, then start the engine again"
    )]
    NoSpace {
        /// The version that needs the space.
        version: u32,
        /// Bytes the rebuild may write: the new index, counted once in the
        /// WAL and once in the database.
        needed: u64,
        /// Bytes the budget leaves: the smaller of the free space above
        /// `min-free-mib` and the room below `max-store-mib`.
        available: u64,
    },
    /// SQLite failed.
    #[error("schema: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// What [`migrate`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Migrated {
    /// Version before.
    pub from: u32,
    /// Version after.
    pub to: u32,
}

/// The database's schema version (`PRAGMA user_version`).
///
/// # Errors
///
/// SQLite errors, or a negative version (which teapot never writes) as
/// [`SchemaError::Unexpected`].
pub fn version(conn: &Connection) -> Result<u32, SchemaError> {
    let raw: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    u32::try_from(raw).map_err(|_| SchemaError::Unexpected {
        detail: format!("user_version is {raw}"),
    })
}

/// Brings the database to [`LATEST`]. Call only under the engine lock.
///
/// # Errors
///
/// [`SchemaError::TooNew`] for a database from a newer teapot, or SQLite
/// errors; a failed migration is rolled back whole.
pub fn migrate(conn: &mut Connection) -> Result<Migrated, SchemaError> {
    apply(conn, MIGRATIONS)
}

/// [`migrate`] with the project's blobs and disk (`ProjectDir::acquire`).
///
/// # Errors
///
/// As [`migrate`], and [`SchemaError::NoSpace`] when a rebuild would cross
/// the disk budget.
pub fn migrate_with(conn: &mut Connection, context: &Context<'_>) -> Result<Migrated, SchemaError> {
    apply_with(conn, MIGRATIONS, context)
}

/// Applies `migrations` above the current version. [`migrate`] passes
/// [`MIGRATIONS`]; tests pass a longer list to exercise version `n` to `n + 1`.
///
/// # Errors
///
/// As [`migrate`], and [`SchemaError::BadList`] when the list does not count
/// from 1 without gaps.
pub fn apply(conn: &mut Connection, migrations: &[Migration]) -> Result<Migrated, SchemaError> {
    apply_with(conn, migrations, &Context::default())
}

/// [`apply`] with a [`Context`] for the migrations' Rust steps.
///
/// # Errors
///
/// As [`apply`] and [`migrate_with`].
pub fn apply_with(
    conn: &mut Connection,
    migrations: &[Migration],
    context: &Context<'_>,
) -> Result<Migrated, SchemaError> {
    for (i, migration) in migrations.iter().enumerate() {
        if usize::try_from(migration.version).ok() != Some(i + 1) {
            return Err(SchemaError::BadList(migration.version));
        }
    }
    let latest = migrations.last().map_or(0, |m| m.version);
    let from = version(conn)?;
    if from > latest {
        return Err(SchemaError::TooNew {
            found: from,
            latest,
        });
    }
    for migration in migrations.iter().filter(|m| m.version > from) {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Re-read inside the write transaction: a concurrent migrator that
        // ignored the engine lock must not make us apply a step twice.
        let now = version(&tx)?;
        if now >= migration.version {
            continue;
        }
        if let Some(progress) = context.progress {
            progress(Progress::Migration {
                version: migration.version,
                last: latest,
            });
        }
        if let Some(rebuild) = migration.rebuild {
            rebuild(&tx, context, migration.sql)?;
        } else {
            for sql in migration.sql {
                tx.execute_batch(sql)?;
            }
        }
        tx.pragma_update(None, "user_version", migration.version)?;
        tx.commit()?;
    }
    Ok(Migrated {
        from,
        to: version(conn)?,
    })
}

/// One schema object: type, name, table and SQL text.
type Object = (String, String, String, Option<String>);

/// Schema objects of `conn`, sorted, without SQLite's own (`sqlite_*`: the
/// statistics tables `ANALYZE` and `PRAGMA optimize` create, autoindexes,
/// `sqlite_sequence`).
fn objects(conn: &Connection) -> Result<Vec<Object>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT type, name, tbl_name, sql FROM sqlite_schema \
         WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY type, name",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    })?;
    rows.collect()
}

/// The objects a fresh database has after every migration, computed once per
/// process in memory.
fn expected() -> Result<&'static [Object], SchemaError> {
    static EXPECTED: OnceLock<Vec<Object>> = OnceLock::new();
    if let Some(found) = EXPECTED.get() {
        return Ok(found);
    }
    let mut conn = Connection::open_in_memory()?;
    migrate(&mut conn)?;
    let made = objects(&conn)?;
    Ok(EXPECTED.get_or_init(|| made))
}

/// Checks that the database is at [`LATEST`] and that its schema objects are
/// exactly the migrations' (same names, same SQL), so a hostile file cannot add
/// a trigger, a view or a changed table.
///
/// # Errors
///
/// [`SchemaError::TooNew`], [`SchemaError::NeedsMigration`] or
/// [`SchemaError::Unexpected`].
pub fn check(conn: &Connection) -> Result<(), SchemaError> {
    let found = version(conn)?;
    if found > LATEST {
        return Err(SchemaError::TooNew {
            found,
            latest: LATEST,
        });
    }
    if found < LATEST {
        return Err(SchemaError::NeedsMigration {
            found,
            latest: LATEST,
        });
    }
    let want = expected()?;
    let have = objects(conn)?;
    if have.as_slice() == want {
        return Ok(());
    }
    let detail = have
        .iter()
        .find(|o| !want.contains(o))
        .map(|(kind, name, ..)| format!("unexpected or changed {kind} {name:?}"))
        .or_else(|| {
            want.iter()
                .find(|o| !have.contains(o))
                .map(|(kind, name, ..)| format!("missing {kind} {name:?}"))
        })
        .unwrap_or_else(|| "objects differ".to_owned());
    Err(SchemaError::Unexpected { detail })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> Connection {
        let mut conn = Connection::open_in_memory().expect("open");
        conn.pragma_update(None, "foreign_keys", true).expect("fk");
        migrate(&mut conn).expect("migrate");
        conn
    }

    #[test]
    fn empty_database_migrates_to_latest() {
        let mut conn = Connection::open_in_memory().expect("open");
        assert_eq!(version(&conn).ok(), Some(0));
        let done = migrate(&mut conn).expect("migrate");
        assert_eq!(
            done,
            Migrated {
                from: 0,
                to: LATEST
            }
        );
        check(&conn).expect("check");
        // Running again is a no-op.
        let again = migrate(&mut conn).expect("again");
        assert_eq!(
            again,
            Migrated {
                from: LATEST,
                to: LATEST
            }
        );
    }

    #[test]
    fn version_one_has_the_documented_tables() {
        let mut conn = Connection::open_in_memory().expect("open");
        apply(&mut conn, &MIGRATIONS[..1]).expect("v1");
        for table in [
            "project",
            "blobs",
            "flows",
            "flow_tags",
            "messages",
            "ws_messages",
            "events",
        ] {
            let n: i64 = conn
                .query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = ?1",
                    [table],
                    |r| r.get(0),
                )
                .expect("count");
            assert_eq!(n, 1, "table {table}");
        }
        // Headers are a column, not rows: there is no headers table.
        let n: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name LIKE '%header%' AND type = 'table'",
                [],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(n, 0);
    }

    #[test]
    fn too_new_is_refused() {
        let mut conn = fresh();
        conn.pragma_update(None, "user_version", LATEST + 1)
            .expect("bump");
        assert!(matches!(
            migrate(&mut conn),
            Err(SchemaError::TooNew { found, .. }) if found == LATEST + 1
        ));
        assert!(matches!(check(&conn), Err(SchemaError::TooNew { .. })));
    }

    #[test]
    fn older_is_reported_by_check() {
        let conn = Connection::open_in_memory().expect("open");
        assert!(matches!(
            check(&conn),
            Err(SchemaError::NeedsMigration { found: 0, .. })
        ));
    }

    #[test]
    fn planted_trigger_is_detected() {
        let conn = fresh();
        conn.execute_batch(
            "CREATE TRIGGER evil AFTER INSERT ON flows BEGIN DELETE FROM events; END;",
        )
        .expect("trigger");
        let err = check(&conn).expect_err("must refuse");
        assert!(
            matches!(&err, SchemaError::Unexpected { detail } if detail.contains("evil")),
            "{err}"
        );
    }

    #[test]
    fn changed_table_is_detected() {
        let conn = fresh();
        conn.execute_batch("DROP INDEX flows_host").expect("drop");
        assert!(matches!(
            check(&conn),
            Err(SchemaError::Unexpected { detail }) if detail.contains("flows_host")
        ));
    }

    #[test]
    fn statistics_tables_are_allowed() {
        let conn = fresh();
        conn.execute_batch("ANALYZE").expect("analyze");
        check(&conn).expect("sqlite_stat1 is SQLite's own");
    }

    #[test]
    fn list_must_count_from_one() {
        let mut conn = Connection::open_in_memory().expect("open");
        let bad = [Migration {
            version: 2,
            sql: &[""],
            rebuild: None,
        }];
        assert!(matches!(
            apply(&mut conn, &bad),
            Err(SchemaError::BadList(2))
        ));
    }

    /// Test-only version 2: a new column with a default, an index on it and a
    /// backfill from existing data.
    const V2: Migration = Migration {
        version: 2,
        sql: &[
            "ALTER TABLE flows ADD COLUMN in_scope INTEGER NOT NULL DEFAULT 0;
             CREATE INDEX flows_in_scope ON flows (in_scope);
             UPDATE flows SET in_scope = 1 WHERE host = 'in.example';",
        ],
        rebuild: None,
    };

    /// Version 1 rows, the fixture the n to n + 1 test migrates.
    const V1_FIXTURE: &str = "
        INSERT INTO project (singleton, id, created_at)
            VALUES (1, '0123456789abcdef0123456789abcdef', 0);
        INSERT INTO blobs (hash, size, inline, created_at)
            VALUES (zeroblob(32), 2, x'6869', 0);
        INSERT INTO flows (id, state, origin, provenance, started_at, scheme, host, host_rev, port, method, path, status)
            VALUES (1, 'complete', 'proxy', 'relayed', 10, 'https', 'in.example', 'elpmaxe.ni', 443, 'GET', '/', 200),
                   (2, 'error', 'replay', 'originated', 20, 'http', 'out.example', 'elpmaxe.tuo', 80, 'POST', '/x', NULL);
        INSERT INTO messages (flow_id, kind, method, target, version, headers, raw_head, started_at,
                              body_hash, body_captured, body_observed, body_completeness, body_delivery)
            VALUES (1, 'request', x'474554', x'2f', x'485454502f312e31', x'0100', x'', 10,
                    zeroblob(32), 2, 2, 'complete', 'buffered');
        INSERT INTO flow_tags (flow_id, tag) VALUES (1, 'todo');
        INSERT INTO events (at, command, client, destructive, confirmation, exit_code) VALUES (5, 'proxy.start', 'cli', 1, 'none', 0);
    ";

    #[test]
    fn version_ten_rebuilds_url_and_header_coverage_without_touching_bodies() {
        let mut conn = Connection::open_in_memory().expect("open");
        conn.pragma_update(None, "foreign_keys", true).expect("fk");
        apply(&mut conn, &MIGRATIONS[..9]).expect("v9");
        conn.execute_batch(V1_FIXTURE).expect("capture rows");
        conn.execute_batch(
            "INSERT INTO flow_text (rowid, url, req_headers, res_headers)
                 VALUES (1, 'https://in.example/', 'old-header', '');
             INSERT INTO body_index (id, hash, coding, state, text_len, chunks)
                 VALUES (8, zeroblob(32), '', 'partial', 37, 1);
             INSERT INTO body_text (rowid, text) VALUES (8388608, 'retained body text');
             INSERT INTO body_links (flow_id, kind, body_id) VALUES (1, 'request', 8);
             UPDATE index_state SET watermark = 2;
             INSERT INTO index_waiting (flow_id) VALUES (2);
             CREATE TABLE header_links (force_migration_failure INTEGER);",
        )
        .expect("old index and late migration fault");
        let count =
            |db: &Connection, sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).expect(sql);
        assert!(migrate(&mut conn).is_err());
        assert_eq!(version(&conn).expect("version"), 9);
        assert_eq!(count(&conn, "SELECT watermark FROM index_state"), 2);
        assert_eq!(count(&conn, "SELECT count(*) FROM index_waiting"), 1);
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM flow_text WHERE flow_text MATCH 'old'"
            ),
            1
        );
        conn.execute_batch("DROP TABLE header_links")
            .expect("fault cleared");

        assert_eq!(
            apply(&mut conn, &MIGRATIONS[..10]).expect("v10"),
            Migrated { from: 9, to: 10 }
        );
        let mut clean = Connection::open_in_memory().expect("clean v10");
        apply(&mut clean, &MIGRATIONS[..10]).expect("fresh v10");
        assert_eq!(
            objects(&conn).expect("upgraded objects"),
            objects(&clean).expect("fresh objects"),
            "the v9 upgrade and fresh v10 schema must match"
        );
        assert_eq!(
            apply(&mut conn, &MIGRATIONS[..10]).expect("repeat"),
            Migrated { from: 10, to: 10 }
        );
        for table in [
            "index_waiting",
            "flow_text",
            "header_lines",
            "header_links",
            "header_text",
        ] {
            assert_eq!(
                count(&conn, &format!("SELECT count(*) FROM {table}")),
                0,
                "{table}"
            );
        }
        assert_eq!(count(&conn, "SELECT watermark FROM index_state"), 0);
        assert_eq!(count(&conn, "SELECT count(*) FROM flows"), 2);
        for table in ["messages", "flow_tags", "blobs", "events"] {
            assert_eq!(
                count(&conn, &format!("SELECT count(*) FROM {table}")),
                1,
                "{table}"
            );
        }
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM body_index WHERE id = 8 AND chunks = 1 AND state = 'partial'"
            ),
            1
        );
        assert_eq!(
            count(&conn, "SELECT body_id FROM body_links WHERE flow_id = 1"),
            8
        );
        assert_eq!(
            count(
                &conn,
                "SELECT rowid FROM body_text WHERE body_text MATCH 'ret'"
            ),
            8_388_608
        );
        assert_eq!(
            count(&conn, "SELECT count(*) FROM pragma_foreign_key_check"),
            0
        );
    }

    /// bn-3m0n: a project at version 1 (phrase-capable text index, indexed
    /// up to flow 2) migrates to version 2: the data stays, the text index is
    /// empty and starts again from flow 0, the tables are `detail = column`,
    /// and deleting a flow or a body still empties its index rows.
    #[test]
    fn version_two_rebuilds_the_text_index_and_keeps_the_data() {
        let mut conn = Connection::open_in_memory().expect("open");
        conn.pragma_update(None, "foreign_keys", true).expect("fk");
        apply(&mut conn, &MIGRATIONS[..1]).expect("v1");
        conn.execute_batch(V1_FIXTURE).expect("fixture");
        conn.execute_batch(
            "INSERT INTO flow_text (rowid, url, req_headers, res_headers) VALUES (1, 'https://in.example/', 'host', '');
             INSERT INTO body_index (id, hash, coding, state, text_len, chunks)
                 VALUES (1, zeroblob(32), '', 'text', 2, 1);
             INSERT INTO body_text (rowid, text) VALUES (1048576, 'hi');
             INSERT INTO body_links (flow_id, kind, body_id) VALUES (1, 'request', 1);
             UPDATE index_state SET watermark = 2;
             INSERT INTO index_waiting (flow_id) VALUES (2);",
        )
        .expect("v1 index rows");
        // Version 1 answers a phrase query.
        let phrase = |conn: &Connection, table: &str, q: &str| {
            conn.query_row(
                &format!("SELECT count(*) FROM {table} WHERE {table} MATCH ?1"),
                [q],
                |r| r.get::<_, i64>(0),
            )
        };
        assert_eq!(phrase(&conn, "flow_text", "\"in.example\"").ok(), Some(1));

        // Test the v2 migration's own table layout independently of later
        // migrations.
        assert_eq!(
            apply(&mut conn, &MIGRATIONS[..2]).expect("v2"),
            Migrated { from: 1, to: 2 }
        );

        let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).expect(sql) };
        // The data stays.
        assert_eq!(count("SELECT count(*) FROM flows"), 2);
        assert_eq!(count("SELECT count(*) FROM messages"), 1);
        assert_eq!(count("SELECT count(*) FROM flow_tags"), 1);
        assert_eq!(count("SELECT count(*) FROM blobs"), 1);
        // The index starts again.
        assert_eq!(count("SELECT watermark FROM index_state"), 0);
        for table in [
            "index_waiting",
            "body_index",
            "body_links",
            "flow_text",
            "body_text",
        ] {
            assert_eq!(
                count(&format!("SELECT count(*) FROM {table}")),
                0,
                "{table}"
            );
        }
        // No positions: a phrase is refused, the AND of trigrams works.
        let refused = phrase(&conn, "flow_text", "\"in.example\"").expect_err("phrase");
        assert!(refused.to_string().contains("phrase queries"), "{refused}");
        conn.execute_batch(
            "INSERT INTO flow_text (rowid, url, req_headers, res_headers) VALUES (1, 'https://in.example/', 'host', '');
             INSERT INTO body_index (id, hash, coding, state, text_len, chunks)
                 VALUES (1, zeroblob(32), '', 'text', 2, 1);
             INSERT INTO body_text (rowid, text) VALUES (1048576, 'hello');",
        )
        .expect("v2 index rows");
        assert_eq!(
            phrase(&conn, "flow_text", "\"in.\" AND \".ex\"").ok(),
            Some(1)
        );
        assert_eq!(
            phrase(&conn, "flow_text", "{url} : (\"in.\" AND \".ex\")").ok(),
            Some(1)
        );
        assert_eq!(
            phrase(&conn, "flow_text", "{req_headers} : \"in.\"").ok(),
            Some(0)
        );
        assert_eq!(
            phrase(&conn, "body_text", "\"hel\" AND \"llo\"").ok(),
            Some(1)
        );
        // The merge setting is stored with the table.
        for table in ["flow_text", "body_text"] {
            assert_eq!(
                count(&format!(
                    "SELECT v FROM {table}_config WHERE k = 'automerge'"
                )),
                8,
                "{table}"
            );
        }
        // The forget triggers still work.
        conn.execute_batch("DELETE FROM flows WHERE id = 1")
            .expect("delete flow");
        assert_eq!(count("SELECT count(*) FROM flow_text"), 0);
        conn.execute_batch("DELETE FROM body_index WHERE id = 1")
            .expect("delete body");
        assert_eq!(
            phrase(&conn, "body_text", "\"hel\" AND \"llo\"").ok(),
            Some(0)
        );
    }

    #[test]
    fn migration_n_to_n_plus_one_keeps_data() {
        let mut conn = Connection::open_in_memory().expect("open");
        conn.pragma_update(None, "foreign_keys", true).expect("fk");
        let v1 = &MIGRATIONS[..1];
        assert_eq!(
            apply(&mut conn, v1).expect("v1"),
            Migrated { from: 0, to: 1 }
        );
        conn.execute_batch(V1_FIXTURE).expect("fixture");

        let list = [MIGRATIONS[0], V2];
        assert_eq!(
            apply(&mut conn, &list).expect("v2"),
            Migrated { from: 1, to: 2 }
        );
        let rows: Vec<(i64, String, i64)> = conn
            .prepare("SELECT id, host, in_scope FROM flows ORDER BY id")
            .expect("prepare")
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        assert_eq!(
            rows,
            [
                (1, "in.example".to_owned(), 1),
                (2, "out.example".to_owned(), 0)
            ]
        );
        let (tags, events, body): (i64, i64, Vec<u8>) = conn
            .query_row(
                "SELECT (SELECT count(*) FROM flow_tags), (SELECT count(*) FROM events),
                        (SELECT inline FROM blobs b JOIN messages m ON m.body_hash = b.hash)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("counts");
        assert_eq!((tags, events, body.as_slice()), (1, 1, &b"hi"[..]));
        // Applying the same list again does nothing.
        assert_eq!(
            apply(&mut conn, &list).expect("again"),
            Migrated { from: 2, to: 2 }
        );
    }

    #[test]
    fn failed_migration_rolls_back_whole() {
        let mut conn = Connection::open_in_memory().expect("open");
        apply(&mut conn, &MIGRATIONS[..1]).expect("v1");
        let broken = Migration {
            version: 2,
            sql: &["ALTER TABLE flows ADD COLUMN extra INTEGER;", "NOT SQL"],
            rebuild: None,
        };
        assert!(apply(&mut conn, &[MIGRATIONS[0], broken]).is_err());
        assert_eq!(version(&conn).ok(), Some(1));
        let extra: i64 = conn
            .query_row(
                "SELECT count(*) FROM pragma_table_info('flows') WHERE name = 'extra'",
                [],
                |r| r.get(0),
            )
            .expect("info");
        assert_eq!(extra, 0);
    }

    #[test]
    fn shared_blob_cannot_be_deleted_while_referenced() {
        let conn = fresh();
        conn.execute_batch(V1_FIXTURE).expect("fixture");
        assert!(conn.execute("DELETE FROM blobs", []).is_err());
        conn.execute("DELETE FROM flows WHERE id = 1", [])
            .expect("delete flow");
        // Messages went with the flow; now the blob is unreferenced.
        conn.execute("DELETE FROM blobs", []).expect("delete blob");
    }

    #[test]
    fn flow_ids_are_never_reused() {
        let conn = fresh();
        conn.execute_batch(V1_FIXTURE).expect("fixture");
        conn.execute("DELETE FROM flows WHERE id = 2", [])
            .expect("delete");
        conn.execute(
            "INSERT INTO flows (state, origin, provenance, started_at) VALUES ('live', 'proxy', 'relayed', 30)",
            [],
        )
        .expect("insert");
        assert_eq!(conn.last_insert_rowid(), 3);
    }
}
