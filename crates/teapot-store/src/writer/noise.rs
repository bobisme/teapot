//! Noise classification in the writer (plan 4, 6.6; bn-272e).
//!
//! The writer is the one place every flow's facts meet: the destination (at
//! the start or in a [`crate::record::FlowUpdate`]), the request head (method,
//! path) and the response head (content type), whatever produced the flow
//! (proxy, replay, import). So the class is computed here, each time one of
//! those facts is stored, and written to `flows.noise` in the same
//! transaction. A flow therefore has a class as soon as it has a host, and the
//! class firms up as the heads arrive (a `404` page at `/logo.png` is `static`
//! until its response says `text/html`).
//!
//! The classifier is a [`NoiseSource`] the engine puts in the [`NoiseSlot`]
//! (the bundled list, `[noise]` from `config.toml` and the scope in force).
//! A slot nobody filled classifies with the bundled list and no scope, so an
//! import or a test with no engine still gets classes.
//!
//! # Flows from before version 4
//!
//! Their `noise` is NULL ("not classified"), and readers treat NULL as
//! `none`. [`backfill`] gives them a class once: the engine calls it at start,
//! under its lock, with the same source new flows get (so a flow is classed by
//! the `[noise]` and scope of the engine that first starts over it). It only
//! fills NULL: a later change of `[noise]` or of the scope does not
//! reclassify stored flows.
//!
//! Owner: bn-272e.

use std::sync::{Arc, LazyLock, PoisonError, RwLock};

use rusqlite::Connection;
use teapot_core::noise::{NoiseClass, NoiseInput, NoiseRules, NoiseSource};

use crate::lock::EngineLock;
use crate::open::{self, OpenError};
use crate::project::ProjectDir;

/// Where the engine puts the classifier the writer uses. Clones share the
/// slot.
#[derive(Clone, Default)]
pub struct NoiseSlot {
    source: Arc<RwLock<Option<Arc<dyn NoiseSource>>>>,
}

impl std::fmt::Debug for NoiseSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseSlot")
            .field("set", &self.current().is_some())
            .finish()
    }
}

impl NoiseSlot {
    /// Makes `source` the classifier from the next record on.
    pub fn set(&self, source: Arc<dyn NoiseSource>) {
        *self.source.write().unwrap_or_else(PoisonError::into_inner) = Some(source);
    }

    fn current(&self) -> Option<Arc<dyn NoiseSource>> {
        self.source
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The class of `input`: the engine's source, else the bundled list.
    #[must_use]
    pub fn classify(&self, input: &NoiseInput<'_>) -> NoiseClass {
        static BUNDLED: LazyLock<NoiseRules> = LazyLock::new(NoiseRules::default);
        self.current()
            .map_or_else(|| BUNDLED.classify(input), |source| source.classify(input))
    }
}

/// The facts of a flow row the classifier reads.
type Facts = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn input(facts: &Facts) -> NoiseInput<'_> {
    NoiseInput {
        method: facts.1.as_deref(),
        host: facts.0.as_deref(),
        path: facts.2.as_deref(),
        content_type: facts.3.as_deref(),
        in_scope: false,
    }
}

/// Classifies flow `id` from what its row holds now, and stores the class
/// when it differs from the stored one. One cached read and, only on a
/// change, one cached write.
///
/// # Errors
///
/// SQLite errors.
pub(super) fn reclassify(
    conn: &Connection,
    slot: &NoiseSlot,
    id: i64,
) -> Result<(), rusqlite::Error> {
    let row: Option<(Facts, Option<String>)> = {
        let mut stmt = conn.prepare_cached(
            "SELECT host, method, path, res_content_type, noise FROM flows WHERE id = ?1",
        )?;
        let mut rows = stmt.query([id])?;
        match rows.next()? {
            Some(r) => Some(((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?), r.get(4)?)),
            None => None,
        }
    };
    let Some((facts, stored)) = row else {
        return Ok(());
    };
    let class = slot.classify(&input(&facts));
    if stored.as_deref() != Some(class.as_str()) {
        conn.prepare_cached("UPDATE flows SET noise = ?2 WHERE id = ?1")?
            .execute((id, class.as_str()))?;
    }
    Ok(())
}

/// Why [`backfill`] failed.
#[derive(Debug, thiserror::Error)]
pub enum BackfillError {
    /// The write connection did not open.
    #[error(transparent)]
    Open(#[from] OpenError),
    /// SQLite failed.
    #[error("noise backfill: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Flows classified per transaction.
const BATCH: i64 = 5_000;

/// Gives every flow with no class (written before schema version 4) one, with
/// `source`, and returns how many it classified.
///
/// Runs under the engine lock, before the writer starts, in transactions of a
/// few thousand rows. Safe to run again after a failure (it only touches
/// NULL), and a no-op once done.
///
/// # Errors
///
/// [`BackfillError`]: the connection, or SQLite. Rows already classified stay
/// classified.
pub fn backfill(
    project: &ProjectDir,
    lock: &EngineLock,
    source: &dyn NoiseSource,
) -> Result<u64, BackfillError> {
    let mut conn = open::open_write(project, lock)?;
    backfill_connection(&mut conn, source)
}

pub(crate) fn backfill_connection(
    conn: &mut Connection,
    source: &dyn NoiseSource,
) -> Result<u64, BackfillError> {
    let mut done = 0_u64;
    loop {
        let tx = conn.transaction()?;
        let rows: Vec<(i64, Facts)> = {
            let mut stmt = tx.prepare_cached(
                "SELECT id, host, method, path, res_content_type FROM flows \
                 WHERE noise IS NULL ORDER BY id LIMIT ?1",
            )?;
            let mapped = stmt.query_map([BATCH], |r| {
                Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            })?;
            mapped.collect::<Result<_, _>>()?
        };
        if rows.is_empty() {
            return Ok(done);
        }
        {
            let mut set = tx.prepare_cached("UPDATE flows SET noise = ?2 WHERE id = ?1")?;
            for (id, facts) in &rows {
                set.execute((id, source.classify(&input(facts)).as_str()))?;
            }
        }
        tx.commit()?;
        done += rows.len() as u64;
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use teapot_core::flow::{
        Destination, FlowId, FlowState, Headers, HttpVersion, Origin, Provenance, RequestLine,
        Scheme, StatusLine, WireBytes,
    };
    use teapot_core::noise::NoiseRules;
    use time::OffsetDateTime;

    use super::*;
    use crate::blob::BlobConfig;
    use crate::filter_sql::compile;
    use crate::query::{FlowReader, ListOptions, Order};
    use crate::queue::{MarkState, Sender};
    use crate::record::{
        FlowEnd, FlowStart, FlowUpdate, MessageHead, MessageKind, Record, StartLine,
    };
    use crate::schema::{self, MIGRATIONS};
    use crate::writer::{Writer, WriterConfig};

    fn at() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_763_500_000)
    }

    fn start(host: Option<&str>) -> FlowStart {
        FlowStart {
            http_version: None,
            h2_stream: None,
            origin: Origin::Proxy,
            provenance: Provenance::Relayed,
            parent: None,
            started_at: at(),
            destination: host.map(|h| Destination {
                scheme: Scheme::Https,
                host: h.to_owned(),
                port: 443,
            }),
            connection: Box::default(),
        }
    }

    fn request(flow: FlowId, method: &str, target: &str) -> Record {
        Record::Head(Box::new(MessageHead {
            flow,
            kind: MessageKind::Request,
            line: StartLine::Request(RequestLine {
                method: WireBytes::from(method),
                target: WireBytes::from(target),
                version: HttpVersion::Http11,
            }),
            headers: Headers::default(),
            raw_head: Vec::new(),
            anomalies: Vec::new(),
            started_at: at(),
            headers_done_at: None,
        }))
    }

    fn response(flow: FlowId, content_type: Option<&str>) -> Record {
        let mut headers = Headers::default();
        if let Some(ct) = content_type {
            headers.push("Content-Type", ct);
        }
        Record::Head(Box::new(MessageHead {
            flow,
            kind: MessageKind::Response,
            line: StartLine::Status(StatusLine {
                version: HttpVersion::Http11,
                status: 200,
                reason: WireBytes::from("OK"),
            }),
            headers,
            raw_head: Vec::new(),
            anomalies: Vec::new(),
            started_at: at(),
            headers_done_at: None,
        }))
    }

    fn finish(tx: &Sender, flow: FlowId) {
        tx.send_blocking(Record::FlowEnd(FlowEnd {
            flow,
            state: FlowState::Complete,
            ended_at: at(),
            error: None,
            tunnel: None,
        }))
        .expect("end");
    }

    fn committed(tx: &Sender) {
        let mark = tx.mark();
        let deadline = Instant::now() + Duration::from_secs(60);
        while mark.state() != MarkState::Committed {
            assert!(Instant::now() < deadline, "timed out waiting for a commit");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn class_of(dir: &ProjectDir, flow: FlowId) -> NoiseClass {
        FlowReader::open(dir)
            .expect("reader")
            .get(flow)
            .expect("get")
            .expect("exists")
            .annotations
            .noise
    }

    fn ids(dir: &ProjectDir, filter: &str) -> Vec<u64> {
        let filter = teapot_core::filter::parse(filter).expect("filter");
        let page = FlowReader::open(dir)
            .expect("reader")
            .list(
                &filter,
                &ListOptions {
                    order: Order::OldestFirst,
                    ..ListOptions::default()
                },
            )
            .expect("list");
        page.flows.iter().map(|f| f.id.0).collect()
    }

    /// A source with a fixed scope, as the engine's has the scope in force.
    #[derive(Debug)]
    struct Scoped(NoiseRules, &'static str);

    impl NoiseSource for Scoped {
        fn classify(&self, input: &NoiseInput<'_>) -> NoiseClass {
            self.0.classify(&NoiseInput {
                in_scope: input.host == Some(self.1),
                ..*input
            })
        }
    }

    #[test]
    fn the_writer_classifies_each_flow_as_its_heads_arrive() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("test").expect("acquire");
        let writer = Writer::start(
            &dir,
            &acquired.lock,
            WriterConfig {
                batch_window: Duration::from_millis(5),
                ..WriterConfig::default()
            },
            BlobConfig::default(),
        )
        .expect("start");
        let tx = writer.sender();
        let flow = |host: Option<&str>, method: &str, target: &str, ct: Option<&str>| {
            let id = tx.start_flow_blocking(start(host)).expect("start");
            tx.send_blocking(request(id, method, target)).expect("req");
            tx.send_blocking(response(id, ct)).expect("res");
            finish(&tx, id);
            id
        };
        let page = flow(Some("target.test"), "GET", "/", Some("text/html"));
        let logo = flow(Some("cdn.test"), "GET", "/logo.png?v=2", Some("image/png"));
        // The error page served at an image path is HTML: not static.
        let missing = flow(
            Some("cdn.test"),
            "GET",
            "/gone.png",
            Some("TEXT/HTML; charset=x"),
        );
        let beacon = flow(
            Some("api.segment.io"),
            "POST",
            "/v1/t",
            Some("application/json"),
        );
        let update = flow(Some("clients2.google.com"), "GET", "/time/1/current", None);
        let by_ext = flow(Some("cdn.test"), "GET", "/a/FONT.WOFF2", None);
        // A flow with a destination and no head at all (a tunnel).
        let tunnel = tx
            .start_flow_blocking(start(Some("connectivitycheck.gstatic.com")))
            .expect("start");
        // A flow whose destination arrives late, in an update.
        let late = tx.start_flow_blocking(start(None)).expect("start");
        tx.send_blocking(request(late, "POST", "/g/collect"))
            .expect("req");
        let mut update_dest = FlowUpdate::new(late);
        update_dest.destination = Some(Destination {
            scheme: Scheme::Https,
            host: "www.google-analytics.com".to_owned(),
            port: 443,
        });
        tx.send_blocking(Record::FlowUpdate(Box::new(update_dest)))
            .expect("update");
        committed(&tx);

        let want = [
            (page, NoiseClass::None),
            (logo, NoiseClass::Static),
            (missing, NoiseClass::None),
            (beacon, NoiseClass::Telemetry),
            (update, NoiseClass::Browser),
            (by_ext, NoiseClass::Static),
            (tunnel, NoiseClass::Browser),
            (late, NoiseClass::Telemetry),
        ];
        for (id, class) in want {
            assert_eq!(class_of(&dir, id), class, "flow {id}");
        }

        // The filter terms read the stored column, with no engine involved.
        let of = |class: NoiseClass| {
            want.iter()
                .filter(|(_, c)| *c == class)
                .map(|(id, _)| id.0)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&dir, "noise:static"), of(NoiseClass::Static));
        assert_eq!(ids(&dir, "noise:telemetry"), of(NoiseClass::Telemetry));
        assert_eq!(ids(&dir, "noise:browser"), of(NoiseClass::Browser));
        assert_eq!(ids(&dir, "noise:none"), of(NoiseClass::None));
        let all_noise: Vec<u64> = want
            .iter()
            .filter(|(_, c)| c.is_noise())
            .map(|(id, _)| id.0)
            .collect();
        assert_eq!(ids(&dir, "noise:any"), all_noise);
        assert_eq!(ids(&dir, "is:noise"), all_noise);
        assert_eq!(ids(&dir, "not is:noise status:200").len(), 2);
        assert_eq!(ids(&dir, "noise:static or noise:browser").len(), 4);
    }

    #[test]
    fn the_scope_in_force_keeps_a_target_visible() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("test").expect("acquire");
        let writer = Writer::start(
            &dir,
            &acquired.lock,
            WriterConfig {
                batch_window: Duration::from_millis(5),
                ..WriterConfig::default()
            },
            BlobConfig::default(),
        )
        .expect("start");
        let tx = writer.sender();
        // The engine fills the slot: a telemetry host that is the target
        // stays visible; its static assets are still static.
        writer
            .noise_slot()
            .set(Arc::new(Scoped(NoiseRules::default(), "api.segment.io")));
        let beacon_in_scope = {
            let id = tx
                .start_flow_blocking(start(Some("api.segment.io")))
                .expect("start");
            tx.send_blocking(request(id, "POST", "/v1/t")).expect("req");
            tx.send_blocking(response(id, Some("application/json")))
                .expect("res");
            id
        };
        let asset_in_scope = {
            let id = tx
                .start_flow_blocking(start(Some("api.segment.io")))
                .expect("start");
            tx.send_blocking(request(id, "GET", "/x.css")).expect("req");
            tx.send_blocking(response(id, Some("text/css")))
                .expect("res");
            id
        };
        committed(&tx);
        assert_eq!(class_of(&dir, beacon_in_scope), NoiseClass::None);
        assert_eq!(class_of(&dir, asset_in_scope), NoiseClass::Static);
        drop(writer);
    }

    /// Version 3 rows, written before the column existed.
    const V3_FLOWS: &str = "
        INSERT INTO flows (state, origin, provenance, started_at, scheme, host, host_rev, port,
                           method, path, res_content_type, status)
        VALUES
        ('complete','proxy','relayed',1,'https','target.test','tset.tegrat',443,'GET','/','text/html',200),
        ('complete','proxy','relayed',2,'https','cdn.test','tset.ndc',443,'GET','/a.png','image/png',200),
        ('complete','proxy','relayed',3,'https','api.segment.io','oi.tnemges.ipa',443,'POST','/v1/t','application/json',200),
        ('complete','proxy','relayed',4,'http','clients2.google.com','moc.elgoog.2stneilc',80,'GET','/time/1/current',NULL,200),
        ('error','proxy','relayed',5,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL);
    ";

    #[test]
    fn migration_four_adds_the_column_and_the_backfill_classifies_old_flows_once() {
        let mut conn = Connection::open_in_memory().expect("open");
        conn.pragma_update(None, "foreign_keys", true).expect("fk");
        assert_eq!(
            schema::apply(&mut conn, &MIGRATIONS[..3]).expect("v3").to,
            3
        );
        conn.execute_batch(V3_FLOWS).expect("old flows");

        let done = schema::migrate(&mut conn).expect("migrate");
        assert_eq!((done.from, done.to), (3, schema::LATEST));
        schema::check(&conn).expect("the schema is exactly the migrations'");
        // Old rows are unclassified, not guessed in SQL.
        let nulls: i64 = conn
            .query_row("SELECT count(*) FROM flows WHERE noise IS NULL", [], |r| {
                r.get(0)
            })
            .expect("count");
        assert_eq!(nulls, 5);

        let rules = NoiseRules::default();
        assert_eq!(backfill_connection(&mut conn, &rules).expect("backfill"), 5);
        let classes: Vec<String> = conn
            .prepare("SELECT noise FROM flows ORDER BY id")
            .expect("prepare")
            .query_map([], |r| r.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        assert_eq!(classes, ["none", "static", "telemetry", "browser", "none"]);
        // One time: a second run finds nothing, and never rewrites a class.
        conn.execute("UPDATE flows SET noise = 'none' WHERE id = 2", [])
            .expect("hand edit");
        assert_eq!(backfill_connection(&mut conn, &rules).expect("again"), 0);
        let kept: String = conn
            .query_row("SELECT noise FROM flows WHERE id = 2", [], |r| r.get(0))
            .expect("noise");
        assert_eq!(kept, "none");
        // The column only holds class names.
        assert!(
            conn.execute("UPDATE flows SET noise = 'loud' WHERE id = 1", [])
                .is_err()
        );
        // The filter compiles to the column.
        let compiled = compile(&teapot_core::filter::parse("noise:telemetry").expect("parse"));
        assert!(compiled.statement_text().contains("flows.noise"));
    }

    #[test]
    fn an_unclassified_flow_reads_as_none_everywhere() {
        let mut conn = Connection::open_in_memory().expect("open");
        schema::apply(&mut conn, &MIGRATIONS[..3]).expect("v3");
        conn.execute_batch(V3_FLOWS).expect("old flows");
        schema::migrate(&mut conn).expect("migrate");
        let compiled = compile(&teapot_core::filter::parse("noise:none").expect("parse"));
        assert!(compiled.statement_text().contains("IS NULL"));
        assert!(compiled.is_exact());
    }
}
