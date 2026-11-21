//! Where the non-noise traffic went, for `scope suggest` (bn-1wd5).
//!
//! Two bounded reads on the reader connection. Both leave out flows the
//! proxy did not carry (teapot's own sends are not browsing) and flows the
//! stored noise class marks as noise (`flows.noise`; NULL, a flow written
//! before classes existed, reads as none). Nothing is classified again here.

use super::{FlowReader, QueryError};

/// Most origins [`FlowReader::origin_traffic`] returns.
pub const MAX_ORIGINS: usize = 500;

/// The origins whose flows count as browsing: proxied or imported.
const BROWSED: &str = "origin IN ('proxy', 'import') AND host IS NOT NULL \
                       AND (noise IS NULL OR noise = 'none')";

/// Non-noise flows to one destination, as stored text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginTraffic {
    /// `http` or `https`.
    pub scheme: String,
    /// The destination host as stored.
    pub host: String,
    /// The destination port.
    pub port: u16,
    /// How many flows.
    pub flows: u64,
}

/// What [`FlowReader::origin_traffic`] reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Traffic {
    /// The destination of the first navigated document: a `GET` answered with
    /// 2xx or 3xx and an HTML content type, the earliest by start time.
    pub first_site: Option<OriginTraffic>,
    /// The destinations by flow count, most first, ties by first flow; at most
    /// [`MAX_ORIGINS`].
    pub origins: Vec<OriginTraffic>,
}

impl FlowReader {
    /// The first navigated document's destination and the destinations by
    /// non-noise flow count.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn origin_traffic(&self) -> Result<Traffic, QueryError> {
        let row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<OriginTraffic> {
            Ok(OriginTraffic {
                scheme: r.get(0)?,
                host: r.get(1)?,
                port: u16::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                flows: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
            })
        };
        let first_sql = format!(
            "SELECT scheme, host, port, 1 FROM flows WHERE {BROWSED} \
             AND method = 'GET' AND status BETWEEN 200 AND 399 \
             AND res_content_type IN ('text/html', 'application/xhtml+xml') \
             ORDER BY started_at, id LIMIT 1"
        );
        let first_site = self
            .connection()
            .prepare_cached(&first_sql)?
            .query_map([], row)?
            .next()
            .transpose()?;
        let origins_sql = format!(
            "SELECT scheme, host, port, COUNT(*) AS n FROM flows WHERE {BROWSED} \
             GROUP BY scheme, host, port ORDER BY n DESC, MIN(id) LIMIT {MAX_ORIGINS}"
        );
        let origins = self
            .connection()
            .prepare_cached(&origins_sql)?
            .query_map([], row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Traffic {
            first_site,
            origins,
        })
    }
}
