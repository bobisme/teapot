//! Persistence for schema-v9 clearance records.
//!
//! A clearance is private credential state. This module deliberately exposes
//! values only as [`Secret`] fields on [`Clearance`], never through a listing,
//! error or debug representation. Rows are keyed by one canonical host: there
//! is no suffix or subdomain lookup. That exact-host boundary is stronger than
//! registrable-domain matching: neither ICANN nor private PSL siblings, nor a
//! parent or child host, can receive the stored cookie map.
//!
//! Writes run on the engine's one store-writer connection. [`replace`] is one
//! SQLite upsert, so readers see the old record or the complete replacement,
//! never a mixture. [`revoke`] and [`gc_expired`] are likewise single
//! statements.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension as _, Row, params};
use teapot_core::names::canonical::{NameError, WireHost, canonicalize_server_name};
use teapot_core::session::{
    Clearance, ClearanceRecordId, MAX_HEADER_VALUE_LEN, MAX_SECRET_LEN, Secret,
};
use time::OffsetDateTime;

/// Most cookies kept in one clearance.
pub const MAX_COOKIES: usize = 64;
/// Most User-Agent client-hint fields kept in one clearance.
pub const MAX_CLIENT_HINTS: usize = 16;
/// Longest cookie or client-hint name accepted.
pub const MAX_NAME_BYTES: usize = 256;
/// Largest encoded cookie or client-hint map accepted from the database.
pub const MAX_MAP_BYTES: usize = 1024 * 1024;

/// A clearance row was invalid or could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum ClearanceError {
    /// The host cannot be put in the one form used as the table key.
    #[error("the clearance host is not a valid host: {0}")]
    Host(#[from] NameError),
    /// A credential-bearing field violates a count, size or syntax bound.
    #[error("the clearance {what} is invalid: {why}")]
    Invalid {
        /// Field category, never a value.
        what: &'static str,
        /// Fixed explanation, never a value.
        why: &'static str,
    },
    /// An acquisition or expiry time does not fit the database representation.
    #[error("a clearance time is out of range")]
    Time,
    /// The stored egress binding evidence is not canonical.
    #[error("the clearance egress binding evidence is not canonical")]
    Egress,
    /// The stored non-secret record id is not canonical.
    #[error("the clearance record id is not canonical")]
    RecordId,
    /// A credential map could not be encoded or decoded. serde's message
    /// carries syntax and position only, not the input text.
    #[error("the clearance {what} JSON is malformed: {message}")]
    Json {
        /// `cookies` or `client hints`.
        what: &'static str,
        /// serde syntax/position.
        message: String,
    },
    /// SQLite failed.
    #[error("clearance store: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

const fn invalid(what: &'static str, why: &'static str) -> ClearanceError {
    ClearanceError::Invalid { what, why }
}

/// The canonical table key for `host`.
///
/// DNS names are lower-case ASCII with no trailing dot. Addresses use Rust's
/// canonical spelling and IPv4-mapped IPv6 is reduced to IPv4.
///
/// # Errors
///
/// [`ClearanceError::Host`] when `host` is not a server name or address.
pub fn canonical_host(host: &str) -> Result<String, ClearanceError> {
    Ok(match canonicalize_server_name(host.as_bytes())? {
        WireHost::Name(name) => name.as_str().to_owned(),
        WireHost::Address(ip) => ip.to_canonical().to_string(),
        _ => return Err(invalid("host", "the host kind is not supported")),
    })
}

fn checked_time(at: OffsetDateTime) -> Result<i64, ClearanceError> {
    i64::try_from(at.unix_timestamp_nanos()).map_err(|_| ClearanceError::Time)
}

fn time_from(value: i64) -> Result<OffsetDateTime, ClearanceError> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(value)).map_err(|_| ClearanceError::Time)
}

fn has_control(value: &str) -> bool {
    value.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'))
}

fn cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?={}".contains(&b))
}

fn hint_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        && (lower == "sec-ch-ua" || lower.starts_with("sec-ch-ua-"))
}

fn validate(clearance: &Clearance) -> Result<(), ClearanceError> {
    let _ = canonical_host(&clearance.host)?;
    if clearance.cookies.is_empty() || clearance.cookies.len() > MAX_COOKIES {
        return Err(invalid("cookies", "the map must contain 1 to 64 entries"));
    }
    for (name, value) in &clearance.cookies {
        if !cookie_name(name) {
            return Err(invalid("cookie name", "it is not a bounded cookie name"));
        }
        if value.len() > MAX_SECRET_LEN
            || value
                .expose_secret()
                .bytes()
                .any(|b| b == b';' || b.is_ascii_control())
        {
            return Err(invalid(
                "cookie value",
                "it is over 64 KiB or contains a semicolon or control byte",
            ));
        }
    }
    if clearance.user_agent.is_empty()
        || clearance.user_agent.len() > MAX_HEADER_VALUE_LEN
        || has_control(clearance.user_agent.expose_secret())
    {
        return Err(invalid(
            "User-Agent",
            "it is empty, over 8 KiB, or contains CR, LF or NUL",
        ));
    }
    if clearance.client_hints.len() > MAX_CLIENT_HINTS {
        return Err(invalid("client hints", "there are more than 16"));
    }
    let mut normalized = BTreeSet::new();
    for (name, value) in &clearance.client_hints {
        if !hint_name(name) {
            return Err(invalid(
                "client-hint name",
                "only bounded Sec-CH-UA fields are allowed",
            ));
        }
        if value.len() > MAX_HEADER_VALUE_LEN || has_control(value.expose_secret()) {
            return Err(invalid(
                "client-hint value",
                "it is over 8 KiB or contains CR, LF or NUL",
            ));
        }
        if !normalized.insert(name.to_ascii_lowercase()) {
            return Err(invalid(
                "client hints",
                "two names differ by ASCII letter case only",
            ));
        }
    }
    if clearance
        .expires_at
        .is_some_and(|expires| expires <= clearance.earned_at)
    {
        return Err(invalid(
            "expiry",
            "it is not later than the acquisition time",
        ));
    }
    Ok(())
}

fn encode_map(
    what: &'static str,
    values: &BTreeMap<String, Secret>,
) -> Result<String, ClearanceError> {
    let exposed: BTreeMap<&str, &str> = values
        .iter()
        .map(|(name, value)| (name.as_str(), value.expose_secret()))
        .collect();
    let json = serde_json::to_string(&exposed).map_err(|error| ClearanceError::Json {
        what,
        message: error.to_string(),
    })?;
    if json.len() > MAX_MAP_BYTES {
        return Err(invalid(what, "the encoded map is over 1 MiB"));
    }
    Ok(json)
}

fn decode_map(what: &'static str, json: &str) -> Result<BTreeMap<String, Secret>, ClearanceError> {
    if json.len() > MAX_MAP_BYTES {
        return Err(invalid(what, "the encoded map is over 1 MiB"));
    }
    let values: BTreeMap<String, String> =
        serde_json::from_str(json).map_err(|error| ClearanceError::Json {
            what,
            message: error.to_string(),
        })?;
    Ok(values
        .into_iter()
        .map(|(name, value)| (name, Secret::new(value)))
        .collect())
}

/// Validates and canonicalizes a record without persisting it.
///
/// This is the same normalization used by [`replace`], and lets an in-memory
/// engine test or future acquisition path enforce the store's boundary before
/// publishing a record.
///
/// # Errors
///
/// [`ClearanceError`] when any host, credential, time or egress field is not
/// valid and bounded.
pub fn normalize(mut clearance: Clearance) -> Result<Clearance, ClearanceError> {
    clearance.host = canonical_host(&clearance.host)?;
    clearance.client_hints = clearance
        .client_hints
        .into_iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value))
        .collect();
    validate(&clearance)?;
    Ok(clearance)
}

fn row(row: &Row<'_>) -> Result<Clearance, ClearanceError> {
    let host: String = row.get(0)?;
    let cookies: String = row.get(1)?;
    let user_agent: String = row.get(2)?;
    let client_hints: String = row.get(3)?;
    let earned_at: i64 = row.get(4)?;
    let expires_at: Option<i64> = row.get(5)?;
    let egress: String = row.get(6)?;
    let record_id: String = row.get(7)?;
    normalize(Clearance {
        record_id: record_id.parse().map_err(|_| ClearanceError::RecordId)?,
        host,
        cookies: decode_map("cookies", &cookies)?,
        user_agent: Secret::new(user_agent),
        client_hints: decode_map("client hints", &client_hints)?,
        earned_at: time_from(earned_at)?,
        expires_at: expires_at.map(time_from).transpose()?,
        egress: egress.parse().map_err(|_| ClearanceError::Egress)?,
    })
}

const SELECT: &str = "SELECT host, cookies, user_agent, client_hints, earned_at, expires_at, egress, record_id \
     FROM clearances";

/// Inserts or atomically replaces the clearance for its canonical host.
///
/// Returns the normalized record that was written.
///
/// # Errors
///
/// [`ClearanceError`] when the record is invalid or SQLite refuses the write.
pub fn replace(conn: &Connection, clearance: Clearance) -> Result<Clearance, ClearanceError> {
    let clearance = normalize(clearance)?;
    let cookies = encode_map("cookies", &clearance.cookies)?;
    let hints = encode_map("client hints", &clearance.client_hints)?;
    conn.execute(
        "INSERT INTO clearances
         (host, cookies, user_agent, client_hints, earned_at, expires_at, egress, record_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(host) DO UPDATE SET
           cookies = excluded.cookies,
           user_agent = excluded.user_agent,
           client_hints = excluded.client_hints,
           earned_at = excluded.earned_at,
           expires_at = excluded.expires_at,
           egress = excluded.egress,
           record_id = excluded.record_id",
        params![
            clearance.host.as_str(),
            cookies,
            clearance.user_agent.expose_secret(),
            hints,
            checked_time(clearance.earned_at)?,
            clearance.expires_at.map(checked_time).transpose()?,
            clearance.egress.to_string(),
            clearance.record_id.to_string(),
        ],
    )?;
    Ok(clearance)
}

/// Loads the clearance for exactly `host`. A parent or subdomain is never a
/// match. Expired records are returned so the caller can distinguish stored
/// state from an applicable record.
///
/// # Errors
///
/// [`ClearanceError`] when the host, row or database is invalid.
pub fn load(conn: &Connection, host: &str) -> Result<Option<Clearance>, ClearanceError> {
    let host = canonical_host(host)?;
    let mut stmt = conn.prepare(&format!("{SELECT} WHERE host = ?1"))?;
    let raw = stmt
        .query_row([host], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Option<i64>>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        })
        .optional()?;
    raw.map(
        |(host, cookies, user_agent, hints, earned, expires, egress, record_id)| {
            normalize(Clearance {
                record_id: record_id.parse().map_err(|_| ClearanceError::RecordId)?,
                host,
                cookies: decode_map("cookies", &cookies)?,
                user_agent: Secret::new(user_agent),
                client_hints: decode_map("client hints", &hints)?,
                earned_at: time_from(earned)?,
                expires_at: expires.map(time_from).transpose()?,
                egress: egress.parse().map_err(|_| ClearanceError::Egress)?,
            })
        },
    )
    .transpose()
}

/// Loads every clearance, in canonical-host order.
///
/// # Errors
///
/// [`ClearanceError`] when a row or the database is invalid.
pub fn load_all(conn: &Connection) -> Result<Vec<Clearance>, ClearanceError> {
    let mut stmt = conn.prepare(&format!("{SELECT} ORDER BY host"))?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(raw) = rows.next()? {
        out.push(row(raw)?);
    }
    Ok(out)
}

/// Hosts with a non-expired stored clearance. Values and egress identities
/// are never returned.
///
/// # Errors
///
/// [`ClearanceError`] when the time, a stored host or the database is invalid.
pub fn hosts(conn: &Connection, now: OffsetDateTime) -> Result<Vec<String>, ClearanceError> {
    let now = checked_time(now)?;
    let mut stmt = conn.prepare(
        "SELECT host FROM clearances
         WHERE expires_at IS NULL OR expires_at > ?1 ORDER BY host",
    )?;
    let hosts = stmt
        .query_map([now], |row| row.get(0))?
        .collect::<Result<Vec<String>, _>>()?;
    for host in &hosts {
        let canonical = canonical_host(host)?;
        if canonical != *host {
            return Err(invalid("host", "the stored key is not canonical"));
        }
    }
    Ok(hosts)
}

/// Removes the exact host's clearance. True when a row was removed.
///
/// # Errors
///
/// [`ClearanceError`] when the host or database is invalid.
pub fn revoke(conn: &Connection, host: &str) -> Result<bool, ClearanceError> {
    let host = canonical_host(host)?;
    Ok(conn.execute("DELETE FROM clearances WHERE host = ?1", [host])? > 0)
}

/// Removes `host` only when it still names the exact credential record the
/// caller observed. A newer concurrent/operator replacement is preserved.
///
/// # Errors
///
/// [`ClearanceError`] when the host or database is invalid.
pub fn revoke_record(
    conn: &Connection,
    host: &str,
    record_id: ClearanceRecordId,
) -> Result<bool, ClearanceError> {
    let host = canonical_host(host)?;
    Ok(conn.execute(
        "DELETE FROM clearances WHERE host = ?1 AND record_id = ?2",
        params![host, record_id.to_string()],
    )? > 0)
}

/// Removes records expired at or before `now` and returns the number removed.
///
/// # Errors
///
/// [`ClearanceError`] when the time or database result is invalid.
pub fn gc_expired(conn: &Connection, now: OffsetDateTime) -> Result<u64, ClearanceError> {
    let removed = conn.execute(
        "DELETE FROM clearances WHERE expires_at IS NOT NULL AND expires_at <= ?1",
        [checked_time(now)?],
    )?;
    u64::try_from(removed).map_err(|_| ClearanceError::Time)
}

/// Number of non-expired clearance rows, without reading any values.
///
/// # Errors
///
/// [`ClearanceError`] when the time, count or database result is invalid.
pub fn count(conn: &Connection, now: OffsetDateTime) -> Result<u64, ClearanceError> {
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM clearances WHERE expires_at IS NULL OR expires_at > ?1",
        [checked_time(now)?],
        |row| row.get(0),
    )?;
    u64::try_from(count).map_err(|_| ClearanceError::Time)
}

/// Validates every clearance row. The returned strings contain only a row
/// ordinal and the error category; credential values and egress provenance are
/// never included.
///
/// # Errors
///
/// [`rusqlite::Error`] when the clearance rows cannot be queried.
pub fn verify(conn: &Connection) -> Result<Vec<String>, rusqlite::Error> {
    let mut stmt = conn.prepare(&format!("{SELECT} ORDER BY host"))?;
    let mut rows = stmt.query([])?;
    let mut problems = Vec::new();
    let mut ordinal = 0_u64;
    while let Some(raw) = rows.next()? {
        ordinal += 1;
        if let Err(error) = row(raw) {
            let category = match error {
                ClearanceError::Host(_) => "host",
                ClearanceError::Invalid { what, .. } | ClearanceError::Json { what, .. } => what,
                ClearanceError::Time => "time",
                ClearanceError::Egress => "egress",
                ClearanceError::RecordId => "record id",
                ClearanceError::Sqlite(_) => "row",
            };
            problems.push(format!("clearance row {ordinal} has invalid {category}"));
        }
    }
    Ok(problems)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};

    use super::*;
    use crate::open::{open_read, open_write};
    use crate::project::ProjectDir;

    fn at(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(seconds).expect("time")
    }

    fn clearance(host: &str, marker: &str, expires: Option<i64>) -> Clearance {
        Clearance {
            record_id: teapot_core::session::ClearanceRecordId::from_bytes(
                [marker.as_bytes().first().copied().unwrap_or_default(); 16],
            ),
            host: host.to_owned(),
            cookies: BTreeMap::from([(
                "cf_clearance".to_owned(),
                Secret::new(format!("cookie-{marker}")),
            )]),
            user_agent: Secret::new(format!("Agent/{marker}")),
            client_hints: BTreeMap::from([(
                "Sec-CH-UA".to_owned(),
                Secret::new(format!("\"Browser\";v=\"{marker}\"")),
            )]),
            earned_at: at(10),
            expires_at: expires.map(at),
            egress: teapot_core::session::EgressIdentity::direct(
                teapot_core::session::TransportGeneration::parse(
                    "00000000000000000000000000000001",
                )
                .expect("generation"),
                teapot_core::flow::connection::UpstreamBackend::Native,
            ),
        }
    }

    #[test]
    fn round_trip_replacement_restart_expiry_gc_and_revocation() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("clearance-test").expect("project");
        let conn = open_write(&dir, &acquired.lock).expect("write");

        let written =
            replace(&conn, clearance("APP.Example.Test.", "one", Some(30))).expect("insert");
        assert_eq!(written.host, "app.example.test");
        assert_eq!(count(&conn, at(20)).expect("count"), 1);
        let loaded = load(&conn, "app.example.test").expect("load").expect("row");
        assert_eq!(loaded, written);
        assert_eq!(
            load(&conn, "sub.app.example.test").expect("subdomain"),
            None
        );

        let replaced =
            replace(&conn, clearance("app.example.test", "two", Some(40))).expect("replace");
        assert_eq!(load_all(&conn).expect("all"), vec![replaced.clone()]);
        drop(conn);

        let restarted = open_read(&dir).expect("restart read");
        assert_eq!(
            load(&restarted, "APP.EXAMPLE.TEST").expect("reload"),
            Some(replaced)
        );
        assert_eq!(count(&restarted, at(40)).expect("expired count"), 0);
        drop(restarted);

        let conn = open_write(&dir, &acquired.lock).expect("write again");
        assert_eq!(gc_expired(&conn, at(40)).expect("gc"), 1);
        assert_eq!(gc_expired(&conn, at(40)).expect("idempotent gc"), 0);
        replace(&conn, clearance("app.example.test", "three", None)).expect("insert again");
        assert!(revoke(&conn, "APP.example.test.").expect("revoke"));
        assert!(!revoke(&conn, "app.example.test").expect("already gone"));
    }

    /// bn-inr9: a row keeps the ALPN offer it was earned with, and a row
    /// stored before the offer was recorded (`egress-v2`) still loads, with
    /// no offer, so the engine can refuse it by name instead of failing.
    #[test]
    fn a_row_keeps_its_alpn_offer_and_an_egress_v2_row_loads_with_none() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("clearance-alpn").expect("project");
        let conn = open_write(&dir, &acquired.lock).expect("write");

        let mut earned = clearance("app.example.test", "one", None);
        earned.egress = earned
            .egress
            .with_alpn(teapot_core::session::AlpnOffer::H2Http1);
        let earned = replace(&conn, earned).expect("insert v3");
        let stored: String = conn
            .query_row(
                "SELECT egress FROM clearances WHERE host = 'app.example.test'",
                [],
                |row| row.get(0),
            )
            .expect("egress column");
        assert!(stored.starts_with("egress-v3|"), "{stored}");
        assert!(stored.ends_with("|h2,http/1.1"), "{stored}");
        let loaded = load(&conn, "app.example.test").expect("load").expect("row");
        assert_eq!(
            loaded.egress.alpn(),
            Some(teapot_core::session::AlpnOffer::H2Http1)
        );
        assert_eq!(loaded, earned);

        let old = clearance("old.example.test", "two", None);
        let old = replace(&conn, old).expect("insert v2");
        let stored: String = conn
            .query_row(
                "SELECT egress FROM clearances WHERE host = 'old.example.test'",
                [],
                |row| row.get(0),
            )
            .expect("egress column");
        assert_eq!(
            stored,
            "egress-v2|00000000000000000000000000000001|direct|native"
        );
        let loaded = load(&conn, "old.example.test").expect("load").expect("row");
        assert_eq!(loaded.egress.alpn(), None);
        assert_eq!(loaded, old);
        assert_eq!(verify(&conn).expect("verify"), Vec::<String>::new());
    }

    #[test]
    fn public_suffix_siblings_never_share_clearance_cookies() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("clearance-psl").expect("project");
        let conn = open_write(&dir, &acquired.lock).expect("write");
        for (host, sibling, parent, child) in [
            (
                "alice.github.io",
                "bob.github.io",
                "github.io",
                "child.alice.github.io",
            ),
            (
                "shop.example.co.uk",
                "shop.other.co.uk",
                "example.co.uk",
                "child.shop.example.co.uk",
            ),
        ] {
            replace(&conn, clearance(host, host, None)).expect("insert exact host");
            assert!(load(&conn, host).expect("exact").is_some());
            for other in [sibling, parent, child] {
                assert_eq!(load(&conn, other).expect("different host"), None, "{other}");
            }
        }
    }

    #[test]
    fn malformed_and_oversized_credentials_are_refused_without_value_in_errors() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("clearance-invalid").expect("project");
        let conn = open_write(&dir, &acquired.lock).expect("write");
        for (label, mut bad) in [
            ("cookie-marker", clearance("app.test", "ok", None)),
            ("agent-marker", clearance("app.test", "ok", None)),
            ("hint-marker", clearance("app.test", "ok", None)),
        ] {
            match label {
                "cookie-marker" => {
                    bad.cookies
                        .insert(label.to_owned(), Secret::new("bad;value"));
                }
                "agent-marker" => bad.user_agent = Secret::new("bad\r\nagent-marker"),
                _ => {
                    bad.client_hints
                        .insert("X-Not-A-Hint".to_owned(), Secret::new(label));
                }
            }
            let shown = replace(&conn, bad).expect_err("refused").to_string();
            assert!(!shown.contains(label), "{shown}");
        }

        let mut near_prefix = clearance("app.test", "ok", None);
        near_prefix.client_hints.clear();
        near_prefix
            .client_hints
            .insert("Sec-CH-UAX".to_owned(), Secret::new("near-prefix-marker"));
        let shown = replace(&conn, near_prefix)
            .expect_err("a lookalike client-hint name is refused")
            .to_string();
        assert!(!shown.contains("near-prefix-marker"), "{shown}");

        let mut huge = clearance("app.test", "ok", None);
        huge.user_agent = Secret::new("x".repeat(MAX_HEADER_VALUE_LEN + 1));
        assert!(replace(&conn, huge).is_err());

        conn.pragma_update(None, "ignore_check_constraints", true)
            .expect("ignore checks");
        conn.execute(
            "INSERT INTO clearances
             (host, record_id, cookies, user_agent, client_hints, earned_at, expires_at, egress)
             VALUES ('bad host', '00000000000000000000000000000000', '{}', 'ok', '{}', 1, NULL, 'route-secret-marker')",
            [],
        )
        .expect("plant malformed row");
        let problems = verify(&conn).expect("verify");
        assert_eq!(problems.len(), 1);
        assert!(!format!("{problems:?}").contains("route-secret-marker"));
    }

    #[test]
    fn concurrent_atomic_replacements_never_mix_identity_fields() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("clearance-concurrency").expect("project");
        let db = dir.db_path();
        let barrier = Arc::new(Barrier::new(3));
        let mut threads = Vec::new();
        for marker in ["a", "b"] {
            let db = db.clone();
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                let conn = Connection::open(db).expect("thread connection");
                conn.busy_timeout(std::time::Duration::from_secs(5))
                    .expect("busy timeout");
                barrier.wait();
                for _ in 0..50 {
                    replace(&conn, clearance("app.test", marker, None)).expect("replace");
                }
            }));
        }
        barrier.wait();
        for thread in threads {
            thread.join().expect("thread");
        }
        let conn = open_read(&dir).expect("read");
        let row = load(&conn, "app.test").expect("load").expect("row");
        let agent = row.user_agent.expose_secret();
        let marker = agent.strip_prefix("Agent/").expect("agent marker");
        assert_eq!(
            row.cookies["cf_clearance"].expose_secret(),
            format!("cookie-{marker}")
        );
        assert!(
            row.client_hints["sec-ch-ua"]
                .expose_secret()
                .contains(marker)
        );
        drop(acquired);
    }
}
