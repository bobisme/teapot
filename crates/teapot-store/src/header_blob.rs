//! Encoding of a message's headers as ONE ordered blob (exact bytes, order,
//! casing, duplicates), and decoding it back.
//!
//! The format is teapot-core's [`Headers::to_blob`] / [`Headers::from_blob`]
//! (documented in `teapot_core::flow::headers`); this module only adapts it to
//! SQLite columns (`messages.headers`, `messages.trailers`). Use
//! [`HeaderBlob`] as a query parameter and as a column type:
//!
//! ```
//! # use rusqlite::Connection;
//! # use teapot_core::flow::Headers;
//! # use teapot_store::header_blob::HeaderBlob;
//! # let conn = Connection::open_in_memory().unwrap();
//! # conn.execute_batch("CREATE TABLE m (headers BLOB, trailers BLOB)").unwrap();
//! let mut headers = Headers::default();
//! headers.push("Host", "example.com");
//! conn.execute("INSERT INTO m VALUES (?1, ?2)", (HeaderBlob(headers.clone()), None::<HeaderBlob>)).unwrap();
//! let (back, trailers): (HeaderBlob, Option<HeaderBlob>) =
//!     conn.query_row("SELECT headers, trailers FROM m", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
//! assert_eq!(back.0, headers);
//! assert!(trailers.is_none());
//! ```
//!
//! A column that is not a valid blob (a hostile or damaged database) reads as
//! a [`rusqlite::types::FromSqlError::Other`] wrapping the
//! [`teapot_core::flow::HeaderBlobError`]; decoding never panics and never
//! allocates more than the blob's length.
//!
//! Owner: bn-2my. Read by bn-2m6 (write), bn-55p (read) and bn-148 (export).

use rusqlite::ToSql;
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSqlOutput, ValueRef};
use teapot_core::flow::Headers;

/// A header list as an SQLite BLOB in the [`Headers::to_blob`] encoding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderBlob(pub Headers);

impl From<Headers> for HeaderBlob {
    fn from(headers: Headers) -> Self {
        Self(headers)
    }
}

impl From<HeaderBlob> for Headers {
    fn from(blob: HeaderBlob) -> Self {
        blob.0
    }
}

impl ToSql for HeaderBlob {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::from(self.0.to_blob()))
    }
}

impl FromSql for HeaderBlob {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value {
            ValueRef::Blob(bytes) => Headers::from_blob(bytes)
                .map(Self)
                .map_err(|e| FromSqlError::Other(Box::new(e))),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::*;

    fn conn() -> Connection {
        let conn = Connection::open_in_memory().expect("open");
        conn.execute_batch("CREATE TABLE m (h BLOB)")
            .expect("table");
        conn
    }

    #[test]
    fn round_trip_keeps_order_case_duplicates_and_odd_bytes() {
        let conn = conn();
        let mut headers = Headers::default();
        headers.push("Host", "a");
        headers.push("set-cookie", "x=1");
        headers.push("Set-Cookie", "y=2");
        headers.push(b"X-\xff".to_vec(), b"\x00\r".to_vec());
        headers.push("", "");
        conn.execute("INSERT INTO m VALUES (?1)", [HeaderBlob(headers.clone())])
            .expect("insert");
        let back: HeaderBlob = conn
            .query_row("SELECT h FROM m", [], |r| r.get(0))
            .expect("read");
        assert_eq!(back.0, headers);
        // Stored as a BLOB, one column.
        let kind: String = conn
            .query_row("SELECT typeof(h) FROM m", [], |r| r.get(0))
            .expect("typeof");
        assert_eq!(kind, "blob");
    }

    #[test]
    fn bad_blobs_are_errors_not_panics() {
        let conn = conn();
        for bad in [
            &b""[..],
            b"\x02\x00",
            b"\x01\x05",
            b"\x01\x01\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f",
            b"\x01\x00trailing",
        ] {
            conn.execute("DELETE FROM m", []).expect("clear");
            conn.execute("INSERT INTO m VALUES (?1)", [bad])
                .expect("insert");
            let read = conn.query_row("SELECT h FROM m", [], |r| r.get::<_, HeaderBlob>(0));
            assert!(read.is_err(), "{bad:?}");
        }
        conn.execute("DELETE FROM m", []).expect("clear");
        conn.execute("INSERT INTO m VALUES ('text')", [])
            .expect("insert");
        assert!(
            conn.query_row("SELECT h FROM m", [], |r| r.get::<_, HeaderBlob>(0))
                .is_err()
        );
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..64)) {
            let _ = HeaderBlob::column_result(ValueRef::Blob(&bytes));
        }

        #[test]
        fn arbitrary_lists_round_trip(
            pairs in proptest::collection::vec(
                (proptest::collection::vec(proptest::num::u8::ANY, 0..8),
                 proptest::collection::vec(proptest::num::u8::ANY, 0..8)),
                0..8)
        ) {
            let mut headers = Headers::default();
            for (name, value) in pairs {
                headers.push(name, value);
            }
            let wrapped = HeaderBlob(headers.clone());
            let blob = wrapped.to_sql().expect("to_sql");
            let ToSqlOutput::Owned(rusqlite::types::Value::Blob(bytes)) = blob else {
                return Err(proptest::test_runner::TestCaseError::fail("not a blob"));
            };
            let back = HeaderBlob::column_result(ValueRef::Blob(&bytes)).expect("decode");
            proptest::prop_assert_eq!(back.0, headers);
        }
    }
}
