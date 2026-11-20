//! Distinct tags, sessions and hosts with their flow counts (bn-24ts).
//!
//! One bounded `GROUP BY` on the reader connection. A prefix is matched with
//! `LIKE` after escaping its `%`, `_` and `\`, so a typed `50%` finds `50%`
//! and nothing else.

use super::{FlowReader, QueryError};

/// Most values [`FlowReader::distinct_values`] returns: a command that lists
/// 1000 asks for one more to know the list was cut.
pub const MAX_DISTINCT: usize = 1001;

/// What to list the distinct values of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistinctField {
    /// Tags.
    Tag,
    /// Session names.
    Session,
    /// Destination hosts.
    Host,
}

/// `LIKE` pattern for "starts with `prefix`", with `\` as the escape.
fn like_prefix(prefix: &str) -> String {
    let mut pattern = String::with_capacity(prefix.len() + 1);
    for c in prefix.chars() {
        if matches!(c, '%' | '_' | '\\') {
            pattern.push('\\');
        }
        pattern.push(c);
    }
    pattern.push('%');
    pattern
}

const fn sql(field: DistinctField) -> &'static str {
    match field {
        DistinctField::Tag => {
            "SELECT tag, COUNT(*) AS n FROM flow_tags WHERE tag LIKE ?1 ESCAPE '\\' \
             GROUP BY tag ORDER BY n DESC, tag LIMIT ?2"
        }
        DistinctField::Session => {
            "SELECT session, COUNT(*) AS n FROM flows \
             WHERE session IS NOT NULL AND session LIKE ?1 ESCAPE '\\' \
             GROUP BY session ORDER BY n DESC, session LIMIT ?2"
        }
        DistinctField::Host => {
            "SELECT host, COUNT(*) AS n FROM flows \
             WHERE host IS NOT NULL AND host LIKE ?1 ESCAPE '\\' \
             GROUP BY host ORDER BY n DESC, host LIMIT ?2"
        }
    }
}

impl FlowReader {
    /// The distinct values of `field` that start with `prefix` (any case),
    /// with how many flows have each, most used first then by name; at most
    /// `limit` of them.
    ///
    /// # Errors
    ///
    /// [`QueryError::BadOption`] for a `limit` of 0 or over [`MAX_DISTINCT`];
    /// SQLite errors.
    pub fn distinct_values(
        &self,
        field: DistinctField,
        prefix: &str,
        limit: usize,
    ) -> Result<Vec<(String, u64)>, QueryError> {
        if limit == 0 || limit > MAX_DISTINCT {
            return Err(QueryError::BadOption("limit must be 1 to 1001"));
        }
        let mut stmt = self.connection().prepare_cached(sql(field))?;
        let rows = stmt.query_map(
            rusqlite::params![
                like_prefix(prefix),
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                ))
            },
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::like_prefix;

    #[test]
    fn a_prefix_has_its_wildcards_escaped() {
        assert_eq!(like_prefix("50%_a\\"), "50\\%\\_a\\\\%");
        assert_eq!(like_prefix(""), "%");
    }
}
