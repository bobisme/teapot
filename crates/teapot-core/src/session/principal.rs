//! bn-3gsw1: the principal rule of a session's identity probe.
//!
//! A session that declares a probe page (`[sessions.<name>] probe`,
//! bn-oy72) may also declare how to read, from that page's answer, the
//! principal the server sees: `principal = { from = "json_pointer", expr =
//! "/user" }`. It is a macro step's extract rule ([`Extract`]) without the
//! variable name: the same kinds ([`ExtractFrom`]), the same check
//! ([`crate::macros::check_expr`]) and the same place it reads
//! ([`crate::correlate::extract_exact`], the exact form of the macro
//! runner's `extract_value`). There is no second extraction language.
//!
//! A blind scan reads the principal right before and right after each send
//! that carries a label; two readings that differ mark the findings of
//! that send's label doubtful (docs/oob.md, "Session drift").
//!
//! # Exact and typed
//!
//! Review th-2rs0i0 and th-2jskwk: a reading is compared whole. The rule
//! reads the exact bytes and, from JSON, their type
//! ([`crate::correlate::Exact`]): nothing is trimmed, a number is its own
//! text, and a string is never equal to a number of the same digits.
//! [`digest`] keeps a reading as the full SHA-256 of the scan job, the type
//! and the length-prefixed bytes; two readings are the same principal only
//! when their digests are equal. Neither the name nor the digest is shown.

use serde::{Deserialize, Serialize};

use super::SessionError;
use crate::correlate::{Exact, Reply, extract_exact};
use crate::macros::{Extract, ExtractFrom};

/// The variable name the rule's [`Extract`] sets.
pub const PRINCIPAL_VARIABLE: &str = "principal";

/// Where and how the principal is read from the probe page's answer.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalRule {
    /// Where it reads, as in a macro step's extract rule.
    pub from: ExtractFrom,
    /// What it reads there.
    pub expr: String,
}

impl PrincipalRule {
    /// Checks the rule as a macro's extract rule is checked.
    ///
    /// # Errors
    ///
    /// [`SessionError::BadPrincipal`] with why.
    pub fn check(&self) -> Result<(), SessionError> {
        crate::macros::check_expr(self.from, &self.expr).map_err(|why| SessionError::BadPrincipal {
            why: format!("{} `{}`: {why}", self.from.name(), cut(&self.expr)),
        })
    }

    /// The rule as a macro step's extract rule, setting
    /// [`PRINCIPAL_VARIABLE`].
    #[must_use]
    pub fn extract(&self) -> Extract {
        Extract {
            name: PRINCIPAL_VARIABLE.to_owned(),
            from: self.from,
            expr: self.expr.clone(),
        }
    }
}

impl PrincipalRule {
    /// What the rule reads from `reply`, exactly; `None` when it reads
    /// nothing (or an empty value, or a JSON `null`).
    #[must_use]
    pub fn read(&self, reply: &Reply<'_>) -> Option<Exact> {
        extract_exact(&self.extract(), reply)
    }
}

/// The digest of a principal read in scan job `job`, as 64 hex digits.
///
/// It is the SHA-256 of a fixed prefix, the job (8 bytes, big-endian), the type tag (1 byte), the
/// length (8 bytes, big-endian) and the bytes. The job
/// makes two scans' digests of one name differ; the tag and the length
/// make the encoding one-to-one.
#[must_use]
pub fn digest(job: u64, exact: &Exact) -> String {
    use sha2::{Digest as _, Sha256};
    use std::fmt::Write as _;
    let mut hash = Sha256::new();
    hash.update(b"teapot principal v1\0");
    hash.update(job.to_be_bytes());
    hash.update([exact.tag]);
    hash.update((exact.bytes.len() as u64).to_be_bytes());
    hash.update(&exact.bytes);
    let mut out = String::with_capacity(64);
    for byte in hash.finalize() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn cut(expr: &str) -> String {
    crate::redact::cut_for_message(expr, 64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::Headers;

    fn json(body: &str) -> Option<Exact> {
        let mut headers = Headers::new();
        headers.push("content-type", "application/json");
        PrincipalRule {
            from: ExtractFrom::JsonPointer,
            expr: "/user".to_owned(),
        }
        .read(&Reply {
            headers: &headers,
            body: body.as_bytes(),
        })
    }

    fn same(a: &str, b: &str) -> bool {
        let (a, b) = (json(a).expect(a), json(b).expect(b));
        digest(7, &a) == digest(7, &b)
    }

    /// Review th-2rs0i0: space is part of a name, and a JSON string is not
    /// the number of the same digits.
    #[test]
    fn a_principal_is_read_exactly_and_with_its_json_type() {
        assert!(same(r#"{"user":"alice"}"#, r#"{ "user" : "alice" }"#));
        assert!(!same(r#"{"user":"alice"}"#, r#"{"user":" alice "}"#));
        assert!(!same(r#"{"user":1}"#, r#"{"user":"1"}"#));
        // The macro runner's text reader, which the probe used before,
        // makes them one.
        let text = |body: &str| {
            let mut headers = Headers::new();
            headers.push("content-type", "application/json");
            crate::correlate::extract_value(
                &PrincipalRule {
                    from: ExtractFrom::JsonPointer,
                    expr: "/user".to_owned(),
                }
                .extract(),
                &Reply {
                    headers: &headers,
                    body: body.as_bytes(),
                },
            )
        };
        assert_eq!(text(r#"{"user":1}"#), text(r#"{"user":"1"}"#));
        assert!(!same(r#"{"user":1}"#, r#"{"user":1.0}"#));
        assert!(!same(r#"{"user":true}"#, r#"{"user":"true"}"#));
        // A number is its own text, never a float: two ids past 2^53 that
        // a float would make one stay two.
        assert!(!same(
            r#"{"user":9007199254740993}"#,
            r#"{"user":9007199254740992}"#
        ));
        // As `Value::pointer` reads: the last of a repeated key, an index.
        assert!(same(
            r#"{"user":"bob","user":"alice"}"#,
            r#"{"user":"alice"}"#
        ));
        let mut headers = Headers::new();
        headers.push("content-type", "application/json");
        let at = |expr: &str, body: &str| {
            PrincipalRule {
                from: ExtractFrom::JsonPointer,
                expr: expr.to_owned(),
            }
            .read(&Reply {
                headers: &headers,
                body: body.as_bytes(),
            })
        };
        assert_eq!(
            at("/a/1/b~1c", r#"{"a":[0,{"b/c":"x"}]}"#),
            Some(Exact {
                tag: crate::correlate::EXACT_STRING,
                bytes: b"x".to_vec()
            })
        );
        assert_eq!(at("/a/01", r#"{"a":[0,1]}"#), None);
        // Nothing, null and an empty string read no principal.
        for body in [
            r#"{"name":"alice"}"#,
            r#"{"user":null}"#,
            r#"{"user":""}"#,
            "no",
        ] {
            assert_eq!(json(body), None, "{body}");
        }
    }

    /// Review th-2rs0i0: a header and a cookie are read as sent, untrimmed;
    /// a regex reads no body that is not UTF-8 (its lossy text would make
    /// two different bytes one character).
    #[test]
    fn a_text_rule_reads_the_bytes_as_sent() {
        let read = |from: ExtractFrom, expr: &str, headers: &Headers, body: &[u8]| {
            PrincipalRule {
                from,
                expr: expr.to_owned(),
            }
            .read(&Reply { headers, body })
            .map(|e| e.bytes)
        };
        let mut headers = Headers::new();
        headers.push("x-user", "alice ");
        headers.push("set-cookie", "who= alice; Path=/");
        assert_eq!(
            read(ExtractFrom::Header, "x-user", &headers, b""),
            Some(b"alice ".to_vec())
        );
        assert_eq!(
            read(ExtractFrom::SetCookie, "who", &headers, b""),
            Some(b" alice".to_vec())
        );
        assert_eq!(
            read(ExtractFrom::Regex, "user=([^;]+);", &headers, b"user= al ;"),
            Some(b" al ".to_vec())
        );
        assert_eq!(
            read(
                ExtractFrom::Regex,
                "user=([^;]+);",
                &headers,
                b"user=al\xffice;"
            ),
            None
        );
    }

    /// Review th-2jskwk: the whole SHA-256 is compared, so two names whose
    /// digests share the first 8 hex digits still differ; the job makes
    /// two scans' digests of one name differ; the length prefix keeps the
    /// tag and the bytes apart.
    #[test]
    fn a_digest_is_whole_salted_by_the_job_and_one_to_one() {
        let name = |text: &str| Exact {
            tag: crate::correlate::EXACT_STRING,
            bytes: text.as_bytes().to_vec(),
        };
        // The reviewer's pair: the 8-digit fingerprint of each is c29dbc05.
        assert_eq!(
            super::super::login::fingerprint(b"user90137"),
            super::super::login::fingerprint(b"user118756")
        );
        let (a, b) = (
            digest(1, &name("user90137")),
            digest(1, &name("user118756")),
        );
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert_ne!(digest(1, &name("alice")), digest(2, &name("alice")));
        assert_eq!(digest(1, &name("alice")), digest(1, &name("alice")));
        let text = Exact {
            tag: crate::correlate::EXACT_TEXT,
            bytes: b"alice".to_vec(),
        };
        assert_ne!(digest(1, &name("alice")), digest(1, &text));
    }

    #[test]
    fn a_principal_rule_is_checked_as_a_macros_extract_rule() {
        let good = PrincipalRule {
            from: ExtractFrom::JsonPointer,
            expr: "/user".to_owned(),
        };
        good.check().expect("a JSON pointer");
        assert_eq!(good.extract().name, PRINCIPAL_VARIABLE);
        for (from, expr) in [
            (ExtractFrom::JsonPointer, "user"),
            (ExtractFrom::Regex, "(unclosed"),
            (ExtractFrom::Header, "a header"),
            (ExtractFrom::CssSelector, "]["),
        ] {
            let bad = PrincipalRule {
                from,
                expr: expr.to_owned(),
            };
            let error = bad.check().expect_err(expr);
            assert!(
                matches!(error, SessionError::BadPrincipal { .. }),
                "{error}"
            );
        }
    }

    #[test]
    fn a_principal_rule_is_written_as_a_macro_extract_without_its_name() {
        let rule: PrincipalRule =
            serde_json::from_str(r#"{"from":"json_pointer","expr":"/user"}"#).expect("json");
        assert_eq!(rule.from, ExtractFrom::JsonPointer);
        assert!(
            serde_json::from_str::<PrincipalRule>(
                r#"{"from":"json_pointer","expr":"/u","name":"x"}"#
            )
            .is_err()
        );
    }
}
