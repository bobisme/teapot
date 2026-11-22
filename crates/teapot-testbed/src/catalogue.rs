//! The testbed's catalogue (plan 12, M5).
//!
//! The findings a full scan must
//! report, each as (check id, method, path template, point id), and the
//! clean set that must report none. Tests read it (the false-positive
//! suite bn-nrr8, the exit bn-1vd4) and compare findings to it exactly.
//!
//! One chain of per-group tables, so the three testbed bones never edit
//! the same lines: `endpoints::app::passive::EXPECTED` (bn-1pxa),
//! `endpoints::app::active::EXPECTED` (bn-1pp7),
//! `endpoints::app::race::EXPECTED` (bn-22hg), and the same for `CLEAN`.
//! bn-1pxa writes the chain with one slot line per group.
//!
//! Owner: bn-1pxa (M5, notes/m5-layout.md).
//!
//! # How a group adds its rows
//!
//! Put `pub const EXPECTED: &[Planted]` and `pub const CLEAN: &[Clean]` in
//! your module, then add one line under your slot in [`expected`] and one in
//! [`clean`]. Nothing else in this file changes.
//!
//! # What a row says
//!
//! A [`Planted`] row is one issue a correct check reports, exactly once:
//!
//! - `check` is the check id this issue is for, `<family>.<name>`. The
//!   bundled-check bones choose the final names; the catalogue keys on
//!   `key` (unique, stable) and `family` (the part of `check` before the
//!   dot), and a check bone that names its check differently maps
//!   `check` to its own id in its test, not here.
//! - `method` and `path` are the endpoint (`path` is the path template, with
//!   the query a request needs to show the issue); `request` is the extra
//!   request headers the issue needs (a cookie, an `Origin`).
//! - `point` says where in the exchange the issue sits, as `<where>:<name>`
//!   with `<where>` one of `response-header`, `response-cookie`,
//!   `response-body`, `request-query`, `request-header`, `request-body` and
//!   `<name>` lower-case. It is a locator for people and tests, not the
//!   stored `PointId` text of bn-2ovj.
//! - `what` is what is wrong, in a sentence.
//! - `present` is text that appears in the response head or body and that
//!   a correct finding cites as evidence (a header line, a fragment of the
//!   body); `absent` is a header name that is missing from the response and
//!   that the finding names; either may be empty.
//! - `marker` is a value in the response that no finding, export or log may
//!   hold (a cookie value, a token, a fake secret).
//! - `scheme` and `host_wide`: a row that holds only over `https` (HSTS,
//!   mixed content), and an issue judged once per host, so only the first
//!   flow of the host carries the finding (the finding's fingerprint is the
//!   host's, not the page's).
//!
//! A [`Clean`] row is a page that does everything right where a naive check
//! would fire: `trap` is the text of the response that a naive check would
//! match, and `why` is why firing on it would be wrong. Every other check
//! must stay silent on it too.

use crate::endpoints::app::{active, passive, race};

/// The scheme a row holds on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// Over `http` and over `https`.
    Any,
    /// Only a response served over `https` has the issue; over plain `http`
    /// the check must stay silent.
    HttpsOnly,
}

/// One planted issue: what a correct check reports, once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Planted {
    /// A unique, stable name of this issue.
    pub key: &'static str,
    /// The check id the issue is for, `<family>.<name>`.
    pub check: &'static str,
    /// The HTTP method of the endpoint.
    pub method: &'static str,
    /// The path template, with the query the issue needs.
    pub path: &'static str,
    /// Extra request headers the issue needs.
    pub request: &'static [(&'static str, &'static str)],
    /// The request body (a `POST` issue; its `Content-Type` is in `request`).
    /// Added by bn-1pp7: the active issues sit in bodies.
    pub body: &'static str,
    /// Where in the exchange the issue sits (`<where>:<name>`).
    pub point: &'static str,
    /// What is wrong.
    pub what: &'static str,
    /// Text the response holds and a correct finding cites.
    pub present: &'static str,
    /// A header name the response lacks and the finding names.
    pub absent: &'static str,
    /// A value that must not appear in any finding, export or log.
    pub marker: &'static str,
    /// The status the endpoint answers.
    pub status: u16,
    /// The scheme the issue holds on.
    pub scheme: Scheme,
    /// Judged once per host (fingerprint on the host's root shape).
    pub host_wide: bool,
}

impl Planted {
    /// A row for `GET path`, answered `200`, over any scheme.
    #[must_use]
    pub const fn new(
        key: &'static str,
        check: &'static str,
        path: &'static str,
        point: &'static str,
        what: &'static str,
    ) -> Self {
        Self {
            key,
            check,
            method: "GET",
            path,
            request: &[],
            body: "",
            point,
            what,
            present: "",
            absent: "",
            marker: "",
            status: 200,
            scheme: Scheme::Any,
            host_wide: false,
        }
    }

    /// The family: the part of the check id before the dot.
    #[must_use]
    pub fn family(&self) -> &'static str {
        self.check.split_once('.').map_or(self.check, |(f, _)| f)
    }

    /// Text the finding cites.
    #[must_use]
    pub const fn present(mut self, text: &'static str) -> Self {
        self.present = text;
        self
    }

    /// A header the response lacks.
    #[must_use]
    pub const fn absent(mut self, header: &'static str) -> Self {
        self.absent = header;
        self
    }

    /// A value no finding may hold.
    #[must_use]
    pub const fn marker(mut self, value: &'static str) -> Self {
        self.marker = value;
        self
    }

    /// Request headers the issue needs.
    #[must_use]
    pub const fn request(mut self, headers: &'static [(&'static str, &'static str)]) -> Self {
        self.request = headers;
        self
    }

    /// The method, for the endpoints that are not `GET`.
    #[must_use]
    pub const fn method(mut self, method: &'static str) -> Self {
        self.method = method;
        self
    }

    /// The request body (bn-1pp7).
    #[must_use]
    pub const fn body(mut self, body: &'static str) -> Self {
        self.body = body;
        self
    }

    /// The status the endpoint answers.
    #[must_use]
    pub const fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    /// The issue holds only over `https`.
    #[must_use]
    pub const fn https_only(mut self) -> Self {
        self.scheme = Scheme::HttpsOnly;
        self
    }

    /// The issue is judged once per host.
    #[must_use]
    pub const fn host_wide(mut self) -> Self {
        self.host_wide = true;
        self
    }
}

/// One clean control: a page no check may report, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clean {
    /// A unique, stable name.
    pub key: &'static str,
    /// The HTTP method of the endpoint.
    pub method: &'static str,
    /// The path template.
    pub path: &'static str,
    /// Extra request headers the page needs.
    pub request: &'static [(&'static str, &'static str)],
    /// The request body (bn-1pp7; its `Content-Type` is in `request`).
    pub body: &'static str,
    /// What a naive check would fire on.
    pub naive: &'static str,
    /// Text of the response that a naive check would match.
    pub trap: &'static str,
    /// Why firing would be wrong.
    pub why: &'static str,
    /// The status the endpoint answers.
    pub status: u16,
}

impl Clean {
    /// A control for `GET path`, answered `200`.
    #[must_use]
    pub const fn new(
        key: &'static str,
        path: &'static str,
        naive: &'static str,
        trap: &'static str,
        why: &'static str,
    ) -> Self {
        Self {
            key,
            method: "GET",
            path,
            request: &[],
            body: "",
            naive,
            trap,
            why,
            status: 200,
        }
    }

    /// The method, for the controls that are not `GET` (bn-1pp7).
    #[must_use]
    pub const fn method(mut self, method: &'static str) -> Self {
        self.method = method;
        self
    }

    /// The request body (bn-1pp7).
    #[must_use]
    pub const fn body(mut self, body: &'static str) -> Self {
        self.body = body;
        self
    }

    /// Request headers the page needs.
    #[must_use]
    pub const fn request(mut self, headers: &'static [(&'static str, &'static str)]) -> Self {
        self.request = headers;
        self
    }

    /// The status the endpoint answers.
    #[must_use]
    pub const fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }
}

/// Every planted issue of every group, in the order of the chain.
#[must_use]
pub fn expected() -> Vec<&'static Planted> {
    let mut out: Vec<&'static Planted> = Vec::new();
    // M5 (notes/m5-layout.md): one line per group, under its own slot.
    // bn-1pxa: planted passive issues.
    out.extend(passive::EXPECTED.iter());

    // bn-1pp7: planted active issues.
    out.extend(active::EXPECTED.iter());

    // bn-22hg: the coupon race, jitter and sleeper.
    out.extend(race::EXPECTED.iter());

    out
}

/// Every clean control of every group, in the order of the chain.
#[must_use]
pub fn clean() -> Vec<&'static Clean> {
    let mut out: Vec<&'static Clean> = Vec::new();
    // M5 (notes/m5-layout.md): one line per group, under its own slot.
    // bn-1pxa: clean passive pages.
    out.extend(passive::CLEAN.iter());

    // bn-1pp7: the safe controls of the active issues.
    out.extend(active::CLEAN.iter());

    // bn-22hg: the coupon control and the rest.
    out.extend(race::CLEAN.iter());

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_unique_across_the_chain() {
        let mut keys: Vec<&str> = expected().iter().map(|p| p.key).collect();
        keys.extend(clean().iter().map(|c| c.key));
        let n = keys.len();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), n, "a key is used twice");
    }

    #[test]
    fn check_ids_have_the_family_name_shape() {
        for p in expected() {
            let (family, name) = p.check.split_once('.').expect("family.name");
            for part in [family, name] {
                assert!(
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                    "{}",
                    p.check
                );
            }
            assert!(p.check.len() <= 64, "{}", p.check);
            assert_eq!(p.family(), family);
        }
    }
}
