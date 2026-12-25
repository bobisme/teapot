//! The two classes of the strings of a baseline, and [`RunBaseline::seal`],
//! the one function that enforces them on a save, an import and an export
//! (review th-3sqdct).
//!
//! **(a) Fixed syntax.** The value has a grammar. [`RunBaseline::validate`]
//! accepts it only in its canonical form, and [`RunBaseline::seal`]
//! rewrites it from its parsed value first, so a file's spelling is never
//! copied. An ID-like value (a name, a method, a check ID, a reason) must
//! also be one the export rules leave as it is: one that looks like a
//! secret is refused, never stored. A point ID the rules would change is
//! replaced by a hash of itself ([`super::portable_point`]).
//!
//! | Field | Grammar |
//! | --- | --- |
//! | `format`, `version` | the constants (the reader) |
//! | `name` | [`super::valid_name`], not secret-shaped |
//! | `saved`, `source.started`, `source.ended` | RFC 3339, printed again in UTC |
//! | `teapot` | `N.N.N` or `N.N.N-alpha`, `-beta`, `-rc` with an optional `.N` |
//! | `digest` | `sha256:` and 64 lowercase hex, recomputed |
//! | `source.job`, `identities.*`, counts, booleans | numbers and booleans |
//! | `run.kind` | `scan` |
//! | `run.state` | an end state of a job ([`STATES`]) |
//! | `run.end_reason` | a reason code: lowercase words and digits joined by `-`, not secret-shaped |
//! | `run.incomplete` | [`INCOMPLETE`] or an end state; null exactly when `complete` |
//! | `run.profile` | `quick`, `standard`, `thorough` |
//! | `run.methods` | `get`, `all` |
//! | `run.classes[]` | a point class (`query`, `body`, `path`, `cookie`, `header`, `ambient`) |
//! | `run.challenged.hosts[]` | a canonical host ([`super::canon_host`]), no brackets, not secret-shaped |
//! | `run.checks[]`, `endpoints[].checks[]` and `.unfinished[]`, the same of points, `findings[].check` | a check ID: `[a-z0-9][a-z0-9._-]*`, at most 128 bytes, not secret-shaped; an evaluated or unfinished check is one of `run.checks` when the set is whole (`run.checks_partial` is `false`; true or absent is partial, reviews th-3kjdw9, th-2ch40b) |
//! | `endpoints[].origin` | `scheme://host[:port]` exactly ([`super::parse_origin`], review th-25w5f0), not secret-shaped |
//! | `endpoints[].key`, `findings[].endpoint` | a shape key (`s1-` and 32 hex) |
//! | `endpoints[].method` | 1 to 20 bytes of `A-Z`, not secret-shaped |
//! | `endpoints[].points[].id`, `findings[].point` | a point ID, hashed when secret-shaped |
//! | `findings[].fingerprint` | a fingerprint (`f1-` and 32 hex) |
//! | `findings[].severity`, `.confidence`, `.state` | their enums (the reader) |
//!
//! **(b) Free text**, through the export rules: `run.scope[]`,
//! `run.session`, `source.accounting_run`, `endpoints[].template` (as a
//! request target), `findings[].title`.
//!
//! An error names a place by schema names and indexes only
//! (`$.endpoints[3].points[0].id`), never by a value of the file.

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{
    FileError, Finding, Identities, Limits, MAX_NAME, RunBaseline, canon_host, parse_origin,
    portable_point, read, sorted, valid_name,
};
use crate::findings::Fingerprint;
use crate::points::{PointClass, PointId};
use crate::redact::Redactor;
use crate::shape::ShapeKey;

/// The end states of a job a baseline can be saved from.
pub const STATES: &[&str] = &[
    "completed",
    "stopped",
    "budget",
    "refused-limit",
    "pass-stop",
    "failed",
    "interrupted",
];

/// Why a completed scan is still incomplete (`scan status`); a scan that
/// did not complete is incomplete by its end state.
pub const INCOMPLETE: &[&str] = &[
    "target-unreachable",
    "backend-refused",
    "stopped",
    "blocked-endpoints",
    "unanswered-endpoints",
    "passive-unavailable",
    "passive-queue-overload",
    "passive-history",
    "oob-unpolled",
    "oob-pending",
];

const KINDS: &[&str] = &["scan"];
const PROFILES: &[&str] = &["quick", "standard", "thorough"];
const METHODS: &[&str] = &["get", "all"];
const PRE_RELEASES: &[&str] = &["alpha", "beta", "rc"];

/// The longest check ID.
const MAX_CHECK: usize = 128;

/// The longest reason code.
const MAX_REASON: usize = 64;

/// The longest method.
const MAX_METHOD: usize = 20;

fn invalid(at: impl Into<String>, rule: &'static str) -> FileError {
    FileError::Invalid {
        rule,
        at: at.into(),
    }
}

/// `text` as RFC 3339 in UTC, if it is RFC 3339.
fn canon_time(text: &str) -> Option<String> {
    OffsetDateTime::parse(text, &Rfc3339)
        .ok()?
        .to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .ok()
}

/// A decimal number of at most 9 digits, no leading zero.
fn number(text: &str) -> Option<u32> {
    let ok = (1..=9).contains(&text.len())
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    ok.then(|| text.parse().ok()).flatten()
}

/// `text` as a teapot version, printed again from its parts.
fn canon_version(text: &str) -> Option<String> {
    let (core, pre) = text
        .split_once('-')
        .map_or((text, None), |(c, p)| (c, Some(p)));
    let mut parts = core.split('.');
    let numbers: Vec<u32> = parts.by_ref().take(3).map(number).collect::<Option<_>>()?;
    if numbers.len() != 3 || parts.next().is_some() {
        return None;
    }
    let mut out = format!("{}.{}.{}", numbers[0], numbers[1], numbers[2]);
    if let Some(pre) = pre {
        let (word, n) = pre
            .split_once('.')
            .map_or((pre, None), |(w, n)| (w, Some(n)));
        let word = PRE_RELEASES.iter().find(|w| **w == word)?;
        out.push('-');
        out.push_str(word);
        if let Some(n) = n {
            out.push('.');
            out.push_str(&number(n)?.to_string());
        }
    }
    Some(out)
}

fn canon_digest(text: &str) -> Option<String> {
    let hex = text.strip_prefix("sha256:")?;
    (hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| text.to_owned())
}

fn canon_shape(text: &str) -> Option<String> {
    text.parse::<ShapeKey>().ok().map(|k| k.as_str().to_owned())
}

fn canon_point(text: &str) -> Option<String> {
    text.parse::<PointId>().ok().map(|p| p.as_str().to_owned())
}

fn canon_fingerprint(text: &str) -> Option<String> {
    text.parse::<Fingerprint>()
        .ok()
        .map(|f| f.as_str().to_owned())
}

/// A check ID: `[a-z0-9][a-z0-9._-]*`, at most [`MAX_CHECK`] bytes.
fn check_id(text: &str) -> bool {
    (1..=MAX_CHECK).contains(&text.len())
        && text.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
        && text
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
}

/// A reason code: lowercase words and digits joined by single `-`.
fn reason(text: &str) -> bool {
    (1..=MAX_REASON).contains(&text.len())
        && text.split('-').all(|w| {
            !w.is_empty()
                && w.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

fn method(text: &str) -> bool {
    (1..=MAX_METHOD).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_uppercase())
}

fn class(text: &str) -> bool {
    PointClass::ALL.iter().any(|c| c.as_str() == text)
}

/// Rewrites `slot` as `canon` gives it, or refuses.
fn rewrite(
    slot: &mut String,
    canon: fn(&str) -> Option<String>,
    at: impl Fn() -> String,
    rule: &'static str,
) -> Result<(), FileError> {
    *slot = canon(slot).ok_or_else(|| invalid(at(), rule))?;
    Ok(())
}

/// Whether the export rules leave `text` as it is.
fn plain(redactor: &Redactor, text: &str) -> bool {
    redactor.text(text) == text
}

const SECRET: &str = "it looks like a secret, and a baseline holds none";

impl RunBaseline {
    /// Makes the baseline what this build stores and writes, and returns it
    /// with its file (module docs): the fixed-syntax fields rewritten from
    /// their parsed values, ID-like values that look like secrets refused,
    /// the free text through the export rules, every list in its order, the
    /// digest set, every rule of [`RunBaseline::validate`] checked under
    /// `limits`, and the file read back by [`read`] under `limits` to the
    /// same baseline (review th-s3m6lg). The same baseline gives the same
    /// bytes; sealing a sealed baseline changes nothing.
    ///
    /// # Errors
    ///
    /// The first rule broken; [`FileError::WouldNotReload`] when the file
    /// would not read back.
    pub fn seal(mut self, redactor: &Redactor, limits: &Limits) -> Result<Sealed, FileError> {
        self.rewrite_fixed()?;
        self.refuse_secret_ids(redactor)?;
        let masked = self.redact_text(redactor);
        self.normalize();
        self.validate(limits)?;
        let bytes = self.to_bytes();
        match read(&bytes, limits) {
            Ok(back) if back == self => Ok(Sealed {
                baseline: self,
                bytes,
                masked,
            }),
            Ok(_) => Err(FileError::WouldNotReload(Box::new(invalid(
                "$",
                "the file reads back as another baseline",
            )))),
            Err(e) => Err(FileError::WouldNotReload(Box::new(e))),
        }
    }

    /// Class (a): every fixed-syntax field printed again from its parsed
    /// value.
    fn rewrite_fixed(&mut self) -> Result<(), FileError> {
        rewrite(
            &mut self.saved,
            canon_time,
            || "$.saved".into(),
            "not an RFC 3339 time",
        )?;
        rewrite(
            &mut self.teapot,
            canon_version,
            || "$.teapot".into(),
            "not a teapot version",
        )?;
        for (slot, at) in [
            (&mut self.source.started, "$.source.started"),
            (&mut self.source.ended, "$.source.ended"),
        ] {
            if let Some(t) = slot {
                rewrite(t, canon_time, || at.into(), "not an RFC 3339 time")?;
            }
        }
        for (k, host) in self.run.challenged.hosts.iter_mut().enumerate() {
            rewrite(
                host,
                canon_host,
                || format!("$.run.challenged.hosts[{k}]"),
                "not a host",
            )?;
        }
        for (i, e) in self.endpoints.iter_mut().enumerate() {
            rewrite(
                &mut e.key,
                canon_shape,
                || format!("$.endpoints[{i}].key"),
                "not a shape key",
            )?;
            for (j, p) in e.points.iter_mut().enumerate() {
                rewrite(
                    &mut p.id,
                    canon_point,
                    || format!("$.endpoints[{i}].points[{j}].id"),
                    "not a point ID",
                )?;
            }
        }
        for (i, f) in self.findings.iter_mut().enumerate() {
            rewrite_finding(i, f)?;
        }
        Ok(())
    }

    /// Class (a): an ID-like value that the export rules would change is
    /// refused, whatever its grammar allows.
    fn refuse_secret_ids(&self, redactor: &Redactor) -> Result<(), FileError> {
        // bn-2i78q: a refusal judges by the refusal rules, not the masking
        // ones ([`Redactor::for_refusal`]).
        let redactor = &redactor.clone().for_refusal();
        if !plain(redactor, &self.name) {
            return Err(invalid(
                "$.name",
                "it looks like a secret, and a baseline holds none: import it with --name",
            ));
        }
        if let Some(r) = &self.run.end_reason
            && !plain(redactor, r)
        {
            return Err(invalid("$.run.end_reason", SECRET));
        }
        for (k, c) in self.run.checks.iter().enumerate() {
            if !plain(redactor, c) {
                return Err(invalid(format!("$.run.checks[{k}]"), SECRET));
            }
        }
        for (k, h) in self.run.challenged.hosts.iter().enumerate() {
            if !plain(redactor, h) {
                return Err(invalid(format!("$.run.challenged.hosts[{k}]"), SECRET));
            }
        }
        for (i, e) in self.endpoints.iter().enumerate() {
            if !plain(redactor, &e.method) {
                return Err(invalid(format!("$.endpoints[{i}].method"), SECRET));
            }
            if !plain(redactor, &e.origin) {
                return Err(invalid(format!("$.endpoints[{i}].origin"), SECRET));
            }
            let lists = [("checks", &e.checks), ("unfinished", &e.unfinished)];
            for (field, list) in lists {
                if let Some(k) = list.iter().position(|c| !plain(redactor, c)) {
                    return Err(invalid(format!("$.endpoints[{i}].{field}[{k}]"), SECRET));
                }
            }
            for (j, p) in e.points.iter().enumerate() {
                for (field, list) in [("checks", &p.checks), ("unfinished", &p.unfinished)] {
                    if let Some(k) = list.iter().position(|c| !plain(redactor, c)) {
                        return Err(invalid(
                            format!("$.endpoints[{i}].points[{j}].{field}[{k}]"),
                            SECRET,
                        ));
                    }
                }
            }
        }
        if let Some(i) = self
            .findings
            .iter()
            .position(|f| !plain(redactor, &f.check))
        {
            return Err(invalid(format!("$.findings[{i}].check"), SECRET));
        }
        Ok(())
    }

    /// Class (b): the free text through the export rules, and point IDs the
    /// rules would change hashed. Returns how many values changed.
    fn redact_text(&mut self, redactor: &Redactor) -> u64 {
        let mut changed = 0;
        let mut text = |value: &mut String, f: &dyn Fn(&str) -> String| {
            let new = f(value);
            if new != *value {
                changed += 1;
                *value = new;
            }
        };
        let free = |s: &str| redactor.text(s);
        let target =
            |s: &str| String::from_utf8_lossy(&redactor.request_target(s.as_bytes())).into_owned();
        let point = |s: &str| portable_point(redactor, s);
        for entry in &mut self.run.scope {
            text(entry, &free);
        }
        for value in [&mut self.run.session, &mut self.source.accounting_run]
            .into_iter()
            .flatten()
        {
            text(value, &free);
        }
        for endpoint in &mut self.endpoints {
            text(&mut endpoint.template, &target);
            for p in &mut endpoint.points {
                text(&mut p.id, &point);
            }
        }
        for finding in &mut self.findings {
            text(&mut finding.title, &free);
            if let Some(p) = &mut finding.point {
                text(p, &point);
            }
        }
        changed
    }

    /// Puts every list in its order, merges repeats and sets the digest.
    fn normalize(&mut self) {
        self.run.checks = sorted(std::mem::take(&mut self.run.checks));
        self.run.classes = sorted(std::mem::take(&mut self.run.classes));
        self.run.scope = sorted(std::mem::take(&mut self.run.scope));
        self.run.challenged.hosts = sorted(std::mem::take(&mut self.run.challenged.hosts));
        for endpoint in &mut self.endpoints {
            endpoint.points.sort_by(|a, b| a.id.cmp(&b.id));
            endpoint.points.dedup_by(|later, kept| {
                if later.id == kept.id {
                    kept.checks.append(&mut later.checks);
                    kept.unfinished.append(&mut later.unfinished);
                    true
                } else {
                    false
                }
            });
            for p in &mut endpoint.points {
                settle(&mut p.checks, &mut p.unfinished);
            }
            settle(&mut endpoint.checks, &mut endpoint.unfinished);
        }
        self.endpoints.sort_by(|a, b| a.key.cmp(&b.key));
        self.findings
            .sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
        self.digest = self.content_digest();
    }

    /// Checks every rule of the format: every fixed-syntax field in its
    /// canonical form, identity versions, counts, lengths and order.
    ///
    /// # Errors
    ///
    /// The first rule broken, named by its place in the file.
    pub fn validate(&self, limits: &Limits) -> Result<(), FileError> {
        if !valid_name(&self.name) {
            return Err(invalid("$.name", NAME_RULE));
        }
        canonical(
            &self.saved,
            canon_time,
            "$.saved",
            "not an RFC 3339 time in UTC",
        )?;
        canonical(
            &self.teapot,
            canon_version,
            "$.teapot",
            "not a teapot version",
        )?;
        canonical(
            &self.digest,
            canon_digest,
            "$.digest",
            "not a sha256 digest",
        )?;
        for (slot, at) in [
            (&self.source.started, "$.source.started"),
            (&self.source.ended, "$.source.ended"),
        ] {
            if let Some(t) = slot {
                canonical(t, canon_time, at, "not an RFC 3339 time in UTC")?;
            }
        }
        self.validate_identities()?;
        self.validate_run(limits)?;
        let free = self
            .run
            .scope
            .iter()
            .chain(&self.run.session)
            .chain(&self.source.accounting_run)
            .chain(self.endpoints.iter().flat_map(|e| [&e.origin, &e.template]))
            .chain(self.findings.iter().map(|f| &f.title));
        if free.into_iter().any(|t| t.len() > limits.max_text) {
            return Err(FileError::TooLong {
                limit: limits.max_text,
            });
        }
        self.validate_endpoints(limits)?;
        self.validate_findings(limits)
    }

    fn validate_identities(&self) -> Result<(), FileError> {
        let known = Identities::CURRENT;
        for (what, found, known) in [
            ("shape key", self.identities.shape_key, known.shape_key),
            ("point ID", self.identities.point_id, known.point_id),
            (
                "fingerprint",
                self.identities.fingerprint,
                known.fingerprint,
            ),
        ] {
            if found != known {
                return Err(FileError::UnsupportedIdentity { what, found, known });
            }
        }
        Ok(())
    }

    fn validate_run(&self, limits: &Limits) -> Result<(), FileError> {
        let r = &self.run;
        member(
            &r.kind,
            KINDS,
            "$.run.kind",
            "not a job kind a baseline is saved from",
        )?;
        member(&r.state, STATES, "$.run.state", "not an end state of a job")?;
        if let Some(why) = &r.end_reason
            && !reason(why)
        {
            return Err(invalid("$.run.end_reason", "not a reason code"));
        }
        match &r.incomplete {
            None if r.complete => {}
            Some(why) if !r.complete => {
                if !INCOMPLETE.contains(&why.as_str()) && !STATES.contains(&why.as_str()) {
                    return Err(invalid(
                        "$.run.incomplete",
                        "not a reason a scan is incomplete",
                    ));
                }
            }
            _ => {
                return Err(invalid(
                    "$.run.incomplete",
                    "null exactly when `complete` is true",
                ));
            }
        }
        member(&r.profile, PROFILES, "$.run.profile", "not a scan profile")?;
        member(&r.methods, METHODS, "$.run.methods", "not `get` or `all`")?;
        for (field, list) in [
            ("checks", &r.checks),
            ("classes", &r.classes),
            ("scope", &r.scope),
            ("challenged.hosts", &r.challenged.hosts),
        ] {
            if count(list.len()) > limits.max_list {
                return Err(FileError::TooMany {
                    what: "items in one list",
                    limit: limits.max_list,
                });
            }
            ascending(list, |c| c.as_str(), &format!("$.run.{field}"))?;
        }
        if let Some(k) = r.checks.iter().position(|c| !check_id(c)) {
            return Err(invalid(format!("$.run.checks[{k}]"), CHECK_RULE));
        }
        if let Some(k) = r.classes.iter().position(|c| !class(c)) {
            return Err(invalid(format!("$.run.classes[{k}]"), "not a point class"));
        }
        if let Some(k) = r
            .challenged
            .hosts
            .iter()
            .position(|h| canon_host(h).as_deref() != Some(h.as_str()))
        {
            return Err(invalid(
                format!("$.run.challenged.hosts[{k}]"),
                "not a host",
            ));
        }
        Ok(())
    }

    fn validate_endpoints(&self, limits: &Limits) -> Result<(), FileError> {
        if count(self.endpoints.len()) > limits.max_endpoints {
            return Err(FileError::TooMany {
                what: "endpoints",
                limit: limits.max_endpoints,
            });
        }
        ascending(&self.endpoints, |e| e.key.as_str(), "$.endpoints")?;
        let (mut points, mut evaluations) = (0_u64, 0_u64);
        let set = self
            .run
            .checks_whole()
            .then_some(self.run.checks.as_slice());
        for (i, e) in self.endpoints.iter().enumerate() {
            let at = format!("$.endpoints[{i}]");
            canonical(&e.key, canon_shape, &format!("{at}.key"), "not a shape key")?;
            if !method(&e.method) {
                return Err(invalid(format!("{at}.method"), "not 1 to 20 bytes of A-Z"));
            }
            if parse_origin(&e.origin).is_none() {
                return Err(invalid(
                    format!("{at}.origin"),
                    "not an origin: http or https, a canonical host, an optional port and nothing more",
                ));
            }
            checks_of(&at, &e.checks, &e.unfinished, set)?;
            ascending(&e.points, |p| p.id.as_str(), &format!("{at}.points"))?;
            points += count(e.points.len());
            evaluations += count(e.checks.len() + e.unfinished.len());
            for (j, p) in e.points.iter().enumerate() {
                let at = format!("{at}.points[{j}]");
                canonical(&p.id, canon_point, &format!("{at}.id"), "not a point ID")?;
                checks_of(&at, &p.checks, &p.unfinished, set)?;
                evaluations += count(p.checks.len() + p.unfinished.len());
            }
        }
        if points > limits.max_points {
            return Err(FileError::TooMany {
                what: "insertion points",
                limit: limits.max_points,
            });
        }
        if evaluations > limits.max_evaluations {
            return Err(FileError::TooMany {
                what: "evaluations",
                limit: limits.max_evaluations,
            });
        }
        Ok(())
    }

    fn validate_findings(&self, limits: &Limits) -> Result<(), FileError> {
        if count(self.findings.len()) > limits.max_findings {
            return Err(FileError::TooMany {
                what: "findings",
                limit: limits.max_findings,
            });
        }
        ascending(&self.findings, |f| f.fingerprint.as_str(), "$.findings")?;
        let known = Identities::CURRENT.fingerprint;
        for (i, f) in self.findings.iter().enumerate() {
            let at = format!("$.findings[{i}]");
            let parsed = f
                .fingerprint
                .parse::<Fingerprint>()
                .map_err(|_| invalid(format!("{at}.fingerprint"), "not a fingerprint"))?;
            if parsed.version() != known {
                return Err(FileError::UnsupportedIdentity {
                    what: "fingerprint",
                    found: parsed.version(),
                    known,
                });
            }
            if parsed.as_str() != f.fingerprint {
                return Err(invalid(format!("{at}.fingerprint"), "not a fingerprint"));
            }
            if !check_id(&f.check) {
                return Err(invalid(format!("{at}.check"), CHECK_RULE));
            }
            canonical(
                &f.endpoint,
                canon_shape,
                &format!("{at}.endpoint"),
                "not a shape key",
            )?;
            if let Some(p) = &f.point {
                canonical(p, canon_point, &format!("{at}.point"), "not a point ID")?;
            }
        }
        Ok(())
    }
}

const NAME_RULE: &str = "a name is 1 to 64 bytes of A-Z a-z 0-9 . _ - (not starting with . or -)";
const CHECK_RULE: &str =
    "not a check ID: 1 to 128 bytes of a-z 0-9 . _ -, starting with a letter or digit";

const _: () = assert!(MAX_NAME == 64);

fn rewrite_finding(i: usize, f: &mut Finding) -> Result<(), FileError> {
    rewrite(
        &mut f.fingerprint,
        canon_fingerprint,
        || format!("$.findings[{i}].fingerprint"),
        "not a fingerprint",
    )?;
    rewrite(
        &mut f.endpoint,
        canon_shape,
        || format!("$.findings[{i}].endpoint"),
        "not a shape key",
    )?;
    if let Some(p) = &mut f.point {
        rewrite(
            p,
            canon_point,
            || format!("$.findings[{i}].point"),
            "not a point ID",
        )?;
    }
    Ok(())
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// `text` is in the canonical form `canon` gives.
fn canonical(
    text: &str,
    canon: fn(&str) -> Option<String>,
    at: &str,
    rule: &'static str,
) -> Result<(), FileError> {
    if canon(text).as_deref() == Some(text) {
        Ok(())
    } else {
        Err(invalid(at, rule))
    }
}

fn member(text: &str, known: &[&str], at: &str, rule: &'static str) -> Result<(), FileError> {
    if known.contains(&text) {
        Ok(())
    } else {
        Err(invalid(at, rule))
    }
}

/// Each item after the one before it: sorted, no repeat.
fn ascending<T>(items: &[T], key: impl Fn(&T) -> &str, at: &str) -> Result<(), FileError> {
    items
        .windows(2)
        .position(|w| key(&w[0]) >= key(&w[1]))
        .map_or(Ok(()), |k| {
            Err(invalid(
                format!("{at}[{}]", k + 1),
                "out of order, or a repeat of the item before it",
            ))
        })
}

/// The evaluated and unfinished checks of an endpoint or a point: sorted
/// check IDs, none both, and each one of `set`, the run's check set, when it
/// is whole (review th-3kjdw9).
fn checks_of(
    at: &str,
    checks: &[String],
    unfinished: &[String],
    set: Option<&[String]>,
) -> Result<(), FileError> {
    for (field, list) in [("checks", checks), ("unfinished", unfinished)] {
        ascending(list, |c| c.as_str(), &format!("{at}.{field}"))?;
        if let Some(k) = list.iter().position(|c| !check_id(c)) {
            return Err(invalid(format!("{at}.{field}[{k}]"), CHECK_RULE));
        }
        if let Some(set) = set
            && let Some(k) = list.iter().position(|c| set.binary_search(c).is_err())
        {
            return Err(invalid(
                format!("{at}.{field}[{k}]"),
                "a check that is not in $.run.checks, and the check set is whole",
            ));
        }
    }
    if let Some(k) = checks
        .iter()
        .position(|c| unfinished.binary_search(c).is_ok())
    {
        return Err(invalid(
            format!("{at}.checks[{k}]"),
            "both evaluated and unfinished",
        ));
    }
    Ok(())
}

/// Sorts both lists; a check listed as both evaluated and unfinished is
/// unfinished (fail closed: "gone" is said only of a clean evaluation).
fn settle(checks: &mut Vec<String>, unfinished: &mut Vec<String>) {
    *unfinished = sorted(std::mem::take(unfinished));
    let mut kept = sorted(std::mem::take(checks));
    kept.retain(|c| unfinished.binary_search(c).is_err());
    *checks = kept;
}

/// A baseline as this build stores and writes it, with its file
/// ([`RunBaseline::seal`] makes it, and nothing else does).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    baseline: RunBaseline,
    bytes: Vec<u8>,
    masked: u64,
}

impl Sealed {
    /// The baseline.
    #[must_use]
    pub const fn baseline(&self) -> &RunBaseline {
        &self.baseline
    }

    /// Its file, which [`read`] reads back to it.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// How many free-text values and point IDs the export rules changed.
    #[must_use]
    pub const fn masked(&self) -> u64 {
        self.masked
    }

    /// The baseline, without its file.
    #[must_use]
    pub fn into_baseline(self) -> RunBaseline {
        self.baseline
    }
}

#[cfg(test)]
mod grammar_tests {
    use super::*;

    #[test]
    fn this_builds_version_is_a_teapot_version() {
        let v = env!("CARGO_PKG_VERSION");
        assert_eq!(canon_version(v).as_deref(), Some(v));
        assert_eq!(canon_version("1.2.3-rc.4").as_deref(), Some("1.2.3-rc.4"));
        for bad in [
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.2.3-AKIAIOSFODNN7EXAMPLE",
            "1.2.3-rc.x",
            "",
        ] {
            assert_eq!(canon_version(bad), None, "{bad}");
        }
    }

    #[test]
    fn times_are_printed_again_in_utc() {
        assert_eq!(
            canon_time("2026-12-14T10:31:15+01:00").as_deref(),
            Some("2026-12-14T09:31:15Z")
        );
        assert_eq!(canon_time("token=AKIAIOSFODNN7EXAMPLE"), None);
    }

    #[test]
    fn reasons_methods_and_check_ids_have_their_grammar() {
        assert!(reason("budget-requests") && reason("pass-revoked") && reason("h2-reset"));
        assert!(!reason("AKIAIOSFODNN7EXAMPLE") && !reason("a--b") && !reason("-a"));
        assert!(method("GET") && !method("AKIAIOSFODNN7EXAMPLE") && !method("get"));
        assert!(check_id("lab.report") && check_id("sqli.error-based"));
        assert!(!check_id("AKIAIOSFODNN7EXAMPLE") && !check_id(".x") && !check_id("a b"));
    }
}
