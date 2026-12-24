//! Macro verification: what two runs of a macro say about it.
//!
//! `macros verify` (`crate::commands::macros_verify`) runs the macro twice
//! through [`super::run::run_in_job`] and hands the two runs, as the flows
//! they recorded, to [`compare`]. This module is pure: it reads flows it is
//! given, never the store, the clock or the network.
//!
//! # What it looks for
//!
//! 1. **A literal that goes stale** (`unexplained`). Correlation
//!    ([`teapot_core::correlate::correlate`]) runs over each run's own
//!    exchanges. A value of a request that no earlier response *of that run*
//!    held, and that the file still writes out itself (as `macros check`
//!    decides: [`written_literally`], and no substitution fills its place),
//!    is a value the macro replays instead of deriving: the recorded token
//!    left in place, which the server hands out anew on every run. Found in
//!    either run; reported once.
//! 2. **A value that differs between the runs** (`differs`). The request of a
//!    step, read as `core::shape` reads one, has the same parameters in both
//!    runs; one whose value is not the same, and which nothing in the file
//!    produces (no reference in the field it is in, no substitution at its
//!    place, no `compute` step; and not a cookie, which the session's jar
//!    owns), is a per-run value the macro did not derive. A value a response
//!    of its own run held counts as derived.
//! 3. **A response class that changed** (`class-changed`): `2xx` then `4xx`,
//!    and a `3xx` that answered another path (`redirect-changed`: the path
//!    of `Location`, never its query, which may carry a per-run value).
//! 4. **Not compared** (`incomplete`): a flow that is not there, a body cut
//!    at the read limit, or a bound of correlation reached. An incomplete
//!    verification is never a pass.
//!
//! Findings name step, location, the parameter's name and the size of a
//! value, never any byte of it.
//!
//! # Bounds
//!
//! Everything read is bounded before it gets here (1 MiB per body, at most
//! [`teapot_core::correlate::MAX_EXCHANGES`] exchanges, the model's 64 steps);
//! the work is correlation's own, which counts it in its `Stats`.
//!
//! Owner: bn-1ocx (M4, notes/m4-layout.md).

use std::collections::{BTreeMap, BTreeSet};

use teapot_core::codec::head::TargetForm;
use teapot_core::correlate::{self, Exchange};
use teapot_core::macros::{Body, Macro, Step};
use teapot_core::shape::{Input, Location, params};

use crate::commands::macros::esc;
use crate::commands::macros_check::{Loaded, substituted_at, written_literally};

/// How many times a macro runs to be verified.
pub const RUNS: usize = 2;

/// What `macros verify` knows of one run: the flows of its steps.
#[derive(Default)]
pub(crate) struct RunView {
    /// Per macro step, the flow it recorded and read back; `None` for a step
    /// not reached or not readable.
    pub steps: Vec<Option<Loaded>>,
    /// Per macro step, the response class the runner reported.
    pub classes: Vec<Option<&'static str>>,
    /// Steps (from 1) that were sent and answered but whose flow could not
    /// be read (capture off, or the flow is gone), with why.
    pub missing: Vec<(usize, String)>,
}

/// One finding, as the command prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The step, from 1; `None` for the whole macro.
    pub step: Option<usize>,
    /// The kind word (`teapot_api::commands::macros_verify::kinds`).
    pub kind: &'static str,
    /// Where.
    pub location: Option<String>,
    /// The parameter's name (escaped).
    pub name: Option<String>,
    /// Bytes in the value.
    pub size: Option<usize>,
    /// One line; no value.
    pub detail: String,
    /// What to do.
    pub fix: Option<String>,
}

/// What [`compare`] found.
#[derive(Debug, Default)]
pub struct Compared {
    /// The findings, by step.
    pub findings: Vec<Finding>,
}

use teapot_api::commands::macros_verify::kinds;

/// `<N bytes>`: the size, never the value.
#[must_use]
pub fn size_text(len: usize) -> String {
    format!("<{len} bytes>")
}

type Key = (usize, &'static str, String, usize);

/// The exchanges of a run, from step 1 up to the first step with no usable
/// flow: the index of an exchange is the step's.
fn exchanges(run: &RunView) -> Vec<Exchange<'_>> {
    let mut out = Vec::new();
    for slot in &run.steps {
        let Some(l) = slot else { break };
        let response = l.flow.response.as_ref().zip(l.response_body.as_deref());
        let Some(x) =
            Exchange::from_flow(&l.destination, &l.flow.request, &l.request_body, response)
        else {
            break;
        };
        out.push(x);
    }
    out
}

/// Whether the file produces a value at `location`/`name` of `step`: a
/// reference in the field it is in, a substitution at its place, or a
/// `compute` step. A cookie is the session jar's.
fn produced_by_file(step: &Step, location: Location, name: &str) -> bool {
    if location == Location::Cookie || step.compute.is_some() {
        return true;
    }
    if substituted_at(step, location.as_str(), name) {
        return true;
    }
    match location {
        Location::Path | Location::Query => step.request.url.has_references(),
        Location::Header => step
            .request
            .headers
            .iter()
            .any(|h| h.0.eq_ignore_ascii_case(name) && h.1.has_references()),
        Location::Form | Location::Json | Location::Multipart => {
            matches!(&step.request.body, Some(Body::Text(t)) if t.has_references())
        }
        _ => false,
    }
}

/// The path of a `Location` value: no scheme, authority, query or fragment.
fn path_of(location: &[u8]) -> String {
    // Only an absolute URL has an authority to drop, not one that carries a
    // URL in its query (`/login?next=https://x/y`, bn-32x2b).
    let rest = TargetForm::after_authority(location).unwrap_or(location);
    let text = String::from_utf8_lossy(rest);
    text.split(['?', '#']).next().unwrap_or_default().to_owned()
}

fn redirect_path(l: &Loaded) -> Option<String> {
    let response = l.flow.response.as_ref()?;
    response.headers.get(b"location").map(path_of)
}

const fn finding(step: usize, kind: &'static str, detail: String) -> Finding {
    Finding {
        step: Some(step),
        kind,
        location: None,
        name: None,
        size: None,
        detail,
        fix: None,
    }
}

/// The literals a run replays: unexplained values the file writes out.
fn stale_literals(
    mac: &Macro,
    run: &RunView,
    number: usize,
    seen: &mut BTreeSet<Key>,
    explained: &mut BTreeSet<Key>,
    out: &mut Compared,
) {
    let exchanges = exchanges(run);
    let correlation = correlate::correlate(&exchanges);
    for e in &correlation.explained {
        explained.insert((e.step, e.location.as_str(), e.name.clone(), e.occurrence));
    }
    if correlation.stats.limited {
        out.findings.push(Finding {
            step: None,
            kind: kinds::INCOMPLETE,
            location: None,
            name: None,
            size: None,
            detail: format!(
                "run {number}: a bound of correlation was reached (too many exchanges, candidates or bytes): not every value was looked at"
            ),
            fix: None,
        });
    }
    for u in &correlation.unexplained {
        let Some(step) = mac.steps.get(u.step) else {
            continue;
        };
        if crate::commands::macros_check::substituted(step, u)
            || !written_literally(step, u.value().expose_secret())
        {
            continue;
        }
        if !seen.insert((u.step, u.location.as_str(), u.name.clone(), u.occurrence)) {
            continue;
        }
        let name = esc(&u.name);
        let size = size_text(u.len());
        out.findings.push(Finding {
            step: Some(u.step + 1),
            kind: kinds::UNEXPLAINED,
            location: Some(u.location.as_str().to_owned()),
            name: Some(name.clone()),
            size: Some(u.len()),
            detail: format!(
                "step {} sends {} `{name}` ({size}) exactly as the file writes it, and no response of the run held it: the macro replays a value it did not derive, and it goes stale on the next run",
                u.step + 1,
                u.location.as_str()
            ),
            fix: Some(
                "extract it from the response that hands it out (an extract rule on that step) and write {{name}} in its place; `teapot macros check` names the rule it can find".to_owned(),
            ),
        });
    }
}

/// The values of a request, by place.
fn values(l: &Loaded) -> BTreeMap<(&'static str, String, usize), (Location, usize)> {
    let mut out = BTreeMap::new();
    if let Some(input) = Input::from_request(&l.destination, &l.flow.request, &l.request_body) {
        for p in params(&input) {
            out.insert(
                (p.location.as_str(), p.name.clone(), p.occurrence),
                (p.location, p.value.len()),
            );
        }
    }
    out
}

/// The value itself, for the comparison only: never stored or printed.
fn raw_values(l: &Loaded) -> BTreeMap<(&'static str, String, usize), String> {
    let mut out = BTreeMap::new();
    if let Some(input) = Input::from_request(&l.destination, &l.flow.request, &l.request_body) {
        for p in params(&input) {
            out.insert((p.location.as_str(), p.name.clone(), p.occurrence), p.value);
        }
    }
    out
}

fn differing_values(
    mac: &Macro,
    runs: &[RunView],
    explained: &[BTreeSet<Key>],
    out: &mut Compared,
) {
    for (i, step) in mac.steps.iter().enumerate() {
        let (Some(Some(a)), Some(Some(b))) = (runs[0].steps.get(i), runs[1].steps.get(i)) else {
            continue;
        };
        let (va, vb) = (raw_values(a), raw_values(b));
        let (sa, sb) = (values(a), values(b));
        let keys: BTreeSet<_> = va.keys().chain(vb.keys()).cloned().collect();
        for key in keys {
            let (x, y) = (va.get(&key), vb.get(&key));
            if x == y {
                continue;
            }
            let Some((location, len)) = sa.get(&key).or_else(|| sb.get(&key)).copied() else {
                continue;
            };
            if produced_by_file(step, location, &key.1) {
                continue;
            }
            // A value a response of its own run held is derived (a short
            // token correlation will not vouch for is still produced by the
            // file's reference, which the line above has seen).
            let full: Key = (i, key.0, key.1.clone(), key.2);
            let derived = [x, y]
                .iter()
                .zip(explained)
                .all(|(v, set)| v.is_none() || set.contains(&full));
            if derived {
                continue;
            }
            let name = esc(&key.1);
            let size = size_text(len);
            out.findings.push(Finding {
                step: Some(i + 1),
                kind: kinds::DIFFERS,
                location: Some(key.0.to_owned()),
                name: Some(name.clone()),
                size: Some(len),
                detail: format!(
                    "step {} sends {} `{name}` ({size}) with a different value in each run, and nothing in the file produces it: it is a value of one run, and it will not be the same tomorrow",
                    i + 1,
                    key.0
                ),
                fix: Some(
                    "find where the value comes from (a response, a script, the clock) and extract or compute it".to_owned(),
                ),
            });
        }
    }
}

fn changed_classes(mac: &Macro, runs: &[RunView], out: &mut Compared) {
    for i in 0..mac.steps.len() {
        let one = runs[0].classes.get(i).copied().flatten();
        let two = runs[1].classes.get(i).copied().flatten();
        let (Some(a), Some(b)) = (one, two) else {
            continue;
        };
        if a != b {
            let mut f = finding(
                i + 1,
                kinds::CLASS_CHANGED,
                format!(
                    "step {} answered {a} in the first run and {b} in the second: the second run did not get what the first did",
                    i + 1
                ),
            );
            f.location = Some("response".to_owned());
            f.fix = Some(
                "look at the flows of both runs (`teapot flows diff`); a token the macro kept as a literal is the usual cause".to_owned(),
            );
            out.findings.push(f);
        } else if a == "3xx"
            && let (Some(Some(x)), Some(Some(y))) = (runs[0].steps.get(i), runs[1].steps.get(i))
            && redirect_path(x) != redirect_path(y)
        {
            let mut f = finding(
                i + 1,
                kinds::REDIRECT_CHANGED,
                format!(
                    "step {} redirected to a different path in the second run than in the first",
                    i + 1
                ),
            );
            f.location = Some("response".to_owned());
            out.findings.push(f);
        }
    }
}

/// Compares the runs (module docs). `runs` has one view when the first run
/// stopped early, two otherwise.
#[must_use]
pub(crate) fn compare(mac: &Macro, runs: &[RunView]) -> Compared {
    let mut out = Compared::default();
    let mut seen = BTreeSet::new();
    let mut explained = Vec::new();
    for (n, run) in runs.iter().enumerate() {
        for (step, why) in &run.missing {
            out.findings.push(finding(
                *step,
                kinds::INCOMPLETE,
                format!(
                    "run {}: step {step}: {why}; the runs cannot be compared",
                    n + 1
                ),
            ));
        }
        for (i, slot) in run.steps.iter().enumerate() {
            if slot.as_ref().is_some_and(|l| l.cut) {
                out.findings.push(finding(
                    i + 1,
                    kinds::INCOMPLETE,
                    format!(
                        "run {}: step {}: a body is longer than the {} bytes read for the comparison",
                        n + 1,
                        i + 1,
                        correlate::MAX_BODY
                    ),
                ));
            }
        }
        let mut set = BTreeSet::new();
        stale_literals(mac, run, n + 1, &mut seen, &mut set, &mut out);
        explained.push(set);
    }
    if runs.len() >= RUNS {
        differing_values(mac, runs, &explained, &mut out);
        changed_classes(mac, runs, &mut out);
    }
    out.findings.sort_by_key(|f| f.step.unwrap_or(0));
    out
}

/// `mac` with the `[verified]` marker for what it is now, at `at`.
///
/// # Errors
///
/// The macro could not be written as TOML to take its digest.
pub fn verified(
    mac: &Macro,
    at: time::OffsetDateTime,
) -> Result<Macro, teapot_store::macros::MacroError> {
    let mut out = mac.clone();
    out.verified = Some(teapot_store::macros::verified_now(mac, at)?);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_redirect_is_compared_by_its_path_alone() {
        assert_eq!(path_of(b"/done?ticket=abc#x"), "/done");
        assert_eq!(path_of(b"https://shop.test:8443/done?t=1"), "/done");
        assert_eq!(path_of(b"https://shop.test"), "");
        assert_eq!(path_of(b"/a/b"), "/a/b");
        assert_eq!(path_of(b"/login?next=https://shop.test/pay"), "/login");
        assert_eq!(path_of(b"login?next=https://shop.test/pay"), "login");
        assert_eq!(path_of(b"https://shop.test?next=/pay"), "");
    }

    #[test]
    fn size_text_holds_a_count_never_a_byte() {
        assert_eq!(size_text(16), "<16 bytes>");
    }
}
