//! Content discovery (`fuzz start <id|url> --preset content`).
//!
//! A preset over the same fuzz job, not a second job: it builds the one
//! [`Plan`](super::Plan) and every request goes through the same admission,
//! budget, baseline, stop and row writer as any other run. What it adds:
//!
//! - **The position**: the last path segment of `<directory>/x`, written
//!   through the point writer (a payload `api/v1` or `.git/HEAD` keeps its
//!   slash; a space or `?` is escaped). The request is a GET with a `Host`
//!   and nothing else; the session adds what it adds.
//! - **The names**: `list:common-paths` unless `--payloads` names another,
//!   less every name the site map already shows exists under the directory
//!   ([`known_names`]): a path that is known is not asked for again.
//! - **A soft-404 baseline**: instead of the original request sent again, the
//!   baseline is [`names`]: made-up names (seeded, so a test can repeat
//!   them) of different shapes (`tpA`, `tpA/tpB`, `tpA.tpB`), so a 404 page
//!   that echoes the path varies in the samples and is masked in the
//!   verdict, whatever the length of the payload's own path.
//! - **What is found** ([`is_found`]): a row is marked when its answer is
//!   not a challenge, differs from the baseline of made-up names, and has a
//!   status that says a path is there: 2xx, 3xx, 401, 403 or 405. A site that
//!   answers every path with the same 200, the same redirect to its login
//!   page or a challenge therefore marks nothing: the first two look like the
//!   baseline, the third is `blocked` (and ends the run: before any payload
//!   when the baseline itself is challenged, after three challenges
//!   otherwise).
//!
//! No recursion: one directory a run, `baseline + names` requests at most
//! (the job's own budget and [`MAX_ROWS`](super::MAX_ROWS) still cap it), so
//! a site that makes every path a directory cannot make the run longer.
//!
//! Owner: bn-2b2e (M5, notes/m5-layout.md).

use std::collections::BTreeSet;

use teapot_core::codec::head::TargetForm;
use teapot_core::flow::{
    Destination, FlowId, Headers, HttpVersion, Request, RequestLine, Scheme, Timing, WireBytes,
};
use teapot_core::fuzz::payloads::Payload;
use teapot_core::fuzz::rules::{Mode, Shape, ShapeError};
use teapot_core::html::Url;
use teapot_core::points::Options as PointOptions;
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_store::sitemap::{self, Under};
use thiserror::Error;
use time::OffsetDateTime;

use super::Target;
use super::build::{PointSet, Positions};
use crate::replay::Message;

/// The word after `--preset`.
pub const PRESET: &str = "content";

/// The payload source when `--payloads` is not given.
pub const DEFAULT_LIST: &str = "list:common-paths";

/// Made-up names sent first when `--baseline` is not given.
pub const DEFAULT_BASELINE: u64 = 2;

/// The fewest made-up names a baseline takes: with one, nothing says what
/// varies in a missing path's answer.
pub const MIN_BASELINE: u64 = 2;

/// The longest directory, in bytes.
pub const MAX_DIR_BYTES: usize = 1024;

/// Most site-map rows read to learn what is known under a directory.
pub const MAX_KNOWN_NODES: usize = 5_000;

/// What the preset adds to a [`Plan`](super::Plan).
#[derive(Debug, Clone)]
pub struct Content {
    /// The requests sent as the baseline, in order: one made-up name each.
    pub originals: Vec<Message>,
}

/// Why the preset cannot be built.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BuildError {
    /// The directory is not a path the preset can write a segment after.
    #[error(
        "`{0}` is not a directory path the preset can use (an absolute path of printable ASCII)"
    )]
    Directory(String),
    /// The request has no path segment to write.
    #[error("the directory has no path segment to write a name at")]
    NoSegment,
    /// The writer refused a made-up name (its code).
    #[error("a made-up name could not be written ({0})")]
    Write(&'static str),
    /// Every name is already known to exist.
    #[error("every name in the list is already known to exist under {0}: nothing to look for")]
    NothingLeft(String),
    /// The lists do not make a run.
    #[error("{0}")]
    Shape(#[from] ShapeError),
}

/// Whether a status says that a path is there: 2xx, 3xx, 401, 403, 405.
///
/// Not 404 or 410 (gone), not 429, 5xx (a throttled or failing server
/// answers those to anything), not 1xx.
#[must_use]
pub const fn found_status(status: u16) -> bool {
    matches!(status, 200..=399 | 401 | 403 | 405)
}

/// A row is found: the baseline's verdict is `different` (never `blocked`,
/// never `same`, never none: with no verdict nothing is judged) and the
/// status says a path is there.
#[must_use]
pub fn is_found(diff: Option<&str>, status: Option<u16>) -> bool {
    diff == Some("different") && status.is_some_and(found_status)
}

/// The text `fuzz status` shows as the match rule of a preset run, with the
/// user's own `--match` after it.
#[must_use]
pub fn rule_text(user: Option<&str>) -> String {
    let base =
        "content: different from the made-up names, status 2xx 3xx 401 403 405, not a challenge";
    user.map_or_else(|| base.to_owned(), |rule| format!("{base}; and {rule}"))
}

const fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// `n` made-up names from `seed`: the same seed, the same names.
///
/// They differ in shape (`tpA`, `tpA/tpB`, `tpA.tpB`, then again), so what
/// varies in a missing path's answer (a path echoed in the page) is seen to
/// vary.
#[must_use]
pub fn names(seed: u64, n: u64) -> Vec<String> {
    let mut state = seed;
    (0..n)
        .map(|i| {
            let a = splitmix(&mut state);
            let b = splitmix(&mut state);
            match i % 3 {
                0 => format!("tp{a:016x}"),
                1 => format!("tp{a:016x}/tp{b:016x}"),
                _ => format!("tp{a:016x}.tp{b:016x}"),
            }
        })
        .collect()
}

/// A directory path fit for a request line: starts with `/`, ends with `/`,
/// printable ASCII only, at most [`MAX_DIR_BYTES`].
fn clean(dir: &str) -> Result<String, BuildError> {
    let ok = dir.starts_with('/')
        && dir.len() <= MAX_DIR_BYTES
        && dir.bytes().all(|b| b.is_ascii_graphic());
    if !ok {
        return Err(BuildError::Directory(teapot_core::redact::cut_for_message(
            dir, 80,
        )));
    }
    let mut out = dir.to_owned();
    if !out.ends_with('/') {
        out.push('/');
    }
    Ok(out)
}

/// The directory of a URL: its path, read as a directory (`/app` is `/app/`).
///
/// # Errors
///
/// [`BuildError::Directory`]: a path that is not printable ASCII (a URL
/// percent-encodes everything else, so it is a path longer than the bound).
pub fn directory_of_url(url: &Url) -> Result<String, BuildError> {
    clean(url.path())
}

/// The directory of a recorded request target: its path up to the last
/// slash (the query, a fragment and an absolute form's authority dropped).
///
/// # Errors
///
/// [`BuildError::Directory`]: a target that is not a path (`*`, an
/// authority) or holds bytes a request line cannot.
pub fn directory_of_target(target: &str) -> Result<String, BuildError> {
    // Only an absolute form has an authority to drop: a URL in the query of
    // `/a/r?u=https://x/y` is no part of the directory (bn-32x2b).
    let rest = TargetForm::after_authority(target.as_bytes())
        .map_or(target, |rest| &target[target.len() - rest.len()..]);
    let path = rest.split(['?', '#']).next().unwrap_or("");
    let end = path
        .rfind('/')
        .ok_or_else(|| BuildError::Directory(teapot_core::redact::cut_for_message(target, 80)))?;
    clean(&path[..=end])
}

fn authority(destination: &Destination) -> String {
    let host = if destination.host.contains(':') && !destination.host.starts_with('[') {
        format!("[{}]", destination.host)
    } else {
        destination.host.clone()
    };
    let default = if destination.scheme == Scheme::Https {
        443
    } else {
        80
    };
    if destination.port == default {
        host
    } else {
        format!("{host}:{}", destination.port)
    }
}

/// The request the preset varies: `GET <dir>x` with a `Host`.
#[must_use]
pub fn request(dir: &str, destination: &Destination, now: OffsetDateTime) -> Request {
    let mut headers = Headers::default();
    headers.push("Host", authority(destination));
    headers.push("Accept", "*/*");
    Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from(format!("{dir}x").into_bytes()),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: Timing::starting(now),
    }
}

/// Names compare without a trailing slash.
fn key(name: &str) -> &str {
    name.trim_end_matches('/')
}

/// The names under `dir` the site map shows exist.
///
/// A name is known when a GET node has an answer that says a path is there
/// ([`found_status`]), and so is every directory above it below `dir` (`a/b`
/// makes `a` known too). Placeholders (`{id}`) are not names. At most
/// [`MAX_KNOWN_NODES`] rows are read. A read that fails gives nothing known.
#[must_use]
pub fn known_names(project: &ProjectDir, destination: &Destination, dir: &str) -> BTreeSet<String> {
    let mut known = BTreeSet::new();
    let Ok(conn) = open_read(project) else {
        return known;
    };
    let conn = &conn;
    let under = Under {
        scheme: destination.scheme.as_str(),
        host: &destination.host.to_ascii_lowercase(),
        port: destination.port,
        path: Some(dir),
    };
    let mut ids: Vec<i64> = Vec::new();
    let mut seen = 0usize;
    let visited = sitemap::visit_tree_order(conn, &under, &mut |slot| {
        seen += 1;
        if slot.method == "GET" && !slot.template.contains('{') {
            ids.push(slot.id);
        }
        seen < MAX_KNOWN_NODES
    });
    if visited.is_err() {
        return known;
    }
    let prefix = dir.trim_end_matches('/');
    for chunk in ids.chunks(500) {
        let Ok(nodes) = sitemap::nodes_by_ids(conn, chunk) else {
            return known;
        };
        for node in nodes {
            if !node.statuses.keys().any(|s| found_status(*s)) {
                continue;
            }
            let Some(relative) = node.template.strip_prefix(prefix) else {
                continue;
            };
            let relative = key(relative.trim_start_matches('/'));
            let mut path = String::new();
            for part in relative.split('/').filter(|p| !p.is_empty()) {
                if !path.is_empty() {
                    path.push('/');
                }
                path.push_str(part);
                known.insert(path.clone());
            }
        }
    }
    known
}

/// What [`build`] makes.
#[derive(Debug)]
pub struct Built {
    /// The request and where it goes.
    pub target: Target,
    /// The one position.
    pub positions: Positions,
    /// One list: the names, without the known ones.
    pub lists: Vec<Vec<Payload>>,
    /// Sniper over that list.
    pub shape: Shape,
    /// The baseline's requests.
    pub content: Content,
    /// Names left out because the site map shows them.
    pub left_out: usize,
}

/// The inputs of [`build`].
#[derive(Debug)]
pub struct Inputs<'a> {
    /// The flow the run starts from (each send's parent); none for a URL.
    pub flow: Option<FlowId>,
    /// Where it goes.
    pub destination: Destination,
    /// The directory (from [`directory_of_url`] or [`directory_of_target`]).
    pub dir: &'a str,
    /// The names, as the payload source gave them.
    pub list: Vec<Payload>,
    /// Names known to exist ([`known_names`]).
    pub known: &'a BTreeSet<String>,
    /// Seed of the made-up names.
    pub seed: u64,
    /// How many made-up names are sent first.
    pub baseline: u64,
    /// Now, on the engine's clock.
    pub now: OffsetDateTime,
}

/// Builds the preset's plan parts.
///
/// # Errors
///
/// [`BuildError`]: see its variants.
pub fn build(inputs: Inputs<'_>) -> Result<Built, BuildError> {
    let Inputs {
        flow,
        destination,
        dir,
        list,
        known,
        seed,
        baseline,
        now,
    } = inputs;
    let dir = clean(dir)?;
    let request = request(&dir, &destination, now);
    let mut set = PointSet::of(&request, None, PointOptions::default());
    let segment = set
        .points
        .iter()
        .rposition(|p| p.location.as_str() == "path")
        .ok_or(BuildError::NoSegment)?;
    set.selected = vec![segment];
    let positions = Positions::Points(set);
    let originals = names(seed, baseline)
        .iter()
        .map(|name| {
            positions
                .build(&request, None, &[(0, name.as_bytes())])
                .map_err(|skip| BuildError::Write(skip.reason))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let before = list.len();
    let list: Vec<Payload> = list
        .into_iter()
        .filter(|name| std::str::from_utf8(name).map_or(true, |text| !known.contains(key(text))))
        .collect();
    let left_out = before - list.len();
    if list.is_empty() && before > 0 {
        return Err(BuildError::NothingLeft(dir));
    }
    let shape = Shape::new(Mode::Sniper, positions.len(), vec![list.len()])?;
    let listed = format!("GET {dir}");
    Ok(Built {
        target: Target {
            flow,
            request,
            body: None,
            destination,
            listed,
        },
        positions,
        lists: vec![list],
        shape,
        content: Content { originals },
        left_out,
    })
}

#[cfg(test)]
mod tests;
