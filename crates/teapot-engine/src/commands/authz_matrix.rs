//! Handler of `authz matrix`, offline and live, from `teapot_store::authz`
//! and the site map's sessions seen.
//!
//! Owner: bn-10kq (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::authz_matrix`, whose module docs say what the
//! output is.
//!
//! # Engine or not
//!
//! The results and the site map are tables in `project.db`, read on a
//! read-only connection (`open_reader`), so the same function serves the
//! engine and the CLI's own process, and they give the same answer.
//!
//! # How a page is made, in bounded memory
//!
//! 1. The columns: `--sessions`, or the sessions that have a result
//!    ([`teapot_store::authz::result_sessions`], at most
//!    [`SESSIONS_READ`] names), `anon` last, at most [`MAX_COLUMNS`]. The
//!    default columns then get the page's reference sessions first
//!    ([`with_references`], after step 3 reads them).
//! 2. One page of shapes in the matrix order, `--limit` + 1 of them
//!    ([`teapot_store::authz::matrix_shapes`]: the latest result per shape
//!    and session, the surprising flag and the order are SQL; the filter is
//!    applied there to the site-map node).
//! 3. The latest results of the page's shapes for the columns and `anon`
//!    ([`teapot_store::authz::latest_by_shape`], read in pages of at most
//!    `MAX_PAGE` rows), and each shape's reference
//!    ([`teapot_store::authz::reference_of`], one indexed row).
//! 4. [`build`] lays out the rows (the data model: what the TUI renders);
//!    [`render`] makes the text from them, and nothing else decides
//!    anything.
//!
//! The surprising rule is `teapot_core::authz::surprise`, which `authz
//! compare` uses for its notes; the SQL flag (a column's latest result is
//! `same`, or has the reason `other-identity` whatever its class) is
//! exactly the set of rows where that rule marks a cell, because every
//! stored row is a candidate of its own comparison.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::future::{Future, ready};
use teapot_api::registry::{ArgClass, CommandLine};

use teapot_api::commands::authz_matrix::{
    AuthzMatrix, AuthzMatrixArgs, AuthzMatrixCommand, LegendEntry, MAX_COLUMNS, MAX_LIMIT,
    MatrixCell, MatrixRow, ORDER, WIDTH,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply, reason};
use teapot_core::authz::{CellFacts, Surprise, surprise};
use teapot_core::filter::ast::{ExprKind, StrField, StrTest, Term};
use teapot_core::session::{ANON, SessionName};
use teapot_store::annotate::Connection;
use teapot_store::authz::{
    LatestQuery, MAX_PAGE, MatrixShape, ResultRow, ShapeCursor, ShapeQuery, any_result,
    latest_by_shape, matrix_shapes, reference_of, result_sessions,
};
use time::format_description::well_known::Rfc3339;

use super::Offline;
use super::flows::{filter_error, open_reader, written};
use super::projects::ProjectCtx;
use crate::discovery::{SITEMAP_WAIT, behind_notice};
use crate::engine::EngineCtx;

/// Distinct session names read to choose the columns (and count the rest).
pub const SESSIONS_READ: usize = 1_000;

/// Longest cursor `--after` accepts, in bytes.
pub const MAX_CURSOR: usize = 256;

/// Longest filter text, in bytes.
pub const MAX_FILTER: usize = 4_096;

/// The narrowest the path column gets before session names are cut further.
const MIN_PATH: usize = 24;

/// Width of the method column.
const METHOD: usize = 7;

/// Rows a shared note names before it counts the rest (bn-32pm).
const SHARED_ROWS: usize = 3;

/// What the filter asks, as the store can answer it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Terms {
    host: Option<String>,
    path: Option<String>,
    method: Option<String>,
    shape: Option<String>,
}

fn usage(message: impl Into<String>) -> CommandError {
    CommandError::usage(reason::INVALID_ARGUMENTS, message).with_fix("teapot authz matrix --help")
}

fn store_error(error: &impl std::fmt::Display) -> CommandError {
    CommandError::system(
        "store-unreadable",
        format!("reading the authorization results: {error}"),
    )
    .with_fix("teapot projects verify")
}

fn set_once(slot: &mut Option<String>, value: &str, field: &str) -> Result<(), CommandError> {
    if slot.is_some() {
        return Err(usage(format!(
            "`{field}:` is given twice: the matrix takes each of host:, path:, method: and shape: once"
        )));
    }
    *slot = Some(value.to_owned());
    Ok(())
}

fn refused(what: &str) -> CommandError {
    usage(format!(
        "the matrix answers host:, path:, method: and shape: terms without wildcards from the site map; \
         {what} would need the flows read, so it is refused (`teapot flows list` takes every term)"
    ))
}

/// bn-32pm: a `path:` glob as the prefix it means, if it is one: a
/// trailing `*` after a `/` and no other wildcard (`/app/api/*` is the
/// prefix `/app/api`; `/*` is every path: the empty prefix, no term).
fn trailing_star(text: &str) -> Option<&str> {
    text.strip_suffix("/*").filter(|head| !head.contains('*'))
}

/// bn-32pm: the prefix left when a `path:` glob is cut at its first
/// wildcard and back to a segment boundary, if one is left that a filter
/// can carry bare (`/app/*/orders` gives `/app`).
fn cut_prefix(text: &str) -> Option<String> {
    let before = &text[..text.find('*')?];
    let head = before.rsplit_once('/').map_or("", |(head, _)| head);
    let usable = head.starts_with('/')
        && head
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/-_.~{}%".contains(c));
    usable.then(|| head.to_owned())
}

/// A wildcard the matrix cannot answer: refused; the fix, when the term
/// cut at the wildcard leaves a usable prefix, is the same call with it.
fn wildcard(text: &str, prefix: Option<&str>, call: &dyn Fn(&str) -> CallLine) -> CommandError {
    let terms = "the matrix takes host: (a host, no wildcard), path: (a template prefix; a trailing \
                 /* is the same prefix), method: and shape:";
    let message = format!(
        "`{text}` has a wildcard the matrix cannot answer from the site map: {terms}; \
         `teapot flows list` takes every term"
    );
    let error = CommandError::usage(reason::INVALID_ARGUMENTS, message);
    // bn-3o32: the call line is built from the recorded form of the filter.
    match prefix.and_then(|p| call(&format!("path:{p}"))) {
        Some(line) => error.with_fix(line),
        None => error,
    }
}

/// A call line and whether recording changed it.
type CallLine = Option<CommandLine>;

/// The filter's terms (module docs of the types: an AND of host:, path:,
/// method: and shape:, each once, no wildcards but a path's trailing `/*`),
/// with `call`: the call's own line with one term (the one cut at a
/// wildcard) replaced, for a refusal's fix.
fn terms_with(
    filter: &[String],
    call: &dyn Fn(&str, &str) -> CallLine,
) -> Result<Terms, CommandError> {
    let source = filter.join(" ");
    if source.len() > MAX_FILTER {
        return Err(usage(format!(
            "the filter is {} bytes, at most {MAX_FILTER}",
            source.len()
        )));
    }
    let parsed = teapot_core::filter::parse(&source)
        .map_err(|e| filter_error(&source, &e, "authz matrix"))?;
    let recorded = teapot_api::registry::redaction::filter_for_record(&source);
    let mut out = Terms::default();
    let Some(root) = parsed.root else {
        return Ok(out);
    };
    let list = match root.kind {
        ExprKind::And(items) => items,
        other => vec![teapot_core::filter::ast::Expr {
            span: root.span,
            kind: other,
        }],
    };
    for item in list {
        // bn-3o32: `raw` finds the term in the filter; every message names
        // `text`, the term as the audit log records a filter.
        let raw = item.span.slice(&source).to_owned();
        // A credential can span words (`bearer TOKEN`), so one term alone
        // may not show it: when recording changes the filter, the messages
        // name the whole recorded filter instead of a term.
        let text = if recorded == source {
            raw.clone()
        } else {
            recorded.clone()
        };
        let ExprKind::Term(term) = item.kind else {
            return Err(refused(&format!("`{text}` (or, not, parentheses)")));
        };
        match term {
            Term::Str(s) => {
                let StrTest::Glob(pattern) = s.test else {
                    return Err(refused(&format!("`{text}` (a regular expression)")));
                };
                let path = s.field == StrField::Path;
                if pattern.has_wildcards {
                    // bn-32pm: `path:/app/api/*` is the prefix it means.
                    if let Some(prefix) = trailing_star(&pattern.text).filter(|_| path) {
                        if !prefix.is_empty() {
                            set_once(&mut out.path, prefix, "path")?;
                        }
                        continue;
                    }
                    let prefix = cut_prefix(&pattern.text).filter(|_| path);
                    return Err(wildcard(&text, prefix.as_deref(), &|new| call(&raw, new)));
                }
                match s.field {
                    StrField::Host => set_once(&mut out.host, &pattern.text, "host")?,
                    StrField::Path => set_once(&mut out.path, &pattern.text, "path")?,
                    _ => return Err(refused(&format!("`{text}`"))),
                }
            }
            Term::Method(m) => set_once(&mut out.method, &m, "method")?,
            Term::Shape(k) => set_once(&mut out.shape, &k, "shape")?,
            _ => return Err(refused(&format!("`{text}`"))),
        }
    }
    Ok(out)
}

/// `--sessions`: the names, checked, `anon` last, at most [`MAX_COLUMNS`].
fn given_sessions(text: &str) -> Result<Vec<String>, CommandError> {
    let mut named = Vec::new();
    let mut anon = false;
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        if part == ANON {
            anon = true;
            continue;
        }
        let name = SessionName::new(part).map_err(|e| usage(format!("--sessions: {e}")))?;
        if !named.iter().any(|n: &String| n == name.as_str()) {
            named.push(name.as_str().to_owned());
        }
    }
    if anon {
        named.push(ANON.to_owned());
    }
    if named.is_empty() {
        return Err(usage(
            "--sessions names no session: give the columns comma-separated (`alice,bob,anon`)",
        ));
    }
    if named.len() > MAX_COLUMNS {
        return Err(usage(format!(
            "--sessions names {} sessions, at most {MAX_COLUMNS}",
            named.len()
        )));
    }
    Ok(named)
}

/// The columns when `--sessions` is not given, and how many sessions with
/// results are left out.
fn stored_sessions(conn: &Connection) -> Result<(Vec<String>, u64), CommandError> {
    let all = result_sessions(conn, SESSIONS_READ).map_err(|e| store_error(&e))?;
    let anon = all.iter().any(|s| s == ANON);
    let room = MAX_COLUMNS - usize::from(anon);
    let named: Vec<&String> = all.iter().filter(|s| *s != ANON).collect();
    let mut columns: Vec<String> = named.iter().take(room).map(|s| (*s).clone()).collect();
    let left = named.len().saturating_sub(room);
    if anon {
        columns.push(ANON.to_owned());
    }
    Ok((columns, u64::try_from(left).unwrap_or(u64::MAX)))
}

/// The default columns with the reference sessions of the shown rows first
/// (bn-2ij6): a reader sees whose answer the cells were compared with. The
/// references come in byte order, then the sessions with results in theirs,
/// `anon` last. A reference that has results moves to the front; one
/// without takes a free column only, so no session with results is
/// dropped for it and the rows (chosen by the sessions with results) and
/// the surprising flags stay what they were. A reference with no room is
/// counted in `sessions_not_shown`.
fn with_references(
    columns: Vec<String>,
    not_shown: u64,
    references: &[Option<String>],
) -> (Vec<String>, u64) {
    let mut refs: Vec<&str> = references
        .iter()
        .flatten()
        .map(String::as_str)
        .filter(|r| *r != ANON)
        .collect();
    refs.sort_unstable();
    refs.dedup();
    let mut room = MAX_COLUMNS.saturating_sub(columns.len());
    let mut left = 0u64;
    let mut out: Vec<String> = Vec::with_capacity(MAX_COLUMNS);
    for r in refs {
        if columns.iter().any(|c| c == r) {
            out.push(r.to_owned());
        } else if room > 0 {
            room -= 1;
            out.push(r.to_owned());
        } else {
            left += 1;
        }
    }
    for c in columns {
        if !out.contains(&c) {
            out.push(c);
        }
    }
    if let Some(at) = out.iter().position(|c| c == ANON) {
        let anon = out.remove(at);
        out.push(anon);
    }
    (out, not_shown.saturating_add(left))
}

/// `--after`: `<0|1>:<shape key>`.
fn cursor(text: &str) -> Result<(bool, String), CommandError> {
    let bad = || {
        usage(format!(
            "--after takes the `next_cursor` of the page before (`1:s1-...`), at most {MAX_CURSOR} bytes"
        ))
    };
    if text.len() > MAX_CURSOR {
        return Err(bad());
    }
    let (flag, key) = text.split_once(':').ok_or_else(bad)?;
    let surprising = match flag {
        "0" => false,
        "1" => true,
        _ => return Err(bad()),
    };
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(bad());
    }
    Ok((surprising, key.to_owned()))
}

// ---- The data model ------------------------------------------------------------

/// The text mark of a cell.
fn mark(state: &str, why: Option<Surprise>) -> String {
    match (state, why) {
        // bn-28z2: a leak of another session's identity, whatever the class.
        (_, Some(Surprise::OtherIdentity)) => "L",
        // Review cr-uxh733: a cut identity pass clears nothing.
        (_, Some(Surprise::IdentityPartial)) => "I",
        ("same", Some(Surprise::Public)) => "Sp",
        ("same", Some(Surprise::SeenOnlyAs)) => "So",
        ("same", _) => "S!",
        ("different", _) => "D",
        // bn-2xgm: cleared by structured owner evidence (not surprising).
        ("own-data", None) => "Oe",
        ("own-data", _) => "O",
        ("denied", _) => "N",
        ("blocked", _) => "B",
        ("skipped", _) => "K",
        ("reference", _) => "R",
        ("untested", _) => ".",
        _ => "?",
    }
    .to_owned()
}

/// The legend: every mark the grid can show.
#[must_use]
pub fn legend() -> Vec<LegendEntry> {
    [
        ("*", "a surprising row"),
        (
            "L",
            "leak: another session's identity in this answer (other-identity)",
        ),
        ("Sp", "same, surprising: public (anonymous gets it too)"),
        (
            "So",
            "same, surprising: seen only as other sessions (seen-only-as)",
        ),
        ("S!", "same, surprising: check (another session got it)"),
        ("D", "different"),
        (
            "O",
            "own data?: same once each viewer's identity is masked; review it",
        ),
        ("Oe", "own data, cleared by owner evidence (owner-evidence)"),
        (
            "I",
            "identity check cut (identity-partial): a cap or a cut body; review it",
        ),
        ("N", "denied"),
        ("B", "blocked"),
        ("K", "skipped (the reason is on the note line)"),
        (
            "R",
            "reference (the newest; another cell's own is on the note line)",
        ),
        (".", "untested"),
        ("?", "a class this build does not know"),
    ]
    .into_iter()
    .map(|(mark, meaning)| LegendEntry {
        mark: mark.to_owned(),
        meaning: meaning.to_owned(),
    })
    .collect()
}

fn host_label(scheme: &str, host: &str, port: u16) -> String {
    let default = matches!((scheme, port), ("http", 80) | ("https", 443));
    if default {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

fn cell_of(
    session: &str,
    row: Option<&ResultRow>,
    facts: &CellFacts<'_>,
    is_ref: bool,
) -> MatrixCell {
    let Some(row) = row else {
        let state = if is_ref { "reference" } else { "untested" };
        return MatrixCell {
            session: session.to_owned(),
            state: state.to_owned(),
            class: None,
            mark: mark(state, None),
            reason: None,
            status: None,
            length: None,
            similarity: None,
            at: None,
            job: None,
            reference: None,
            flow: None,
            candidate: None,
            references: Vec::new(),
            evidence: Vec::new(),
            diff: None,
            surprising: false,
            surprise: None,
        };
    };
    let why = surprise(facts);
    let known = matches!(
        row.class.as_str(),
        "same" | "different" | "own-data" | "denied" | "blocked" | "skipped"
    );
    let state = if known { row.class.as_str() } else { "unknown" };
    let mut evidence = row.reference_flows.clone();
    evidence.extend(row.candidate_flow);
    let diff = match (row.reference_flows.first(), row.candidate_flow) {
        (Some(reference), Some(candidate)) => Some(CommandLine::with_ids(
            "teapot flows diff {} {}",
            &[reference, &candidate],
        )),
        _ => None,
    };
    MatrixCell {
        session: session.to_owned(),
        state: state.to_owned(),
        class: Some(row.class.clone()),
        mark: mark(state, why),
        reason: row.reason.clone(),
        status: row.status,
        length: row.length,
        similarity: row.similarity,
        at: row.at.format(&Rfc3339).ok(),
        job: row.job,
        reference: row.reference.clone(),
        flow: row.flow,
        candidate: row.candidate_flow,
        references: row.reference_flows.clone(),
        evidence,
        diff,
        surprising: why.is_some(),
        surprise: why,
    }
}

/// One row of the grid from a shape, its latest results by session and its
/// reference.
fn row_of(
    shape: &MatrixShape,
    columns: &[String],
    latest: &HashMap<&str, &ResultRow>,
    reference: Option<String>,
) -> MatrixRow {
    let seen_in = shape.node.as_ref().map(|n| n.sessions.clone());
    let anon_same = latest.get(ANON).is_some_and(|r| r.class == "same");
    let cells: Vec<MatrixCell> = columns
        .iter()
        .map(|session| {
            // bn-2p5n: the row's reference is the newest comparison's, so
            // a result of that session is older than its being the
            // reference: the column shows `R` (the store's surprising flag
            // skips it the same way).
            let is_ref = reference.as_deref() == Some(session.as_str());
            let stored = latest.get(session.as_str()).copied().filter(|_| !is_ref);
            let facts = CellFacts {
                session,
                class: stored.map_or("untested", |r| r.class.as_str()),
                // Each cell is judged against its own comparison's
                // reference.
                reference: stored.and_then(|r| r.reference.as_deref()),
                anon_same,
                seen_in: seen_in.as_deref(),
                other_identity: stored
                    .is_some_and(|r| r.reason.as_deref() == Some(Surprise::OtherIdentity.as_str())),
                // Review cr-2htawl: the stored flag (a row an earlier build
                // stored with the reason reads as flagged too).
                identity_partial: stored.is_some_and(|r| r.identity_partial),
                // bn-2xgm: an `own-data` row cleared by owner evidence.
                owner_evidence: stored.is_some_and(|r| {
                    r.reason.as_deref() == Some(teapot_core::authz::OWNER_EVIDENCE)
                }),
            };
            cell_of(session, stored, &facts, is_ref)
        })
        .collect();
    let mut reasons = Vec::new();
    for why in [
        Surprise::OtherIdentity,
        Surprise::OwnData,
        Surprise::IdentityPartial,
        Surprise::Public,
        Surprise::SeenOnlyAs,
        Surprise::Check,
    ] {
        if cells.iter().any(|c| c.surprise == Some(why)) {
            reasons.push(why);
        }
    }
    let node = shape.node.as_ref();
    MatrixRow {
        shape_key: shape.shape_key.clone(),
        method: node.map(|n| n.method.clone()),
        host: node.map(|n| host_label(&n.scheme, &n.host, n.port)),
        path: node.map(|n| n.template.clone()),
        operation: node.and_then(|n| n.operation.clone()),
        seen_in,
        reference,
        surprising: cells.iter().any(|c| c.surprising),
        reasons,
        cells,
        flows_command: Some(CommandLine::with_classed(
            "teapot flows list shape:{}",
            &[(ArgClass::Filter, &shape.shape_key)],
        )),
    }
}

/// The latest results of `shapes` for `sessions`, read in pages.
fn latest_of(
    conn: &Connection,
    shapes: &[String],
    sessions: &[String],
) -> Result<Vec<ResultRow>, CommandError> {
    let mut out: Vec<ResultRow> = Vec::new();
    if shapes.is_empty() {
        return Ok(out);
    }
    loop {
        let after = out
            .last()
            .map(|r| (r.shape_key.as_str(), r.session.as_str()));
        let page = latest_by_shape(
            conn,
            &LatestQuery {
                shapes: Some(shapes),
                sessions: Some(sessions),
                after,
                limit: MAX_PAGE,
            },
        )
        .map_err(|e| store_error(&e))?;
        let full = page.len() == MAX_PAGE;
        out.extend(page);
        if !full {
            return Ok(out);
        }
    }
}

/// The matrix for `args`, read from `conn`: the data model, with its text.
/// What the CLI prints and what the TUI's Sessions view renders (bn-1upj).
///
/// # Errors
///
/// A usage error for bad arguments (exit 1); a system error when the store
/// cannot be read.
pub fn build(
    conn: &Connection,
    args: &AuthzMatrixArgs,
) -> Result<Reply<AuthzMatrix>, CommandError> {
    if args.limit == 0 || args.limit > MAX_LIMIT {
        return Err(usage(format!("--limit must be 1 to {MAX_LIMIT}")));
    }
    // bn-32pm: a refused wildcard's fix is this call with the term cut.
    let source = args.filter.join(" ");
    let call = |old: &str, new: &str| {
        let filter = source.replacen(old, new, 1);
        teapot_api::registry::call_command::<AuthzMatrixCommand>(&AuthzMatrixArgs {
            filter: vec![filter],
            ..args.clone()
        })
    };
    let terms = terms_with(&args.filter, &call)?;
    let given = args.sessions.as_deref().map(given_sessions).transpose()?;
    let after = args.after.as_deref().map(cursor).transpose()?;

    let empty = !any_result(conn).map_err(|e| store_error(&e))?;
    let defaulted = given.is_none();
    let (columns, not_shown) = match given {
        Some(columns) => (columns, 0),
        None => stored_sessions(conn)?,
    };
    let page = args.limit as usize;
    let mut shapes = if empty {
        Vec::new()
    } else {
        matrix_shapes(
            conn,
            &ShapeQuery {
                sessions: Some(&columns),
                host: terms.host.as_deref(),
                path: terms.path.as_deref(),
                method: terms.method.as_deref(),
                shape: terms.shape.as_deref(),
                surprising_only: args.surprising,
                after: after.as_ref().map(|(s, k)| ShapeCursor {
                    surprising: *s,
                    shape_key: k,
                }),
                limit: page + 1,
            },
        )
        .map_err(|e| store_error(&e))?
    };
    let more = shapes.len() > page;
    shapes.truncate(page);

    let mut references = Vec::with_capacity(shapes.len());
    for shape in &shapes {
        references.push(reference_of(conn, &shape.shape_key).map_err(|e| store_error(&e))?);
    }
    let (columns, not_shown) = if defaulted {
        with_references(columns, not_shown, &references)
    } else {
        (columns, not_shown)
    };

    let keys: Vec<String> = shapes.iter().map(|s| s.shape_key.clone()).collect();
    let mut wanted = columns.clone();
    if !wanted.iter().any(|s| s == ANON) {
        wanted.push(ANON.to_owned());
    }
    let latest = latest_of(conn, &keys, &wanted)?;
    let mut by_shape: HashMap<&str, HashMap<&str, &ResultRow>> = HashMap::new();
    for row in &latest {
        by_shape
            .entry(row.shape_key.as_str())
            .or_default()
            .insert(row.session.as_str(), row);
    }
    let none = HashMap::new();
    let mut rows = Vec::with_capacity(shapes.len());
    for (shape, reference) in shapes.iter().zip(references) {
        let cells = by_shape.get(shape.shape_key.as_str()).unwrap_or(&none);
        rows.push(row_of(shape, &columns, cells, reference));
    }
    let next_cursor = if more {
        shapes
            .last()
            .map(|s| format!("{}:{}", u8::from(s.surprising), s.shape_key))
    } else {
        None
    };
    let surprising = rows.iter().filter(|r| r.surprising).count();
    let mut matrix = AuthzMatrix {
        empty,
        abbreviations: abbreviations(&columns),
        sessions: columns,
        sessions_not_shown: not_shown,
        filter: args.filter.clone(),
        surprising_only: args.surprising,
        order: ORDER.to_owned(),
        shown: u64::try_from(rows.len()).unwrap_or(u64::MAX),
        surprising: u64::try_from(surprising).unwrap_or(u64::MAX),
        more,
        next_cursor,
        rows,
        legend: legend(),
        text: String::new(),
    };
    matrix.text = render(&matrix);
    Ok(reply_of(matrix, args))
}

/// The reply: the matrix and its advice (the sessions left out, the next
/// page or the first surprising cell's diff, or the compare to run first).
fn reply_of(matrix: AuthzMatrix, args: &AuthzMatrixArgs) -> Reply<AuthzMatrix> {
    let not_shown = matrix.sessions_not_shown;
    let empty = matrix.empty;
    let first_diff = first_surprise(&matrix.rows).and_then(|c| c.diff.clone());
    let next = matrix
        .next_cursor
        .as_deref()
        .map(|c| more_command(args, &matrix.sessions, c));
    let mut reply = Reply::new(matrix);
    if not_shown > 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "sessions-not-shown",
            format!(
                "{not_shown} more sessions have results: choose at most {MAX_COLUMNS} columns with --sessions"
            ),
        ));
    }
    if empty {
        reply = reply.next("teapot authz compare --sessions anon --dry-run");
    } else if let Some(next) = next {
        reply = reply.next(next);
    } else if let Some(diff) = first_diff {
        reply = reply.next(diff);
    }
    reply
}

/// The surprising cell the `Next:` line diffs: the first `other-identity`
/// (a leak) in row order, else the first `check`, else the first
/// `own-data`, else the first `identity-partial`, else the first
/// `seen-only-as`, else the first `public` (a catalogue anyone may read is
/// the least likely finding).
fn first_surprise(rows: &[MatrixRow]) -> Option<&MatrixCell> {
    [
        Surprise::OtherIdentity,
        Surprise::Check,
        Surprise::OwnData,
        Surprise::IdentityPartial,
        Surprise::SeenOnlyAs,
        Surprise::Public,
    ]
    .into_iter()
    .find_map(|why| {
        rows.iter()
            .flat_map(|r| &r.cells)
            .find(|c| c.surprise == Some(why))
    })
}

/// The command for the page after this one: the same filter, columns and
/// `--surprising`.
fn more_command(args: &AuthzMatrixArgs, columns: &[String], cursor: &str) -> CommandLine {
    // bn-3o32: the call as the audit log records it (the filter words as one text).
    teapot_api::registry::call_command::<AuthzMatrixCommand>(&AuthzMatrixArgs {
        sessions: args.sessions.as_ref().map(|_| columns.join(",")),
        after: Some(cursor.to_owned()),
        ..args.clone()
    })
    .unwrap_or_else(|| CommandLine::fixed("teapot authz matrix --help"))
}

// ---- Text ----------------------------------------------------------------------

/// `text` as printable-ASCII units, one per character: a character outside
/// `' '..='~'` (and `\`) is written `\u{...}`, so no character can move the
/// columns of the grid.
fn units(text: &str) -> Vec<String> {
    text.chars()
        .map(|c| match c {
            '\\' => "\\\\".to_owned(),
            ' '..='~' => c.to_string(),
            _ => format!("\\u{{{:x}}}", u32::from(c)),
        })
        .collect()
}

/// `text` escaped and cut in the middle to at most `width` columns, with
/// `...` where it was cut; an escape is never split.
fn cut_middle(text: &str, width: usize) -> String {
    let parts = units(text);
    let total: usize = parts.iter().map(String::len).sum();
    if total <= width {
        return parts.concat();
    }
    let room = width.saturating_sub(3);
    let tail_room = room / 2;
    let head_room = room - tail_room;
    let mut head = String::new();
    for part in &parts {
        if head.len() + part.len() > head_room {
            break;
        }
        head.push_str(part);
    }
    let mut tail: Vec<&str> = Vec::new();
    let mut tail_len = 0;
    for part in parts.iter().rev() {
        if tail_len + part.len() > tail_room {
            break;
        }
        tail_len += part.len();
        tail.push(part);
    }
    tail.reverse();
    format!("{head}...{}", tail.concat())
}

/// `text` escaped and cut at the end to at most `width` columns.
fn cut_end(text: &str, width: usize) -> String {
    let parts = units(text);
    let total: usize = parts.iter().map(String::len).sum();
    if total <= width {
        return parts.concat();
    }
    let mut out = String::new();
    for part in &parts {
        if out.len() + part.len() + 3 > width {
            break;
        }
        out.push_str(part);
    }
    out.push_str("...");
    out
}

/// The width of one session column (2 to 8): as wide as the path column
/// allows.
fn column_width(columns: usize) -> usize {
    if columns == 0 {
        return 2;
    }
    let room = WIDTH.saturating_sub(2 + METHOD + 1 + MIN_PATH);
    (room / columns).saturating_sub(1).clamp(2, 8)
}

/// The column headers: each session escaped and cut to the column width,
/// made unique with its column number when two would read the same.
#[must_use]
pub fn abbreviations(columns: &[String]) -> Vec<String> {
    let width = column_width(columns.len());
    let short = |name: &str, w: usize| -> String {
        let mut out = String::new();
        for part in units(name) {
            if out.len() + part.len() > w {
                break;
            }
            out.push_str(&part);
        }
        out
    };
    let first: Vec<String> = columns.iter().map(|c| short(c, width)).collect();
    let mut out = first.clone();
    for (i, slot) in out.iter_mut().enumerate() {
        let clash = first
            .iter()
            .enumerate()
            .any(|(j, o)| j != i && *o == first[i]);
        if clash || slot.is_empty() {
            let n = (i + 1).to_string();
            *slot = format!("{}{n}", short(&columns[i], width.saturating_sub(n.len())));
        }
    }
    for i in 0..out.len() {
        if out.iter().enumerate().any(|(j, o)| j != i && *o == out[i]) {
            out[i] = format!("c{}", i + 1);
        }
    }
    out
}

fn push_line(out: &mut String, line: &str) {
    out.push_str(line.trim_end());
    out.push('\n');
}

/// The note under a row: why it is surprising, where it was seen, and the
/// skipped cells' reasons. Empty when there is nothing to say.
fn note_of(row: &MatrixRow) -> String {
    let mut parts: Vec<String> = Vec::new();
    if row.surprising {
        let reasons: Vec<&str> = row.reasons.iter().map(|r| r.as_str()).collect();
        let seen = row.seen_in.as_ref().map_or_else(
            || "unknown".to_owned(),
            |s| {
                if s.is_empty() {
                    "no session".to_owned()
                } else {
                    s.join(", ")
                }
            },
        );
        parts.push(format!("{}; seen in: {seen}", reasons.join(", ")));
    }
    let skipped: Vec<String> = row
        .cells
        .iter()
        .filter(|c| c.state == "skipped")
        .map(|c| format!("{} {}", c.session, c.reason.as_deref().unwrap_or("-")))
        .collect();
    if !skipped.is_empty() {
        parts.push(format!("skipped: {}", skipped.join(", ")));
    }
    // bn-2p5n: a cell from an older comparison against another reference.
    let other: Vec<String> = row
        .cells
        .iter()
        .filter_map(|c| {
            let theirs = c.reference.as_deref()?;
            (row.reference.as_deref() != Some(theirs))
                .then(|| format!("{} compared with {theirs}", c.session))
        })
        .collect();
    if !other.is_empty() {
        parts.push(other.join(", "));
    }
    parts.join("; ")
}

/// bn-32pm: each note that several rows share (`notes`, one per row), once:
/// how many rows, then the first [`SHARED_ROWS`] of them.
fn shared_notes(out: &mut String, matrix: &AuthzMatrix, notes: &[String]) {
    let mut printed: Vec<&str> = Vec::new();
    for note in notes {
        let rows: Vec<String> = matrix
            .rows
            .iter()
            .zip(notes)
            .filter(|(_, n)| *n == note)
            .map(|(row, _)| {
                format!(
                    "{} {}",
                    row.method.as_deref().unwrap_or("?"),
                    row.path.as_deref().unwrap_or(&row.shape_key)
                )
            })
            .collect();
        if note.is_empty() || rows.len() < 2 || printed.contains(&note.as_str()) {
            continue;
        }
        printed.push(note);
        push_line(
            out,
            &cut_end(&format!("Note on {} rows: {note}", rows.len()), WIDTH),
        );
        for shown in rows.iter().take(SHARED_ROWS) {
            push_line(out, &format!("    {}", cut_middle(shown, WIDTH - 4)));
        }
        let more = rows.len().saturating_sub(SHARED_ROWS);
        if more > 0 {
            push_line(out, &format!("    and {more} more"));
        }
    }
}

/// The grid as text: at most [`WIDTH`] columns of printable ASCII per line
/// (module docs of the types).
#[must_use]
pub fn render(matrix: &AuthzMatrix) -> String {
    let mut out = String::new();
    if matrix.empty {
        push_line(
            &mut out,
            "No authorization results yet: `teapot authz compare` stores them.",
        );
        return out;
    }
    if matrix.rows.is_empty() {
        push_line(
            &mut out,
            if matrix.filter.is_empty() && !matrix.surprising_only {
                "No shape has a result for these sessions."
            } else {
                "No shape matches."
            },
        );
    } else {
        let _ = writeln!(
            out,
            "Authorization matrix: {} shapes, {} surprising (surprising first){}",
            matrix.shown,
            matrix.surprising,
            if matrix.more { "; more follow" } else { "" }
        );
    }
    let width = column_width(matrix.sessions.len());
    let path_width = WIDTH.saturating_sub(2 + METHOD + 1 + matrix.sessions.len() * (width + 1));
    let cells = |marks: &[&str]| -> String {
        marks.iter().fold(String::new(), |mut s, m| {
            let _ = write!(s, " {m:<width$}");
            s
        })
    };
    if !matrix.rows.is_empty() {
        let heads: Vec<&str> = matrix.abbreviations.iter().map(String::as_str).collect();
        push_line(
            &mut out,
            &format!(
                "  {:<METHOD$} {:<path_width$}{}",
                "METHOD",
                "PATH",
                cells(&heads)
            ),
        );
    }
    // bn-32pm: a note that several rows share is printed once, after the
    // grid, with the rows it applies to; a row's own note stays under it.
    let notes: Vec<String> = matrix.rows.iter().map(note_of).collect();
    let shared = |note: &str| notes.iter().filter(|n| n.as_str() == note).count() > 1;
    let mut host: Option<&str> = None;
    for (row, note) in matrix.rows.iter().zip(&notes) {
        let row_host = row.host.as_deref().unwrap_or("(not in the site map)");
        if host != Some(row_host) {
            push_line(&mut out, &cut_middle(row_host, WIDTH));
            host = Some(row_host);
        }
        let label = match (&row.path, &row.operation) {
            (Some(path), Some(op)) => format!("{path} {op}"),
            (Some(path), None) => path.clone(),
            (None, _) => row.shape_key.clone(),
        };
        let marks: Vec<&str> = row.cells.iter().map(|c| c.mark.as_str()).collect();
        push_line(
            &mut out,
            &format!(
                "{} {:<METHOD$} {:<path_width$}{}",
                if row.surprising { '*' } else { ' ' },
                cut_end(row.method.as_deref().unwrap_or("?"), METHOD),
                cut_middle(&label, path_width),
                cells(&marks)
            ),
        );
        if !note.is_empty() && !shared(note) {
            push_line(&mut out, &format!("    {}", cut_end(note, WIDTH - 4)));
        }
    }
    shared_notes(&mut out, matrix, &notes);
    // The columns, in full.
    let mut line = String::from("Sessions:");
    for (abbr, name) in matrix.abbreviations.iter().zip(&matrix.sessions) {
        let item = format!(" {abbr}={}", cut_end(name, 32));
        if line.len() + item.len() > WIDTH {
            push_line(&mut out, &line);
            line = String::from("         ");
        }
        line.push_str(&item);
    }
    push_line(&mut out, &line);
    let mut line = String::from("Legend:");
    for entry in &matrix.legend {
        let item = format!(" {} {}.", entry.mark, entry.meaning);
        if line.len() + item.len() > WIDTH {
            push_line(&mut out, &line);
            line = String::from("       ");
        }
        line.push_str(&item);
    }
    push_line(&mut out, &line);
    out
}

fn matrix(
    ctx: &impl ProjectCtx,
    args: &AuthzMatrixArgs,
) -> Result<Reply<AuthzMatrix>, CommandError> {
    let reader = open_reader(ctx)?;
    build(reader.connection(), args)
}

macro_rules! matrix_handler {
    ($ctx:ty) => {
        impl Handler<$ctx> for AuthzMatrixCommand {
            fn run(
                ctx: &$ctx,
                args: AuthzMatrixArgs,
            ) -> impl Future<Output = Result<Reply<AuthzMatrix>, CommandError>> + Send {
                ready(matrix(ctx, &args))
            }
        }
    };
}

matrix_handler!(Offline);

/// bn-1ohf: in a running engine the matrix waits, as `authz compare` does,
/// for the site map to reach the newest flow written when it started before
/// it reads `seen in`; past the bound it answers with the map as it is and
/// one advice line saying the map was behind.
impl Handler<EngineCtx> for AuthzMatrixCommand {
    async fn run(
        ctx: &EngineCtx,
        args: AuthzMatrixArgs,
    ) -> Result<Reply<AuthzMatrix>, CommandError> {
        let _written = written(ctx).await?;
        let newest = open_reader(ctx)
            .ok()
            .and_then(|r| teapot_store::sitemap::newest_flow(r.connection()).ok())
            .unwrap_or(0);
        let notice = behind_notice(ctx.discovery.progress(), newest, SITEMAP_WAIT).await;
        let mut reply = matrix(ctx, &args)?;
        if let Some(advice) = notice {
            reply = reply.advise(advice);
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teapot_api::registry::ArgClass;

    /// [`terms_with`] with no call to build a fix from.
    fn terms(filter: &[String]) -> Result<Terms, CommandError> {
        terms_with(filter, &|_, _| None)
    }

    /// The next-page command repeats the filter as the audit log
    /// records it, also when a credential spans two words.
    #[test]
    fn the_next_page_command_never_carries_a_filters_credentials() {
        let args = AuthzMatrixArgs {
            filter: [
                "authorization:bearer",
                "A1token-4d8b2f6a9c",
                "path:/a?token=A2tok-7e3a9c1d5b",
            ]
            .map(str::to_owned)
            .to_vec(),
            ..AuthzMatrixArgs::default()
        };
        let line = more_command(&args, &["alice".to_owned()], "k1");
        assert!(line.is_redacted());
        for m in ["A1token-4d8b2f6a9c", "A2tok-7e3a9c1d5b"] {
            assert!(!line.as_str().contains(m), "{m} in {}", line.as_str());
        }
        assert!(line.as_str().contains("--after k1"), "{}", line.as_str());
    }

    #[test]
    fn units_escape_everything_outside_printable_ascii() {
        assert_eq!(
            units("/a\u{202e}b\\c\n").concat(),
            "/a\\u{202e}b\\\\c\\u{a}"
        );
        assert!(units("\u{1b}[2J").concat().is_ascii());
    }

    #[test]
    fn a_long_path_is_cut_in_the_middle_and_never_inside_an_escape() {
        let path = format!("/api/{}\u{202e}/{}", "a".repeat(40), "z".repeat(40));
        for width in 10..60 {
            let cut = cut_middle(&path, width);
            assert!(cut.len() <= width, "{width}: {cut}");
            assert!(cut.contains("..."), "{cut}");
            assert!(cut.starts_with("/api"), "{cut}");
            assert!(cut.ends_with('z'), "{cut}");
            // An escape is whole or absent.
            if let Some(at) = cut.find("\\u{") {
                assert!(cut[at..].starts_with("\\u{202e}"), "{cut}");
            }
        }
        assert_eq!(cut_middle("/short", 20), "/short");
    }

    #[test]
    fn abbreviations_fit_and_are_unique() {
        let names: Vec<String> = [
            "administrator-one",
            "administrator-two",
            "alice",
            "bob",
            "carol",
            "dave",
            "eve",
            "anon",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let short = abbreviations(&names);
        let width = column_width(names.len());
        assert!(short.iter().all(|s| s.len() <= width && !s.is_empty()));
        for (i, a) in short.iter().enumerate() {
            assert!(short.iter().skip(i + 1).all(|b| b != a), "{short:?}");
        }
        // Both names that read the same get their column number.
        assert_eq!(&short[..2], ["adm1", "adm2"]);
        assert_eq!(abbreviations(&["alice".to_owned()]), vec!["alice"]);
    }

    #[test]
    fn the_filter_takes_host_path_method_and_shape_and_refuses_the_rest() {
        let t = terms(&[
            "host:app.test".to_owned(),
            "path:/api".to_owned(),
            "method:GET".to_owned(),
        ])
        .expect("terms");
        assert_eq!(t.host.as_deref(), Some("app.test"));
        assert_eq!(t.path.as_deref(), Some("/api"));
        assert_eq!(t.method.as_deref(), Some("GET"));
        for bad in [
            "status:200",
            "host:*.test",
            "host:a or host:b",
            "not path:/x",
            "login",
            "host:a host:b",
        ] {
            let e = terms(&[bad.to_owned()]).expect_err(bad);
            assert_eq!(e.exit().code(), 1, "{bad}");
        }
        assert_eq!(terms(&[]).expect("empty"), Terms::default());
    }

    #[test]
    fn a_trailing_star_is_the_prefix_and_another_wildcard_is_refused_with_the_cut_call() {
        // bn-32pm: `path:/app/api/*` is `path:/app/api`; `path:/*` no term.
        let t = terms(&["path:/app/api/*".to_owned()]).expect("a prefix");
        assert_eq!(t.path.as_deref(), Some("/app/api"));
        assert_eq!(
            terms(&["path:/*".to_owned()]).expect("all"),
            Terms::default()
        );
        // Another wildcard: the fix is the call with the term cut.
        let call = |old: &str, new: &str| {
            Some(CommandLine::with_classed(
                "teapot authz matrix {}",
                &[(ArgClass::Filter, &"path:/app/*/x".replacen(old, new, 1))],
            ))
        };
        let e = terms_with(&["path:/app/*/x".to_owned()], &call).expect_err("refused");
        assert_eq!(e.fix(), Some("teapot authz matrix path:/app"));
        // Nothing usable left (a host, or no segment): no fix line, and the
        // message names the terms the matrix takes.
        for bad in ["host:*.test", "path:/ord*", "path:*"] {
            let e = terms_with(&[bad.to_owned()], &call).expect_err(bad);
            assert_eq!(e.fix(), None, "{bad}");
            assert!(e.message().contains("the matrix takes host:"), "{bad}");
        }
    }

    #[test]
    fn the_default_columns_put_the_references_first_and_never_drop_a_result_for_one() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let r = |v: &[Option<&str>]| v.iter().map(|x| x.map(str::to_owned)).collect::<Vec<_>>();
        // alice only referenced; carol both; anon never a reference column.
        assert_eq!(
            with_references(
                s(&["bob", "carol", "anon"]),
                0,
                &r(&[
                    Some("carol"),
                    Some("alice"),
                    None,
                    Some("alice"),
                    Some("anon")
                ])
            ),
            (s(&["alice", "carol", "bob", "anon"]), 0)
        );
        // No rows, no references: unchanged.
        assert_eq!(
            with_references(s(&["bob", "anon"]), 2, &[]),
            (s(&["bob", "anon"]), 2)
        );
        // Full: a reference without results waits; one with results moves.
        let full = s(&["a", "b", "c", "d", "e", "f", "g", "anon"]);
        assert_eq!(full.len(), MAX_COLUMNS);
        assert_eq!(
            with_references(full, 1, &r(&[Some("zed"), Some("g")])),
            (s(&["g", "a", "b", "c", "d", "e", "f", "anon"]), 2)
        );
    }

    #[test]
    fn cursors_and_sessions_are_checked() {
        assert_eq!(cursor("1:s1-abc").expect("ok"), (true, "s1-abc".to_owned()));
        for bad in ["", "2:s1", "1:", "s1-abc", "1:s1 x", "0:'"] {
            assert!(cursor(bad).is_err(), "{bad}");
        }
        assert_eq!(
            given_sessions("anon,bob,alice,bob").expect("ok"),
            vec!["bob", "alice", "anon"]
        );
        assert!(given_sessions(",").is_err());
        assert!(given_sessions("a,b,c,d,e,f,g,h,i").is_err());
        assert!(given_sessions("none").is_err());
    }
}
