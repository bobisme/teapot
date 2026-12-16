//! Drawing the Sessions view, and its words: the cell in words, the
//! questions of its confirm dialogs. Every string from the engine goes
//! through `grid::fit` (escaped, cut with `…`) before it is drawn.

use std::borrow::Cow;
use std::fmt::Write as _;

use teapot_api::commands::authz_compare::AuthzCompared;
use teapot_api::commands::authz_matrix::{MatrixCell, MatrixRow};
use teapot_api::commands::macros::{BROKEN, MacroRow, UNVERIFIED, VERIFIED};
use teapot_core::authz::Surprise;

use super::load::SessionItem;
use super::{
    LIST_PANE, LIST_ROW, ListState, MacroLine, PANEL_TAB, Panel, SessionLine, SessionsView,
};
use crate::app::App;
use crate::render_backend::cols::display_cols;
use crate::render_backend::grid::{GridCell, GridColumn, GridSpec, fit};
use crate::render_backend::{Line, Rect, Role, Span, Style, Surface};

/// Characters of target text looked at for a question (the dialog wraps
/// it; the person reads it whole).
const QUESTION_CHARS: usize = 200;

/// `text` escaped and cut to `n` characters, for a sentence.
fn words(text: &str, n: usize) -> String {
    fit(text, n, None).trim_end().to_owned()
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The Flows filter in words.
pub(super) fn filter_words(filter: Option<&str>) -> String {
    filter.map_or_else(
        || "every flow (the Flows filter is empty)".to_owned(),
        |f| format!("the Flows filter `{}`", words(f, QUESTION_CHARS)),
    )
}

/// A skip or deny code in words.
fn reason_words(code: &str) -> Cow<'static, str> {
    Cow::Borrowed(match code {
        "session-paused" => "the session is paused",
        "session-origin" => "the endpoint is not one of the session's origins",
        "state-changing" => "a state-changing method (only GET and HEAD are sent)",
        "reference-not-ok" => "the reference did not answer 2xx twice",
        "no-reference-session" => "the flow has no reference session",
        "job-ended" => "the comparison ended before this cell",
        "stopped" => "a stop cut the send",
        "host-blocked" => "the comparison stopped work on the host",
        "no-answer" => "no complete answer (never sent again)",
        "unsendable" => "the flow cannot be sent again",
        "unauthorized" => "401 unauthorized",
        "forbidden" => "403 forbidden",
        "not-found" => "404 not found",
        "redirect" => "redirected away",
        "soft-denial" => "a short refusal",
        "logged-out" => "logged out",
        "challenge" => "a challenge answered",
        other => return Cow::Owned(words(other, 40)),
    })
}

fn surprise_words(surprise: Surprise, row: &MatrixRow) -> String {
    match surprise {
        Surprise::OtherIdentity => {
            "leak: another session's identity is in this answer (other-identity)".to_owned()
        }
        Surprise::Public => "public: anonymous gets the same answer".to_owned(),
        Surprise::SeenOnlyAs => {
            let seen = row.seen_in.as_ref().map_or_default(|s| s.join(", "));
            format!(
                "seen only as {} and this session gets it too",
                words(&seen, 80)
            )
        }
        Surprise::Check => "check: this session got what the reference got".to_owned(),
        Surprise::OwnData => {
            "own data?: the same once each viewer's identity is masked; whose the rest is, is not proven"
                .to_owned()
        }
        Surprise::IdentityPartial => {
            "identity check cut: a cap or a cut body; what was not read may name another session"
                .to_owned()
        }
    }
}

fn endpoint(row: &MatrixRow) -> String {
    let method = row.method.as_deref().unwrap_or("?");
    let path = row.path.as_deref().unwrap_or(&row.shape_key);
    let mut text = format!("{method} {path}");
    if let Some(op) = &row.operation {
        let _ = write!(text, " ({op})");
    }
    text
}

/// The cell's state in words.
fn state_words(row: &MatrixRow, cell: &MatrixCell) -> String {
    let reason = cell.reason.as_deref().map(reason_words);
    // bn-28z2: a leak reads as one whatever the class.
    if cell.surprise == Some(Surprise::OtherIdentity) {
        let class = match cell.state.as_str() {
            "same" => "same",
            "different" => "different",
            _ => "judged",
        };
        return format!("LEAK, {class}: this answer holds another session's identity");
    }
    // bn-2p5n: the cell's own comparison's reference, which an older cell
    // can have different from the row's.
    let reference = words(
        cell.reference
            .as_deref()
            .or(row.reference.as_deref())
            .unwrap_or("the reference"),
        40,
    );
    match cell.state.as_str() {
        "same" => format!("same: got what {reference} got"),
        "different" => format!("different from what {reference} got"),
        // bn-2xgm: structured owner evidence cleared it.
        "own-data" if cell.surprise.is_none() => format!(
            "own data: an owner field follows each viewer's identity and the protected fields \
             changed from what {reference} got"
        ),
        // Review cr-uxh733: masking explains a cell, it never clears one.
        "own-data" => format!(
            "own data?: got what {reference} got once each viewer's identity is masked; review it"
        ),
        "denied" => format!("denied{}", reason.map_or_default(|r| format!(" ({r})"))),
        "blocked" => format!(
            "blocked, not judged{}",
            reason.map_or_default(|r| format!(" ({r})"))
        ),
        "skipped" => format!(
            "skipped, nothing sent{}",
            reason.map_or_default(|r| format!(": {r}"))
        ),
        "reference" => "the reference session of this endpoint".to_owned(),
        "untested" => "untested: no comparison has sent it as this session".to_owned(),
        other => words(other, 40),
    }
}

/// Why Enter on `cell` opens no diff.
pub(super) fn no_diff(row: &MatrixRow, cell: &MatrixCell) -> String {
    let who = words(&cell.session, 40);
    let what = words(&endpoint(row), 80);
    match cell.state.as_str() {
        "untested" => format!(
            "{who} on {what} is untested: no comparison has sent it (a compares the Flows filter)"
        ),
        "reference" => format!(
            "{who} is the reference of {what}: the comparison sends it the request twice and \
             stores no candidate, so there is nothing to diff"
        ),
        "skipped" => format!(
            "{who} on {what} was skipped ({}); nothing was sent, so there is nothing to diff",
            cell.reason.as_deref().map_or_default(reason_words)
        ),
        _ => format!(
            "{who} on {what}: {}; no reference and candidate flow were both recorded, so there \
             is nothing to diff",
            state_words(row, cell)
        ),
    }
}

/// The two lines under the grid: the selected cell in words.
fn cell_lines(row: &MatrixRow, cell: &MatrixCell) -> [String; 2] {
    let host = row.host.as_deref().unwrap_or("");
    let mut first = format!(
        "{} on {} {host}: {}",
        cell.session,
        endpoint(row),
        state_words(row, cell)
    );
    if let Some(surprise) = cell.surprise {
        let _ = write!(first, " · SURPRISING, {}", surprise_words(surprise, row));
    }
    // What Enter does comes first (bn-2uew): at 80 columns the rest of the
    // line is cut, and the two flows must still be read.
    let mut second = vec![match (cell.references.first(), cell.candidate) {
        (Some(r), Some(c)) => format!("Enter: diff #{r} and #{c}"),
        _ => "no diff (Enter says why)".to_owned(),
    }];
    if let Some(status) = cell.status {
        second.push(format!("status {status}"));
    }
    if let Some(length) = cell.length {
        second.push(plural(length, "byte", "bytes"));
    }
    if let Some(at) = &cell.at {
        second.push(format!("at {}", to_the_second(at)));
    }
    second.push(match &row.seen_in {
        None => "seen in: unknown".to_owned(),
        Some(s) if s.is_empty() => "seen in: no session".to_owned(),
        Some(s) => format!("seen in: {}", s.join(", ")),
    });
    [first, second.join(" · ")]
}

/// An RFC 3339 time to the second, in UTC (`2026-11-22T02:33:33Z`), as the
/// other views show times; anything that does not parse is shown as given.
fn to_the_second(at: &str) -> String {
    use time::format_description::well_known::Rfc3339;
    time::OffsetDateTime::parse(at, &Rfc3339)
        .ok()
        .and_then(|t| t.to_offset(time::UtcOffset::UTC).replace_nanosecond(0).ok())
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| at.to_owned())
}

/// The role of a cell's state; the mark carries the meaning, this only
/// colours it.
fn state_role(state: &str) -> Role {
    match state {
        "same" | "own-data" => Role::Error,
        "different" => Role::Accent,
        "denied" => Role::Success,
        "blocked" => Role::Warning,
        "reference" => Role::Header,
        _ => Role::Muted,
    }
}

/// The question of the resume dialog.
pub(super) fn resume_question(item: &SessionItem) -> String {
    let name = words(&item.row.name, 64);
    let reason = item.reason.as_deref().map_or_else(
        || "no reason recorded".to_owned(),
        |r| words(r, QUESTION_CHARS),
    );
    let evidence = if item.evidence.is_empty() {
        String::new()
    } else {
        let ids: Vec<String> = item
            .evidence
            .iter()
            .take(super::MAX_EVIDENCE)
            .map(ToString::to_string)
            .collect();
        format!(" (flows {})", ids.join(", "))
    };
    format!(
        "Resume session {name}? It was paused: {reason}{evidence}. `sessions resume {name}` \
         lets sends as it go out again; it does not log in or test it (c checks it)."
    )
}

/// The status line when a dry run selects nothing: the counts, then why
/// and the fix (bn-2g1x). `filtered`: the Flows filter is set; `stored`: a
/// stored session that is not paused, to name as a reference.
pub(super) fn nothing_to_compare(
    plan: &AuthzCompared,
    filtered: bool,
    stored: Option<&str>,
) -> String {
    let mut text = format!(
        "authz compare: nothing to send: {} matched, {} without a reference session, {} \
         state-changing (only GET and HEAD are sent).",
        plural(plan.matched, "flow", "flows"),
        plan.skipped_no_reference,
        plan.skipped_state_changing
    );
    if plan.matched == 0 {
        text.push_str(if filtered {
            " No flow matches the Flows filter: change or clear it (f in Flows)."
        } else {
            " There are no flows yet: capture some traffic first."
        });
    } else if plan.skipped_no_reference > 0 && plan.reference.is_none() {
        match stored {
            Some(name) => {
                let _ = write!(
                    text,
                    " Those flows were captured without a session. Fix: r in the compare \
                     dialog chooses a reference (such as {}).",
                    words(name, 64)
                );
            }
            None => text.push_str(
                " No session is stored. Fix: :sessions capture NAME --from @sel on a login \
                 flow, then r in the compare dialog.",
            ),
        }
    } else if plan.skipped_state_changing > 0 {
        text.push_str(
            " Only GET and HEAD are sent from here: teapot authz compare --methods all \
             sends the rest.",
        );
    }
    text
}

/// bn-2g1x: what the compare dialog says when it opens again after a count
/// of 0 because the flows have no reference session.
pub(super) fn no_reference_note(plan: &AuthzCompared, stored: Option<&str>) -> String {
    let why = format!(
        "Nothing to send: {} of {} were captured without a session, so they have no reference.",
        plan.skipped_no_reference,
        plural(plan.matched, "flow", "flows")
    );
    match stored {
        Some(_) => format!(
            "{why} A stored session is now the reference (above): Enter counts again, r \
             changes it."
        ),
        None => format!(
            "{why} No session is stored: select a login flow in Flows, then \
             :sessions capture NAME --from @sel stores one."
        ),
    }
}

/// The question of the compare confirm, from the dry run.
pub(super) fn compare_question(
    sessions: &[String],
    filter: Option<&str>,
    plan: &AuthzCompared,
) -> String {
    let names: Vec<String> = sessions.iter().map(|s| words(s, 64)).collect();
    // bn-2g1x: the reference the dialog chose, when not each flow's own.
    let against = plan
        .reference
        .as_deref()
        .map_or_else(String::new, |r| format!(" against {}", words(r, 64)));
    let mut text = format!(
        "Compare {} (one per endpoint, of {} matched by {}) as {}{against}? That is {} ({} \
         units",
        plural(plan.flows, "flow", "flows"),
        plan.matched,
        filter_words(filter),
        names.join(", "),
        plural(plan.units, "request", "requests"),
        plan.units
    );
    match plan.units_left {
        Some(left) => {
            let _ = write!(text, "; {left} left under the pass ceiling");
        }
        None => text.push_str("; requests are not metered"),
    }
    text.push_str("). Only GET and HEAD are sent");
    if plan.skipped_state_changing > 0 {
        let _ = write!(
            text,
            "; {} skipped",
            plural(
                plan.skipped_state_changing,
                "state-changing flow",
                "state-changing flows"
            )
        );
    }
    if plan.skipped_no_reference > 0 {
        let _ = write!(
            text,
            "; {} without a reference session skipped",
            plural(plan.skipped_no_reference, "flow", "flows")
        );
    }
    if plan.not_taken > 0 {
        let _ = write!(
            text,
            "; {} past the most one comparison takes",
            plan.not_taken
        );
    }
    text.push('.');
    if plan.within_ceiling == Some(false) {
        text.push_str(" This is more than the pass has left: the job stops at the ceiling.");
    }
    text
}

/// The question of the macro run confirm: the run's own words.
pub(super) fn macro_question(name: &str, as_session: &str, detail: &str) -> String {
    format!(
        "Run macro {} {}? It {}. Its steps are real requests to the target.",
        words(name, 64),
        words(as_session, 80),
        words(detail, QUESTION_CHARS)
    )
}

// ---- drawing ----------------------------------------------------------------

/// A column of a list: its header and width.
struct Col {
    header: &'static str,
    width: usize,
}

fn row_text(cells: &[(&str, usize)]) -> String {
    let mut out = String::new();
    for (i, (text, width)) in cells.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&fit(text, *width, None));
    }
    out
}

/// Draws `lines` (text and role) in `area` with `list`'s selection kept in
/// view; each line records [`LIST_ROW`].
fn draw_list(
    surface: &mut Surface<'_, '_>,
    area: Rect,
    list: &ListState,
    lines: &[(String, Role)],
) {
    surface.record_hit(area, LIST_PANE, 0);
    let fits = usize::from(area.height);
    list.page.set(fits);
    if fits == 0 {
        return;
    }
    let selected = list.selected.min(lines.len().saturating_sub(1));
    let mut offset = list.offset.get().min(lines.len().saturating_sub(fits));
    if selected < offset {
        offset = selected;
    } else if selected >= offset + fits {
        offset = selected + 1 - fits;
    }
    list.offset.set(offset);
    let width = usize::from(area.width);
    for (i, (text, role)) in lines.iter().enumerate().skip(offset).take(fits) {
        let y = area.y + u16::try_from(i - offset).unwrap_or(0);
        let mut style = role.style();
        if i == selected {
            style = style.patch(Role::Selected.style());
        }
        surface.print(area.x, y, &fit(text, width, None), style);
        surface.record_hit(Rect::new(area.x, y, area.width, 1), LIST_ROW, i);
    }
}

fn header(surface: &mut Surface<'_, '_>, area: Rect, text: &str) {
    surface.line(
        area,
        &Line::from_spans([Span::role(
            fit(text, usize::from(area.width), None),
            Role::Header,
        )]),
    );
}

fn muted(surface: &mut Surface<'_, '_>, area: Rect, text: &str, role: Role) {
    surface.line(
        area,
        &Line::from_spans([Span::role(fit(text, usize::from(area.width), None), role)]),
    );
}

impl SessionsView {
    fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        if area.height < 4 || area.width < 30 {
            return;
        }
        self.draw_panels_bar(surface, area.row(0));
        let body = Rect::new(area.x, area.y + 1, area.width, area.height - 1);
        match self.panel {
            Panel::Sessions => self.draw_sessions(surface, body),
            Panel::Matrix => self.draw_matrix(surface, body),
            Panel::Macros => self.draw_macros(surface, body),
        }
    }

    fn draw_panels_bar(&self, surface: &mut Surface<'_, '_>, row: Rect) {
        let mut x = row.x;
        x += surface.print(x, row.y, " ", Style::new());
        for (i, panel) in Panel::ALL.iter().enumerate() {
            let text = format!(" {} ", panel.title());
            let style = if *panel == self.panel {
                Role::Selected.style().bold()
            } else {
                Role::Muted.style()
            };
            let w = surface.print(x, row.y, &text, style);
            surface.record_hit(Rect::new(x, row.y, w, 1), PANEL_TAB, i);
            x += w;
            x += surface.print(x, row.y, " ", Style::new());
        }
        let hint = "Tab: next panel";
        if usize::from(row.right().saturating_sub(x)) > hint.len() + 2 {
            surface.print(x + 1, row.y, hint, Role::Muted.style());
        }
    }

    fn cols_sessions(width: usize) -> [Col; 5] {
        let (name, state, sends, login) = if width < 120 {
            (16, 22, 12, 12)
        } else {
            (24, 40, 16, 24)
        };
        let used = 2 + name + state + sends + login + 5;
        [
            Col {
                header: "Name",
                width: name,
            },
            Col {
                header: "State",
                width: state,
            },
            Col {
                header: "Sends",
                width: sends,
            },
            Col {
                header: "Login macro",
                width: login,
            },
            Col {
                header: "Logged-out rule",
                width: width.saturating_sub(used).max(4),
            },
        ]
    }

    fn session_line_text(&self, line: SessionLine, cols: &[Col; 5]) -> (String, Role) {
        let item = &self.sessions.items[line.session()];
        let row = &item.row;
        match line {
            SessionLine::Session(_) => {
                let paused = row.state == "paused";
                let state = if paused {
                    item.reason
                        .as_deref()
                        .map_or_else(|| "paused".to_owned(), |r| format!("paused: {r}"))
                } else {
                    row.state.clone()
                };
                let sends = if row.origins.is_empty() {
                    "cookies only".to_owned()
                } else {
                    plural(row.origins.len() as u64, "origin", "origins")
                };
                let mark = if row.default { "*" } else { " " };
                let text = format!(
                    "{mark} {}",
                    row_text(&[
                        (row.name.as_str(), cols[0].width),
                        (state.as_str(), cols[1].width),
                        (sends.as_str(), cols[2].width),
                        (row.login.as_deref().unwrap_or("-"), cols[3].width),
                        (row.rule.as_deref().unwrap_or("-"), cols[4].width),
                    ])
                );
                (text, if paused { Role::Warning } else { Role::Text })
            }
            SessionLine::Reason(_) => (
                format!(
                    "    paused: {}",
                    item.reason.as_deref().unwrap_or("no reason recorded")
                ),
                Role::Warning,
            ),
            SessionLine::Evidence(_, id) => (
                format!("    evidence: flow {id} (Enter shows it in Flows)"),
                Role::Text,
            ),
            SessionLine::MoreEvidence(_, n) => (
                format!(
                    "    … and {n} more evidence flows (teapot sessions show {})",
                    teapot_api::shell::word(&row.name)
                ),
                Role::Muted,
            ),
            SessionLine::Fix(_) => (
                format!(
                    "    fix: R resumes it (sessions resume {name}); c checks it (sessions check \
                     {name})",
                    name = row.name
                ),
                Role::Muted,
            ),
            SessionLine::Origin(_, o) => (
                format!(
                    "    origin: {} (its headers and secrets go here only)",
                    row.origins[o]
                ),
                Role::Muted,
            ),
            SessionLine::CookiesOnly(_) => (
                "    cookies only: no origins, so it sends its cookies by cookie rules and \
                 never a header or secret"
                    .to_owned(),
                Role::Muted,
            ),
            SessionLine::Problem(_) => (
                format!(
                    "    details could not be read: {}",
                    item.detail_problem.as_deref().unwrap_or("")
                ),
                Role::Error,
            ),
        }
    }

    fn draw_sessions(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        let s = &self.sessions;
        if s.items.is_empty() {
            let text = match (&s.state.problem, s.state.read) {
                (Some(why), _) => format!(" Sessions could not be read: {why}"),
                (None, false) => " Reading the sessions…".to_owned(),
                (None, true) => " No sessions yet. Create one with teapot sessions create NAME \
                                 (or capture a login: teapot sessions capture NAME); it shows here."
                    .to_owned(),
            };
            let role = if s.state.problem.is_some() {
                Role::Error
            } else {
                Role::Muted
            };
            muted(surface, area.row(0), &text, role);
            // bn-3p7w: the reread key, where a footer at 80 columns has
            // no room for it.
            if s.state.read && area.height > 1 {
                muted(
                    surface,
                    area.row(1),
                    " Ctrl+r reads them again (a command from the : line reads them by itself).",
                    Role::Muted,
                );
            }
            return;
        }
        let width = usize::from(area.width);
        let cols = Self::cols_sessions(width);
        let head: Vec<(&str, usize)> = cols.iter().map(|c| (c.header, c.width)).collect();
        header(surface, area.row(0), &format!("  {}", row_text(&head)));
        let lines: Vec<(String, Role)> = self
            .session_lines()
            .into_iter()
            .map(|l| self.session_line_text(l, &cols))
            .collect();
        let foot = 1;
        let list = Rect::new(
            area.x,
            area.y + 1,
            area.width,
            area.height.saturating_sub(1 + foot),
        );
        draw_list(surface, list, &s.list, &lines);
        let note = s.state.problem.as_ref().map_or_else(
            || {
                (
                    // bn-3p7w: the reread key too (the 80-column footer
                    // has no room for it).
                    "* project default · c check · u use · R resume · Enter details · Ctrl+r reread"
                        .to_owned(),
                    Role::Muted,
                )
            },
            |why| {
                (
                    format!("could not read the sessions again: {why}"),
                    Role::Error,
                )
            },
        );
        muted(surface, area.row(area.height - 1), &note.0, note.1);
    }

    fn draw_macros(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        let m = &self.macros;
        if m.rows.is_empty() {
            let text = match (&m.state.problem, m.state.read) {
                (Some(why), _) => format!(" Macros could not be read: {why}"),
                (None, false) => " Reading the macros…".to_owned(),
                (None, true) => " No macros yet. Record one with teapot macros record NAME; it \
                                 shows here."
                    .to_owned(),
            };
            let role = if m.state.problem.is_some() {
                Role::Error
            } else {
                Role::Muted
            };
            muted(surface, area.row(0), &text, role);
            return;
        }
        let width = usize::from(area.width);
        let (name_w, steps_w, status_w, login_w) = if width < 120 {
            (18, 5, 22, 12)
        } else {
            (30, 6, 30, 24)
        };
        let last_w = width.saturating_sub(name_w + steps_w + status_w + login_w + 4);
        header(
            surface,
            area.row(0),
            &row_text(&[
                ("Name", name_w),
                ("Steps", steps_w),
                ("Status", status_w),
                ("Logs in", login_w),
                ("Last run", last_w),
            ]),
        );
        let lines: Vec<(String, Role)> = self
            .macro_lines()
            .into_iter()
            .map(|line| self.macro_line_text(line, [name_w, steps_w, status_w, login_w, last_w]))
            .collect();
        let list = Rect::new(
            area.x,
            area.y + 1,
            area.width,
            area.height.saturating_sub(2),
        );
        draw_list(surface, list, &m.list, &lines);
        let note = m.state.problem.as_ref().map_or_else(
            || {
                (
                    "Enter steps · r run (asks first) · Ctrl+r reread".to_owned(),
                    Role::Muted,
                )
            },
            |why| {
                (
                    format!("could not read the macros again: {why}"),
                    Role::Error,
                )
            },
        );
        muted(surface, area.row(area.height - 1), &note.0, note.1);
    }

    fn macro_line_text(&self, line: MacroLine, w: [usize; 5]) -> (String, Role) {
        let row: &MacroRow = &self.macros.rows[line.macro_index()];
        match line {
            MacroLine::Macro(_) => {
                let status = match row.status.as_str() {
                    VERIFIED => "verified".to_owned(),
                    UNVERIFIED if row.verified_cleared => "unverified (changed since)".to_owned(),
                    UNVERIFIED => "unverified".to_owned(),
                    BROKEN => format!("broken: {}", row.reason.as_deref().unwrap_or("?")),
                    other => other.to_owned(),
                };
                let steps = match (row.steps, row.state_changing) {
                    (Some(n), _) => n.to_string(),
                    (None, _) => "-".to_owned(),
                };
                let login = self.login_session(&row.name).unwrap_or("-");
                let last = match (&row.last_run, &row.last_run_state) {
                    (Some(at), Some(state)) => format!("{at} ({state})"),
                    (Some(at), None) => at.clone(),
                    (None, _) => "never".to_owned(),
                };
                let role = match row.status.as_str() {
                    BROKEN => Role::Error,
                    VERIFIED => Role::Success,
                    _ => Role::Text,
                };
                (
                    row_text(&[
                        (row.name.as_str(), w[0]),
                        (steps.as_str(), w[1]),
                        (status.as_str(), w[2]),
                        (login, w[3]),
                        (last.as_str(), w[4]),
                    ]),
                    role,
                )
            }
            MacroLine::Step(_, s) => {
                let Some(Ok(steps)) = self.macros.steps.get(&row.name) else {
                    return (String::new(), Role::Muted);
                };
                let step = &steps[s];
                if step.state_changing {
                    (
                        format!(
                            "  {:>3}. [changes state] {} {}",
                            step.step, step.method, step.url
                        ),
                        Role::Warning,
                    )
                } else {
                    (
                        format!("  {:>3}. {} {}", step.step, step.method, step.url),
                        Role::Text,
                    )
                }
            }
            MacroLine::Loading(_) => ("  reading the steps…".to_owned(), Role::Muted),
            MacroLine::Problem(_) => {
                let why = match self.macros.steps.get(&row.name) {
                    Some(Err(why)) => why.as_str(),
                    _ => "",
                };
                (format!("  the steps could not be read: {why}"), Role::Error)
            }
        }
    }

    fn matrix_title(&self) -> String {
        let m = &self.matrix;
        let loaded = m.rows.len();
        let at = m.grid.selected().row.min(loaded.saturating_sub(1)) + 1;
        let more = if m.more { "+" } else { "" };
        let surprising = m.rows.iter().filter(|r| r.surprising).count();
        let only = if m.surprising_only {
            "surprising rows only (s shows every row)"
        } else {
            "every row (s: surprising only)"
        };
        let reading = if m.state.loading {
            " · reading…"
        } else {
            ""
        };
        format!(
            " Authorization matrix · row {at} of {loaded}{more} · {surprising} surprising · \
             {only}{reading}"
        )
    }

    /// The matrix panel with no rows: why, or what to do (the model's advice).
    fn draw_matrix_empty(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        let m = &self.matrix;
        {
            let mut lines: Vec<(String, Role)> = Vec::new();
            match (&m.state.problem, m.state.read) {
                (Some(why), _) => {
                    lines.push((format!(" The matrix could not be read: {why}"), Role::Error));
                }
                (None, false) => lines.push((" Reading the matrix…".to_owned(), Role::Muted)),
                (None, true) if m.empty => {
                    lines.push((
                        " No authorization results yet: compare sessions first.".to_owned(),
                        Role::Text,
                    ));
                    for advice in &m.advice {
                        lines.push((format!(" {advice}"), Role::Muted));
                    }
                    lines.push((
                        " a compares the flows of the Flows filter as the sessions you choose."
                            .to_owned(),
                        Role::Muted,
                    ));
                }
                (None, true) if m.surprising_only => lines.push((
                    " No surprising rows. s shows every row.".to_owned(),
                    Role::Muted,
                )),
                (None, true) => lines.push((" No endpoint has a result.".to_owned(), Role::Muted)),
            }
            for (i, (text, role)) in lines.iter().enumerate().take(usize::from(area.height)) {
                let y = u16::try_from(i).unwrap_or(0);
                muted(surface, area.row(y), text, *role);
            }
        }
    }

    fn draw_matrix(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        let m = &self.matrix;
        if m.rows.is_empty() {
            self.draw_matrix_empty(surface, area);
            return;
        }
        muted(surface, area.row(0), &self.matrix_title(), Role::Header);
        let below = 3;
        let grid_area = Rect::new(
            area.x,
            area.y + 1,
            area.width,
            area.height.saturating_sub(1 + below),
        );
        let columns: Vec<GridColumn<'_>> = m
            .sessions
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let head = m.abbreviations.get(i).unwrap_or(s);
                let width = u16::try_from(display_cols(head).clamp(7, 10)).unwrap_or(7);
                GridColumn::new(head.as_str(), width)
            })
            .collect();
        let rh = (area.width / 3).clamp(16, 40);
        let spec = GridSpec {
            corner: "Endpoint",
            row_header_width: rh,
            columns: &columns,
            rows: m.rows.len(),
        };
        m.grid.draw(
            surface,
            grid_area,
            &spec,
            |r| Cow::Owned(m.rows.get(r).map_or_default(endpoint)),
            |r, c| {
                let Some(cell) = m.rows.get(r).and_then(|row| row.cells.get(c)) else {
                    return GridCell::new("", Role::Muted);
                };
                let text = cell
                    .status
                    .map_or_else(|| cell.mark.clone(), |s| format!("{} {s}", cell.mark));
                // bn-28z2: a leak has its own colour, and the surprise
                // marker so it reads without colour too.
                if cell.surprise == Some(Surprise::OtherIdentity) {
                    return GridCell::new(
                        format!("{}{text}", crate::render_backend::grid::SURPRISE_MARK),
                        Role::Leak,
                    );
                }
                // bn-2xgm: a cleared `own-data` cell is coloured as a
                // `different` one.
                let state = if cell.state == "own-data" && cell.surprise.is_none() {
                    "different"
                } else {
                    cell.state.as_str()
                };
                let out = GridCell::new(text, state_role(state));
                // bn-8j9s: one surprise marker per cell. The `S!` mark is
                // already the marker; the grid's own `!` would double it
                // (`!S! 200`), so that cell is only drawn in the warning
                // role.
                if cell.surprising
                    && cell
                        .mark
                        .contains(crate::render_backend::grid::SURPRISE_MARK)
                {
                    GridCell::new(out.text, Role::Warning)
                } else if cell.surprising {
                    out.surprising()
                } else {
                    out
                }
            },
        );
        let y = area.height - below;
        let pos = m.grid.selected();
        let lines = self
            .cell_at(crate::render_backend::grid::GridPos {
                row: pos.row.min(m.rows.len().saturating_sub(1)),
                col: pos.col.min(m.sessions.len().saturating_sub(1)),
            })
            .map(|(row, cell)| cell_lines(row, cell));
        if let Some([first, second]) = lines {
            muted(surface, area.row(y), &first, Role::Text);
            muted(surface, area.row(y + 1), &second, Role::Muted);
        }
        let legend: Vec<String> = m
            .legend
            .iter()
            .map(|l| format!("{} {}", l.mark, l.meaning))
            .collect();
        muted(
            surface,
            area.row(y + 2),
            &format!("{} · ! surprising", legend.join(" · ")),
            Role::Muted,
        );
    }
}

impl App {
    /// Draws the Sessions view in `area`.
    pub fn draw_sessions(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        self.sessions.draw(surface, area);
    }
}
