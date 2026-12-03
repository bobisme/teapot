//! Drawing the Findings view, and its words. Every string from a check or a
//! target goes through `grid::fit` (escaped, cut with `…`) before it is
//! drawn; long texts are read from a bounded number of characters and shown
//! in a bounded number of lines.

use std::fmt::Write as _;

use serde_json::Value;
use teapot_api::commands::findings::{FindingDetail, FindingListRow, MAX_EVIDENCE};

use super::{
    FindingsView, Focus, LIST_PANE, LIST_ROW, ListLine, MAX_LINKS, MAX_TEXT_CHARS, MAX_TEXT_LINES,
    SEVERITIES, Section, StateFilter,
};
use crate::app::App;
use crate::render_backend::grid::{fit, wrap_escaped};
use crate::render_backend::{Line, Rect, Role, Span, Surface};

/// Characters of target text looked at for a question.
const QUESTION_CHARS: usize = 200;
/// Characters of an evidence note or a detail value shown on its line.
const NOTE_CHARS: usize = 160;
/// How far nested note metadata is expanded.
const NOTE_DEPTH: usize = 3;
/// Most entries of the check's own detail shown.
const MAX_DETAIL_ENTRIES: usize = 12;
/// Width from which the detail pane sits beside the list.
const WIDE: u16 = 110;

fn words(text: &str, n: usize) -> String {
    fit(text, n, None).trim_end().to_owned()
}

/// The flows the detail pane lists, in order: the reproduction's, then each
/// evidence flow's. At most [`MAX_LINKS`].
pub(super) fn links_of(detail: &FindingDetail) -> Vec<u64> {
    detail
        .reproduction
        .flow
        .into_iter()
        .chain(detail.evidence.iter().filter_map(|e| e.flow))
        .take(MAX_LINKS)
        .collect()
}

/// What `findings repro --verify` answered, in a word: `verify.verdict` of
/// its result (`reproduces`, `fixed`, `changed`, `blocked` or
/// `condition-not-in-evidence`).
pub(super) fn verify_word(value: &Value) -> String {
    match value.pointer("/verify/verdict") {
        Some(Value::String(s)) => words(s, 60),
        _ => "done".to_owned(),
    }
}

/// The question of the verify confirm: the command's own words.
pub(super) fn verify_question(id: i64, detail: &str) -> String {
    format!(
        "Verify finding #{id} again? It {}. The request goes to the target, once, as the \
         finding's session.",
        words(detail, QUESTION_CHARS)
    )
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn severity_role(severity: &str) -> Role {
    match severity {
        "critical" | "high" => Role::Error,
        "medium" => Role::Warning,
        "low" => Role::Accent,
        _ => Role::Muted,
    }
}

/// Flatten note metadata to plain text, with depth and size bounds on nested values.
fn value_text(value: &Value, depth: usize) -> String {
    let text = match value {
        Value::String(s) => return s.chars().take(NOTE_CHARS).collect(),
        Value::Array(items) if depth > 0 => items
            .iter()
            .take(MAX_DETAIL_ENTRIES)
            .map(|item| value_text(item, depth - 1))
            .filter(|text| !text.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        Value::Object(fields) if depth > 0 => fields
            .iter()
            .take(MAX_DETAIL_ENTRIES)
            .filter_map(|(key, value)| {
                let text = value_text(value, depth - 1);
                (!text.is_empty()).then(|| {
                    let key: String = key.chars().take(NOTE_CHARS).collect();
                    format!("{key}: {text}")
                })
            })
            .collect::<Vec<_>>()
            .join(" · "),
        Value::Null | Value::Array(_) | Value::Object(_) => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
    };
    text.chars().take(NOTE_CHARS).collect()
}

/// `text` wrapped at display columns, with bounds on input and output.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let bounded: String = text.chars().take(MAX_TEXT_CHARS).collect();
    let mut lines: Vec<_> = bounded
        .split('\n')
        .flat_map(|source| wrap_escaped(source, width.max(1)))
        .take(MAX_TEXT_LINES + 1)
        .collect();
    if let Some(overflow) = lines.get_mut(MAX_TEXT_LINES) {
        "…".clone_into(overflow);
    }
    lines
}

/// One line of the detail pane.
#[derive(Debug)]
struct DLine {
    text: String,
    role: Role,
    /// The flow this line stands for, as an index of [`links_of`].
    link: Option<usize>,
}

impl DLine {
    fn plain(text: impl Into<String>, role: Role) -> Self {
        Self {
            text: text.into(),
            role,
            link: None,
        }
    }
}

fn section(lines: &mut Vec<DLine>, title: &str) {
    lines.push(DLine::plain("", Role::Text));
    lines.push(DLine::plain(title, Role::Header));
}

fn text_lines(lines: &mut Vec<DLine>, text: &str, width: usize) {
    // Two columns here and the outer margin added by draw_detail.
    lines.extend(
        wrap(text, width.saturating_sub(3))
            .into_iter()
            .map(|l| DLine::plain(format!("  {l}"), Role::Text)),
    );
}

/// The point of a finding in words: its name (never a value) and where.
fn point_text(d: &FindingDetail) -> String {
    d.point.as_ref().map_or_else(
        || "point: the endpoint as a whole".to_owned(),
        |p| {
            let mut text = format!("point: {}", p.name.as_deref().unwrap_or(&p.id));
            let class = p.class.as_deref().filter(|_| p.class != p.location);
            let place: Vec<&str> = [p.location.as_deref(), class]
                .into_iter()
                .flatten()
                .collect();
            if !place.is_empty() {
                let _ = write!(text, " ({})", place.join(", "));
            }
            text
        },
    )
}

/// The lines above the description: what, where, how sure, how often.
fn summary_lines(d: &FindingDetail) -> Vec<DLine> {
    let mut lines = vec![
        DLine::plain(format!("#{} {}", d.id, d.title), Role::Header),
        DLine::plain(
            format!(
                "{} · {} · {} · {}",
                d.check, d.severity, d.confidence, d.state
            ),
            severity_role(&d.severity),
        ),
        DLine::plain(
            format!(
                "{} {}://{}:{}{}",
                d.endpoint.method,
                d.endpoint.scheme,
                d.endpoint.host,
                d.endpoint.port,
                d.endpoint.path
            ),
            Role::Text,
        ),
    ];
    lines.push(DLine::plain(point_text(d), Role::Text));
    let jobs: Vec<String> = d.jobs.iter().take(10).map(ToString::to_string).collect();

    lines.push(DLine::plain(
        format!(
            "seen {} · jobs {}",
            plural(d.seen, "time", "times"),
            if jobs.is_empty() {
                "none".to_owned()
            } else {
                jobs.join(", ")
            }
        ),
        Role::Muted,
    ));
    lines.push(DLine::plain(
        format!("first {}", crate::views::short_time(&d.first_seen)),
        Role::Muted,
    ));
    lines.push(DLine::plain(
        format!("last {}", crate::views::short_time(&d.last_seen)),
        Role::Muted,
    ));
    if let Some(session) = &d.session {
        lines.push(DLine::plain(
            format!("found as session {session}"),
            Role::Muted,
        ));
    }
    if d.state == "dismissed" {
        lines.push(DLine::plain(
            format!(
                "dismissed: {}",
                d.dismissed_reason
                    .as_deref()
                    .unwrap_or("no reason recorded")
            ),
            Role::Warning,
        ));
    }
    lines
}

/// The reproduction's lines; its flow is link 0 when there is one.
fn reproduction_lines(d: &FindingDetail, lines: &mut Vec<DLine>) {
    section(lines, "Reproduction");
    let r = &d.reproduction;
    lines.push(DLine::plain(format!("  state: {}", r.state), Role::Text));
    if let Some(flow) = r.flow {
        lines.push(DLine {
            text: format!("  flow {flow} (Enter shows it in Flows)"),
            role: Role::Text,
            link: Some(0),
        });
    }
    if let Some(value) = &r.note {
        let note = value_text(value, NOTE_DEPTH);
        if !note.is_empty() {
            let label = if value.is_object() { "" } else { "note: " };
            lines.push(DLine::plain(format!("  {label}{note}"), Role::Muted));
        }
    }
    lines.push(DLine::plain(
        format!(
            "  verified: {}",
            r.verify.as_deref().map_or_else(
                || "never".to_owned(),
                |v| r
                    .verified_at
                    .as_ref()
                    .map_or_else(|| v.to_owned(), |at| format!("{v} at {at}"))
            )
        ),
        Role::Text,
    ));
    lines.push(DLine::plain(
        format!(
            "  v verifies it: one request (teapot findings repro {} --verify)",
            d.id
        ),
        Role::Muted,
    ));
}

/// The evidence flows' lines; each flow is the next link.
fn evidence_lines(d: &FindingDetail, lines: &mut Vec<DLine>) {
    let mut link = usize::from(d.reproduction.flow.is_some());
    section(
        lines,
        &format!(
            "Evidence ({})",
            plural(d.evidence.len() as u64, "flow", "flows")
        ),
    );
    for e in d.evidence.iter().take(MAX_EVIDENCE) {
        let note = value_text(&e.note, NOTE_DEPTH);
        let note = if note.is_empty() {
            String::new()
        } else {
            format!(": {note}")
        };
        let job = e.job.map_or_default(|j| format!(" (job {j})"));
        match e.flow {
            Some(flow) if link < MAX_LINKS => {
                lines.push(DLine {
                    text: format!("  {} flow {flow}{job}{note}", e.role),
                    role: Role::Text,
                    link: Some(link),
                });
                link += 1;
            }
            Some(flow) => lines.push(DLine::plain(
                format!("  {} flow {flow}{job}{note}", e.role),
                Role::Text,
            )),
            None => lines.push(DLine::plain(
                format!("  {} (flow not saved){job}{note}", e.role),
                Role::Muted,
            )),
        }
    }
    if d.evidence_more || d.evidence.len() > MAX_EVIDENCE {
        lines.push(DLine::plain(
            format!("  … more evidence: teapot findings show {}", d.id),
            Role::Muted,
        ));
    }
}

/// The detail pane's lines for `d`, wrapped to `width` columns.
fn detail_lines(d: &FindingDetail, width: usize) -> Vec<DLine> {
    let mut lines = summary_lines(d);
    section(&mut lines, "Description");
    text_lines(&mut lines, &d.description, width);
    section(&mut lines, "Remediation");
    text_lines(&mut lines, &d.remediation, width);
    reproduction_lines(d, &mut lines);
    evidence_lines(d, &mut lines);
    if let Value::Object(map) = &d.detail
        && !map.is_empty()
    {
        section(&mut lines, "Details");
        for (key, value) in map.iter().take(MAX_DETAIL_ENTRIES) {
            lines.push(DLine::plain(
                format!("  {key}: {}", value_text(value, NOTE_DEPTH)),
                Role::Text,
            ));
        }
    }
    lines
}

fn muted(surface: &mut Surface<'_, '_>, area: Rect, text: &str, role: Role) {
    surface.line(
        area,
        &Line::from_spans([Span::role(fit(text, usize::from(area.width), None), role)]),
    );
}

fn row_text(row: &FindingListRow, width: usize, show_state: bool) -> String {
    let check_column: usize = if width < 70 { 16 } else { 22 };
    let id = format!("#{}", row.id);
    let mut out = format!(" {} ", fit(&id, if width < 70 { 6 } else { 7 }, None));
    if show_state {
        let _ = write!(out, "{} ", fit(&row.state, 9, None));
    }
    if width >= 70 && (!show_state || width >= 90) {
        let _ = write!(out, "{} ", fit(&row.confidence, 9, None));
    }
    let group = if row.findings > 1 {
        format!("{} ", words(&format!("×{}", row.findings), 4))
    } else {
        String::new()
    };
    // Reserve the point before fitting the endpoint so a long path cannot hide it.
    let point = row.point.as_deref().map_or_else(String::new, |point| {
        format!(" {}", words(point, width / if width < 45 { 8 } else { 4 }))
    });
    let used = Span::raw(out.as_str()).width()
        + Span::raw(group.as_str()).width()
        + Span::raw(point.as_str()).width();
    let room = width.saturating_sub(used + 2);
    let method = words(&row.method, room.saturating_sub(2).min(8));
    let room = room - Span::raw(method.as_str()).width();
    // bn-1k0b: the check id takes the width it needs, leaving the endpoint a
    // little room, instead of a fixed cap that cut it with space to spare.
    let endpoint_floor = if width < 70 { 10 } else { 14 };
    let check_room = room
        .saturating_sub(1 + endpoint_floor)
        .max(check_column.min(room.saturating_sub(1)));
    let check = words(&row.check, check_room);
    let check_width = Span::raw(check.as_str()).width();
    let endpoint = words(&format!("{}{}", row.host, row.path), room - check_width);
    // Align short checks with room to spare. Give that padding to longer endpoints.
    let padding = (room - check_width - Span::raw(endpoint.as_str()).width())
        .min(check_column.saturating_sub(check_width));
    let _ = write!(
        out,
        "{check}{:padding$} {group}{method} {endpoint}{point}",
        ""
    );
    out
}

impl FindingsView {
    fn line_text(&self, line: ListLine, width: usize) -> (String, Role) {
        match line {
            ListLine::Header(s) => {
                let section: &Section = &self.sections[s];
                let mut text = format!(
                    "{} · {}",
                    SEVERITIES[s].to_uppercase(),
                    plural(section.total, "finding", "findings")
                );
                if let Some(groups) = section.groups.filter(|g| *g != section.total) {
                    let _ = write!(text, " in {}", plural(groups, "group", "groups"));
                }
                (text, severity_role(SEVERITIES[s]))
            }
            ListLine::Row(s, i) => (
                row_text(
                    &self.sections[s].rows[i],
                    width,
                    self.state == StateFilter::All,
                ),
                Role::Text,
            ),
            ListLine::More(s) => {
                let section = &self.sections[s];
                let text = if section.loading {
                    "   … reading more".to_owned()
                } else {
                    format!(
                        "   … {} held of {}; more are read as you move down",
                        section.rows.len(),
                        section.groups.unwrap_or(section.total)
                    )
                };
                (text, Role::Muted)
            }
            ListLine::Problem(s) => (
                format!(
                    "   could not be read: {}",
                    self.sections[s].problem.as_deref().unwrap_or("")
                ),
                Role::Error,
            ),
        }
    }

    fn draw_counts(&self, surface: &mut Surface<'_, '_>, row: Rect) {
        let mut text = String::from(" ");
        for (s, name) in SEVERITIES.iter().enumerate() {
            let count = self
                .total(s)
                .map_or_else(|| "?".to_owned(), |n| n.to_string());
            let _ = write!(text, "{name} {count} · ");
        }
        let _ = write!(
            text,
            "{} · {}",
            self.state.as_str(),
            if self.ungrouped {
                "ungrouped"
            } else {
                "grouped"
            }
        );
        muted(surface, row, &text, Role::Header);
    }

    fn draw_list(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        surface.record_hit(area, LIST_PANE, 0);
        let fits = usize::from(area.height);
        self.list_page.set(fits.max(1));
        self.built.set(0);
        if fits == 0 {
            return;
        }
        let len = self.line_count();
        if len == 0 {
            let problem = self.sections.iter().find_map(|s| s.problem.as_ref());
            let (text, role) = match (problem, self.all_read()) {
                (Some(why), _) => (format!(" Findings could not be read: {why}"), Role::Error),
                (None, false) => (" Reading the findings…".to_owned(), Role::Muted),
                (None, true) => (
                    format!(
                        " No {} findings. They come from scans and passive checks; s shows \
                         dismissed or every state.",
                        self.state.as_str()
                    ),
                    Role::Muted,
                ),
            };
            let wrapped = wrap(&text, usize::from(area.width).saturating_sub(1));
            for (i, line) in wrapped.iter().take(fits).enumerate() {
                let y = u16::try_from(i).unwrap_or(0);
                muted(surface, area.row(y), line, role);
            }
            return;
        }
        let selected = self.selected.min(len - 1);
        let mut offset = self.list_offset.get().min(len.saturating_sub(fits));
        if selected < offset {
            offset = selected;
        } else if selected >= offset + fits {
            offset = selected + 1 - fits;
        }
        // The header above the selection's section stays in view when it fits.
        if selected == offset + 1 && offset > 0 {
            offset -= 1;
        }
        self.list_offset.set(offset);
        let width = usize::from(area.width);
        let mut built = 0;
        for (at, y) in (offset..len.min(offset + fits)).zip(area.y..) {
            let Some(line) = self.line_at(at) else { break };
            let (text, role) = self.line_text(line, width);
            let mut style = role.style();
            if matches!(line, ListLine::Header(_)) {
                style = style.bold();
            }
            if at == selected && matches!(line, ListLine::Row(..)) {
                style = style.patch(Role::Selected.style());
            }
            surface.print(area.x, y, &fit(&text, width, None), style);
            surface.record_hit(Rect::new(area.x, y, area.width, 1), LIST_ROW, at);
            built += 1;
        }
        self.built.set(built);
    }

    fn draw_detail(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        let title = if self.focus == Focus::Detail {
            " Detail (Tab: list)"
        } else {
            " Detail (Tab: its flows)"
        };
        muted(surface, area.row(0), title, Role::Header);
        let body = Rect::new(
            area.x,
            area.y + 1,
            area.width,
            area.height.saturating_sub(1),
        );
        let fits = usize::from(body.height);
        self.detail_page.set(fits.max(1));
        if fits == 0 {
            return;
        }
        let width = usize::from(body.width);
        let Some(row) = self.selected_row() else {
            muted(surface, body.row(0), " No finding selected", Role::Muted);
            return;
        };
        let lines = match &self.detail {
            Some((id, Ok(d))) if *id == row.id => detail_lines(d, width),
            Some((id, Err(why))) if *id == row.id => {
                muted(
                    surface,
                    body.row(0),
                    &format!(" Finding #{id} could not be read: {why}"),
                    Role::Error,
                );
                return;
            }
            _ => {
                muted(
                    surface,
                    body.row(0),
                    &format!(" Reading finding #{}…", row.id),
                    Role::Muted,
                );
                return;
            }
        };
        let selected_line = (self.focus == Focus::Detail)
            .then(|| lines.iter().position(|l| l.link == Some(self.link)))
            .flatten();
        let mut offset = self
            .detail_scroll
            .get()
            .min(lines.len().saturating_sub(fits));
        if let Some(at) = selected_line {
            if at < offset {
                offset = at;
            } else if at >= offset + fits {
                offset = at + 1 - fits;
            }
        }
        self.detail_scroll.set(offset);
        for (i, y) in (offset..lines.len().min(offset + fits)).zip(body.y..) {
            let line = &lines[i];
            let mut style = line.role.style();
            if matches!(line.role, Role::Header) {
                style = style.bold();
            }
            if selected_line == Some(i) {
                style = style.patch(Role::Selected.style());
            }
            surface.print(
                body.x,
                y,
                &fit(&format!(" {}", line.text), width, None),
                style,
            );
        }
    }

    fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        if area.height < 5 || area.width < 30 {
            return;
        }
        self.draw_counts(surface, area.row(0));
        let body = Rect::new(area.x, area.y + 1, area.width, area.height - 1);
        if area.width >= WIDE {
            let list_w = area.width * 11 / 20;
            let list = Rect::new(body.x, body.y, list_w, body.height);
            let sep = Rect::new(body.x + list_w, body.y, 1, body.height);
            let detail = Rect::new(
                body.x + list_w + 1,
                body.y,
                body.width - list_w - 1,
                body.height,
            );
            self.draw_list(surface, list);
            for y in sep.y..sep.bottom() {
                surface.print(sep.x, y, "│", Role::Border.style());
            }
            self.draw_detail(surface, detail);
        } else {
            let list_h = (body.height / 2).max(3).min(body.height - 2);
            let list = Rect::new(body.x, body.y, body.width, list_h);
            let detail = Rect::new(body.x, body.y + list_h, body.width, body.height - list_h);
            self.draw_list(surface, list);
            self.draw_detail(surface, detail);
        }
    }
}

impl App {
    /// Draws the Findings view in `area`.
    pub fn draw_findings(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        self.findings.draw(surface, area);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(check: &str, host: &str) -> FindingListRow {
        teapot_api::registry::from_wire(serde_json::json!({
            "id": 3, "fingerprint": "f", "check": check, "severity": "low",
            "confidence": "firm", "state": "open", "title": "t", "host": host,
            "method": "GET", "path": "/", "findings": 1, "point": null, "seen": 1,
            "group": null, "endpoints": 1, "ids": [3], "last_seen": "2026-11-30T00:00:00Z",
        }))
        .expect("a row")
    }

    /// bn-1k0b: a check id is shown whole when the row has room for it (the
    /// list is about 44 columns wide on an 80 column screen).
    #[test]
    fn a_check_id_is_not_cut_with_room_to_spare() {
        let text = row_text(&row("headers.csp-missing", "a.io"), 44, false);
        assert!(text.contains("headers.csp-missing "), "{text}");
        let wide = row_text(&row("headers.csp-missing", "a.io"), 66, true);
        assert!(wide.contains("headers.csp-missing "), "{wide}");
    }
}
