//! Drawing the Leads view, and its words. Every string from a rule or a
//! target goes through `grid::fit` (escaped, cut with `…`) before it is
//! drawn; long texts are read from a bounded number of characters and shown
//! in a bounded number of lines.

use std::fmt::Write as _;

use serde_json::Value;
use teapot_api::commands::leads::{LeadDetail, LeadListRow};

use super::{
    LIST_PANE, LIST_ROW, LeadsView, ListLine, MAX_LINKS, MAX_TEXT_CHARS, MAX_TEXT_LINES, RulesKind,
};
use crate::app::App;
use crate::render_backend::grid::fit;
use crate::render_backend::{Line, Rect, Role, Span, Surface};

/// Characters of a detail value shown on its line.
const NOTE_CHARS: usize = 160;
/// Most entries of the rule's own detail shown.
const MAX_DETAIL_ENTRIES: usize = 12;
/// Width from which the detail pane sits beside the list.
const WIDE: u16 = 110;

/// `text` escaped and cut to `n` characters, without the padding.
fn words(text: &str, n: usize) -> String {
    fit(text, n, None).trim_end().to_owned()
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A JSON value on one line, cut to [`NOTE_CHARS`] characters.
fn value_text(value: &Value) -> String {
    let text = match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    text.chars().take(NOTE_CHARS).collect()
}

/// `text` as lines of at most `width` characters, broken at blanks where it
/// can (a longer word is cut); at most [`MAX_TEXT_LINES`] lines read from
/// [`MAX_TEXT_CHARS`] characters.
fn wrap(text: &str, width: usize, out: &mut Vec<String>) {
    let width = width.max(8);
    let start = out.len();
    let bounded: String = text.chars().take(MAX_TEXT_CHARS).collect();
    for source in bounded.split('\n') {
        let mut cur = String::new();
        let mut n = 0;
        for word in source.split(' ') {
            let mut word: Vec<char> = word.chars().collect();
            if n > 0 && n + 1 + word.len() > width {
                out.push(std::mem::take(&mut cur));
                n = 0;
            }
            while word.len() > width {
                let rest = word.split_off(width);
                if n > 0 {
                    out.push(std::mem::take(&mut cur));
                    n = 0;
                }
                out.push(word.iter().collect());
                word = rest;
            }
            if n > 0 {
                cur.push(' ');
                n += 1;
            }
            cur.extend(word.iter());
            n += word.len();
        }
        out.push(cur);
        if out.len() - start >= MAX_TEXT_LINES {
            out.truncate(start + MAX_TEXT_LINES);
            out.push("…".to_owned());
            return;
        }
    }
}

/// One line of the detail pane.
#[derive(Debug)]
struct DLine {
    text: String,
    role: Role,
}

impl DLine {
    fn new(text: impl Into<String>, role: Role) -> Self {
        Self {
            text: text.into(),
            role,
        }
    }
}

fn section(lines: &mut Vec<DLine>, title: &str) {
    lines.push(DLine::new("", Role::Text));
    lines.push(DLine::new(title, Role::Header));
}

fn text_lines(lines: &mut Vec<DLine>, text: &str, width: usize) {
    let mut wrapped = Vec::new();
    wrap(text, width.saturating_sub(2), &mut wrapped);
    lines.extend(
        wrapped
            .into_iter()
            .map(|l| DLine::new(format!("  {l}"), Role::Text)),
    );
}

const fn weight_role(weight: u8) -> Role {
    match weight {
        8.. => Role::Warning,
        5..=7 => Role::Accent,
        _ => Role::Text,
    }
}

/// The detail pane's lines for `d`, wrapped to `width` columns.
fn detail_lines(d: &LeadDetail, width: usize) -> Vec<DLine> {
    let mut lines = vec![
        DLine::new(format!("#{} {}", d.id, d.title), Role::Header),
        DLine::new(
            format!(
                "{} · {} · weight {} · rank {:.1} · {} · source {}",
                d.rule,
                d.state,
                d.weight,
                d.rank,
                if d.tested { "tested" } else { "untested" },
                d.source
            ),
            weight_role(d.weight),
        ),
        DLine::new(
            format!(
                "{} {}:{}{}",
                d.endpoint.method, d.endpoint.host, d.endpoint.port, d.endpoint.path
            ),
            Role::Text,
        ),
    ];
    lines.push(DLine::new(
        d.point.as_ref().map_or_else(
            || "point: the endpoint as a whole".to_owned(),
            |p| {
                let mut text = format!("point: {}", p.name.as_deref().unwrap_or(&p.id));
                if let Some(class) = &p.class {
                    let _ = write!(text, " ({class})");
                }
                text
            },
        ),
        Role::Text,
    ));
    // One line: the pane at 80x24 has no room for another (bn-34qq).
    lines.push(DLine::new(
        format!(
            "seen {} · first {} · last {}",
            plural(
                usize::try_from(d.seen).unwrap_or(usize::MAX),
                "time",
                "times"
            ),
            crate::views::short_time(&d.first_seen),
            crate::views::short_time(&d.last_seen),
        ),
        Role::Muted,
    ));
    if let Some(finding) = d.finding {
        lines.push(DLine::new(
            format!("promoted to finding #{finding} (teapot findings show {finding})"),
            Role::Success,
        ));
    }
    for dismissal in d.dismissals.iter().take(8) {
        lines.push(DLine::new(
            format!(
                "dismissed ({}) at {}: {}",
                dismissal.scope,
                dismissal.at,
                if dismissal.reason.is_empty() {
                    "no reason recorded"
                } else {
                    &dismissal.reason
                }
            ),
            Role::Warning,
        ));
    }
    body_lines(d, width, &mut lines);
    lines
}

/// The follow-up, the flows and the rule's own detail.
fn body_lines(d: &LeadDetail, width: usize, lines: &mut Vec<DLine>) {
    section(lines, "Follow-up (Enter puts it on the : line)");
    match d.follow_up.as_deref() {
        Some(f) if !f.trim().is_empty() => text_lines(lines, f, width),
        _ => lines.push(DLine::new("  none", Role::Muted)),
    }
    let shown: Vec<String> = d
        .flows
        .iter()
        .take(MAX_LINKS)
        .map(ToString::to_string)
        .collect();
    section(
        lines,
        &format!("Flows ({})", plural(d.flows.len(), "flow", "flows")),
    );
    lines.push(DLine::new(
        if shown.is_empty() {
            "  none saved".to_owned()
        } else {
            format!("  {} (o shows the first in Flows)", shown.join(", "))
        },
        Role::Text,
    ));
    if let Value::Object(map) = &d.detail
        && !map.is_empty()
    {
        section(lines, "Details");
        for (key, value) in map.iter().take(MAX_DETAIL_ENTRIES) {
            text_lines(lines, &format!("  {key}: {}", value_text(value)), width);
        }
    }
}

fn muted(surface: &mut Surface<'_, '_>, area: Rect, text: &str, role: Role) {
    surface.line(
        area,
        &Line::from_spans([Span::role(fit(text, usize::from(area.width), None), role)]),
    );
}

/// One list row in words: id, rank, weight, tested, rule, the endpoint and
/// point, then the follow-up. Cut to the width by the caller.
fn row_text(row: &LeadListRow, width: usize) -> String {
    let rule_w = if width < 70 { 16 } else { 22 };
    let mut out = String::from(" ");
    out.push_str(&fit(&format!("#{}", row.id), 6, None));
    let _ = write!(
        out,
        " {:>5.1} w{:<2} {} ",
        row.rank,
        row.weight,
        if row.tested { 't' } else { '-' }
    );
    out.push_str(&fit(&row.rule, rule_w, None));
    out.push(' ');
    if row.state != "open" {
        let _ = write!(out, "<{}> ", words(&row.state, 12));
    }
    let point = row
        .point
        .as_deref()
        .map_or_default(|p| format!(" {}", words(p, 40)));
    let _ = write!(
        out,
        "{} {}{}{point}",
        words(&row.method, 12),
        words(&row.host, 80),
        words(&row.path, 160),
    );
    if let Some(follow_up) = row.follow_up.as_deref().filter(|f| !f.trim().is_empty()) {
        let _ = write!(out, "  → {}", words(follow_up, 200));
    }
    out
}

impl LeadsView {
    fn line_text(&self, line: ListLine, width: usize) -> (String, Role) {
        match line {
            ListLine::Row(i) => {
                let row = &self.rows[i];
                (row_text(row, width), weight_role(row.weight))
            }
            ListLine::More => {
                let text = if self.loading {
                    "   … reading more".to_owned()
                } else {
                    format!(
                        "   … {} held; more are read as you move down",
                        self.rows.len()
                    )
                };
                (text, Role::Muted)
            }
            ListLine::Problem => (
                format!(
                    "   could not be read: {}",
                    self.problem.as_deref().unwrap_or("")
                ),
                Role::Error,
            ),
        }
    }

    fn draw_counts(&self, surface: &mut Surface<'_, '_>, row: Rect) {
        let text = format!(
            " {}{} · {} · {} · best first",
            self.rows.len(),
            match (self.more, self.rows.len()) {
                (true, _) => "+ leads",
                (false, 1) => " lead",
                (false, _) => " leads",
            },
            self.state.as_str(),
            self.tested.as_str()
        );
        // The rules are behind (or not running): the list may be short, and
        // the header says so in the advice's own words, cut to the width. An
        // empty list says it in full in its body, so not twice.
        let text = match &self.rules {
            Some(r) if !self.rows.is_empty() => format!("{text} · {}", r.message),
            _ => text,
        };
        muted(surface, row, &text, Role::Header);
    }

    /// The empty list's words when the answer carried lead-rules advice:
    /// its message, then the fix command, or what happens next.
    fn rules_empty(&self) -> String {
        let Some(r) = &self.rules else {
            return String::new();
        };
        let mut chars = r.message.chars();
        let head: String = chars
            .next()
            .map_or_default(|c| c.to_uppercase().chain(chars).collect());
        match (r.kind, &r.command) {
            (RulesKind::NotRunning, Some(fix)) => format!(" {head}. Fix: {fix}"),
            (RulesKind::NotRunning, None) => format!(" {head}."),
            _ => format!(" {head}. Leads appear here as the rules raise them."),
        }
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
            let (text, role) = match (&self.problem, self.read) {
                (Some(why), _) => (format!(" Leads could not be read: {why}"), Role::Error),
                (None, false) => (" Reading the leads…".to_owned(), Role::Muted),
                // A list taken while the rules are behind, or when none can
                // run, is not "no leads": the advice says why, with its fix.
                (None, true) if self.rules.is_some() => (self.rules_empty(), Role::Warning),
                (None, true) => (
                    format!(
                        " No {} leads. They come from scans and lead rules; s shows dismissed, \
                         promoted or every state.",
                        self.state.as_str()
                    ),
                    Role::Muted,
                ),
            };
            let mut wrapped = Vec::new();
            wrap(
                &text,
                usize::from(area.width).saturating_sub(1),
                &mut wrapped,
            );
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
        self.list_offset.set(offset);
        let width = usize::from(area.width);
        let mut built = 0;
        for (at, y) in (offset..len.min(offset + fits)).zip(area.y..) {
            let Some(line) = self.line_at(at) else { break };
            let (text, role) = self.line_text(line, width);
            let mut style = role.style();
            if at == selected && matches!(line, ListLine::Row(_)) {
                style = style.patch(Role::Selected.style());
            }
            surface.print(area.x, y, &fit(&text, width, None), style);
            surface.record_hit(Rect::new(area.x, y, area.width, 1), LIST_ROW, at);
            built += 1;
        }
        self.built.set(built);
    }

    fn draw_detail(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        muted(surface, area.row(0), " Detail", Role::Header);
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
            muted(surface, body.row(0), " No lead selected", Role::Muted);
            return;
        };
        let lines = match &self.detail {
            Some((id, Ok(d))) if *id == row.id => detail_lines(d, width),
            Some((id, Err(why))) if *id == row.id => {
                muted(
                    surface,
                    body.row(0),
                    &format!(" Lead #{id} could not be read: {why}"),
                    Role::Error,
                );
                return;
            }
            _ => {
                muted(
                    surface,
                    body.row(0),
                    &format!(" Reading lead #{}…", row.id),
                    Role::Muted,
                );
                return;
            }
        };
        let offset = self
            .detail_scroll
            .get()
            .min(lines.len().saturating_sub(fits));
        self.detail_scroll.set(offset);
        for (i, y) in (offset..lines.len().min(offset + fits)).zip(body.y..) {
            let line = &lines[i];
            let mut style = line.role.style();
            if matches!(line.role, Role::Header) {
                style = style.bold();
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
        let body = Rect::new(area.x, area.y + 1, area.width, area.height - 2);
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
        let hint = "Enter follow-up to : · d dismiss · o flow · s state · t tested";
        muted(surface, area.row(area.height - 1), hint, Role::Muted);
    }
}

impl App {
    /// Draws the Leads view in `area`.
    pub fn draw_leads(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        self.leads.draw(surface, area);
    }
}
