//! Drawing the Jobs view, and its words. Every string from a target, a rule
//! or the store goes through `grid::fit` (escaped, cut with `…`) before it is
//! drawn; a long text is read from a bounded number of characters.

use std::borrow::Cow;
use std::fmt::Write as _;

use teapot_api::commands::crawl::{CrawlReport, ReasonCount};
use teapot_api::commands::flows_race::FlowRaced;
use teapot_api::commands::fuzz::{FuzzReport, FuzzRow, FuzzSort};
use teapot_api::commands::jobs::JobListed;
use teapot_api::commands::scan::ScanReport;

use super::load::Detail;
use super::{
    COLUMNS, JobsView, LIST_PANE, LIST_ROW, ListLine, MAX_ENDPOINTS, Pane, RACE_COLUMNS, live,
};
use crate::app::App;
use crate::render_backend::grid::{GridCell, GridColumn, GridSpec, fit};
use crate::render_backend::{Line, Rect, Role, Span, Surface};

/// Characters read of one word (a kind, a host, a reason) of a line.
const WORD_CHARS: usize = 200;
/// Width from which the detail sits beside the list.
const WIDE: u16 = 150;
/// Cells of the budget bar.
const BAR: u64 = 8;

/// `text` escaped and cut to `n` characters, without the padding.
fn words(text: &str, n: usize) -> String {
    fit(text, n, None).trim_end().to_owned()
}

/// `text` read from at most [`WORD_CHARS`] characters.
fn short(text: &str) -> String {
    text.chars().take(WORD_CHARS).collect()
}

/// `text` (read from at most 600 characters) as lines of at most `width`
/// characters, broken at blanks (a longer word is cut).
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut n = 0;
    for word in text.chars().take(600).collect::<String>().split(' ') {
        let mut word: Vec<char> = word.chars().collect();
        if n > 0 && n + 1 + word.len() > width {
            lines.push(std::mem::take(&mut cur));
            n = 0;
        }
        while word.len() > width {
            let rest = word.split_off(width);
            lines.push(word.iter().collect());
            word = rest;
        }
        if n > 0 {
            cur.push(' ');
            n += 1;
        }
        cur.extend(word.iter());
        n += word.len();
    }
    lines.push(cur);
    lines
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Seconds as `42s`, `3m05s` or `2h03m`.
fn elapsed(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs}s"),
        60..=3599 => format!("{}m{:02}s", secs / 60, secs % 60),
        _ => format!("{}h{:02}m", secs / 3600, secs % 3600 / 60),
    }
}

/// `[###.....]` for `sent` of `max` requests.
fn bar(sent: u64, max: Option<u64>) -> String {
    let Some(max) = max.filter(|m| *m > 0) else {
        return " ".repeat(usize::try_from(BAR).unwrap_or(8) + 2);
    };
    let filled = u128::from(sent.min(max)) * u128::from(BAR) / u128::from(max);
    let n = usize::try_from(filled).unwrap_or(0);
    let all = usize::try_from(BAR).unwrap_or(8);
    format!("[{}{}]", "#".repeat(n), ".".repeat(all - n))
}

fn state_role(state: &str) -> Role {
    match state {
        "running" | "ending" => Role::Accent,
        "completed" => Role::Text,
        "failed" | "interrupted" => Role::Error,
        "stopped" | "budget" | "refused-limit" | "pass-stop" => Role::Warning,
        _ => Role::Muted,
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

fn muted(surface: &mut Surface<'_, '_>, area: Rect, text: &str, role: Role) {
    surface.line(
        area,
        &Line::from_spans([Span::role(fit(text, usize::from(area.width), None), role)]),
    );
}

fn counts(rows: &[ReasonCount]) -> String {
    if rows.is_empty() {
        return "none".to_owned();
    }
    rows.iter()
        .take(8)
        .map(|r| format!("{} {}", words(&r.reason, 24), r.count))
        .collect::<Vec<_>>()
        .join(" · ")
}

/// The lines every job has: what it is and what it has used.
fn common_lines(job: &JobListed) -> Vec<DLine> {
    let mut head = format!("#{} {} · {}", job.id, short(&job.kind), short(&job.state));
    if let Some(reason) = &job.reason {
        let _ = write!(head, " · {}", short(reason));
    }
    let mut sent = format!("sent {}", job.sent);
    if let Some(max) = job.max_requests {
        let _ = write!(sent, "/{max}");
    }
    let _ = write!(
        sent,
        " · refused {} · blocked {} · errors {}",
        job.refused, job.blocked, job.errors
    );
    let mut time = format!("units {} · waiting {}", job.units, job.waiting);
    if let Some(secs) = job.elapsed_secs {
        let _ = write!(time, " · elapsed {}", elapsed(secs));
    }
    if let Some(max) = job.max_time_secs {
        let _ = write!(time, " of {}", elapsed(max));
    }
    let mut who = format!("started {}", short(&job.started));
    if let Some(session) = &job.session {
        let _ = write!(who, " · session {}", short(session));
    }
    if !job.live {
        who.push_str(" · numbers as stored");
    }
    vec![
        DLine::new(head, state_role(&job.state)),
        DLine::new(sent, Role::Text),
        DLine::new(time, Role::Text),
        DLine::new(who, Role::Muted),
    ]
}

/// The lines wrapped to `width` columns (a long one goes on, indented).
fn flowed(lines: Vec<DLine>, width: usize) -> Vec<DLine> {
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        let mut wrapped = wrap(&line.text, width.saturating_sub(3).max(10)).into_iter();
        out.push(DLine::new(wrapped.next().unwrap_or_default(), line.role));
        out.extend(wrapped.map(|l| DLine::new(format!("  {l}"), line.role)));
    }
    out
}

fn scan_lines(r: &ScanReport, lines: &mut Vec<DLine>) {
    section(lines, "Scan");
    let done = r.incomplete.as_ref().map_or_else(
        || "complete".to_owned(),
        |why| format!("incomplete: {}", short(why)),
    );
    lines.push(DLine::new(
        format!("stage {} · {done}", short(&r.stage)),
        Role::Text,
    ));
    lines.push(DLine::new(
        format!(
            "endpoints {}/{} done · {} blocked · work run {}/{} · check errors {}",
            r.progress.endpoints_done,
            r.plan.endpoints,
            r.progress.endpoints_blocked,
            r.progress.work_ran,
            r.plan.work,
            r.progress.check_errors
        ),
        Role::Text,
    ));
    scan_check_error_lines(r, lines);
    if !r.progress.work_skipped.is_empty() {
        lines.push(DLine::new(
            format!("work not run: {}", counts(&r.progress.work_skipped)),
            Role::Muted,
        ));
    }
    lines.push(DLine::new(
        format!(
            "probe: {} points · {} reacted · {} silent · {} blocked",
            r.probe.points, r.probe.reacted, r.probe.silent, r.probe.blocked,
        ),
        Role::Muted,
    ));
    lines.push(DLine::new(
        format!("  {} skipped as silent", r.probe.skipped_silent),
        Role::Muted,
    ));
    if !r.refused_by_reason.is_empty() {
        lines.push(DLine::new(
            format!(
                "refused {}: {}",
                r.refused_total,
                counts(&r.refused_by_reason)
            ),
            Role::Muted,
        ));
    }
    if !r.blocked_hosts.is_empty() {
        let hosts: Vec<String> = r
            .blocked_hosts
            .iter()
            .take(6)
            .map(|h| words(h, 60))
            .collect();
        lines.push(DLine::new(
            format!("stopped on blocked hosts: {}", hosts.join(", ")),
            Role::Warning,
        ));
    }
    let sev = &r.findings.by_severity;
    let findings_role = if sev.critical + sev.high > 0 {
        Role::Error
    } else if r.findings.reported > 0 {
        Role::Warning
    } else {
        Role::Text
    };
    lines.push(DLine::new(
        format!(
            "findings so far: {} reported ({} new)",
            r.findings.reported, r.findings.new
        ),
        findings_role,
    ));
    lines.push(DLine::new(
        format!(
            "  critical {} · high {} · medium {} · low {} · info {}",
            sev.critical, sev.high, sev.medium, sev.low, sev.info
        ),
        findings_role,
    ));
    scan_method_lines(r, lines);
    scan_endpoint_lines(r, lines);
}

/// The points skipped for their method and the command that includes them
/// (never a redacted one: bn-3o32).
fn scan_method_lines(r: &ScanReport, lines: &mut Vec<DLine>) {
    if r.methods.points == 0 {
        return;
    }
    lines.push(DLine::new(
        format!(
            "{} skipped for their method (not GET or HEAD)",
            plural(r.methods.points, "point", "points")
        ),
        Role::Warning,
    ));
    if let Some(command) = &r.methods.command {
        lines.push(DLine::new(
            format!("  to include them: {}", words(command.as_str(), 160)),
            Role::Muted,
        ));
    } else if r.methods.command_redacted {
        lines.push(no_command_line());
    } else if r.methods.command_held {
        // bn-1fva: null only because it repeats text the record keeps as a
        // size: say it is not stored, not that it holds a credential.
        lines.push(DLine::new(
            "  no command is shown: its line repeats what was typed, which is not stored",
            Role::Muted,
        ));
    }
}

/// bn-3o32: the line that stands where a rerun command was left out because
/// it holds a credential.
fn no_command_line() -> DLine {
    DLine::new(
        format!(
            "  no command is shown:{}",
            teapot_api::registry::REDACTED_COMMAND_NOTE
        ),
        Role::Muted,
    )
}

fn scan_check_error_lines(r: &ScanReport, lines: &mut Vec<DLine>) {
    for error in &r.check_error_details {
        lines.push(DLine::new(
            format!(
                "  {} · {} · {}",
                words(&error.check, 64),
                short(&error.reason),
                plural(error.runs, "run", "runs"),
            ),
            Role::Warning,
        ));
    }
    if r.check_errors_omitted > 0 {
        lines.push(DLine::new(
            format!(
                "  {} omitted",
                plural(r.check_errors_omitted, "failed run", "failed runs")
            ),
            Role::Warning,
        ));
    }
    if r.progress.check_errors > 0 {
        lines.push(DLine::new(
            "  See the engine log or run teapot scripts check <file>",
            Role::Muted,
        ));
    }
}

/// The planned endpoints and how far each got.
fn scan_endpoint_lines(r: &ScanReport, lines: &mut Vec<DLine>) {
    section(
        lines,
        &format!(
            "Endpoints ({} of {})",
            r.endpoints.len().min(MAX_ENDPOINTS),
            r.plan.endpoints
        ),
    );
    if r.endpoints.is_empty() {
        lines.push(DLine::new("  none planned yet", Role::Muted));
    }
    for e in r.endpoints.iter().take(MAX_ENDPOINTS) {
        let role = match e.state.as_str() {
            "blocked" => Role::Warning,
            "running" => Role::Accent,
            "not-run" | "planned" => Role::Muted,
            _ => Role::Text,
        };
        lines.push(DLine::new(
            format!(
                "  {:<8} {:<6} {}{} {}/{} work",
                words(&e.state, 8),
                words(&e.method, 6),
                words(&e.origin, 60),
                words(&e.template, 120),
                e.ran,
                e.work
            ),
            role,
        ));
    }
}

fn crawl_lines(r: &CrawlReport, lines: &mut Vec<DLine>) {
    section(lines, "Crawl");
    lines.push(DLine::new(
        format!(
            "{} · seeds {}",
            words(&r.settings.mode, 12),
            r.seeds
                .iter()
                .take(3)
                .map(|s| words(s, 80))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Role::Text,
    ));
    lines.push(DLine::new(
        format!(
            "pages {} · failed {} · blocked {} · frontier {} · queued {} · shapes {} · redirects {}",
            r.pages, r.failed, r.blocked, r.frontier, r.queued, r.shapes, r.redirects
        ),
        Role::Text,
    ));
    lines.push(DLine::new(
        format!(
            "refused {}: {}",
            r.refused_total,
            counts(&r.refused_by_reason)
        ),
        Role::Muted,
    ));
    if !r.skipped.is_empty() {
        lines.push(DLine::new(
            format!("not queued: {}", counts(&r.skipped)),
            Role::Muted,
        ));
    }
    if r.avoided_count > 0 {
        lines.push(DLine::new(
            format!("{} avoided (never requested)", r.avoided_count),
            Role::Muted,
        ));
    }
    if r.state_changing > 0 {
        lines.push(DLine::new(
            format!("{} state-changing forms sent", r.state_changing),
            Role::Warning,
        ));
    }
    if !r.blocked_hosts.is_empty() {
        let hosts: Vec<String> = r
            .blocked_hosts
            .iter()
            .take(6)
            .map(|h| words(h, 60))
            .collect();
        lines.push(DLine::new(
            format!("stopped on blocked hosts: {}", hosts.join(", ")),
            Role::Warning,
        ));
    }
    if let Some(auth) = &r.auth {
        // Names and counts only: the engine keeps values out of the report.
        let headers: Vec<String> = auth.headers.iter().take(6).map(|h| words(h, 40)).collect();
        let mut text = format!(
            "authenticates by {} · {} cookies",
            words(&auth.using, 24),
            auth.cookies
        );
        if !headers.is_empty() {
            let _ = write!(text, " · header names {}", headers.join(", "));
        }
        lines.push(DLine::new(text, Role::Muted));
    }
    if let Some(out) = &r.logged_out {
        lines.push(DLine::new(
            format!("session looked logged out at {}", words(&out.url, 100)),
            Role::Warning,
        ));
    }
    if let Some(sitemap) = &r.sitemap {
        lines.push(DLine::new(
            format!("what it found: {}", words(sitemap.as_str(), 120)),
            Role::Muted,
        ));
    }
}

/// The fuzz job's summary: what it varies and how the answers came out.
fn fuzz_lines(r: &FuzzReport, lines: &mut Vec<DLine>) {
    let positions: Vec<String> = r
        .positions
        .iter()
        .take(6)
        .map(|p| words(&p.at, 30))
        .collect();
    lines.push(DLine::new(
        format!(
            "{} {} · {} · {}",
            words(&r.method, 8),
            words(&r.path, 100),
            words(&r.mode, 10),
            positions.join(", ")
        ),
        Role::Text,
    ));
    lines.push(DLine::new(
        format!(
            "rows {}/{} planned · matched {} · different {} · unknown {} · skipped {}",
            r.rows,
            if r.planned == u64::MAX {
                "many".to_owned()
            } else {
                r.planned.to_string()
            },
            r.matched,
            r.different,
            r.unknown,
            r.skipped
        ),
        if r.matched > 0 {
            Role::Warning
        } else {
            Role::Text
        },
    ));
    if !r.statuses.is_empty() {
        let statuses: Vec<String> = r
            .statuses
            .iter()
            .take(8)
            .map(|s| format!("{} x{}", s.status, s.count))
            .collect();
        lines.push(DLine::new(
            format!("statuses: {}", statuses.join(" · ")),
            Role::Muted,
        ));
    }
}

/// The race's grouped table, from the reply of the `flows race` that ran it.
fn race_lines(r: &FlowRaced, lines: &mut Vec<DLine>) {
    lines.push(DLine::new(
        format!(
            "{} {} on {} · {} requests · {}",
            words(&r.method, 8),
            words(&r.path, 100),
            words(&r.host, 60),
            r.requested,
            words(&r.state, 12)
        ),
        Role::Text,
    ));
    let release = match r.protocol.as_str() {
        "http1-last-byte" => format!(
            "HTTP/1 last bytes released {} · spread {}",
            r.released,
            r.release_spread_ns
                .map_or_else(|| "-".to_owned(), |ns| format!("{ns} ns"))
        ),
        "http2-single-packet" => format!(
            "HTTP/2 terminal frames in one write {} · ambiguous {} · bytes {}/{}",
            r.final_frames_in_one_write,
            r.release_ambiguous,
            r.release_bytes_written
                .map_or_else(|| "unknown".to_owned(), |n| n.to_string()),
            r.release_bytes_attempted
        ),
        _ => format!(
            "protocol {} · released {}",
            words(&r.protocol, 40),
            r.released
        ),
    };
    lines.push(DLine::new(
        format!("{release} · other traffic while held {}", r.relayed_during),
        if r.relayed_during > 0 {
            Role::Warning
        } else {
            Role::Muted
        },
    ));
    lines.push(DLine::new(
        format!(
            "{} counted as success ({}){}",
            r.successes,
            words(&r.success_class, 60),
            if r.once {
                " · --once: more than one is a finding"
            } else {
                ""
            }
        ),
        if r.once && r.successes > 1 {
            Role::Error
        } else {
            Role::Text
        },
    ));
    if let Some(f) = &r.finding {
        lines.push(DLine::new(
            format!(
                "finding #{} ({}); teapot findings show {}",
                f.id,
                words(&f.check, 30),
                f.id
            ),
            Role::Error,
        ));
    }
}

/// A list row in words: id, kind, state, the budget bar, `sent/max`,
/// refused, blocked, errors, elapsed, then why it ended.
fn row_text(job: &JobListed) -> String {
    let mut out = String::from(" ");
    out.push_str(&fit(&format!("#{}", job.id), 6, None));
    out.push(' ');
    out.push_str(&fit(&short(&job.kind), 13, None));
    out.push(' ');
    out.push_str(&fit(&short(&job.state), 13, None));
    out.push(' ');
    let budget = job
        .max_requests
        .filter(|_| matches!(job.state.as_str(), "running" | "ending"));
    out.push_str(&bar(job.sent, budget));
    let sent = job
        .max_requests
        .map_or_else(|| job.sent.to_string(), |max| format!("{}/{max}", job.sent));
    let _ = write!(out, " {sent:>9} ref {} blk {}", job.refused, job.blocked);
    if let Some(secs) = job.elapsed_secs {
        let _ = write!(out, " {:>6}", elapsed(secs));
    }
    if let Some(reason) = &job.reason {
        let _ = write!(out, "  {}", words(reason, 30));
    }
    out
}

impl JobsView {
    fn line_text(&self, line: ListLine) -> (String, Role) {
        match line {
            ListLine::Row(i) => {
                let job = &self.rows[i];
                (row_text(job), state_role(&job.state))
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
        let running = self.rows.iter().filter(|r| live(&r.state)).count();
        let text = format!(
            " {}{} · {} running · {} · newest first",
            self.rows.len(),
            if self.more { "+ jobs" } else { " jobs" },
            running,
            if self.running_only {
                "only the running ones"
            } else {
                "every state"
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
            let (text, role) = match (&self.problem, self.read) {
                (Some(why), _) => (format!(" Jobs could not be read: {why}"), Role::Error),
                (None, false) => (" Reading the jobs…".to_owned(), Role::Muted),
                (None, true) => (
                    format!(
                        " No {}jobs. Crawls, scans, fuzz runs and races are jobs; they start \
                         from the CLI or the : line.",
                        if self.running_only { "running " } else { "" }
                    ),
                    Role::Muted,
                ),
            };
            let width = usize::from(area.width).saturating_sub(1).max(8);
            for (i, line) in wrap(&text, width).iter().take(fits).enumerate() {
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
            let (text, role) = self.line_text(line);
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

    /// The selected job's detail lines (not the fuzz grid).
    fn detail_lines(&self, job: &JobListed) -> Vec<DLine> {
        let mut lines = common_lines(job);
        match (&self.detail, job.kind.as_str()) {
            (Some(held), _) if held.id == job.id => match &held.result {
                Ok(Detail::Scan(r)) => scan_lines(r, &mut lines),
                Ok(Detail::Crawl(r)) => crawl_lines(r, &mut lines),
                Ok(Detail::Fuzz(r)) => fuzz_lines(r, &mut lines),
                Ok(Detail::Race(_) | Detail::Plain) => {}
                Err(why) => {
                    section(&mut lines, "Status");
                    lines.push(DLine::new(
                        format!("could not be read: {}", short(why)),
                        Role::Error,
                    ));
                }
            },
            (_, "crawl" | "scan" | "fuzz") => {
                section(&mut lines, "Status");
                lines.push(DLine::new("reading the job's status…", Role::Muted));
            }
            _ => {}
        }
        if job.kind == "race" {
            if let Some(race) = self.races.iter().find(|r| r.job == Some(job.id)) {
                race_lines(race, &mut lines);
            } else {
                self.stored_race_lines(job, &mut lines);
            }
        } else if status_less(&job.kind) {
            section(&mut lines, "Detail");
            lines.push(DLine::new(
                "No status command reads this kind of job: the numbers above are what the \
                 engine keeps for it (teapot jobs list).",
                Role::Muted,
            ));
        }
        lines
    }

    /// The stored result of a race job this session did not run, read with
    /// `jobs show`: read-only, and a field the record lacks says so.
    fn stored_race_lines(&self, job: &JobListed, lines: &mut Vec<DLine>) {
        section(lines, "Race (stored result)");
        let held = self.detail.as_ref().filter(|d| d.id == job.id);
        let Some(held) = held else {
            lines.push(DLine::new("reading the stored result…", Role::Muted));
            return;
        };
        let shown = match &held.result {
            Ok(Detail::Race(shown)) => shown,
            Ok(_) => return,
            Err(why) => {
                lines.push(DLine::new(
                    format!("could not be read: {}", short(why)),
                    Role::Error,
                ));
                return;
            }
        };
        let Some(race) = &shown.race else {
            lines.push(DLine::new(
                "No result is stored for this job (it has not ended, or it kept none).",
                Role::Muted,
            ));
            return;
        };
        let count = |n: Option<u64>| n.map_or_else(|| "not recorded".to_owned(), |n| n.to_string());
        lines.push(DLine::new(
            format!(
                "requested {} · released {} · successes {}",
                count(race.requested),
                count(race.released),
                count(race.successes)
            ),
            Role::Text,
        ));
        lines.push(DLine::new(
            format!(
                "release span {}",
                teapot_api::commands::findings::release_span_text(race.release_spread_ns)
            ),
            Role::Text,
        ));
        match &race.groups {
            None => lines.push(DLine::new(
                "outcome groups: not recorded by this older record",
                Role::Muted,
            )),
            Some(groups) if groups.is_empty() => lines.push(DLine::new(
                "outcome groups: none (no request got an outcome)",
                Role::Muted,
            )),
            Some(groups) => {
                for group in groups.iter().take(MAX_STORED_GROUPS) {
                    lines.push(DLine::new(
                        format!("outcome: {}", words(&group.text(), 100)),
                        Role::Text,
                    ));
                }
                if groups.len() > MAX_STORED_GROUPS {
                    lines.push(DLine::new(
                        format!("… {} more groups", groups.len() - MAX_STORED_GROUPS),
                        Role::Muted,
                    ));
                }
            }
        }
        if let Some(f) = &race.finding {
            lines.push(DLine::new(
                format!(
                    "finding #{} ({}); teapot findings show {}",
                    f.id,
                    words(&f.check, 30),
                    f.id
                ),
                Role::Error,
            ));
        }
    }

    fn draw_detail(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        let focus = if self.pane == Pane::Detail {
            "▸"
        } else {
            " "
        };
        muted(
            surface,
            area.row(0),
            &format!("{focus}Detail"),
            Role::Header,
        );
        let body = Rect::new(
            area.x,
            area.y + 1,
            area.width,
            area.height.saturating_sub(1),
        );
        let fits = usize::from(body.height);
        if fits == 0 {
            return;
        }
        let Some(job) = self.selected_row() else {
            muted(surface, body.row(0), " No job selected", Role::Muted);
            return;
        };
        let width = usize::from(body.width);
        let mut lines = self.detail_lines(job);
        if job.kind == "race" && self.selected_race().is_some() {
            if lines.len() > 4 {
                let rest = lines.split_off(4);
                lines.truncate(1);
                lines.extend(rest);
            }
            self.draw_race(surface, body, &flowed(lines, width));
            return;
        }
        if job.kind == "fuzz" {
            // The grid wants the room: what the run varies and how it came
            // out come first, then the budget lines (the list row has them
            // too); "started ..." is dropped.
            if lines.len() > 4 {
                let rest = lines.split_off(4);
                let mut common = lines;
                let head = common.remove(0);
                common.truncate(2);
                lines = vec![head];
                lines.extend(rest);
                lines.extend(common);
            }
            self.draw_fuzz(surface, body, job, flowed(lines, width));
            return;
        }
        let lines = flowed(lines, width);
        // The text is wrapped by cutting: one line per fact, every line
        // escaped and cut to the pane.
        let offset = self
            .detail_scroll
            .get()
            .min(lines.len().saturating_sub(fits));
        self.detail_scroll.set(offset);
        draw_lines(surface, body, &lines[offset..], width);
    }

    fn draw_race_summary(&self, surface: &mut Surface<'_, '_>, body: Rect, lines: &[DLine]) -> u16 {
        let height = usize::from(body.height);
        let room = height
            .saturating_sub(8)
            .max(2)
            .min(height.saturating_sub(2))
            .min(lines.len().saturating_add(1));
        let visible = room.saturating_sub(1);
        let offset = self
            .detail_scroll
            .get()
            .min(lines.len().saturating_sub(visible));
        self.detail_scroll.set(offset);
        if room > 0 {
            let end = (offset + visible).min(lines.len());
            muted(
                surface,
                body.row(0),
                &format!(
                    " Summary {}-{end}/{} · [ ] or wheel scroll",
                    if end == 0 { 0 } else { offset + 1 },
                    lines.len()
                ),
                Role::Header,
            );
            let summary = Rect::new(
                body.x,
                body.y + 1,
                body.width,
                u16::try_from(visible).unwrap_or(0),
            );
            draw_lines(
                surface,
                summary,
                &lines[offset..end],
                usize::from(body.width),
            );
            surface.record_hit(
                Rect::new(body.x, body.y, body.width, u16::try_from(room).unwrap_or(0)),
                super::RACE_SUMMARY,
                0,
            );
        }
        u16::try_from(room).unwrap_or(0)
    }

    fn draw_race(&self, surface: &mut Surface<'_, '_>, body: Rect, lines: &[DLine]) {
        let used = self.draw_race_summary(surface, body, lines);
        let area = Rect::new(
            body.x,
            body.y + used,
            body.width,
            body.height.saturating_sub(used),
        );
        if area.height < 2 {
            return;
        }
        let rows = self.race_rows();
        let truncated = self.selected_race().is_some_and(|race| {
            race.groups
                .iter()
                .take(super::MAX_RACE_ROWS + 1)
                .fold(0usize, |n, group| {
                    n.saturating_add(group.flows.len().max(1))
                })
                > super::MAX_RACE_ROWS
        });
        muted(
            surface,
            area.row(0),
            &format!(
                " {}{rows} result rows · Enter opens flow",
                if truncated { "first " } else { "" }
            ),
            Role::Header,
        );
        if rows == 0 {
            muted(surface, area.row(1), " No grouped answers.", Role::Muted);
            return;
        }
        let columns: Vec<_> = RACE_COLUMNS
            .iter()
            .map(|(name, width)| GridColumn::new(*name, *width))
            .collect();
        let spec = GridSpec {
            corner: "row",
            row_header_width: 7,
            columns: &columns,
            rows,
        };
        self.race_grid.draw(
            surface,
            Rect::new(area.x, area.y + 1, area.width, area.height - 1),
            &spec,
            |r| Cow::Owned((r + 1).to_string()),
            |r, c| {
                let Some((g, flow)) = self.race_row(r) else {
                    return GridCell::new("", Role::Muted);
                };
                let text = match c {
                    0 => g.count.to_string(),
                    1 => g.state.chars().take(super::MAX_CELL_CHARS).collect(),
                    2 => g.status.map_or_else(|| "-".to_owned(), |v| v.to_string()),
                    3 => g.length.map_or_else(|| "-".to_owned(), |v| v.to_string()),
                    4 => if g.success { "yes" } else { "no" }.to_owned(),
                    _ => flow.map_or_else(|| "-".to_owned(), |v| v.to_string()),
                };
                GridCell::new(text, if g.success { Role::Warning } else { Role::Text })
            },
        );
    }

    /// The fuzz job: its summary above, the result grid below.
    fn draw_fuzz(
        &self,
        surface: &mut Surface<'_, '_>,
        body: Rect,
        job: &JobListed,
        mut lines: Vec<DLine>,
    ) {
        let width = usize::from(body.width);
        // Keep at least eight rows for the grid: the summary gives way.
        let room = usize::from(body.height).saturating_sub(8).min(lines.len());
        let room = room.max(usize::from(body.height >= 4));
        let head: Vec<DLine> = lines.drain(..room.min(lines.len())).collect();
        draw_lines(surface, body, &head, width);
        let used = u16::try_from(head.len()).unwrap_or(0);
        let grid_area = Rect::new(
            body.x,
            body.y + used,
            body.width,
            body.height.saturating_sub(used),
        );
        if grid_area.height < 2 {
            return;
        }
        let f = &self.fuzz;
        let status_line = match (&f.problem, f.window.is_some()) {
            (Some(why), _) => (
                format!(" rows could not be read: {}", short(why)),
                Role::Error,
            ),
            (None, false) => (" reading the rows…".to_owned(), Role::Muted),
            (None, true) => (
                format!(
                    " {} rows{} · by {} {}{}",
                    f.total,
                    if f.matched {
                        " the match rule held on"
                    } else {
                        ""
                    },
                    f.sort.as_str(),
                    if f.desc { "descending" } else { "ascending" },
                    if f.loading { " · reading…" } else { "" },
                ),
                Role::Header,
            ),
        };
        muted(surface, grid_area.row(0), &status_line.0, status_line.1);
        let grid_body = Rect::new(
            grid_area.x,
            grid_area.y + 1,
            grid_area.width,
            grid_area.height - 1,
        );
        if f.total == 0 || f.job != Some(job.id) {
            if f.window.is_some() && f.problem.is_none() {
                muted(
                    surface,
                    grid_body.row(0),
                    if f.matched {
                        " No row matched yet (m shows every row)."
                    } else {
                        " The job has written no row yet."
                    },
                    Role::Muted,
                );
            }
            return;
        }
        let sorted = match f.sort {
            FuzzSort::Seq => 0,
            FuzzSort::Status => 1,
            FuzzSort::Length => 2,
            FuzzSort::Time => 3,
            FuzzSort::Similarity => 4,
        };
        let columns: Vec<GridColumn<'_>> = COLUMNS
            .iter()
            .enumerate()
            .map(|(i, (name, w))| {
                let header = if i == sorted && f.sort != FuzzSort::Seq {
                    format!("{name}{}", if f.desc { "↓" } else { "↑" })
                } else {
                    (*name).to_owned()
                };
                GridColumn::new(header, *w)
            })
            .collect();
        let spec = GridSpec {
            corner: "seq",
            row_header_width: 7,
            columns: &columns,
            rows: f.total,
        };
        f.grid.draw(
            surface,
            grid_body,
            &spec,
            |r| {
                f.row(r)
                    .map_or(Cow::Borrowed("…"), |row| Cow::Owned(row.seq.to_string()))
            },
            |r, c| {
                f.row(r)
                    .map_or_else(|| GridCell::new("…", Role::Muted), |row| cell(row, c))
            },
        );
    }

    fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        if area.height < 5 || area.width < 30 {
            return;
        }
        self.draw_counts(surface, area.row(0));
        let body = Rect::new(area.x, area.y + 1, area.width, area.height - 2);
        if area.width >= WIDE {
            let list_w = (area.width * 11 / 20).max(78).min(area.width / 2 + 10);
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
            let list_h = (body.height / 4).max(4).min(body.height - 3);
            let list = Rect::new(body.x, body.y, body.width, list_h);
            let detail = Rect::new(body.x, body.y + list_h, body.width, body.height - list_h);
            self.draw_list(surface, list);
            self.draw_detail(surface, detail);
        }
        let hint = if self.selected_race().is_some() {
            "x stop · Tab pane · [ ] summary · Enter/o flow · f running · Ctrl-R reread"
        } else {
            "x stop · Tab pane · s sort · m matched · o flow · f running · Ctrl-R reread"
        };
        muted(surface, area.row(area.height - 1), hint, Role::Muted);
    }
}

/// `lines` from the top of `body`, each escaped and cut to `width`.
fn draw_lines(surface: &mut Surface<'_, '_>, body: Rect, lines: &[DLine], width: usize) {
    for (line, y) in lines.iter().zip(body.y..body.bottom()) {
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

/// Stored outcome groups drawn.
const MAX_STORED_GROUPS: usize = 50;

/// Kinds that have no status command and no detail of their own.
fn status_less(kind: &str) -> bool {
    !matches!(kind, "crawl" | "scan" | "fuzz" | "race")
}

/// One cell of a held result row.
fn cell(row: &FuzzRow, col: usize) -> GridCell<'_> {
    let role = if row.matched {
        Role::Warning
    } else if row.outcome == "sent" {
        Role::Text
    } else {
        Role::Muted
    };
    let text: Cow<'_, str> = match col {
        0 => Cow::Owned(row.payloads.join(" | ")),
        1 => Cow::Owned(row.status.map_or_else(|| "-".to_owned(), |s| s.to_string())),
        2 => Cow::Owned(row.length.map_or_else(|| "-".to_owned(), |l| l.to_string())),
        3 => Cow::Owned(
            row.time_ms
                .map_or_else(|| "-".to_owned(), |t| format!("{t:.1}")),
        ),
        4 => Cow::Owned(
            row.similarity
                .map_or_else(|| "-".to_owned(), |s| format!("{s:.2}")),
        ),
        5 => Cow::Borrowed(row.diff.as_deref().unwrap_or("-")),
        6 => Cow::Borrowed(row.outcome.as_str()),
        7 => Cow::Owned(
            row.extracted
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(", "),
        ),
        _ => Cow::Owned(row.flow.map_or_else(String::new, |f| format!("#{f}"))),
    };
    let cell = GridCell::new(text, role);
    if row.matched && col == 0 {
        cell.surprising()
    } else {
        cell
    }
}

impl App {
    /// Draws the Jobs view in `area`.
    pub fn draw_jobs(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        self.jobs.draw(surface, area);
    }
}
