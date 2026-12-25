//! Simulator tests of the Leads view and the lead marker. Owner: bn-26xc
//! (M5, notes/m5-layout.md).
//!
//! A stand-in engine answers by command name and records every call. Its
//! replies are the real types of `teapot_api::commands::leads` serialised
//! through serde, so a change of a shape fails to compile here, not on a
//! screen. `leads list` ranks as the store does (rank descending, then id),
//! honours `--state`, `--untested`, `--tested`, `--after` and `--limit`;
//! `leads dismiss` hides by scope.
//!
//! Covered: the ranked order of `leads list` kept and drawn at both sizes
//! (snapshots); Enter putting the follow-up on the `:` line without running
//! it (and the person's Enter on the line running it); a follow-up with a
//! control byte, or that is not a teapot command, never put on the line;
//! the flow marker for flows with an open lead, read from the flow rows
//! (`has_lead`, bn-2nmj) with no `leads` call from a session that never
//! opens the view; 1,000 leads virtualized; the dismiss prompt with its three scopes;
//! no call ever asking for values; hostile text (escape sequences, bidi and
//! zero-width characters, very long strings); refusals with their fix; the
//! state and tested filters; the keys that reach the view.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::authz_compare::{AuthzCompared, ClassCounts, Methods};
use teapot_api::commands::flows::FlowRow;
use teapot_api::commands::leads::{
    LeadDetail, LeadDismissal, LeadDismissed, LeadEndpoint, LeadListRow, LeadPoint, LeadsListed,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, CommandLine, Envelope, ItemSink};
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Screen, Simulator};
use teapot_tui::views::View;
use teapot_tui::views::leads::{PAGE, StateFilter, TestedFilter};

use super::support::{LARGE, SMALL, assert_snapshot, done, noise_count_reply};

/// The marker a fixture carries in fields the view must never draw.
const MARKER: &str = "marker-credential-7c2d";

// ---- a stand-in engine -----------------------------------------------------------

#[derive(Debug, Default)]
struct Engine {
    calls: Vec<Call>,
    /// Every lead, in no particular order; `leads list` ranks them.
    rows: Vec<LeadListRow>,
    /// The flows of a lead, as `leads show` lists them.
    flows: std::collections::BTreeMap<i64, Vec<u64>>,
    /// A detail to answer instead of the one built from the row.
    details: std::collections::BTreeMap<i64, LeadDetail>,
    refuse: std::collections::BTreeMap<String, CommandError>,
    /// The advice `leads list` carries (the lead-rules advice of bn-3li3).
    list_advice: Vec<Advice>,
    comparison: Option<AuthzCompared>,
}

#[derive(Debug, Clone, Default)]
struct Fake(Arc<Mutex<Engine>>);

impl Fake {
    fn with(&self, f: impl FnOnce(&mut Engine)) {
        f(&mut self.0.lock().expect("lock"));
    }

    fn calls(&self, command: &str) -> Vec<Call> {
        self.0
            .lock()
            .expect("lock")
            .calls
            .iter()
            .filter(|c| c.command == command)
            .cloned()
            .collect()
    }

    fn all_calls(&self) -> Vec<Call> {
        self.0.lock().expect("lock").calls.clone()
    }

    fn refuse(&self, command: &str, error: CommandError) {
        self.with(|e| {
            e.refuse.insert(command.to_owned(), error);
        });
    }

    fn handle(&self) -> SharedClient {
        SharedClient::new(self.clone())
    }
}

/// A command line of exactly this text (a hostile one: the screen must make
/// it safe, whatever the engine sent).
fn kept(text: impl std::fmt::Display) -> CommandLine {
    teapot_api::registry::from_wire(serde_json::Value::String(text.to_string())).expect("a line")
}

fn envelope(value: Value) -> Envelope {
    Envelope { value, ..done() }
}

/// A real command type as the registry would serialise it.
macro_rules! to_value {
    ($t:expr) => {
        serde_json::to_value($t).expect("serializes")
    };
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().map_or_default(|a| {
        a.iter()
            .filter_map(|s| s.as_str().map(str::to_owned))
            .collect()
    })
}

impl Engine {
    /// The rows in the store's order: rank descending, then id.
    fn ranked(&self) -> Vec<&LeadListRow> {
        let mut rows: Vec<&LeadListRow> = self.rows.iter().collect();
        rows.sort_by(|a, b| b.rank.total_cmp(&a.rank).then(a.id.cmp(&b.id)));
        rows
    }

    fn list(&self, args: &Value) -> Envelope {
        let mut states = strings(&args["state"]);
        if states.is_empty() {
            states.push("open".to_owned());
        }
        let any_state = states.iter().any(|s| s == "all");
        let untested = args["untested"] == json!(true);
        let tested = args["tested"] == json!(true);
        let limit = usize::try_from(args["limit"].as_u64().unwrap_or(50)).expect("limit");
        let mut matching: Vec<&LeadListRow> = self
            .ranked()
            .into_iter()
            .filter(|r| {
                (any_state || states.contains(&r.state))
                    && (!untested || !r.tested)
                    && (!tested || r.tested)
            })
            .collect();
        if let Some(after) = args["after"].as_i64() {
            let at = matching
                .iter()
                .position(|r| r.id == after)
                .map_or(0, |p| p + 1);
            matching.drain(..at);
        }
        let more = matching.len() > limit;
        let page: Vec<LeadListRow> = matching.into_iter().take(limit).cloned().collect();
        Envelope {
            advice: self.list_advice.clone(),
            ..envelope(to_value!(&LeadsListed {
                count: page.len() as u64,
                more,
                rows: page,
            }))
        }
    }

    fn detail_of(&self, row: &LeadListRow) -> LeadDetail {
        LeadDetail {
            id: row.id,
            rule: row.rule.clone(),
            key: format!("k-{}", row.id),
            source: row.source.clone(),
            state: row.state.clone(),
            rank: row.rank,
            weight: row.weight,
            tested: row.tested,
            title: row.title.clone(),
            endpoint: LeadEndpoint {
                host: row.host.clone(),
                port: 443,
                method: row.method.clone(),
                path: row.path.clone(),
                shape: "s1-a".to_owned(),
            },
            point: row.point.as_ref().map(|p| LeadPoint {
                id: "p1-1".to_owned(),
                name: Some(p.clone()),
                class: Some("scalar".to_owned()),
            }),
            detail: json!({"evidence": "the value comes back unescaped"}),
            follow_up: row.follow_up.clone(),
            seen: row.seen,
            first_seen: "2026-11-21T10:00:00.123456789Z".to_owned(),
            last_seen: row.last_seen.clone(),
            flows: self.flows.get(&row.id).cloned().unwrap_or_default(),
            finding: row.finding,
            dismissals: Vec::new(),
            values_shown: false,
            text: MARKER.to_owned(),
        }
    }

    fn show(&self, id: i64) -> Result<Envelope, CommandError> {
        if let Some(d) = self.details.get(&id) {
            return Ok(envelope(to_value!(d)));
        }
        let Some(row) = self.rows.iter().find(|r| r.id == id) else {
            return Err(
                CommandError::usage("no-such-lead", "no such lead").with_fix("teapot leads list")
            );
        };
        Ok(envelope(to_value!(&self.detail_of(row))))
    }

    fn dismiss(&mut self, args: &Value) -> Envelope {
        let id: i64 = args["target"]
            .as_str()
            .and_then(|t| t.parse().ok())
            .expect("an id");
        let scope = args["scope"].as_str().unwrap_or("lead").to_owned();
        let me = self
            .rows
            .iter()
            .find(|r| r.id == id)
            .cloned()
            .expect("a lead");
        let mut hidden = 0;
        for r in &mut self.rows {
            let covered = match scope.as_str() {
                "lead" => r.id == id,
                "endpoint" => r.rule == me.rule && r.host == me.host && r.path == me.path,
                _ => r.rule == me.rule,
            };
            if covered && r.state == "open" {
                "dismissed".clone_into(&mut r.state);
                hidden += 1;
            }
        }
        envelope(to_value!(&LeadDismissed {
            id,
            rule: me.rule,
            scope,
            state: "dismissed".to_owned(),
            reason: args["reason"].as_str().unwrap_or("").to_owned(),
            hidden,
            changed: true,
            result: "dismissed".to_owned(),
        }))
    }

    fn answer(&mut self, call: &Call) -> Result<Envelope, CommandError> {
        if let Some(error) = self.refuse.get(&call.command) {
            return Err(error.clone());
        }
        match call.command.as_str() {
            "proxy.status" => Ok(envelope(json!({
                "running": true, "project": "/work/shop",
                "engine": {"project": "/work/shop", "listener": "127.0.0.1:8080"},
                "health": {"pending": {"active_jobs": 0, "index_backlog": null,
                    "playpen_last_drops": null}}
            }))),
            "leads.list" => Ok(self.list(&call.args)),
            "leads.show" => {
                let id = call.args["target"]
                    .as_str()
                    .and_then(|t| t.parse().ok())
                    .expect("an id");
                self.show(id)
            }
            "leads.dismiss" => Ok(self.dismiss(&call.args)),
            "authz.compare" => Ok(Envelope {
                key: "comparison".into(),
                advice: vec![Advice::next("teapot jobs list")],
                ..envelope(to_value!(self.comparison.as_ref().expect("a comparison")))
            }),
            "flows.list" => Ok(envelope(if call.args["count"] == json!(true) {
                json!({"matched": 0, "at_most": 0, "complete": true})
            } else {
                json!([])
            })),
            _ => Ok(envelope(json!({}))),
        }
    }
}

impl CommandClient for Fake {
    fn invoke(
        &mut self,
        call: &Call,
        _items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        let mut e = self.0.lock().expect("lock");
        e.calls.push(call.clone());
        if let Some(count) = noise_count_reply(call) {
            return Ok(count);
        }
        e.answer(call)
    }
}

// ---- fixtures --------------------------------------------------------------------

#[allow(
    clippy::too_many_arguments,
    reason = "a test fixture: one argument per field"
)]
fn lead(
    id: i64,
    rule: &str,
    weight: u8,
    rank: f64,
    method: &str,
    path: &str,
    point: Option<&str>,
    follow_up: Option<&str>,
) -> LeadListRow {
    LeadListRow {
        id,
        rank,
        weight,
        rule: rule.to_owned(),
        source: "lua".to_owned(),
        state: "open".to_owned(),
        title: format!("{rule} on {path}"),
        host: "shop.test".to_owned(),
        method: method.to_owned(),
        path: path.to_owned(),
        point: point.map(str::to_owned),
        seen: 2,
        tested: false,
        follow_up: follow_up.map(kept),
        finding: None,
        last_seen: "2026-11-22T10:00:00.987654321Z".to_owned(),
    }
}

/// The shop: four open leads whose ids are not in rank order (2, 1, 3, 4),
/// the first on flow 42, the second on flow 41, the third (tested, so it
/// ranks lower) on flow 43, the fourth with no follow-up and no flow. Flows
/// 39 and 40 have no lead.
fn shop(fake: &Fake) {
    fake.with(|e| {
        let mut tested = lead(
            3,
            "lead.reflection",
            8,
            4.0,
            "GET",
            "/profile",
            Some("name"),
            Some("teapot flows show 43"),
        );
        tested.tested = true;
        e.rows = vec![
            lead(
                1,
                "lead.reflection",
                8,
                8.0,
                "GET",
                "/search",
                Some("q"),
                Some("teapot flows show 41"),
            ),
            lead(
                2,
                "lead.idor",
                9,
                9.0,
                "GET",
                "/api/orders/{id}",
                Some("id"),
                Some("teapot flows show 42"),
            ),
            tested,
            lead(4, "lead.cors", 3, 3.0, "GET", "/api/me", None, None),
        ];
        e.flows.insert(1, vec![41]);
        e.flows.insert(2, vec![42]);
        e.flows.insert(3, vec![43]);
    });
}

fn flow_row(id: u64, has_lead: bool) -> FlowRow {
    serde_json::from_value(json!({
        "id": id, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "GET", "scheme": "https", "host": "shop.test",
        "port": 443, "path": "/search", "status": 200, "size": "2b",
        "length": 2, "type": "json", "time": "8ms", "time_ms": 8,
        "has_lead": has_lead,
    }))
    .expect("a flow row")
}

impl Fake {
    /// The flows an open lead is on: what `flows list` says in `has_lead`.
    fn marked(&self) -> std::collections::BTreeSet<u64> {
        let e = self.0.lock().expect("lock");
        e.rows
            .iter()
            .filter(|r| r.state == "open")
            .filter_map(|r| e.flows.get(&r.id))
            .flatten()
            .copied()
            .collect()
    }

    /// Flows 39 to 42 as the flow list reads them now: the rows `flows list`
    /// would give, with `has_lead` from the leads that are open.
    fn flow_rows(&self) -> Vec<FlowRow> {
        let marked = self.marked();
        (39..=42)
            .map(|id| flow_row(id, marked.contains(&id)))
            .collect()
    }
}

/// The app on `fake` with flows 39 to 42 in the flow list.
fn app(fake: &Fake) -> (Simulator<App>, Feed) {
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(fake.handle());
    let mut sim = Simulator::new(app);
    feed.commit(fake.flow_rows());
    sim.event(&Event::Dirty);
    (sim, feed)
}

/// The app with the Leads view shown and read.
fn opened(fake: &Fake) -> (Simulator<App>, Feed) {
    let (mut sim, feed) = app(fake);
    sim.key(Key::char('6'));
    sim.event(&Event::Tick);
    (sim, feed)
}

fn key(sim: &mut Simulator<App>, code: KeyCode) {
    sim.key(Key::new(code));
}

fn status(sim: &Simulator<App>) -> String {
    sim.model().shell().status().unwrap_or("").to_owned()
}

fn flat(screen: &Screen) -> String {
    screen
        .text()
        .replace(['│', '┃', '║'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

// ---- the list --------------------------------------------------------------------

#[test]
fn the_list_is_ranked_as_leads_list_ranks_it_at_both_sizes() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    assert_eq!(sim.model().shell().view(), View::Leads);
    // The order the engine answered, not the id order: 2 (9.0), 1 (8.0),
    // 3 (4.0, tested), 4 (3.0).
    assert_eq!(sim.model().leads().ids(), vec![2, 1, 3, 4]);
    let engine_order: Vec<i64> = {
        assert_eq!(fake.calls("leads.list")[0].args["state"], json!(["open"]));
        let e = fake.0.lock().expect("lock");
        e.ranked().iter().map(|r| r.id).collect()
    };
    assert_eq!(sim.model().leads().ids(), engine_order);
    let small = sim.screen(SMALL.0, SMALL.1);
    let large = sim.screen(LARGE.0, LARGE.1);
    let text = large.text();
    let at: Vec<usize> = ["#2 ", "#1 ", "#3 ", "#4 "]
        .iter()
        .map(|h| text.find(h).unwrap_or_else(|| panic!("{h} in {text}")))
        .collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]), "ranked order: {text}");
    // Rule, endpoint, weight and follow-up are on the row.
    let words = flat(&large);
    assert!(
        words.contains("lead.idor GET shop.test/api/orders/{id} id"),
        "{words}"
    );
    assert!(words.contains("w9"), "{words}");
    assert!(words.contains("→ teapot f"), "{words}");
    assert!(words.contains("4 leads"), "{words}");
    // The best lead is selected, and its detail read.
    assert_eq!(sim.model().leads().selected_id(), Some(2));
    assert!(
        words.contains("#2 lead.idor on /api/orders/{id}"),
        "{words}"
    );
    assert_snapshot("leads_list_80x24", &small);
    assert_snapshot("leads_list_160x48", &large);
    // The first read asked the open leads, one page.
    let first = &fake.calls("leads.list")[0];
    assert_eq!(first.args["state"], json!(["open"]));
    assert_eq!(first.args["limit"], json!(PAGE));
}

#[test]
fn the_detail_pane_has_the_lead_in_words() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::Down);
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    assert_eq!(sim.model().leads().selected_id(), Some(1));
    assert!(words.contains("#1 lead.reflection on /search"), "{words}");
    assert!(
        words.contains("lead.reflection · open · weight 8 · rank 8.0 · untested · source lua"),
        "{words}"
    );
    assert!(words.contains("GET shop.test:443/search"), "{words}");
    assert!(words.contains("point: q (scalar)"), "{words}");
    assert!(words.contains("teapot flows show 41"), "{words}");
    assert!(words.contains("41 (o shows the first in Flows)"), "{words}");
    assert!(
        words.contains("evidence: the value comes back unescaped"),
        "{words}"
    );
    // bn-34qq: both times are whole seconds, whole at 80x24 too.
    assert!(words.contains("first 2026-11-21T10:00:00Z"), "{words}");
    assert!(words.contains("last 2026-11-22T10:00:00Z"), "{words}");
    assert!(!words.contains("123456789"), "{words}");
    let small = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(small.contains("first 2026-11-21T10:00:00Z"), "{small}");
    assert!(small.contains("last 2026-11-22T10:00:00Z"), "{small}");
    // A field the view does not know is never drawn.
    assert!(!words.contains(MARKER), "{words}");
    assert_snapshot("leads_detail_80x24", &sim.screen(SMALL.0, SMALL.1));
}

#[test]
fn a_thousand_leads_are_virtualized() {
    let fake = Fake::default();
    fake.with(|e| {
        e.rows = (1..=1000)
            .map(|i| {
                lead(
                    i,
                    "lead.reflection",
                    5,
                    // Ranked in id order.
                    2000.0 - f64::from(u32::try_from(i).expect("small")),
                    "GET",
                    &format!("/p/{i}"),
                    Some("q"),
                    Some("teapot flows show 1"),
                )
            })
            .collect();
    });
    let (mut sim, _feed) = opened(&fake);
    // One page is held and no more was asked.
    assert_eq!(sim.model().leads().rows_held(), PAGE as usize);
    assert_eq!(fake.calls("leads.list")[0].args["limit"], json!(PAGE));
    let small = sim.screen(SMALL.0, SMALL.1);
    assert!(small.contains("100+ leads"), "{}", small.text());
    // Only the rows on screen were built, at both sizes.
    assert!(sim.model().leads().rows_built() <= usize::from(SMALL.1));
    assert!(sim.screen(LARGE.0, LARGE.1).contains("#1 "));
    assert!(sim.model().leads().rows_built() <= usize::from(LARGE.1));
    // Moving to the end asks the next pages, one at a time.
    for _ in 0..40 {
        sim.key(Key::char('G'));
        let _ = sim.screen(SMALL.0, SMALL.1);
        assert!(sim.model().leads().rows_built() <= usize::from(SMALL.1));
        if sim.model().leads().rows_held() == 1000 {
            break;
        }
    }
    sim.key(Key::char('G'));
    assert_eq!(sim.model().leads().rows_held(), 1000);
    let afters: Vec<i64> = fake
        .calls("leads.list")
        .iter()
        .filter_map(|c| c.args["after"].as_i64())
        .collect();
    assert_eq!(afters, (1..10).map(|i| i * 100).collect::<Vec<_>>());
    assert_eq!(sim.model().leads().selected_id(), Some(1000));
    assert!(sim.screen(SMALL.0, SMALL.1).contains("#1000"));
    sim.key(Key::char('g'));
    sim.key(Key::char('g'));
    assert_eq!(sim.model().leads().selected_id(), Some(1));
}

#[test]
fn an_empty_project_and_a_refused_read_say_so() {
    let fake = Fake::default();
    let (mut sim, _feed) = opened(&fake);
    let text = sim.screen(SMALL.0, SMALL.1).text();
    assert!(text.contains("No open leads"), "{text}");
    let fake = Fake::default();
    shop(&fake);
    fake.refuse(
        "leads.list",
        CommandError::system("engine-busy", "the engine is busy").with_fix("teapot proxy status"),
    );
    let (mut sim, _feed) = opened(&fake);
    let text = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(
        text.contains("could not be read: leads list: the engine is busy (engine-busy)"),
        "{text}"
    );
    assert!(text.contains("fix: teapot proxy status"), "{text}");
}

#[test]
fn with_no_engine_the_view_says_so() {
    let (mut sim, _feed) = {
        let (bridge, feed) = Bridge::new(100);
        let app = App::new(LogBuffer::default()).with_bridge(bridge);
        (Simulator::new(app), feed)
    };
    sim.key(Key::char('6'));
    sim.event(&Event::Tick);
    let text = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(text.contains("no engine is connected"), "{text}");
}

// ---- Enter: the follow-up goes to the `:` line, and is never run --------------------

#[test]
fn enter_puts_the_follow_up_on_the_command_line_and_does_not_run_it() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    let shows = fake.calls("flows.show").len();
    let all = fake.all_calls().len();
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().overlays().top(), Some("command"));
    let line = sim.screen(SMALL.0, SMALL.1);
    assert!(line.contains(":flows show 42"), "{}", line.text());
    // Nothing was sent: the person runs it, or edits it.
    assert_eq!(fake.calls("flows.show").len(), shows);
    assert_eq!(fake.all_calls().len(), all);
    // Editing keeps it on the line; the person's own Enter runs it.
    key(&mut sim, KeyCode::Enter);
    assert_eq!(fake.calls("flows.show").len(), shows + 1);
    assert!(
        fake.calls("flows.show")[0].args.to_string().contains("42"),
        "{:?}",
        fake.calls("flows.show")
    );
}

#[test]
fn an_authz_follow_up_without_a_reference_explains_why_it_cannot_send() {
    let fake = Fake::default();
    fake.with(|e| {
        e.rows.push(lead(
            22,
            "lead.admin-path",
            5,
            5.0,
            "GET",
            "/administrator",
            None,
            Some("teapot authz compare host:shop.test path:/administrator --sessions anon"),
        ));
        e.comparison = Some(AuthzCompared {
            job: Some(12),
            state: "running".to_owned(),
            dry_run: false,
            sessions: vec!["anon".to_owned()],
            reference: None,
            methods: Methods::Get,
            matched: 6,
            flows: 1,
            not_taken: 0,
            skipped_state_changing: 0,
            skipped_no_reference: 1,
            skipped_body_unknown: 0,
            body_not_known: 0,
            skipped_reasons: Vec::new(),
            state_changing_per_session: 0,
            units: 0,
            units_left: None,
            max_requests: 10_000,
            within_ceiling: None,
            sent: 0,
            counts: ClassCounts::default(),
            summary: "0 same, 0 different, 0 denied, 0 blocked, 0 skipped".to_owned(),
            rows: Vec::new(),
        });
    });

    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().overlays().top(), Some("command"));
    assert_eq!(fake.calls("authz.compare").len(), 0);
    key(&mut sim, KeyCode::Enter);
    assert_eq!(fake.calls("authz.compare").len(), 1);
    assert_eq!(sim.model().overlays().top(), Some("result"));

    let screen = sim.screen(SMALL.0, SMALL.1);
    for text in [
        "No requests to send",
        "no reference session",
        "with a named session",
        "Enter full result",
    ] {
        assert!(screen.contains(text), "{}", screen.text());
    }
    assert!(!screen.contains("skipped_no_reference"));

    key(&mut sim, KeyCode::Enter);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(
        screen.contains("\"skipped_no_reference\": 1"),
        "{}",
        screen.text()
    );
}

#[test]
fn a_lead_with_no_follow_up_puts_its_page_on_the_line() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('G'));
    assert_eq!(sim.model().leads().selected_id(), Some(4));
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().overlays().top(), Some("command"));
    assert!(sim.screen(SMALL.0, SMALL.1).contains(":leads show 4"));
    assert!(
        status(&sim).contains("no follow-up command"),
        "{}",
        status(&sim)
    );
}

#[test]
fn a_follow_up_with_a_control_byte_or_that_is_not_a_teapot_command_is_not_put_on_the_line() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        for r in &mut e.rows {
            r.follow_up = Some(match r.id {
                2 => kept("teapot flows show 42\u{1b}[2J"),
                1 => kept("teapot flows show 41\u{202e}"),
                3 => kept("rm -rf /"),
                _ => kept(format!("teapot scan {}", "x".repeat(5_000))),
            });
        }
    });
    let (mut sim, _feed) = opened(&fake);
    let shows = fake.calls("flows.show").len();
    for (id, why) in [
        (2, "control or invisible"),
        (1, "control or invisible"),
        (3, "not a teapot command"),
        (4, "too long"),
    ] {
        sim.key(Key::char('g'));
        sim.key(Key::char('g'));
        while sim.model().leads().selected_id() != Some(id) {
            sim.key(Key::char('j'));
        }
        key(&mut sim, KeyCode::Enter);
        assert!(status(&sim).contains(why), "{id}: {}", status(&sim));
        // Its page is on the line instead; the hostile text is not.
        let screen = sim.screen(SMALL.0, SMALL.1);
        assert!(
            screen.contains(&format!(":leads show {id}")),
            "{}",
            screen.text()
        );
        // (The list and the detail pane may draw the follow-up as text, escaped.)
        let (_, y) = screen.find(":leads show").expect("the line");
        assert!(!screen.row(y).contains("rm -rf"), "{}", screen.row(y));
        assert!(!screen.text().contains('\u{1b}'));
        key(&mut sim, KeyCode::Esc);
        assert_eq!(sim.model().overlays().top(), None);
    }
    assert_eq!(fake.calls("flows.show").len(), shows);
}

// ---- the marker ------------------------------------------------------------------

fn marked_ids(screen: &Screen) -> Vec<String> {
    (0..screen.height())
        .map(|y| screen.row(y))
        .filter(|r| r.contains('◆'))
        .map(|r| {
            r.split_whitespace()
                .find(|w| w.parse::<u64>().is_ok())
                .unwrap_or("?")
                .to_owned()
        })
        .collect()
}

#[test]
fn a_flow_with_a_lead_has_the_marker_and_no_query_is_made_per_row() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = app(&fake);
    // Flows is the view shown; the rows carry the mark (`has_lead`), so
    // it is drawn at once, before any tick. (The tick the snapshot needs is
    // the status line's: `proxy status` and the noise count.)
    assert_eq!(sim.model().shell().view(), View::Flows);
    assert!(sim.model().flow_has_lead(42));
    sim.event(&Event::Tick);
    assert!(sim.model().flow_has_lead(42));
    assert!(sim.model().flow_has_lead(41));
    // Flow 43 has an open lead but is not in the flow list: no row says so.
    assert!(!sim.model().flow_has_lead(43));
    assert!(!sim.model().flow_has_lead(40));
    assert!(!sim.model().flow_has_lead(39));
    for size in [SMALL, LARGE] {
        let screen = sim.screen(size.0, size.1);
        assert_eq!(marked_ids(&screen), vec!["41", "42"], "{}", screen.text());
    }
    assert_snapshot("leads_marker_80x24", &sim.screen(SMALL.0, SMALL.1));
    // A session that never opens the Leads view makes no `leads` call, however
    // long it runs and however many rows are drawn.
    for _ in 0..40 {
        sim.event(&Event::Tick);
    }
    for size in [SMALL, LARGE] {
        let _ = sim.screen(size.0, size.1);
    }
    let leads_calls: Vec<String> = fake
        .all_calls()
        .into_iter()
        .map(|c| c.command)
        .filter(|c| c.starts_with("leads."))
        .collect();
    assert!(leads_calls.is_empty(), "{leads_calls:?}");
    // Nothing asked carries `values`.
    for call in fake.all_calls() {
        assert!(call.args.get("values").is_none(), "{call:?}");
    }
}

#[test]
fn the_marker_leaves_when_the_lead_is_dismissed() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, mut feed) = opened(&fake);
    assert!(sim.model().flow_has_lead(42));
    sim.key(Key::char('d'));
    key(&mut sim, KeyCode::Enter);
    sim.event(&Event::Tick);
    // The engine dismissed and pushed a `lead` item for the lead's flow, as
    // `flows tail` does (the stand-in has no flow stream: the item goes into
    // the feed the way a tail's would). Until it arrives the row is as it was.
    assert!(
        sim.model().flow_has_lead(42),
        "the row changes when the item arrives"
    );
    lead_item(&mut feed, 42, false);
    sim.event(&Event::Dirty);
    assert!(!sim.model().flow_has_lead(42));
    assert!(sim.model().flow_has_lead(41));
}

/// A `lead` item as `flows tail` sends it, into the feed the way the flow
/// stream's sink does.
fn lead_item(feed: &mut Feed, flow: u64, has_lead: bool) {
    teapot_api::registry::ItemSink::send(
        feed,
        json!({"item": "lead", "flow": flow, "has_lead": has_lead}),
    )
    .expect("the feed takes it");
}

/// bn-2nmj: a lead raised after the row was drawn marks it when the item
/// arrives; no `leads` call and no flow read is made, and an item for a flow
/// the list does not hold changes nothing.
#[test]
fn the_marker_appears_on_a_drawn_row_when_the_lead_item_arrives() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, mut feed) = app(&fake);
    sim.event(&Event::Tick);
    assert!(!sim.model().flow_has_lead(40));
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert_eq!(marked_ids(&screen), vec!["41", "42"]);
    lead_item(&mut feed, 40, true);
    lead_item(&mut feed, 9_999, true);
    sim.event(&Event::Dirty);
    assert!(sim.model().flow_has_lead(40));
    assert!(!sim.model().flow_has_lead(9_999));
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert_eq!(
        marked_ids(&screen),
        vec!["40", "41", "42"],
        "{}",
        screen.text()
    );
    // And it leaves the same way.
    lead_item(&mut feed, 40, false);
    sim.event(&Event::Dirty);
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert_eq!(marked_ids(&screen), vec!["41", "42"]);
    assert!(
        fake.all_calls()
            .iter()
            .all(|c| !c.command.starts_with("leads.")),
        "{:?}",
        fake.all_calls()
    );
}

#[test]
fn the_marker_reads_only_leads_that_are_open_and_never_with_values() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| e.rows[1].state = "dismissed".to_owned());
    let (mut sim, _feed) = app(&fake);
    sim.event(&Event::Tick);
    assert!(
        !sim.model().flow_has_lead(42),
        "a dismissed lead has no marker"
    );
    assert!(sim.model().flow_has_lead(41), "an open one has");
    // The marker asks nothing: no call at all, and none with values.
    assert!(
        fake.all_calls()
            .iter()
            .all(|c| !c.command.starts_with("leads."))
    );
    for call in fake.all_calls() {
        assert!(call.args.get("values").is_none(), "{call:?}");
    }
}

// ---- dismiss ---------------------------------------------------------------------

#[test]
fn d_dismisses_this_lead_after_the_prompt() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('d'));
    assert_eq!(sim.model().overlays().top(), Some("leads.dismiss"));
    let screen = sim.screen(SMALL.0, SMALL.1);
    super::support::assert_narrow_modal_gutters(&screen, "Dismiss lead");
    assert_snapshot("leads_dismiss_dialog_80x24", &screen);
    let prompt = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(
        prompt.contains("#2 lead.idor GET shop.test/api/orders/{id}"),
        "{prompt}"
    );
    assert!(prompt.contains("● this lead"), "{prompt}");
    assert!(
        prompt.contains("○ lead.idor on GET shop.test/api/orders/{id}"),
        "{prompt}"
    );
    assert!(prompt.contains("○ lead.idor everywhere"), "{prompt}");
    assert_eq!(fake.calls("leads.dismiss").len(), 0, "nothing before Enter");
    sim.type_text("test account");
    let lists = fake.calls("leads.list").len();
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().overlays().top(), None);
    let calls = fake.calls("leads.dismiss");
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].args,
        json!({"target": "2", "scope": "lead", "reason": "test account"})
    );
    assert_eq!(
        calls[0].confirmation,
        teapot_api::registry::Confirmation::None,
        "level 1: no yes"
    );
    assert!(
        status(&sim).contains("lead #2: dismissed"),
        "{}",
        status(&sim)
    );
    // The list is read again; the lead left the open list, the rest kept
    // their order.
    assert!(fake.calls("leads.list").len() > lists);
    assert_eq!(sim.model().leads().ids(), vec![1, 3, 4]);
}

#[test]
fn the_scope_is_chosen_with_tab_and_a_rule_hides_the_rules_leads() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::Down);
    assert_eq!(sim.model().leads().selected_id(), Some(1));
    sim.key(Key::char('d'));
    key(&mut sim, KeyCode::Tab);
    key(&mut sim, KeyCode::Tab);
    assert!(flat(&sim.screen(SMALL.0, SMALL.1)).contains("● lead.reflection everywhere"));
    key(&mut sim, KeyCode::BackTab);
    assert!(
        flat(&sim.screen(SMALL.0, SMALL.1)).contains("● lead.reflection on GET shop.test/search")
    );
    key(&mut sim, KeyCode::Tab);
    // An empty reason is allowed (the command takes none) and is left out.
    key(&mut sim, KeyCode::Enter);
    assert_eq!(
        fake.calls("leads.dismiss")[0].args,
        json!({"target": "1", "scope": "rule"})
    );
    assert!(
        status(&sim).contains("scope rule, 2 hidden"),
        "{}",
        status(&sim)
    );
    assert_eq!(sim.model().leads().ids(), vec![2, 4]);
}

#[test]
fn escape_cancels_and_a_refused_dismissal_shows_its_reason_and_fix() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('d'));
    sim.type_text("not sure yet");
    key(&mut sim, KeyCode::Esc);
    assert_eq!(sim.model().overlays().top(), None);
    assert_eq!(fake.calls("leads.dismiss").len(), 0);
    fake.refuse(
        "leads.dismiss",
        CommandError::usage("writer-busy", "the store is busy").with_fix("teapot proxy status"),
    );
    sim.key(Key::char('d'));
    key(&mut sim, KeyCode::Enter);
    assert!(
        status(&sim)
            .contains("leads dismiss: the store is busy (writer-busy) - fix: teapot proxy status"),
        "{}",
        status(&sim)
    );
    assert_eq!(
        sim.model().leads().ids(),
        vec![2, 1, 3, 4],
        "nothing changed"
    );
}

#[test]
fn a_dismissed_lead_is_not_dismissed_twice() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('s'));
    assert_eq!(sim.model().leads().state_filter(), StateFilter::Dismissed);
    fake.with(|e| e.rows[3].state = "dismissed".to_owned());
    sim.key(Key::ctrl('r'));
    assert_eq!(sim.model().leads().selected_id(), Some(4));
    sim.key(Key::char('d'));
    assert_eq!(sim.model().overlays().top(), None);
    assert!(
        status(&sim).contains("already dismissed"),
        "{}",
        status(&sim)
    );
}

// ---- values and hostile text -----------------------------------------------------

#[test]
fn no_call_ever_asks_for_values_and_masked_text_is_drawn_masked() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        let mut d = e.detail_of(&e.rows[1].clone());
        d.detail = json!({"cookie": "sid=[REDACTED]"});
        d.title = "reflects Authorization: Bearer [REDACTED]".to_owned();
        e.details.insert(1, d);
    });
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::Down);
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(words.contains("cookie: sid=[REDACTED]"), "{words}");
    assert!(words.contains("Bearer [REDACTED]"), "{words}");
    for screen in [sim.screen(SMALL.0, SMALL.1), sim.screen(LARGE.0, LARGE.1)] {
        assert!(!screen.text().contains(MARKER), "{}", screen.text());
    }
    for call in fake.all_calls() {
        assert!(call.args.get("values").is_none(), "{call:?}");
    }
    assert!(
        fake.calls("leads.show")
            .iter()
            .all(|c| c.args == json!({"target": c.args["target"]}))
    );
}

#[test]
fn hostile_text_is_escaped_and_bounded() {
    let fake = Fake::default();
    shop(&fake);
    let hostile = "\u{1b}[31mred\u{1b}]0;title\u{7}\u{202e}gnp.exe\u{200b}\u{2066}x\u{feff}";
    fake.with(|e| {
        let mut top = e
            .rows
            .iter()
            .find(|r| r.id == 2)
            .cloned()
            .expect("the top lead");
        top.title = hostile.to_owned();
        top.rule = hostile.to_owned();
        top.path = format!("/{hostile}");
        top.host = "h".repeat(100_000);
        top.point = Some(hostile.to_owned());
        top.follow_up = Some(kept(format!("teapot flows show 42 {hostile}")));
        let mut d = e.detail_of(&top);
        e.rows.retain(|r| r.id != 2);
        e.rows.push(top);
        d.title = hostile.to_owned();
        d.detail = json!({hostile: format!("{hostile}\n{}", "A".repeat(1_000_000))});
        d.follow_up = Some(kept(format!("{hostile}\n{}", "B".repeat(1_000_000))));
        d.dismissals = vec![LeadDismissal {
            scope: hostile.to_owned(),
            reason: hostile.to_owned(),
            at: hostile.to_owned(),
        }];
        d.endpoint.host = hostile.to_owned();
        d.endpoint.method = hostile.to_owned();
        d.endpoint.path = "/p".repeat(100_000);
        d.first_seen = hostile.to_owned();
        d.state = hostile.to_owned();
        e.details.insert(2, d);
    });
    let (mut sim, _feed) = opened(&fake);
    for (w, h) in [SMALL, LARGE] {
        let screen = sim.screen(w, h);
        let text = screen.text();
        for bad in [
            '\u{1b}', '\u{7}', '\u{202e}', '\u{200b}', '\u{2066}', '\u{feff}',
        ] {
            assert!(!text.contains(bad), "{bad:?} in {text}");
        }
        assert!(text.contains("\\x1b"), "escaped: {text}");
        for y in 0..h {
            assert!(screen.row(y).chars().count() <= usize::from(w) * 2);
        }
    }
    // The prompt escapes the lead's name too.
    sim.key(Key::char('d'));
    let prompt = sim.screen(SMALL.0, SMALL.1).text();
    for bad in ['\u{1b}', '\u{202e}', '\u{200b}'] {
        assert!(!prompt.contains(bad), "{prompt}");
    }
    key(&mut sim, KeyCode::Esc);
    // Enter does not put the hostile follow-up on the line.
    key(&mut sim, KeyCode::Enter);
    let line = sim.screen(SMALL.0, SMALL.1).text();
    assert!(line.contains(":leads show 2"), "{line}");
    assert!(!line.contains('\u{1b}'), "{line}");
    key(&mut sim, KeyCode::Esc);
    // The pane shows a bounded number of lines of a megabyte.
    for _ in 0..3 {
        sim.key(Key::new(KeyCode::PageDown));
        let _ = sim.screen(SMALL.0, SMALL.1);
    }
}

// ---- filters, refresh, flows -----------------------------------------------------

#[test]
fn s_and_t_read_again_with_the_filters_asked() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('t'));
    assert_eq!(sim.model().leads().tested_filter(), TestedFilter::Untested);
    let last = fake.calls("leads.list").pop().expect("a read");
    assert_eq!(last.args["untested"], json!(true));
    assert_eq!(last.args["tested"], json!(false));
    assert_eq!(sim.model().leads().ids(), vec![2, 1, 4]);
    sim.key(Key::char('t'));
    assert_eq!(sim.model().leads().ids(), vec![3]);
    sim.key(Key::char('t'));
    sim.key(Key::char('s'));
    assert_eq!(
        fake.calls("leads.list").pop().expect("a read").args["state"],
        json!(["dismissed"])
    );
    assert!(sim.screen(SMALL.0, SMALL.1).contains("No dismissed leads"));
    sim.key(Key::char('s'));
    sim.key(Key::char('s'));
    assert_eq!(sim.model().leads().state_filter(), StateFilter::All);
    assert_eq!(
        fake.calls("leads.list").pop().expect("a read").args["state"],
        json!(["all"])
    );
    assert_eq!(sim.model().leads().ids(), vec![2, 1, 3, 4]);
}

#[test]
fn the_periodic_read_keeps_the_selection_on_the_same_lead() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.model_mut().leads_mut().set_refresh(Duration::ZERO);
    key(&mut sim, KeyCode::Down);
    key(&mut sim, KeyCode::Down);
    assert_eq!(sim.model().leads().selected_id(), Some(3));
    // A new lead arrives that ranks first.
    fake.with(|e| {
        e.rows.push(lead(
            9,
            "lead.upload",
            10,
            10.0,
            "POST",
            "/upload",
            None,
            Some("teapot flows show 1"),
        ));
    });
    sim.event(&Event::Tick);
    assert_eq!(sim.model().leads().ids(), vec![9, 2, 1, 3, 4]);
    assert_eq!(sim.model().leads().selected_id(), Some(3));
}

#[test]
fn o_shows_the_first_flow_of_the_lead_in_flows() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('o'));
    assert_eq!(sim.model().shell().view(), View::Flows);
    assert_eq!(sim.model().selected_flow(), Some(42));
    // A flow the list does not hold says where to read it.
    sim.key(Key::char('6'));
    sim.key(Key::char('j'));
    sim.key(Key::char('j'));
    assert_eq!(sim.model().leads().selected_id(), Some(3));
    sim.key(Key::char('o'));
    let text = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(text.contains("flow 43 is not in the flow list"), "{text}");
}

// ---- keys and the mouse ----------------------------------------------------------

#[test]
fn the_view_keys_reach_it_and_leave_it() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = app(&fake);
    let before = fake.calls("leads.list").len();
    sim.key(Key::char('6'));
    assert_eq!(sim.model().shell().view(), View::Leads);
    sim.key(Key::char('5'));
    assert_eq!(sim.model().shell().view(), View::Findings);
    // 6 also works from Findings.
    sim.key(Key::char('6'));
    assert_eq!(sim.model().shell().view(), View::Leads);
    for (code, view) in [
        ('4', View::Sessions),
        ('3', View::Sitemap),
        ('2', View::Scripts),
        ('1', View::Flows),
    ] {
        sim.key(Key::char(code));
        assert_eq!(sim.model().shell().view(), view);
        sim.key(Key::char('6'));
        assert_eq!(sim.model().shell().view(), View::Leads);
    }
    // Read once, not once per visit.
    assert_eq!(fake.calls("leads.list").len(), before + 1);
    assert!(sim.screen(SMALL.0, SMALL.1).contains("Leads"));
}

#[test]
fn a_click_selects_a_lead() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    let screen = sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen.find("lead.cors").expect("the row");
    sim.click(x, y);
    assert_eq!(sim.model().leads().selected_id(), Some(4));
    assert_eq!(
        fake.calls("leads.show").pop().expect("a read").args["target"],
        "4"
    );
}

// ---- the lead rules are behind, or not running (bn-2ijf) --------------------------

/// The advice as the engine words it (`teapot_engine::leads::progress::advice`).
fn rules_running(n: u64) -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        "lead-rules-running",
        format!("lead rules are still running on {n} flows"),
    )
    .with_command("teapot leads list --wait")
}

fn rules_not_running() -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        "lead-rules-not-running",
        "no engine is running, so no lead rule is running: the lead rules have not run on 3 flows; they run when an engine starts",
    )
    .with_command("teapot proxy start")
}

const HOUR: Duration = Duration::from_secs(3600);

#[test]
fn the_advice_types_are_the_engines() {
    use teapot_engine::leads::progress::{RULES_BEHIND, RULES_NOT_RUNNING, RULES_RUNNING};
    assert_eq!(RULES_RUNNING, "lead-rules-running");
    assert_eq!(RULES_BEHIND, "lead-rules-behind");
    assert_eq!(RULES_NOT_RUNNING, "lead-rules-not-running");
}

#[test]
fn rules_running_shows_the_message_and_reads_again_on_the_short_tick_until_caught_up() {
    let fake = Fake::default();
    fake.with(|e| e.list_advice = vec![rules_running(3)]);
    let (mut sim, _feed) = opened(&fake);
    // The normal period is out of reach: only the short tick can read.
    sim.model_mut().leads_mut().set_refresh(HOUR);
    sim.model_mut().leads_mut().set_behind(Duration::ZERO, HOUR);
    let text = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(
        text.contains("Lead rules are still running on 3 flows"),
        "{text}"
    );
    assert!(!text.contains("No open leads"), "{text}");
    assert_eq!(fake.calls("leads.list").len(), 1);
    sim.event(&Event::Tick);
    assert_eq!(fake.calls("leads.list").len(), 2);
    // No `--wait`: a waiting command must not hold the view.
    assert!(
        fake.calls("leads.list")
            .iter()
            .all(|c| c.args["wait"] != json!(true))
    );
    // The rules catch up: the leads are listed, the message is gone.
    shop(&fake);
    fake.with(|e| e.list_advice.clear());
    sim.event(&Event::Tick);
    assert_eq!(fake.calls("leads.list").len(), 3);
    assert_eq!(sim.model().leads().ids(), vec![2, 1, 3, 4]);
    assert_eq!(sim.model().leads().rules_note(), None);
    let text = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(!text.contains("still running"), "{text}");
    // Back to the normal cadence: the short tick no longer reads.
    sim.event(&Event::Tick);
    sim.event(&Event::Tick);
    assert_eq!(fake.calls("leads.list").len(), 3);
}

#[test]
fn the_header_says_so_while_leads_are_held_and_the_rules_are_behind() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| e.list_advice = vec![rules_running(2)]);
    let (mut sim, _feed) = opened(&fake);
    let text = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(
        text.contains(
            "4 leads · open · tested or not · best first · lead rules are still running on 2 flows"
        ),
        "{text}"
    );
}

#[test]
fn thirty_seconds_of_behind_falls_back_to_the_normal_cadence_and_keeps_the_message() {
    let fake = Fake::default();
    fake.with(|e| e.list_advice = vec![rules_running(3)]);
    let (mut sim, _feed) = opened(&fake);
    sim.model_mut().leads_mut().set_refresh(HOUR);
    sim.model_mut().leads_mut().set_behind(Duration::ZERO, HOUR);
    sim.event(&Event::Tick);
    sim.event(&Event::Tick);
    assert_eq!(fake.calls("leads.list").len(), 3);
    // The bound is reached (the test's tick time is real, so the bound is
    // set to what has run).
    sim.model_mut()
        .leads_mut()
        .set_behind(Duration::ZERO, Duration::ZERO);
    sim.event(&Event::Tick);
    sim.event(&Event::Tick);
    assert_eq!(fake.calls("leads.list").len(), 3);
    let text = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(
        text.contains("Lead rules are still running on 3 flows"),
        "{text}"
    );
    // The normal period still reads.
    sim.model_mut().leads_mut().set_refresh(Duration::ZERO);
    sim.event(&Event::Tick);
    assert_eq!(fake.calls("leads.list").len(), 4);
}

#[test]
fn the_default_short_tick_is_one_second_for_thirty() {
    use teapot_tui::views::leads::{BEHIND_BOUND, REFRESH, REFRESH_BEHIND};
    assert_eq!(REFRESH_BEHIND, Duration::from_secs(1));
    assert_eq!(BEHIND_BOUND, Duration::from_secs(30));
    assert!(REFRESH_BEHIND < REFRESH);
}

#[test]
fn rules_not_running_shows_the_message_and_the_fix_and_does_not_read_faster() {
    let fake = Fake::default();
    fake.with(|e| e.list_advice = vec![rules_not_running()]);
    let (mut sim, _feed) = opened(&fake);
    sim.model_mut().leads_mut().set_refresh(HOUR);
    sim.model_mut().leads_mut().set_behind(Duration::ZERO, HOUR);
    let text = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(
        text.contains("No engine is running, so no lead rule is running"),
        "{text}"
    );
    assert!(text.contains("Fix: teapot proxy start"), "{text}");
    assert!(!text.contains("No open leads"), "{text}");
    sim.event(&Event::Tick);
    sim.event(&Event::Tick);
    assert_eq!(fake.calls("leads.list").len(), 1);
}

#[test]
fn paged_deep_there_is_no_refresh_and_the_message_stays() {
    let fake = Fake::default();
    fake.with(|e| {
        e.rows = (1..=i64::from(PAGE) + 5)
            .map(|i| {
                lead(
                    i,
                    "lead.reflection",
                    8,
                    100.0 - f64::from(i32::try_from(i).expect("small")) / 10.0,
                    "GET",
                    "/a",
                    None,
                    None,
                )
            })
            .collect();
        e.list_advice = vec![rules_running(7)];
    });
    let (mut sim, _feed) = opened(&fake);
    sim.model_mut().leads_mut().set_refresh(Duration::ZERO);
    for _ in 0..PAGE {
        sim.key(Key::char('j'));
    }
    assert!(sim.model().leads().rows_held() > PAGE as usize);
    let reads = fake.calls("leads.list").len();
    sim.event(&Event::Tick);
    assert_eq!(fake.calls("leads.list").len(), reads);
    assert!(sim.model().leads().rules_note().is_some());
    let text = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(
        text.contains("lead rules are still running on 7 flows"),
        "{text}"
    );
}

#[test]
fn the_empty_state_with_the_message_at_80_columns() {
    let fake = Fake::default();
    fake.with(|e| e.list_advice = vec![rules_running(12)]);
    let (mut sim, _feed) = opened(&fake);
    let running = sim.screen(SMALL.0, SMALL.1);
    assert!(
        running.text().contains("Enter follow-up to :"),
        "the hint line stays"
    );
    assert_snapshot("leads_rules_running_80x24", &running);
    fake.with(|e| e.list_advice = vec![rules_not_running()]);
    sim.key(Key::char('s'));
    sim.key(Key::char('s'));
    sim.key(Key::char('s'));
    sim.key(Key::char('s'));
    let not_running = sim.screen(SMALL.0, SMALL.1);
    assert!(
        not_running.text().contains("Enter follow-up to :"),
        "the hint line stays"
    );
    assert_snapshot("leads_rules_not_running_80x24", &not_running);
}
