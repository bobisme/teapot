//! Simulator tests of the Sessions view. Owner: bn-1upj (M4,
//! notes/m4-layout.md).
//!
//! A stand-in engine answers by command name, as `header_session.rs` does,
//! and records every call: `sessions list|show|check|use|resume`, `authz
//! matrix` (paged by its cursor, `--surprising` honoured), `authz compare`
//! (a dry run, then a job), `jobs list`, `macros list|show|run` (the
//! unconfirmed run answers with the registry's confirmation error and its
//! `will-do` words), `flows list` (for the filter bar) and `flows diff`.
//! Any command can be told to refuse, with a reason and a fix.
//!
//! Covered: the matrix from a fixture at both sizes (snapshots); Enter on a
//! surprising cell opening the diff of that cell's two flows, and a cell
//! without them saying why; the compare dialog, its dry run and the confirm
//! naming the flows, requests and units, then the job and the re-read when
//! it ends; a paused session's evidence flows at both sizes (snapshots) and
//! Enter on one selecting it in Flows; check, use and resume; the macros'
//! steps and a run whose confirm names the state-changing steps; a refusal
//! of each command shown with its fix; the view with nothing in it; 8
//! sessions by 200 shapes at 80x24 (columns scroll, the first stays, pages
//! follow the cursor); a right-to-left override in a path not moving the
//! columns; no frame ever holding a credential marker carried in a fixture's
//! extra fields; the keys.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine};

use serde_json::{Value, json};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Confirmation, Envelope, ItemSink, REQUESTS_SENT, WILL_DO,
    reason,
};
use teapot_tui::app::App;
use teapot_tui::app::actions::ACTIONS;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Role, Screen, Simulator};
use teapot_tui::views::View;
use teapot_tui::views::sessions::{MATRIX_PAGE, Panel, SessionLine};

use super::support::{LARGE, SMALL, assert_snapshot, done, noise_count_reply};

/// The marker a fixture carries in fields the view must never draw.
const MARKER: &str = "marker-credential-5b1e";

// ---- a stand-in engine -----------------------------------------------------------

#[derive(Debug, Default)]
struct Engine {
    calls: Vec<Call>,
    sessions: Vec<Value>,
    shows: BTreeMap<String, Value>,
    matrix_sessions: Vec<String>,
    matrix_rows: Vec<Value>,
    macros: Vec<Value>,
    steps: BTreeMap<String, Value>,
    running: Vec<u64>,
    refuse: BTreeMap<String, CommandError>,
    /// bn-2g1x: the flows carry no session, so a compare without
    /// `--reference` selects nothing.
    no_reference: bool,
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

fn envelope(value: Value) -> Envelope {
    Envelope { value, ..done() }
}

impl Engine {
    fn matrix(&self, args: &Value) -> Envelope {
        let surprising = args["surprising"].as_bool().unwrap_or(false);
        let limit = usize::try_from(args["limit"].as_u64().unwrap_or(50)).expect("limit");
        let after: usize = args["after"]
            .as_str()
            .map_or(0, |a| a.parse().expect("a cursor"));
        let rows: Vec<&Value> = self
            .matrix_rows
            .iter()
            .filter(|r| !surprising || r["surprising"] == json!(true))
            .collect();
        let page: Vec<Value> = rows
            .iter()
            .skip(after)
            .take(limit)
            .map(|r| (*r).clone())
            .collect();
        let more = after + page.len() < rows.len();
        let empty = self.matrix_rows.is_empty();
        let value = json!({
            "empty": empty,
            "sessions": self.matrix_sessions,
            "abbreviations": self.matrix_sessions,
            "sessions_not_shown": 0, "filter": [], "surprising_only": surprising,
            "order": "surprising first", "shown": page.len(),
            "surprising": page.iter().filter(|r| r["surprising"] == json!(true)).count(),
            "more": more,
            "next_cursor": more.then(|| (after + page.len()).to_string()),
            "rows": page,
            "legend": [
                {"mark": "Sp", "meaning": "public"}, {"mark": "So", "meaning": "seen only as"},
                {"mark": "S!", "meaning": "check"}, {"mark": "D", "meaning": "different"},
                {"mark": "N", "meaning": "denied"}, {"mark": "B", "meaning": "blocked"},
                {"mark": "K", "meaning": "skipped"}, {"mark": "R", "meaning": "reference"},
                {"mark": ".", "meaning": "untested"}],
            "text": format!("the text grid {MARKER}"),
        });
        let mut env = envelope(value);
        if empty {
            env.advice.push(Advice::new(
                AdviceLevel::Info,
                "next",
                "Next: teapot authz compare 'host:app.example.test' --sessions bob,anon --wait",
            ));
        }
        env
    }

    #[allow(clippy::too_many_lines)]
    fn answer(&mut self, call: &Call) -> Result<Envelope, CommandError> {
        if let Some(error) = self.refuse.get(&call.command) {
            return Err(error.clone());
        }
        let name = call.args["name"].as_str().unwrap_or("").to_owned();
        let value = match call.command.as_str() {
            "proxy.status" => json!({
                "running": true, "project": "/work/shop",
                "engine": {"project": "/work/shop", "listener": "127.0.0.1:8080"},
                "health": {"pending": {"active_jobs": self.running.len(), "index_backlog": null,
                    "playpen_last_drops": null}}
            }),
            "sessions.list" => Value::Array(self.sessions.clone()),
            // bn-3p7w: a session made from the `:` line is listed after.
            "sessions.create" => {
                self.sessions.push(session(&name, false, false, &[], None));
                json!({"name": name, "saved": true, "sends": "cookies-only", "origins": [],
                    "cookies": 0, "headers": [], "secrets": [], "login": null,
                    "logged_out": null})
            }
            "sessions.show" => self.shows.get(&name).cloned().unwrap_or_else(|| json!({})),
            "sessions.check" => json!({
                "name": name, "dry_run": false, "url": "https://shop.test/account",
                "url_from": "last-used", "state": "logged-in", "reason": null,
                "rule": "status:401", "matched": null, "units": 2, "session_flow": 70,
                "session_status": 200, "anon_flow": 71, "anon_status": 401, "blocked": null,
                "rule_matches_anon": true, "body_similarity": 0.1, "proposed": null,
                "proposed_basis": null, "why": null, "saved": false, "logged_out_events": 0,
                "last_logged_out": null
            }),
            "sessions.use" => json!({"default": name, "previous": "alice", "saved": true,
                "config": ".teapot/config.toml"}),
            "sessions.resume" => json!({"name": name, "dry_run": false, "was_paused": true,
                "resumed": true, "reason": "logged out twice", "evidence": [41, 42]}),
            "authz.matrix" => return Ok(self.matrix(&call.args)),
            "authz.compare" => {
                let dry = call.args["dry_run"].as_bool().unwrap_or(false);
                let sessions: Vec<&str> = call.args["sessions"]
                    .as_str()
                    .unwrap_or("")
                    .split(',')
                    .collect();
                if !dry {
                    self.running.push(12);
                }
                let reference = call.args["reference"].clone();
                let unreferenced = self.no_reference && reference.is_null();
                let (flows, skipped, units) = if unreferenced { (0, 8, 0) } else { (4, 0, 16) };
                json!({"job": if dry { Value::Null } else { json!(12) },
                    "state": if dry { "planned" } else { "running" }, "dry_run": dry,
                    "sessions": sessions, "reference": reference, "methods": "get", "matched": 9,
                    "flows": flows, "not_taken": 0, "skipped_state_changing": 1,
                    "skipped_no_reference": skipped, "state_changing_per_session": 0, "units": units,
                    "units_left": 84, "max_requests": 10000, "within_ceiling": true, "sent": 0,
                    "counts": {"same": 0, "different": 0, "denied": 0, "blocked": 0,
                        "skipped": 0},
                    "summary": "", "rows": []})
            }
            "jobs.list" => Value::Array(
                self.running
                    .iter()
                    .map(|id| json!({"id": id, "kind": "authz-compare", "state": "running"}))
                    .collect(),
            ),
            "macros.list" => Value::Array(self.macros.clone()),
            "macros.show" => self.steps.get(&name).cloned().unwrap_or_else(|| json!({})),
            "macros.run" => {
                let words = "runs steps 1-3 of checkout (3 sends); steps 2, 3 change state";
                if call.confirmation == Confirmation::None {
                    return Err(CommandError::usage(
                        reason::CONFIRMATION_REQUIRED,
                        format!("macros run asks for a confirmation: {words}"),
                    )
                    .with_advice(Advice::new(AdviceLevel::Info, WILL_DO, words))
                    .with_fix(CommandLine::with_classed(
                        "teapot macros run {} --yes",
                        &[(ArgClass::Filter, &name)],
                    )));
                }
                let steps: Vec<Value> = [1_u64, 2, 3]
                    .iter()
                    .map(|n| {
                        json!({"step": n, "method": "GET",
                        "url": "https://shop.test/x", "state_changing": *n > 1,
                        "compute": null, "outcome": "complete", "status": 200,
                        "class": "2xx", "flow": 80 + n, "set": [], "references": [],
                        "reason": null, "relogin": null})
                    })
                    .collect();
                // bn-slr6: the shared `session: {name, source}` of a send.
                json!({"name": name,
                    "session": {"name": call.args["session"], "source": "flag"}, "job": 31,
                    "dry_run": false, "outcome": "completed", "state_changing": [2, 3],
                    "units": 3, "units_left": 81, "variables": [], "steps": steps})
            }
            "flows.list" => {
                if call.args["count"] == json!(true) {
                    json!({"matched": 0, "at_most": 0, "complete": true})
                } else {
                    json!([])
                }
            }
            _ => json!({}),
        };
        Ok(envelope(value))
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

fn session(
    name: &str,
    default: bool,
    paused: bool,
    origins: &[&str],
    login: Option<&str>,
) -> Value {
    json!({"name": name, "default": default, "state": if paused { "paused" } else { "active" },
        "cookies": 1, "sends": if origins.is_empty() { "cookies-only" } else { "headers-to-origins" },
        "origins": origins, "headers": 1, "secrets": 1, "login": login, "rule": "status:401",
        "last_used": null,
        // Fields the view never draws: a stand-in for anything a later
        // engine adds, carrying a credential.
        "cookie_value": MARKER, "values": {"cookies": [{"name": "sid", "value": MARKER}]}})
}

fn shown(name: &str, reason: &str, evidence: &[u64]) -> Value {
    json!({"name": name, "default": false, "state": "paused", "paused_reason": reason,
        "paused_evidence": evidence, "sends": "cookies-only", "origins": [],
        "cookies": [{"name": "sid", "domain": "shop.test", "host_only": true, "path": "/",
            "expires": null, "secure": false, "http_only": true}],
        "headers": ["Authorization"], "secrets": ["password"], "csrf_tokens": 0,
        "login": null, "logged_out": "status:401", "logins": 2,
        "created_at": "2026-11-21T09:00:00Z", "last_used_at": null,
        "values": {"sensitive": true, "cookies": [{"name": "sid", "domain": "shop.test",
            "value": MARKER}], "headers": [{"name": "Authorization", "value": MARKER}],
            "secrets": [{"name": "password", "value": MARKER}]}})
}

#[allow(
    clippy::too_many_arguments,
    reason = "a test fixture: one argument per field"
)]
fn cell(
    session: &str,
    state: &str,
    mark: &str,
    status: Option<u16>,
    refs: &[u64],
    candidate: Option<u64>,
    surprise: Option<&str>,
    reason: Option<&str>,
) -> Value {
    let diff = match (refs.first(), candidate) {
        (Some(r), Some(c)) => json!(format!("teapot flows diff {r} {c}")),
        _ => Value::Null,
    };
    let mut evidence: Vec<u64> = refs.to_vec();
    evidence.extend(candidate);
    json!({"session": session, "state": state,
        "class": if matches!(state, "reference" | "untested") { Value::Null } else { json!(state) },
        "mark": mark, "reason": reason, "status": status, "length": status.map(|_| 131),
        "similarity": null, "at": status.map(|_| "2026-11-21T10:00:00.526288338Z"), "job": 7, "flow": 41,
        "candidate": candidate, "references": refs, "evidence": evidence, "diff": diff,
        "surprising": surprise.is_some(), "surprise": surprise,
        // Never drawn.
        "response_body": MARKER})
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "callers build the cells in place"
)]
fn mrow(key: &str, method: &str, path: &str, seen_in: &[&str], cells: Vec<Value>) -> Value {
    let surprising = cells.iter().any(|c| c["surprising"] == json!(true));
    let reasons: Vec<Value> = cells
        .iter()
        .filter_map(|c| c["surprise"].as_str().map(|s| json!(s)))
        .collect();
    json!({"shape_key": key, "method": method, "host": "https://shop.test", "path": path,
        "operation": null, "seen_in": seen_in, "reference": "alice", "surprising": surprising,
        "reasons": reasons, "cells": cells,
        "flows_command": format!("teapot flows list shape:{key}"),
        "request_head": format!("Cookie: sid={MARKER}")})
}

/// The shop: alice (the default, one origin, logs in with login-alice), bob
/// (paused by two logged-out answers, flows 41 and 42), carol (cookies only);
/// three endpoints, the first with bob's surprising `So` cell; two macros.
#[allow(clippy::too_many_lines, reason = "one fixture, read top to bottom")]
fn shop(fake: &Fake) {
    fake.with(|e| {
        e.sessions = vec![
            session(
                "alice",
                true,
                false,
                &["https://shop.test"],
                Some("login-alice"),
            ),
            session("bob", false, true, &[], None),
            session("carol", false, false, &[], None),
        ];
        e.shows.insert(
            "bob".to_owned(),
            shown("bob", "logged out twice in a row (status:401)", &[41, 42]),
        );
        e.matrix_sessions = vec!["alice".into(), "bob".into(), "anon".into()];
        e.matrix_rows = vec![
            mrow(
                "s1-a",
                "GET",
                "/api/orders/{id}",
                &["alice"],
                vec![
                    cell("alice", "reference", "R", None, &[], None, None, None),
                    cell(
                        "bob",
                        "same",
                        "So",
                        Some(200),
                        &[57, 58],
                        Some(59),
                        Some("seen-only-as"),
                        None,
                    ),
                    cell(
                        "anon",
                        "denied",
                        "N",
                        Some(401),
                        &[57, 58],
                        Some(60),
                        None,
                        Some("unauthorized"),
                    ),
                ],
            ),
            mrow(
                "s1-b",
                "GET",
                "/api/profile",
                &["alice", "bob"],
                vec![
                    cell("alice", "reference", "R", None, &[], None, None, None),
                    cell(
                        "bob",
                        "different",
                        "D",
                        Some(200),
                        &[61, 62],
                        Some(63),
                        None,
                        None,
                    ),
                    cell("anon", "untested", ".", None, &[], None, None, None),
                ],
            ),
            mrow(
                "s1-c",
                "POST",
                "/api/cart",
                &["alice"],
                vec![
                    cell("alice", "reference", "R", None, &[], None, None, None),
                    cell(
                        "bob",
                        "skipped",
                        "K",
                        None,
                        &[],
                        None,
                        None,
                        Some("state-changing"),
                    ),
                    cell(
                        "anon",
                        "skipped",
                        "K",
                        None,
                        &[],
                        None,
                        None,
                        Some("state-changing"),
                    ),
                ],
            ),
        ];
        e.macros = vec![
            json!({"name": "login-alice", "status": "verified", "steps": 2, "state_changing": 1,
                "last_run": "2026-11-21T09:30:00Z", "last_run_state": "completed",
                "verified_cleared": false, "reason": null, "line": null, "column": null,
                "error": null, "secret": MARKER}),
            json!({"name": "checkout", "status": "unverified", "steps": 3, "state_changing": 2,
                "last_run": null, "last_run_state": null, "verified_cleared": true,
                "reason": null, "line": null, "column": null, "error": null}),
        ];
        e.steps.insert(
            "checkout".to_owned(),
            json!({"name": "checkout", "status": "unverified", "verified_at": null,
                "verified_cleared": true, "reason": "changed since it was verified",
                "last_run": null, "last_run_state": null, "step_count": 3,
                "state_changing": [2, 3], "references": ["{{csrf}}"], "secrets": [],
                "file": ".teapot/macros/checkout.toml",
                "steps": [
                    {"step": 1, "method": "GET", "url": "https://shop.test/cart",
                        "state_changing": false, "compute": null, "extracts": [],
                        "substitutes": [], "references": []},
                    {"step": 2, "method": "POST", "url": "https://shop.test/checkout?t={{csrf}}",
                        "state_changing": true, "compute": null, "extracts": [],
                        "substitutes": [format!("header.X-Token = {MARKER}")],
                        "references": ["{{csrf}}"]},
                    {"step": 3, "method": "POST", "url": "https://shop.test/pay",
                        "state_changing": true, "compute": null, "extracts": [],
                        "substitutes": [], "references": []}]}),
        );
    });
}

fn flow_row(id: u64) -> teapot_api::commands::flows::FlowRow {
    serde_json::from_value(json!({
        "id": id, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "GET", "scheme": "https", "host": "shop.test",
        "port": 443, "path": "/account", "status": 401, "size": "2b",
        "length": 2, "type": "json", "time": "8ms", "time_ms": 8,
    }))
    .expect("a flow row")
}

/// The app on `fake` with flows 40 to 42 in the flow list.
fn app(fake: &Fake) -> (Simulator<App>, Feed) {
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(fake.handle());
    let mut sim = Simulator::new(app);
    feed.commit(vec![flow_row(40), flow_row(41), flow_row(42)]);
    sim.event(&Event::Dirty);
    (sim, feed)
}

/// The app with the Sessions view shown and read.
fn opened(fake: &Fake) -> (Simulator<App>, Feed) {
    let (mut sim, feed) = app(fake);
    sim.key(Key::char('4'));
    sim.event(&Event::Tick);
    (sim, feed)
}

fn key(sim: &mut Simulator<App>, code: KeyCode) {
    sim.key(Key::new(code));
}

fn status(sim: &Simulator<App>) -> String {
    sim.model().shell().status().unwrap_or("").to_owned()
}

/// The screen's text with box borders gone and runs of blanks as one, so a
/// sentence a dialog wrapped reads whole.
fn flat(screen: &Screen) -> String {
    screen
        .text()
        .replace(['│', '┃', '║'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn to_matrix(sim: &mut Simulator<App>) {
    key(sim, KeyCode::Tab);
    assert_eq!(sim.model().sessions().panel(), Panel::Matrix);
}

// ---- the matrix ----------------------------------------------------------------

#[test]
fn the_matrix_from_a_fixture_marks_the_surprising_cell_at_both_sizes() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    to_matrix(&mut sim);
    let small = sim.screen(SMALL.0, SMALL.1);
    let text = small.text();
    assert!(text.contains("GET /api/orders/{id}"), "{text}");
    // The mark carries the meaning; the surprising cell starts with `!`.
    assert!(text.contains("!So 200"), "{text}");
    assert!(text.contains("N 401"), "{text}");
    assert!(text.contains("seen only as"), "the legend: {text}");
    // Surprising is the warning role, bold: it reads without colour too.
    let (x, y) = small.find("!So 200").expect("the cell");
    let style = small.style_at(x, y).expect("a cell");
    assert_eq!(style.fg, Role::Warning.style().fg);
    assert_snapshot("sessions_matrix_80x24", &small);
    assert_snapshot("sessions_matrix_160x48", &sim.screen(LARGE.0, LARGE.1));
    // The selected cell in words.
    key(&mut sim, KeyCode::Right);
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(words.contains("bob on GET /api/orders/{id}"), "{words}");
    assert!(words.contains("SURPRISING, seen only as alice"), "{words}");
    // What Enter diffs first, then the facts; the time to the second.
    assert!(
        words
            .contains("Enter: diff #57 and #59 · status 200 · 131 bytes · at 2026-11-21T10:00:00Z"),
        "{words}"
    );
    assert!(!words.contains(".526288338"), "{words}");
}

#[test]
fn every_matrix_cell_has_one_surprise_marker_across_statuses() {
    // bn-8j9s: the `S!` mark is the check marker, the grid's `!` is the
    // marker of the other surprising cells; no cell carries both (`!S! 200`).
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        e.matrix_sessions = vec!["alice".into(), "bob".into(), "carol".into(), "anon".into()];
        e.matrix_rows = vec![
            mrow(
                "s1-a",
                "GET",
                "/a",
                &["alice"],
                vec![
                    cell("alice", "reference", "R", None, &[], None, None, None),
                    cell(
                        "bob",
                        "same",
                        "S!",
                        Some(200),
                        &[1, 2],
                        Some(3),
                        Some("check"),
                        None,
                    ),
                    cell(
                        "carol",
                        "same",
                        "Sp",
                        Some(204),
                        &[1, 2],
                        Some(4),
                        Some("public"),
                        None,
                    ),
                    cell(
                        "anon",
                        "same",
                        "So",
                        Some(301),
                        &[1, 2],
                        Some(5),
                        Some("seen-only-as"),
                        None,
                    ),
                ],
            ),
            mrow(
                "s1-b",
                "GET",
                "/b",
                &["alice"],
                vec![
                    cell("alice", "reference", "R", None, &[], None, None, None),
                    cell(
                        "bob",
                        "different",
                        "D",
                        Some(200),
                        &[1, 2],
                        Some(6),
                        None,
                        None,
                    ),
                    cell(
                        "carol",
                        "denied",
                        "N",
                        Some(403),
                        &[1, 2],
                        Some(7),
                        None,
                        None,
                    ),
                    cell("anon", "untested", ".", None, &[], None, None, None),
                ],
            ),
        ];
    });
    let (mut sim, _feed) = opened(&fake);
    to_matrix(&mut sim);
    for (w, h) in [SMALL, LARGE] {
        let screen = sim.screen(w, h);
        let text = screen.text();
        assert!(!text.contains("!S!"), "{text}");
        assert!(text.contains("S! 200"), "{text}");
        assert!(text.contains("!Sp 204"), "{text}");
        assert!(text.contains("!So 301"), "{text}");
        assert!(text.contains("D 200"), "{text}");
        assert!(text.contains("N 403"), "{text}");
        assert!(!text.contains("!D") && !text.contains("!N"), "{text}");
        // The `S!` cell is still the warning role.
        let (x, y) = screen.find("S! 200").expect("the cell");
        assert_eq!(
            screen.style_at(x, y).expect("a cell").fg,
            Role::Warning.style().fg
        );
    }
}

#[test]
fn a_leak_cell_has_its_own_mark_words_and_colour_whatever_its_class() {
    // bn-28z2 (review cr-uxh733): another session's identity in a
    // `different` answer is a leak: `!L`, the leak colour, `LEAK` in words.
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        e.matrix_rows[0]["cells"][1] = cell(
            "bob",
            "different",
            "L",
            Some(200),
            &[57],
            Some(59),
            Some("other-identity"),
            Some("other-identity"),
        );
    });
    let (mut sim, _feed) = opened(&fake);
    to_matrix(&mut sim);
    let screen = sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen
        .find("!L 200")
        .unwrap_or_else(|| panic!("{}", screen.text()));
    let style = screen.style_at(x, y).expect("a cell");
    assert_eq!(style.fg, Role::Leak.style().fg);
    assert_ne!(style.fg, Role::Error.style().fg);
    assert_ne!(style.fg, Role::Warning.style().fg);
    key(&mut sim, KeyCode::Right);
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(
        words.contains("LEAK, different: this answer holds another session's identity"),
        "{words}"
    );
    assert!(words.contains("SURPRISING, leak:"), "{words}");
}

#[test]
fn a_cell_from_an_older_compare_names_its_own_reference() {
    // bn-2p5n: the row's reference is alice (the newest compare), bob's
    // cell is from a compare against carol.
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| e.matrix_rows[0]["cells"][1]["reference"] = json!("carol"));
    let (mut sim, _feed) = opened(&fake);
    to_matrix(&mut sim);
    key(&mut sim, KeyCode::Right);
    let text = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(text.contains("same: got what carol got"), "{text}");
    assert!(!text.contains("got what alice got"), "{text}");
}

#[test]
fn at_80_columns_the_cell_line_names_the_two_flows_enter_diffs() {
    // bn-2uew: the full timestamp pushed "Enter: diff flows 57 and 59" off
    // the 80-column line, so the flows were only learnt by pressing Enter.
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    to_matrix(&mut sim);
    key(&mut sim, KeyCode::Right);
    let screen = sim.screen(SMALL.0, SMALL.1);
    let (_, y) = screen
        .find("Enter: diff #57 and #59")
        .unwrap_or_else(|| panic!("{}", screen.text()));
    assert!(
        screen
            .row(y)
            .starts_with("Enter: diff #57 and #59 · status 200"),
        "{}",
        screen.row(y)
    );
    assert_snapshot("sessions_matrix_cell_80x24", &screen);
    assert_snapshot("sessions_matrix_cell_160x48", &sim.screen(LARGE.0, LARGE.1));
}

#[test]
fn enter_on_a_surprising_cell_opens_the_diff_of_that_cells_two_flows() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    to_matrix(&mut sim);
    key(&mut sim, KeyCode::Right);
    assert_eq!(
        sim.model().sessions().selected_cell(),
        Some(("s1-a".to_owned(), "bob".to_owned()))
    );
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().overlays().top(), Some("diff"));
    let diffs = fake.calls("flows.diff");
    assert_eq!(diffs.len(), 2);
    assert_eq!(diffs[0].args["a"], "57");
    assert_eq!(diffs[0].args["b"], "59");
    key(&mut sim, KeyCode::Esc);
    // Another cell's own pair: the denied anon cell.
    key(&mut sim, KeyCode::Right);
    key(&mut sim, KeyCode::Enter);
    let diffs = fake.calls("flows.diff");
    assert_eq!(
        (diffs[2].args["a"].clone(), diffs[2].args["b"].clone()),
        (json!("57"), json!("60"))
    );
}

#[test]
fn a_cell_without_evidence_says_why_and_opens_nothing() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    to_matrix(&mut sim);
    // The reference cell.
    key(&mut sim, KeyCode::Enter);
    assert!(
        status(&sim).contains("alice is the reference"),
        "{}",
        status(&sim)
    );
    // The untested anon cell of the second row.
    key(&mut sim, KeyCode::Down);
    key(&mut sim, KeyCode::Right);
    key(&mut sim, KeyCode::Right);
    key(&mut sim, KeyCode::Enter);
    assert!(status(&sim).contains("is untested"), "{}", status(&sim));
    // The skipped cell says its reason.
    key(&mut sim, KeyCode::Down);
    key(&mut sim, KeyCode::Enter);
    assert!(
        status(&sim).contains("skipped (a state-changing method"),
        "{}",
        status(&sim)
    );
    assert_eq!(fake.calls("flows.diff").len(), 0);
    assert_eq!(sim.model().overlays().top(), None);
}

#[test]
fn s_shows_only_the_surprising_rows() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    to_matrix(&mut sim);
    assert_eq!(sim.model().sessions().matrix_rows(), 3);
    sim.key(Key::char('s'));
    let last = fake.calls("authz.matrix").pop().expect("a read");
    assert_eq!(last.args["surprising"], true);
    assert_eq!(sim.model().sessions().matrix_rows(), 1);
    assert!(
        sim.screen(SMALL.0, SMALL.1)
            .contains("surprising rows only")
    );
    sim.key(Key::char('s'));
    assert_eq!(sim.model().sessions().matrix_rows(), 3);
}

// ---- compare ---------------------------------------------------------------------

#[test]
fn the_compare_confirm_shows_the_count_from_the_dry_run_then_the_job_refreshes_the_matrix() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = app(&fake);
    // The Flows filter the comparison takes.
    sim.key(Key::char('f'));
    sim.type_text("host:shop.test");
    key(&mut sim, KeyCode::Enter);
    let filter = sim.model().effective_filter().expect("a filter");
    assert!(filter.contains("host:shop.test"), "{filter}");
    sim.key(Key::char('4'));
    sim.event(&Event::Tick);
    to_matrix(&mut sim);
    sim.key(Key::char('a'));
    assert_eq!(sim.model().overlays().top(), Some("sessions.compare"));
    let small_dialog = sim.screen(SMALL.0, SMALL.1);
    super::support::assert_narrow_modal_gutters(&small_dialog, "Compare as which sessions?");
    assert_snapshot("sessions_compare_dialog_80x24", &small_dialog);
    let dialog = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(dialog.contains("[x] alice"), "{dialog}");
    assert!(
        dialog.contains("[ ] bob (paused"),
        "a paused session starts unchosen: {dialog}"
    );
    assert!(dialog.contains("[x] anon (no credentials)"), "{dialog}");
    assert!(
        dialog.contains("--methods all is not offered here"),
        "{dialog}"
    );
    // Only carol and anon: alice off.
    sim.key(Key::char(' '));
    key(&mut sim, KeyCode::Enter);
    let dry = fake.calls("authz.compare");
    assert_eq!(dry.len(), 1);
    assert_eq!(dry[0].args["dry_run"], true);
    assert_eq!(dry[0].args["sessions"], "carol,anon");
    assert_eq!(dry[0].args["methods"], "get");
    assert_eq!(dry[0].args["filter"], json!([filter]));
    // The confirm names the flows, the requests and the units.
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    let question = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(question.contains("Compare 4 flows"), "{question}");
    assert!(question.contains("of 9 matched"), "{question}");
    assert!(question.contains("as carol, anon"), "{question}");
    assert!(
        question.contains("16 requests (16 units; 84 left"),
        "{question}"
    );
    assert!(
        question.contains("1 state-changing flow skipped"),
        "{question}"
    );
    assert_snapshot(
        "sessions_compare_confirm_80x24",
        &sim.screen(SMALL.0, SMALL.1),
    );
    sim.key(Key::char('y'));
    let runs = fake.calls("authz.compare");
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[1].args["dry_run"], false);
    assert_eq!(runs[1].args["methods"], "get", "never --methods all");
    assert!(
        status(&sim).contains("started as job 12"),
        "{}",
        status(&sim)
    );
    assert_eq!(sim.model().sessions().running_jobs(), [12]);
    // While it runs, jobs list now and then; the matrix is read when it ends.
    sim.model_mut().sessions_mut().set_job_poll(Duration::ZERO);
    let reads = fake.calls("authz.matrix").len();
    sim.event(&Event::Tick);
    assert_ne!(fake.calls("jobs.list").len(), 0);
    assert_eq!(fake.calls("authz.matrix").len(), reads);
    fake.with(|e| e.running.clear());
    sim.event(&Event::Tick);
    assert_eq!(fake.calls("authz.matrix").len(), reads + 1);
    assert_eq!(sim.model().sessions().running_jobs(), [] as [u64; 0]);
    assert!(status(&sim).contains("job 12 ended"), "{}", status(&sim));
}

/// bn-2g1x: a dry run that sends nothing because the flows have no session
/// says why and how to fix it, and the dialog opens again with a stored
/// session as the reference; `r` goes through the others.
#[test]
fn a_zero_estimate_explains_the_missing_reference_and_r_chooses_one() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| e.no_reference = true);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('a'));
    let dialog = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(
        dialog.contains("Reference: each flow's own session (r: choose one)"),
        "{dialog}"
    );
    // carol off: only alice and anon.
    key(&mut sim, KeyCode::Down);
    key(&mut sim, KeyCode::Down);
    sim.key(Key::char(' '));
    key(&mut sim, KeyCode::Enter);
    let line = status(&sim);
    assert!(line.contains("nothing to send"), "{line}");
    assert!(line.contains("8 without a reference session"), "{line}");
    assert!(
        line.contains("Fix: r in the compare dialog chooses a reference (such as alice)"),
        "{line}"
    );
    // The dialog is open again: why, and alice as the reference.
    assert_eq!(sim.model().overlays().top(), Some("sessions.compare"));
    let dialog = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(
        dialog.contains("Reference: alice (r: the next)"),
        "{dialog}"
    );
    assert!(
        dialog.contains("8 of 9 flows were captured without a session"),
        "{dialog}"
    );
    assert!(dialog.contains("[ ] carol"), "the choice is kept: {dialog}");
    sim.key(Key::char('r'));
    let dialog = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(
        dialog.contains("Reference: carol (r: the next)"),
        "{dialog}"
    );
    assert!(
        !dialog.contains("Reference: bob"),
        "bob is paused: {dialog}"
    );
    assert_snapshot(
        "sessions_compare_reference_80x24",
        &sim.screen(SMALL.0, SMALL.1),
    );
    key(&mut sim, KeyCode::Enter);
    let dry = fake.calls("authz.compare");
    assert_eq!(dry.len(), 2);
    assert_eq!(dry[0].args["reference"], Value::Null);
    assert_eq!(dry[1].args["reference"], "carol");
    assert_eq!(dry[1].args["sessions"], "alice,anon");
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    let question = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(
        question.contains("as alice, anon against carol"),
        "{question}"
    );
    sim.key(Key::char('y'));
    let runs = fake.calls("authz.compare");
    let run = runs.last().expect("the run");
    assert_eq!(run.args["dry_run"], false);
    assert_eq!(run.args["reference"], "carol");
}

/// bn-2g1x: with no stored session the zero estimate says how to store one.
#[test]
fn a_zero_estimate_with_no_session_says_how_to_store_one() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        e.no_reference = true;
        e.sessions.clear();
    });
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('a'));
    sim.key(Key::char('r'));
    let dialog = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(
        dialog.contains("no stored session to be the reference"),
        "{dialog}"
    );
    key(&mut sim, KeyCode::Enter);
    let line = status(&sim);
    assert!(
        line.contains("Fix: :sessions capture NAME --from @sel on a login flow"),
        "{line}"
    );
    assert_eq!(sim.model().overlays().top(), Some("sessions.compare"));
    let dialog = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(dialog.contains("No session is stored"), "{dialog}");
}

#[test]
fn a_dry_run_that_selects_nothing_asks_nothing() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    fake.with(|e| e.matrix_rows.clear());
    // The stand-in says 4 flows; make it none by refusing nothing but
    // answering a plan with no flows.
    fake.refuse(
        "authz.compare",
        CommandError::usage("bad-sessions", "unknown session `zed` in --sessions")
            .with_fix("teapot sessions list"),
    );
    sim.key(Key::char('a'));
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().overlays().top(), None);
    let line = status(&sim);
    assert!(line.contains("unknown session `zed`"), "{line}");
    assert!(line.contains("(bad-sessions)"), "{line}");
    assert!(line.contains("fix: teapot sessions list"), "{line}");
}

// ---- sessions ----------------------------------------------------------------------

#[test]
fn a_paused_session_shows_its_reason_and_evidence_flows_at_both_sizes() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    let small = sim.screen(SMALL.0, SMALL.1);
    let text = small.text();
    assert!(text.contains("paused: logged out twice"), "{text}");
    assert!(text.contains("evidence: flow 41"), "{text}");
    assert!(text.contains("evidence: flow 42"), "{text}");
    assert!(text.contains("sessions resume bob"), "{text}");
    assert!(text.contains("cookies only"), "{text}");
    assert!(text.contains("* alice"), "the default is marked: {text}");
    assert_snapshot("sessions_paused_80x24", &small);
    assert_snapshot("sessions_paused_160x48", &sim.screen(LARGE.0, LARGE.1));
    // `sessions show` was asked for bob only, and never with values.
    let shows = fake.calls("sessions.show");
    assert_eq!(shows.len(), 1);
    assert_eq!(shows[0].args, json!({"name": "bob"}));
}

#[test]
fn enter_on_an_evidence_flow_selects_it_in_flows() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    let lines = sim.model().sessions().session_lines();
    let at = lines
        .iter()
        .position(|l| *l == SessionLine::Evidence(1, 41))
        .expect("flow 41's line");
    for _ in 0..at {
        sim.key(Key::char('j'));
    }
    assert_eq!(
        sim.model().sessions().selected_session_line(),
        Some(SessionLine::Evidence(1, 41))
    );
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().shell().view(), View::Flows);
    assert_eq!(sim.model().selected_flow(), Some(41));
}

#[test]
fn check_use_and_resume_run_their_commands_and_say_what_came_back() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    // On alice (the first line).
    sim.key(Key::char('c'));
    let checks = fake.calls("sessions.check");
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].args, json!({"name": "alice"}));
    let line = status(&sim);
    assert!(line.contains("sessions check alice · logged-in"), "{line}");
    assert!(line.contains("as alice 200, as anon 401"), "{line}");
    // alice is the default already.
    sim.key(Key::char('u'));
    assert_eq!(fake.calls("sessions.use").len(), 0);
    assert!(status(&sim).contains("already the default"));
    // On bob: use, then resume after the confirm.
    sim.key(Key::char('j'));
    sim.key(Key::char('u'));
    assert_eq!(fake.calls("sessions.use")[0].args, json!({"name": "bob"}));
    assert!(status(&sim).contains("default session: bob (was alice)"));
    let reads = fake.calls("sessions.list").len();
    sim.key(Key::char('R'));
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    let question = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(question.contains("Resume session bob?"), "{question}");
    assert!(question.contains("(flows 41, 42)"), "{question}");
    assert!(
        fake.calls("sessions.resume").is_empty(),
        "nothing before the yes"
    );
    sim.key(Key::char('y'));
    let resumes = fake.calls("sessions.resume");
    assert_eq!(resumes.len(), 1);
    assert_eq!(resumes[0].args, json!({"name": "bob"}));
    assert!(
        status(&sim)
            .contains("session bob resumed; it was paused: logged out twice (flows 41, 42)"),
        "{}",
        status(&sim)
    );
    // Each action reads the sessions again.
    assert!(fake.calls("sessions.list").len() > reads);
    // No resume on an active session.
    sim.key(Key::char('g'));
    sim.key(Key::char('g'));
    sim.key(Key::char('R'));
    assert_eq!(sim.model().overlays().top(), None);
    assert!(status(&sim).contains("not paused"));
}

// ---- macros ----------------------------------------------------------------------

#[test]
fn the_macros_show_their_steps_and_a_run_confirm_names_the_state_changing_ones() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::BackTab);
    assert_eq!(sim.model().sessions().panel(), Panel::Macros);
    let text = sim.screen(SMALL.0, SMALL.1).text();
    assert!(text.contains("login-alice"), "{text}");
    assert!(text.contains("verified"), "{text}");
    assert!(text.contains("unverified (changed"), "{text}");
    // login-alice logs alice in.
    assert!(sim.screen(LARGE.0, LARGE.1).text().contains("alice"));
    sim.key(Key::char('j'));
    key(&mut sim, KeyCode::Enter);
    assert_eq!(
        fake.calls("macros.show")[0].args,
        json!({"name": "checkout"})
    );
    let small = sim.screen(SMALL.0, SMALL.1);
    let text = small.text();
    assert!(text.contains("1. GET https://shop.test/cart"), "{text}");
    assert!(text.contains("2. [changes state] POST"), "{text}");
    assert_snapshot("sessions_macros_80x24", &small);
    assert_snapshot("sessions_macros_160x48", &sim.screen(LARGE.0, LARGE.1));
    sim.key(Key::char('r'));
    // bn-29ty: the session is asked first (nothing is sent by it).
    assert_eq!(sim.model().overlays().top(), Some("sessions.macro-as"));
    assert_eq!(fake.calls("macros.run").len(), 0);
    key(&mut sim, KeyCode::Enter);
    // The unconfirmed call's own words are the question.
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    let question = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(question.contains("Run macro checkout"), "{question}");
    assert!(question.contains("steps 2, 3 change state"), "{question}");
    assert!(
        question.contains("as alice (the default session)"),
        "{question}"
    );
    let runs = fake.calls("macros.run");
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].confirmation, Confirmation::None);
    sim.key(Key::char('y'));
    let runs = fake.calls("macros.run");
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[1].confirmation, Confirmation::Yes);
    assert!(
        status(&sim).contains("macro checkout · completed · 3 of 3 steps done (3 units"),
        "{}",
        status(&sim)
    );
}

#[test]
fn a_login_macro_runs_as_the_session_it_logs_in() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::BackTab);
    sim.key(Key::char('r'));
    // bn-29ty: the dialog starts on the session the macro logs in.
    key(&mut sim, KeyCode::Enter);
    assert_eq!(fake.calls("macros.run")[0].args["session"], "alice");
    sim.key(Key::char('n'));
    assert_eq!(
        fake.calls("macros.run").len(),
        1,
        "no means nothing is sent"
    );
}

/// bn-29ty (S-A1): the macro run asks which session it is sent as: the dialog
/// at both sizes, another stored session, `anon`, and no; the confirm names
/// the session chosen, and only its yes sends.
#[test]
fn the_macro_run_lets_the_person_pick_the_session_before_the_confirm() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::BackTab);
    sim.key(Key::char('j'));
    sim.key(Key::char('r'));
    assert_eq!(sim.model().overlays().top(), Some("sessions.macro-as"));
    assert_eq!(
        fake.calls("macros.run").len(),
        0,
        "the dialog sends nothing"
    );
    let small = sim.screen(SMALL.0, SMALL.1);
    super::support::assert_narrow_modal_gutters(&small, "Run the macro as which session?");
    assert_snapshot("sessions_macro_as_80x24", &small);
    assert_snapshot("sessions_macro_as_160x48", &sim.screen(LARGE.0, LARGE.1));
    let text = small.text();
    assert!(text.contains("(*) alice (the default session)"), "{text}");
    assert!(text.contains("anon"), "{text}");
    assert!(text.contains("none"), "{text}");
    // carol: two lines down from alice (bob is between).
    sim.key(Key::char('j'));
    sim.key(Key::char('j'));
    key(&mut sim, KeyCode::Enter);
    let runs = fake.calls("macros.run");
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].args["session"], "carol");
    assert_eq!(runs[0].confirmation, Confirmation::None);
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    for (w, h) in [SMALL, LARGE] {
        let question = flat(&sim.screen(w, h));
        assert!(
            question.contains("Run macro checkout as carol?"),
            "{question}"
        );
        assert!(question.contains("steps 2, 3 change state"), "{question}");
    }
    assert_snapshot(
        "sessions_macro_as_confirm_80x24",
        &sim.screen(SMALL.0, SMALL.1),
    );
    // No: nothing is sent.
    sim.key(Key::char('n'));
    assert_eq!(fake.calls("macros.run").len(), 1);

    // anon is a choice, and the yes sends as anon.
    sim.key(Key::char('r'));
    sim.key(Key::char('j'));
    sim.key(Key::char('j'));
    sim.key(Key::char('j'));
    key(&mut sim, KeyCode::Enter);
    let question = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(
        question.contains("Run macro checkout as anon (no credentials)?"),
        "{question}"
    );
    sim.key(Key::char('y'));
    let runs = fake.calls("macros.run");
    assert_eq!(runs.len(), 3);
    assert_eq!(runs[2].args["session"], "anon");
    assert_eq!(runs[2].confirmation, Confirmation::Yes);

    // Esc in the dialog sends nothing at all.
    sim.key(Key::char('r'));
    key(&mut sim, KeyCode::Esc);
    assert_eq!(fake.calls("macros.run").len(), 3);
    assert_eq!(sim.model().overlays().top(), None);
}

/// bn-29ty: a session or macro name in the macro dialog and its confirm is
/// the person's text but still drawn escaped and cut.
#[test]
fn hostile_names_in_the_macro_dialog_and_its_confirm_are_escaped() {
    let fake = Fake::default();
    let long = "x".repeat(300);
    fake.with(|e| {
        e.sessions = vec![
            session("a\u{1b}]0;pwn\u{7}b\u{202e}c", true, false, &[], None),
            session(&long, false, false, &[], None),
        ];
        e.macros = vec![
            json!({"name": "m\u{1b}[2Jx\u{200f}", "status": "unverified",
            "steps": 1, "state_changing": 0, "last_run": null, "last_run_state": null,
            "verified_cleared": false, "reason": null, "line": null, "column": null,
            "error": null}),
        ];
    });
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::BackTab);
    sim.key(Key::char('r'));
    for _ in 0..2 {
        for (w, h) in [SMALL, LARGE] {
            let text = sim.screen(w, h).text();
            for c in ['\u{1b}', '\u{7}', '\u{202e}', '\u{200f}'] {
                assert!(!text.contains(c), "{c:?} in {text}");
            }
            assert!(!text.contains(&"x".repeat(150)), "an unbounded name");
        }
        // The long name, then the confirm.
        sim.key(Key::char('j'));
    }
    key(&mut sim, KeyCode::Enter);
    for (w, h) in [SMALL, LARGE] {
        let text = sim.screen(w, h).text();
        for c in ['\u{1b}', '\u{7}', '\u{202e}', '\u{200f}'] {
            assert!(!text.contains(c), "{c:?} in {text}");
        }
        assert!(!text.contains(&"x".repeat(150)), "an unbounded name");
    }
}

// ---- refusals ----------------------------------------------------------------------

fn refusal(reason: &'static str, fix: &'static str) -> CommandError {
    CommandError::refused(reason, format!("refused because {reason}"))
        .with_fix(CommandLine::fixed(fix))
}

#[test]
fn a_refusal_from_each_command_is_shown_with_its_reason_and_fix() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    let expect = |sim: &Simulator<App>, reason: &str, fix: &str| {
        let line = status(sim);
        assert!(
            line.contains(&format!("refused because {reason} ({reason})")),
            "{line}"
        );
        assert!(line.contains(&format!("fix: {fix}")), "{line}");
    };
    fake.refuse(
        "sessions.check",
        refusal("session-paused", "teapot sessions resume alice"),
    );
    sim.key(Key::char('c'));
    expect(&sim, "session-paused", "teapot sessions resume alice");
    sim.key(Key::char('j'));
    fake.refuse(
        "sessions.use",
        refusal("no-such-session", "teapot sessions list"),
    );
    sim.key(Key::char('u'));
    expect(&sim, "no-such-session", "teapot sessions list");
    fake.refuse(
        "sessions.resume",
        refusal("project-locked", "teapot projects unlock"),
    );
    sim.key(Key::char('R'));
    sim.key(Key::char('y'));
    expect(&sim, "project-locked", "teapot projects unlock");
    fake.refuse(
        "authz.compare",
        refusal("outside-window", "teapot pass show"),
    );
    sim.key(Key::char('a'));
    key(&mut sim, KeyCode::Enter);
    expect(&sim, "outside-window", "teapot pass show");
    key(&mut sim, KeyCode::BackTab);
    fake.refuse("macros.run", refusal("ceiling-reached", "teapot pass show"));
    sim.key(Key::char('r'));
    // bn-29ty: the session is chosen first.
    key(&mut sim, KeyCode::Enter);
    expect(&sim, "ceiling-reached", "teapot pass show");
    // The reads: each panel says what failed.
    for command in ["sessions.list", "authz.matrix", "macros.list"] {
        fake.refuse(command, refusal("engine-busy", "teapot proxy status"));
    }
    sim.key(Key::ctrl('r'));
    for panel in 0..3 {
        let text = flat(&sim.screen(LARGE.0, LARGE.1));
        assert!(
            text.contains("refused because engine-busy (engine-busy) - fix: teapot proxy status"),
            "panel {panel}: {text}"
        );
        key(&mut sim, KeyCode::Tab);
    }
}

// ---- nothing to show ---------------------------------------------------------------

#[test]
fn the_view_with_no_sessions_no_results_and_no_macros_says_what_to_do() {
    let fake = Fake::default();
    let (mut sim, _feed) = opened(&fake);
    let text = sim.screen(SMALL.0, SMALL.1).text();
    assert!(text.contains("No sessions yet"), "{text}");
    assert_snapshot("sessions_empty_80x24", &sim.screen(SMALL.0, SMALL.1));
    to_matrix(&mut sim);
    let text = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(text.contains("No authorization results yet"), "{text}");
    // The model's advice.
    assert!(
        text.contains("teapot authz compare 'host:app.example.test'"),
        "{text}"
    );
    assert_snapshot(
        "sessions_matrix_empty_160x48",
        &sim.screen(LARGE.0, LARGE.1),
    );
    key(&mut sim, KeyCode::Enter);
    assert_eq!(fake.calls("flows.diff").len(), 0);
    key(&mut sim, KeyCode::Tab);
    let text = sim.screen(SMALL.0, SMALL.1).text();
    assert!(text.contains("No macros yet"), "{text}");
    // Actions on nothing send nothing.
    sim.key(Key::char('r'));
    key(&mut sim, KeyCode::BackTab);
    key(&mut sim, KeyCode::BackTab);
    sim.key(Key::char('c'));
    sim.key(Key::char('R'));
    assert_eq!(fake.calls("sessions.check").len(), 0);
    assert_eq!(fake.calls("macros.run").len(), 0);
    assert_eq!(sim.model().overlays().top(), None);
}

/// bn-3p7w: the footer line of a screen.
fn footer_line(screen: &Screen) -> String {
    screen.text().lines().last().unwrap_or_default().to_owned()
}

#[test]
fn a_session_made_on_the_command_line_shows_at_once_and_the_reread_key_stays_in_the_footer() {
    let fake = Fake::default();
    let (mut sim, _feed) = opened(&fake);
    assert!(
        sim.screen(SMALL.0, SMALL.1)
            .text()
            .contains("No sessions yet"),
        "{}",
        sim.screen(SMALL.0, SMALL.1).text()
    );
    // The reread key shows at 120 (the footer) and 80 columns (the view's
    // own line: the footer keeps Tab and Enter there).
    reread_key_shows(&mut sim);
    let reads = fake.calls("sessions.list").len();
    sim.key(Key::char(':'));
    sim.type_text("sessions create alice");
    key(&mut sim, KeyCode::Enter);
    assert_eq!(fake.calls("sessions.create").len(), 1);
    // The reply's overlay closes; the view lists alice with no Ctrl-R.
    while sim.model().overlays().top().is_some() {
        key(&mut sim, KeyCode::Esc);
    }
    sim.event(&Event::Tick);
    assert!(fake.calls("sessions.list").len() > reads, "read again");
    let text = sim.screen(SMALL.0, SMALL.1).text();
    assert!(!text.contains("No sessions yet"), "{text}");
    assert!(text.contains("alice"), "{text}");
    // A read-only command reads nothing again.
    let reads = fake.calls("sessions.list").len();
    sim.key(Key::char(':'));
    sim.type_text("sessions show alice");
    key(&mut sim, KeyCode::Enter);
    while sim.model().overlays().top().is_some() {
        key(&mut sim, KeyCode::Esc);
    }
    let after = fake
        .all_calls()
        .iter()
        .filter(|c| c.command == "sessions.list" && c.args == json!({}))
        .count();
    // The header's own poll may read once; the view adds nothing.
    assert!(after <= reads + 1, "{after} > {reads} + 1");
    // With sessions listed, the key still shows at both widths.
    reread_key_shows(&mut sim);
}

/// bn-3p7w: Ctrl+r is on screen at 120 columns (in the footer) and at 80
/// (the footer keeps its other keys, the view's line has it).
fn reread_key_shows(sim: &mut Simulator<App>) {
    let wide = sim.screen(120, 24);
    let footer = footer_line(&wide);
    assert!(footer.contains("Ctrl+r reread"), "{footer}");
    assert!(footer.contains("? help"), "{footer}");
    let narrow = sim.screen(SMALL.0, SMALL.1);
    let footer = footer_line(&narrow);
    assert!(
        footer.contains("Tab panel") && footer.contains("? help"),
        "{footer}"
    );
    let text = narrow.text();
    let lines: Vec<&str> = text.lines().collect();
    let body = lines[..lines.len() - 1].join("\n");
    assert!(body.contains("Ctrl+r"), "{}", narrow.text());
}

// ---- size and paging ---------------------------------------------------------------

fn big(fake: &Fake) {
    let sessions: Vec<String> = (0..8).map(|i| format!("user-{i}")).collect();
    fake.with(|e| {
        e.sessions = sessions
            .iter()
            .map(|s| session(s, s == "user-0", false, &[], None))
            .collect();
        e.matrix_sessions.clone_from(&sessions);
        e.matrix_rows = (0..200)
            .map(|r| {
                let cells = sessions
                    .iter()
                    .enumerate()
                    .map(|(c, s)| {
                        if c == 0 {
                            cell(s, "reference", "R", None, &[], None, None, None)
                        } else {
                            cell(s, "denied", "N", Some(403), &[1, 2], Some(3), None, None)
                        }
                    })
                    .collect();
                mrow(
                    &format!("s1-{r:03}"),
                    "GET",
                    &format!("/api/item/{r:03}"),
                    &["user-0"],
                    cells,
                )
            })
            .collect();
    });
}

#[test]
fn eight_sessions_by_200_shapes_at_80x24_scroll_across_and_page_with_the_cursor() {
    let fake = Fake::default();
    big(&fake);
    let (mut sim, _feed) = opened(&fake);
    to_matrix(&mut sim);
    // One page, not all of them.
    assert_eq!(fake.calls("authz.matrix").len(), 1);
    assert_eq!(sim.model().sessions().matrix_rows(), MATRIX_PAGE as usize);
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("user-0"), "{}", screen.text());
    assert!(
        !screen.contains("user-7"),
        "8 columns do not fit 80: {}",
        screen.text()
    );
    assert_snapshot("sessions_matrix_big_80x24", &screen);
    // Across: the last column comes into view, the first column stays.
    for _ in 0..7 {
        sim.key(Key::char('l'));
    }
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(sim.model().sessions().matrix_col_offset() > 0);
    // The column heads: user-0 scrolled off, the corner stays.
    let (_, heads) = screen.find("Endpoint").expect("the corner");
    let heads = screen.row(heads);
    assert!(heads.contains("user-7"), "{}", screen.text());
    assert!(!heads.contains("user-0"), "{}", screen.text());
    assert!(heads.starts_with("Endpoint"), "{heads}");
    let (x, _) = screen.find("GET /api/item/000").expect("the first column");
    assert_eq!(x, 0);
    // Down: each page is asked once, when the cursor nears the end.
    for _ in 0..30 {
        sim.key(Key::char('j'));
        let _ = sim.screen(SMALL.0, SMALL.1);
    }
    assert_eq!(
        fake.calls("authz.matrix").len(),
        1,
        "row 30 of 50: no page yet"
    );
    for _ in 0..15 {
        sim.key(Key::char('j'));
    }
    assert_eq!(fake.calls("authz.matrix").len(), 2);
    assert_eq!(sim.model().sessions().matrix_rows(), 100);
    sim.key(Key::char('G'));
    sim.key(Key::char('G'));
    sim.key(Key::char('G'));
    sim.key(Key::char('G'));
    assert_eq!(sim.model().sessions().matrix_rows(), 200);
    let reads = fake.calls("authz.matrix");
    assert_eq!(reads.len(), 4, "one call per page");
    assert_eq!(reads[3].args["after"], "150");
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("GET /api/item/199"), "{}", screen.text());
    assert!(screen.contains("row 200 of 200"), "{}", screen.text());
}

#[test]
fn a_right_to_left_override_in_a_path_does_not_move_the_columns() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        e.matrix_rows[1]["path"] = json!("/api/\u{202e}eliforp\u{1b}[31m");
        e.matrix_sessions.push("zed\u{202e}x".into());
        for row in &mut e.matrix_rows {
            let cells = row["cells"].as_array_mut().expect("cells");
            cells.push(cell(
                "zed\u{202e}x",
                "denied",
                "N",
                Some(403),
                &[1],
                Some(2),
                None,
                None,
            ));
        }
    });
    let (mut sim, _feed) = opened(&fake);
    to_matrix(&mut sim);
    for (w, h) in [SMALL, LARGE] {
        let screen = sim.screen(w, h);
        let text = screen.text();
        assert!(
            !text.contains('\u{202e}') && !text.contains('\u{1b}'),
            "{text}"
        );
        assert!(text.contains("\\u{202e}"), "shown as an escape: {text}");
        // The N 403 cells of the three rows start in the same column.
        let rows: Vec<u16> = (0..h)
            .filter(|y| screen.row(*y).contains("N 403"))
            .collect();
        assert_eq!(rows.len(), 3, "{text}");
        let xs: Vec<usize> = rows
            .iter()
            .map(|y| {
                let line = screen.row(*y);
                line[..line.rfind("N 403").expect("cell")].chars().count()
            })
            .collect();
        assert!(xs.windows(2).all(|p| p[0] == p[1]), "{xs:?}\n{text}");
    }
}

// ---- credentials and hostile text ---------------------------------------------------

#[test]
fn no_frame_ever_holds_a_credential_marker_from_a_fixtures_extra_fields() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    let look = |sim: &mut Simulator<App>| {
        for (w, h) in [SMALL, LARGE] {
            let text = sim.screen(w, h).text();
            assert!(!text.contains(MARKER), "{text}");
            assert!(!text.contains("5b1e"), "not even part of it: {text}");
        }
    };
    look(&mut sim);
    // Every session line, opened and closed.
    for _ in 0..12 {
        key(&mut sim, KeyCode::Enter);
        look(&mut sim);
        sim.key(Key::char('j'));
    }
    to_matrix(&mut sim);
    for _ in 0..3 {
        for _ in 0..3 {
            look(&mut sim);
            sim.key(Key::char('l'));
        }
        sim.key(Key::char('j'));
    }
    key(&mut sim, KeyCode::Tab);
    for _ in 0..3 {
        key(&mut sim, KeyCode::Enter);
        look(&mut sim);
        sim.key(Key::char('j'));
    }
    // Nothing asked for a value.
    for call in fake.all_calls() {
        assert_ne!(call.args.get("values"), Some(&json!(true)), "{call:?}");
    }
}

#[test]
fn hostile_session_and_macro_names_are_escaped() {
    let fake = Fake::default();
    fake.with(|e| {
        e.sessions = vec![session(
            "a\u{1b}]0;pwn\u{7}b\u{202e}c",
            true,
            false,
            &[],
            None,
        )];
        e.macros = vec![json!({"name": "m\u{1b}[2Jx\u{200f}", "status": "broken",
            "steps": null, "state_changing": null, "last_run": null, "last_run_state": null,
            "verified_cleared": false, "reason": "syntax\u{202e}", "line": 1, "column": 1,
            "error": "bad"})];
    });
    let (mut sim, _feed) = opened(&fake);
    for _ in 0..3 {
        for (w, h) in [SMALL, LARGE] {
            let text = sim.screen(w, h).text();
            for c in ['\u{1b}', '\u{7}', '\u{202e}', '\u{200f}'] {
                assert!(!text.contains(c), "{c:?} in {text}");
            }
        }
        key(&mut sim, KeyCode::Tab);
    }
    // A broken macro is not run.
    key(&mut sim, KeyCode::BackTab);
    sim.key(Key::char('r'));
    assert_eq!(fake.calls("macros.run").len(), 0);
    assert!(status(&sim).contains("cannot be read"));
}

// ---- keys ----------------------------------------------------------------------------

#[test]
fn four_shows_the_view_from_every_view_and_tab_walks_the_panels() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = app(&fake);
    for back in ['1', '2', '3'] {
        sim.key(Key::char('4'));
        assert_eq!(sim.model().shell().view(), View::Sessions);
        sim.key(Key::char(back));
        assert_ne!(sim.model().shell().view(), View::Sessions);
    }
    sim.key(Key::char('4'));
    assert!(
        sim.screen(SMALL.0, SMALL.1).row(1).contains("Sessions"),
        "the tab"
    );
    for want in [Panel::Matrix, Panel::Macros, Panel::Sessions] {
        key(&mut sim, KeyCode::Tab);
        assert_eq!(sim.model().sessions().panel(), want);
    }
    // A click on a panel's name shows it.
    let screen = sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen.find(" Macros ").expect("the panel bar");
    sim.click(x + 2, y);
    assert_eq!(sim.model().sessions().panel(), Panel::Macros);
}

#[test]
fn the_view_keys_collide_with_nothing_and_help_lists_them_and_the_cli_only_compare() {
    let global = ACTIONS
        .iter()
        .flat_map(|a| a.keys.iter())
        .any(|(c, chord)| c.is_empty() && *chord == "4");
    assert!(!global, "4 is not a global key");
    let owners: Vec<&str> = ACTIONS
        .iter()
        .filter(|a| a.keys.iter().any(|(_, chord)| *chord == "4"))
        .map(|a| a.id)
        // Another view's own "go to Sessions" key is the same digit in its
        // own context (bn-3u30 and the later M5 views).
        .filter(|id| !id.ends_with(".to-sessions"))
        .collect();
    assert_eq!(owners, ["sessions-view.show"]);
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('?'));
    assert_eq!(sim.model().overlays().top(), Some("help"));
    let mut text = String::new();
    for _ in 0..8 {
        text.push_str(&sim.screen(LARGE.0, LARGE.1).text());
        key(&mut sim, KeyCode::PageDown);
    }
    for needle in [
        "Make the selected session the project default",
        "diff the cell's reference and candidate",
        // bn-2uew: the diff is the stored flows, credentials included (the
        // sentence wraps in the box; its whole text is checked below).
        "Authorization",
        "--methods all",
        "CLI only",
        "Show only the surprising rows",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
    let enter = ACTIONS
        .iter()
        .find(|a| a.id == "sessions-view.enter")
        .expect("the Enter action");
    assert!(
        enter.help.contains(
            "The diff shows the two captured flows as stored, including their Cookie and \
             Authorization headers"
        ),
        "{}",
        enter.help
    );
}

#[test]
fn the_footer_follows_the_active_panel_at_both_sizes() {
    // bn-3s58: Sessions, Matrix and Macros each show their own keys.
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    let footer = |sim: &mut Simulator<App>, size: (u16, u16)| {
        let screen = sim.screen(size.0, size.1);
        screen.row(size.1 - 1)
    };
    // Sessions panel.
    let small = footer(&mut sim, SMALL);
    assert!(small.contains("Enter details"), "{small}");
    assert!(
        !small.contains("←→") && !small.contains("BackTab"),
        "{small}"
    );
    let large = footer(&mut sim, LARGE);
    for key in ["check", "use", "resume"] {
        assert!(large.contains(key), "{large}");
    }
    for key in ["surprising", "run"] {
        assert!(!large.contains(key), "{large}");
    }
    // Matrix.
    key(&mut sim, KeyCode::Tab);
    let small = footer(&mut sim, SMALL);
    assert!(
        small.contains("Enter diff") && small.contains("↑↓←→ move"),
        "{small}"
    );
    let large = footer(&mut sim, LARGE);
    for key in ["surprising", "compare", "diff"] {
        assert!(large.contains(key), "{large}");
    }
    for key in ["check", "use", "resume", " run"] {
        assert!(!large.contains(key), "{large}");
    }
    // Macros.
    key(&mut sim, KeyCode::Tab);
    let small = footer(&mut sim, SMALL);
    assert!(small.contains("Enter steps"), "{small}");
    let large = footer(&mut sim, LARGE);
    for key in ["run", "steps"] {
        assert!(large.contains(key), "{large}");
    }
    for key in ["surprising", "check", "resume", "compare"] {
        assert!(!large.contains(key), "{large}");
    }
}

// ---- bn-e3up: a confirmed send refused for scope asks again -----------------------

#[test]
fn a_confirmed_macro_run_refused_for_scope_asks_again_after_the_host_is_added() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::BackTab);
    sim.key(Key::char('j'));
    key(&mut sim, KeyCode::Enter);
    sim.key(Key::char('r'));
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    fake.refuse(
        "macros.run",
        CommandError::usage("out-of-scope", "shop.test is out of scope")
            .with_fix("teapot scope add shop.test")
            .with_advice(Advice::new(AdviceLevel::Info, REQUESTS_SENT, "0")),
    );
    sim.key(Key::char('y'));
    assert_eq!(sim.model().overlays().top(), Some("scope"));
    fake.with(|e| {
        e.refuse.remove("macros.run");
    });
    key(&mut sim, KeyCode::Enter);
    assert_eq!(fake.calls("scope.add").len(), 1);
    let runs = fake.calls("macros.run");
    assert_eq!(runs.len(), 3, "ask, confirmed (refused), ask again");
    assert_eq!(runs[2].confirmation, Confirmation::None);
    assert_eq!(runs[2].args, runs[0].args);
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
}

#[test]
fn a_confirmed_compare_refused_for_scope_asks_again_after_the_host_is_added() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = app(&fake);
    sim.key(Key::char('4'));
    sim.event(&Event::Tick);
    to_matrix(&mut sim);
    sim.key(Key::char('a'));
    sim.key(Key::char(' '));
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    fake.refuse(
        "authz.compare",
        CommandError::usage("out-of-scope", "shop.test is out of scope")
            .with_fix("teapot scope add shop.test")
            .with_advice(Advice::new(AdviceLevel::Info, REQUESTS_SENT, "0")),
    );
    sim.key(Key::char('y'));
    assert_eq!(sim.model().overlays().top(), Some("scope"));
    fake.with(|e| {
        e.refuse.remove("authz.compare");
    });
    key(&mut sim, KeyCode::Enter);
    assert_eq!(fake.calls("scope.add").len(), 1);
    let runs = fake.calls("authz.compare");
    assert_eq!(runs.len(), 3, "dry run, confirmed (refused), dry run again");
    assert_eq!(runs[2].args["dry_run"], true);
    assert_eq!(runs[2].args["sessions"], runs[0].args["sessions"]);
    assert_eq!(runs[2].confirmation, Confirmation::None);
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
}

/// bn-e3up: a macro that stopped at a later step has sent the earlier ones;
/// the dialog adds the host and never runs the macro again from step 1.
#[test]
fn a_macro_refused_after_it_sent_requests_only_adds_the_host() {
    for sent in [Some("1"), Some("2"), Some("many"), None] {
        let fake = Fake::default();
        shop(&fake);
        let (mut sim, _feed) = opened(&fake);
        key(&mut sim, KeyCode::BackTab);
        sim.key(Key::char('j'));
        key(&mut sim, KeyCode::Enter);
        sim.key(Key::char('r'));
        key(&mut sim, KeyCode::Enter);
        let mut error = CommandError::usage("out-of-scope", "shop.test is out of scope")
            .with_fix("teapot scope add shop.test");
        if let Some(n) = sent {
            error = error.with_advice(Advice::new(AdviceLevel::Info, REQUESTS_SENT, n));
        }
        fake.refuse("macros.run", error);
        sim.key(Key::char('y'));
        assert_eq!(sim.model().overlays().top(), Some("scope"), "{sent:?}");
        let text = sim.screen(SMALL.0, SMALL.1).text();
        assert!(text.contains("It is not sent again"), "{sent:?}: {text}");
        fake.with(|e| {
            e.refuse.remove("macros.run");
        });
        key(&mut sim, KeyCode::Enter);
        assert_eq!(fake.calls("scope.add").len(), 1, "{sent:?}");
        assert_eq!(fake.calls("macros.run").len(), 2, "{sent:?}: not run again");
        assert_eq!(sim.model().overlays().top(), None, "{sent:?}");
    }
}
