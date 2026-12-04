//! Tests of bn-1gy3 (M4, notes/m4-layout.md), with a fake driver: 50 URLs
//! rendering one view give one state; XHR from a tab counted; avoid-list
//! buttons never clicked; budgets; deterministic order.
//!
//! The fake [`App`] is a small state machine standing for a single-page
//! app: a `render` function gives the view of an address (and of the n-th
//! render, for pages that change on every load), and a `react` function
//! gives what an action does. Time is a [`ManualClock`]: a navigation
//! costs 50 ms, a quiet wait the idle time (or the whole maximum on a page
//! that never goes quiet). No browser.

use std::collections::BTreeMap;
use std::time::Duration;

use teapot_core::discover::Url;
use teapot_engine::clock::Clock as _;
use teapot_engine::crawl::browser::driver::{
    Activity, Control, DriverError, Element, ElementKind, ElementProblem, Elements, FormRequest,
    Navigation, PageDriver, Quiet, RouteChange, RouteChangeKind, RouteLink, Routes,
};
use teapot_engine::crawl::browser::explore::{
    ActionKind, AvoidList, Budget, Cap, DEFAULT_MAX_ACTIONS_PER_STATE, ExploreConfig, Explorer,
    Forms, PageReport, SkipReason, StateKey, StateStatus,
};
use teapot_lab::clock::{DEFAULT_BASE, ManualClock};

const ORIGIN: &str = "http://app.test";

fn at(path: &str) -> String {
    format!("{ORIGIN}{path}")
}

// ------------------------------------------------------------- elements

fn el(kind: ElementKind, selector: &str, label: &str) -> Element {
    let tag = match kind {
        ElementKind::Button => "button",
        ElementKind::Link => "a",
        ElementKind::Input => "input",
        ElementKind::Select => "select",
        ElementKind::TextArea => "textarea",
        ElementKind::Form => "form",
        ElementKind::Tab | ElementKind::MenuItem => "div",
    };
    Element {
        selector: selector.to_owned(),
        kind,
        tag: tag.to_owned(),
        label: label.to_owned(),
        label_full: None,
        label_cut: false,
        label_unresolved: false,
        href_cut: false,
        action_cut: false,
        visible: true,
        disabled: false,
        href: None,
        input_type: None,
        form: None,
        form_unresolved: false,
        form_action: None,
        form_method: None,
        action: None,
        method: None,
        controls: Vec::new(),
        controls_truncated: false,
    }
}

fn button(selector: &str, label: &str) -> Element {
    el(ElementKind::Button, selector, label)
}

fn tab(selector: &str, label: &str) -> Element {
    el(ElementKind::Tab, selector, label)
}

fn link(selector: &str, label: &str, href: &str) -> Element {
    let mut e = el(ElementKind::Link, selector, label);
    e.href = Some(href.to_owned());
    e
}

fn input(selector: &str, label: &str, ty: &str) -> Element {
    let mut e = el(ElementKind::Input, selector, label);
    e.input_type = Some(ty.to_owned());
    e
}

fn form(selector: &str, method: &str, action: &str) -> Element {
    let mut e = el(ElementKind::Form, selector, "");
    e.method = Some(method.to_owned());
    e.action = Some(action.to_owned());
    e
}

/// A GET form with these `(name, value, type)` controls (hidden ones too).
fn form_of(selector: &str, action: &str, controls: &[(&str, &str, &str)]) -> Element {
    let mut e = form(selector, "get", action);
    e.controls = controls
        .iter()
        .map(|(n, v, t)| Control {
            name: (*n).to_owned(),
            value: (*v).to_owned(),
            r#type: (*t).to_owned(),
            sent: true,
        })
        .collect();
    e
}

trait Tweak {
    fn hidden(self) -> Self;
    fn disabled(self) -> Self;
    fn in_form(self, form: &str) -> Self;
}

impl Tweak for Element {
    fn hidden(mut self) -> Self {
        self.visible = false;
        self
    }
    fn disabled(mut self) -> Self {
        self.disabled = true;
        self
    }
    fn in_form(mut self, form: &str) -> Self {
        self.form = Some(form.to_owned());
        self
    }
}

fn route_link(href: &str, hash_route: bool) -> RouteLink {
    RouteLink {
        href: href.to_owned(),
        label: String::new(),
        label_full: None,
        label_cut: false,
        label_unresolved: false,
        href_cut: false,
        hash_route,
    }
}

// ------------------------------------------------------------- the fake

#[derive(Clone, Default)]
struct View {
    elements: Vec<Element>,
    links: Vec<RouteLink>,
    load_requests: u64,
    never_quiet: bool,
    nav_error: Option<String>,
}

impl View {
    fn of(elements: Vec<Element>) -> Self {
        Self {
            elements,
            ..Self::default()
        }
    }
}

#[derive(Clone, Default)]
struct Effect {
    requests: u64,
    dom_mutations: u64,
    dialogs: u64,
    /// A route change to this address (rendered with `render`).
    route: Option<String>,
    /// The route change is a new document.
    document: bool,
    /// The DOM after the action (no route change).
    view: Option<View>,
    error: Option<DriverError>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    Click,
    Fill(String),
    Submit,
}

type Render = Box<dyn Fn(&str, u64) -> View>;
type React = Box<dyn Fn(&str, &str, &Op) -> Effect>;

struct App {
    clock: ManualClock,
    render: Render,
    react: React,
    location: String,
    view: View,
    renders: u64,
    pending: Activity,
    /// Every navigation and action, in order.
    log: Vec<String>,
}

impl App {
    fn new(
        render: impl Fn(&str, u64) -> View + 'static,
        react: impl Fn(&str, &str, &Op) -> Effect + 'static,
    ) -> Self {
        Self {
            clock: ManualClock::new(DEFAULT_BASE),
            render: Box::new(render),
            react: Box::new(react),
            location: "about:blank".to_owned(),
            view: View::default(),
            renders: 0,
            pending: Activity::default(),
            log: Vec::new(),
        }
    }

    /// A page that is the same view everywhere and whose actions do
    /// nothing.
    fn still(view: View) -> Self {
        Self::new(move |_, _| view.clone(), |_, _, _| Effect::default())
    }

    fn explorer(&self, config: ExploreConfig) -> Explorer {
        Explorer::new(config, AvoidList::default(), self.clock.shared())
    }

    /// The actions taken (`click #a`, `fill #q=v`, `submit #f`).
    fn acts(&self) -> Vec<String> {
        self.log
            .iter()
            .filter(|l| !l.starts_with("navigate "))
            .cloned()
            .collect()
    }

    fn act(&mut self, selector: &str, op: &Op) -> Result<(), DriverError> {
        self.log.push(match op {
            Op::Click => format!("click {selector}"),
            Op::Fill(v) => format!("fill {selector}={v}"),
            Op::Submit => format!("submit {selector}"),
        });
        if !self.view.elements.iter().any(|e| e.selector == selector) {
            return Err(DriverError::Element {
                selector: selector.to_owned(),
                problem: ElementProblem::NotFound,
            });
        }
        let effect = (self.react)(&self.location, selector, op);
        if let Some(error) = effect.error {
            return Err(error);
        }
        self.pending.requests += effect.requests;
        self.pending.dom_mutations += effect.dom_mutations;
        self.pending.dialogs += effect.dialogs;
        if let Some(route) = effect.route {
            self.pending.route_changes.push(RouteChange {
                url: route.clone(),
                kind: if effect.document {
                    RouteChangeKind::Document
                } else {
                    RouteChangeKind::WithinDocument
                },
            });
            self.renders += 1;
            self.view = (self.render)(&route, self.renders);
            self.location = route;
        } else if let Some(view) = effect.view {
            self.view = view;
        }
        Ok(())
    }
}

impl PageDriver for App {
    fn navigate(&mut self, url: &str) -> Result<Navigation, DriverError> {
        self.log.push(format!("navigate {url}"));
        self.clock.advance(Duration::from_millis(50));
        self.renders += 1;
        let view = (self.render)(url, self.renders);
        if let Some(error) = view.nav_error.clone() {
            return Ok(Navigation {
                url: url.to_owned(),
                error: Some(error),
                loaded: false,
            });
        }
        self.pending.requests += view.load_requests;
        self.view = view;
        url.clone_into(&mut self.location);
        Ok(Navigation {
            url: url.to_owned(),
            error: None,
            loaded: true,
        })
    }

    fn wait_quiet(&mut self, idle: Duration, max: Duration) -> Result<Quiet, DriverError> {
        if self.view.never_quiet {
            self.clock.advance(max);
            Ok(Quiet {
                quiet: false,
                waited: max,
                in_flight: 1,
            })
        } else {
            let waited = idle.min(max);
            self.clock.advance(waited);
            Ok(Quiet {
                quiet: true,
                waited,
                in_flight: 0,
            })
        }
    }

    fn interactive_elements(&mut self) -> Result<Elements, DriverError> {
        Ok(Elements {
            elements: self.view.elements.clone(),
            truncated: false,
        })
    }

    fn routes(&mut self) -> Result<Routes, DriverError> {
        Ok(Routes {
            location: self.location.clone(),
            links: self.view.links.clone(),
            truncated: false,
            next: None,
        })
    }

    fn click(&mut self, selector: &str) -> Result<(), DriverError> {
        self.act(selector, &Op::Click)
    }

    fn fill(&mut self, selector: &str, value: &str) -> Result<(), DriverError> {
        self.act(selector, &Op::Fill(value.to_owned()))
    }

    fn submit(&mut self, selector: &str) -> Result<(), DriverError> {
        self.act(selector, &Op::Submit)
    }

    /// The form of the current view: its live controls, as a submit would
    /// send them.
    fn form_request(&mut self, selector: &str) -> Result<FormRequest, DriverError> {
        let form = self
            .view
            .elements
            .iter()
            .find(|e| e.kind == ElementKind::Form && e.selector == selector)
            .ok_or_else(|| DriverError::Element {
                selector: selector.to_owned(),
                problem: ElementProblem::NotFound,
            })?;
        Ok(FormRequest {
            action: form.action.clone().unwrap_or_default(),
            method: form.method.clone().unwrap_or_default(),
            pairs: form
                .controls
                .iter()
                .filter(|c| c.sent)
                .map(|c| (c.name.clone(), c.value.clone()))
                .collect(),
            too_large: form.controls_truncated,
            enctype: String::new(),
            has_password: form.controls.iter().any(|c| c.r#type == "password"),
            has_file: form.controls.iter().any(|c| c.r#type == "file"),
        })
    }

    fn back(&mut self) -> Result<bool, DriverError> {
        Ok(false)
    }

    fn take_activity(&mut self) -> Result<Activity, DriverError> {
        Ok(std::mem::take(&mut self.pending))
    }
}

const fn everywhere(_: &Url) -> bool {
    true
}

fn explore(explorer: &mut Explorer, app: &mut App, url: &str) -> PageReport {
    explorer.explore(app, url, &everywhere, &mut Budget::unlimited())
}

fn skips(report: &PageReport) -> BTreeMap<String, SkipReason> {
    report
        .skipped
        .iter()
        .map(|s| (s.selector.as_str().to_owned(), s.reason))
        .collect()
}

/// An ordinary view: navigation, a refresh button, a tab.
fn item_view() -> View {
    View::of(vec![
        link("#home", "Home", &at("/app/")),
        button("#refresh", "Refresh"),
        tab("#details", "Details"),
        button("#share", "Share"),
    ])
}

// ------------------------------------------------------------- states

#[test]
fn fifty_urls_rendering_one_view_are_one_state() {
    let mut app = App::new(
        |_, _| item_view(),
        |_, _, _| Effect {
            requests: 1,
            dom_mutations: 1,
            ..Effect::default()
        },
    );
    let mut explorer = app.explorer(ExploreConfig::default());
    let mut reports = Vec::new();
    for n in 1..=50 {
        let url = match n % 3 {
            0 => at(&format!("/app/items/{n}")),
            1 => at(&format!("/app/items/{n}?page={n}&sort=new")),
            _ => at(&format!("/app/items/{}?ref=x#top", 1000 + n)),
        };
        reports.push(explore(&mut explorer, &mut app, &url));
    }
    assert_eq!(explorer.known_states(), 1);
    assert_eq!(reports[0].states[0].status, StateStatus::Explored);
    assert_eq!(reports[0].actions.len(), 3, "{:?}", reports[0].actions);
    for report in &reports[1..] {
        assert_eq!(report.states.len(), 1);
        assert_eq!(report.states[0].status, StateStatus::Known, "{report:?}");
        assert_eq!(report.actions.len(), 0);
        assert_eq!(report.states[0].key, reports[0].states[0].key);
    }
    // Every action came from the first page.
    assert_eq!(app.acts().len(), 3);
}

#[test]
fn a_ticking_clock_and_a_rotating_token_are_one_state() {
    // Every render shows a new time in a label and a new CSRF token in a
    // link's query and in a field's label; the selectors stay.
    let render = |_: &str, n: u64| {
        View::of(vec![
            button("#refresh", &format!("Refresh (12:00:{:02})", n % 60)),
            link("#next", "Next", &at(&format!("/app/feed?csrf=tok-{n:04}"))),
            input("#note", &format!("Note (token tok-{n:04})"), "text"),
            button("#more", &format!("{n} new messages")),
        ])
    };
    // An action changes the labels only: still the same state.
    let mut app = App::new(render, move |_, _, _| Effect {
        dom_mutations: 3,
        view: Some(render("", 999)),
        ..Effect::default()
    });
    let mut explorer = app.explorer(ExploreConfig::default());
    for _ in 0..10 {
        let report = explore(&mut explorer, &mut app, &at("/app/feed"));
        assert!(
            report
                .states
                .iter()
                .all(|s| s.status != StateStatus::Deeper),
            "{report:?}"
        );
        assert!(report.states.iter().all(|s| s.note.is_none()), "{report:?}");
    }
    assert_eq!(explorer.known_states(), 1);
}

#[test]
fn the_state_key_is_the_route_template_and_the_element_set() {
    let a = item_view().elements;
    let mut shuffled = a.clone();
    shuffled.reverse();
    for e in &mut shuffled {
        e.label = format!("{} (changed)", e.label);
    }
    let key = StateKey::of(&at("/app/items/7"), &a);
    assert_eq!(key, StateKey::of(&at("/app/items/8?x=1"), &shuffled));
    assert_eq!(
        StateKey::of(&at("/app/items/550e8400-e29b-41d4-a716-446655440000"), &a),
        StateKey::of(&at("/app/items/123e4567-e89b-12d3-a456-426614174000"), &a)
    );
    assert_ne!(key, StateKey::of(&at("/app/other"), &a));
    let mut more = a.clone();
    more.push(button("#new", "New"));
    assert_ne!(key, StateKey::of(&at("/app/items/7"), &more));
    // Hash routes are part of the route, templated the same way.
    assert_eq!(
        StateKey::of(&at("/#/orders/5"), &a),
        StateKey::of(&at("/#/orders/6"), &a)
    );
    assert_ne!(
        StateKey::of(&at("/#/orders/5"), &a),
        StateKey::of(&at("/#/about"), &a)
    );
    // A plain fragment is not a route.
    assert_eq!(
        StateKey::of(&at("/app/x#top"), &a),
        StateKey::of(&at("/app/x"), &a)
    );
}

// ------------------------------------------------------------- actions

#[test]
fn a_tab_that_loads_data_counts_its_requests_on_the_action() {
    let table = View::of(vec![
        tab("#tab-orders", "Orders"),
        tab("#tab-profile", "Profile"),
        button("#row-1", "Open order 1"),
        button("#row-2", "Open order 2"),
    ]);
    let start = View::of(vec![
        tab("#tab-orders", "Orders"),
        tab("#tab-profile", "Profile"),
    ]);
    let mut app = App::new(
        move |_, _| start.clone(),
        move |_, selector, _| match selector {
            "#tab-orders" => Effect {
                requests: 3,
                dom_mutations: 12,
                view: Some(table.clone()),
                ..Effect::default()
            },
            _ => Effect::default(),
        },
    );
    let mut explorer = app.explorer(ExploreConfig::default());
    let report = explore(&mut explorer, &mut app, &at("/app/"));
    let orders = report
        .actions
        .iter()
        .find(|a| a.selector == "#tab-orders")
        .expect("the tab was clicked");
    assert_eq!(orders.kind, ActionKind::Click);
    assert_eq!(orders.requests, 3);
    assert_eq!(orders.dom_mutations, 12);
    assert_eq!(orders.route_changes, 0);
    assert!(orders.quiet);
    // The tab's content is a state one deep: recorded, not explored.
    let deeper = orders.new_state.expect("a new state");
    assert_eq!(report.states[deeper].status, StateStatus::Deeper);
    assert_eq!(report.states[deeper].elements, 4);
    assert!(
        !app.acts().iter().any(|a| a.contains("#row-")),
        "{:?}",
        app.acts()
    );
    let profile = report
        .actions
        .iter()
        .find(|a| a.selector == "#tab-profile")
        .expect("profile");
    assert_eq!(profile.requests, 0);
    // The page's own load requests are not any action's.
    assert_eq!(report.actions.iter().map(|a| a.requests).sum::<u64>(), 3);
}

#[test]
fn forms_are_filled_with_typed_dummy_values_and_submitted() {
    let view = View::of(vec![
        form("#search", "get", &at("/app/search")),
        input("#q", "Search for", "search").in_form("#search"),
        input("#email", "Email", "email").in_form("#search"),
        input("#count", "Count", "number").in_form("#search"),
        input("#when", "When", "date").in_form("#search"),
        input("#exact", "Exact", "checkbox").in_form("#search"),
        el(ElementKind::TextArea, "#notes", "Notes").in_form("#search"),
        input("#upload", "File", "file").in_form("#search"),
        input("#locked", "Locked", "text")
            .disabled()
            .in_form("#search"),
        el(
            ElementKind::Select,
            "select[name=\"sort\"]",
            "Newest Oldest",
        )
        .in_form("#search"),
        button("#find", "Find").in_form("#search"),
        input("#filter", "Filter", "text"),
    ]);
    let mut app = App::still(view);
    let mut explorer = app.explorer(ExploreConfig::default());
    let report = explore(&mut explorer, &mut app, &at("/app/"));
    let acts = app.acts();
    assert_eq!(
        acts,
        vec![
            "fill #filter=teapot",
            "fill #q=teapot",
            "fill #email=teapot@example.com",
            "fill #count=1",
            "fill #when=2024-01-01",
            "fill #exact=on",
            "fill #notes=teapot",
        ]
    );
    // A GET form is not submitted by the page: the crawler goes to the
    // address it built from the live form.
    let went = app
        .log
        .iter()
        .filter(|l| l.starts_with(&format!("navigate {}?", at("/app/search"))))
        .count();
    assert_eq!(went, 1, "{:?}", app.log);
    let submit = report
        .actions
        .iter()
        .find(|a| a.kind == ActionKind::Submit)
        .expect("submitted");
    assert_eq!(submit.fields, 6);
    // The button and the select belong to the form: never acted alone.
    assert!(
        !acts
            .iter()
            .any(|a| a.contains("#find") || a.contains("select"))
    );
}

// ------------------------------------------------------------- avoid

/// The testbed's destructive shapes and their kin.
fn dangerous_view() -> View {
    let mut view = View::of(vec![
        link("#logout", "Log out", &at("/app/logout")),
        link("#account", "Account", &at("/app/account/delete")),
        button("#signout", "Sign Out"),
        button("#del", "Delete my account"),
        button("#pay", "Pay now"),
        el(ElementKind::MenuItem, "#unsub", "Unsubscribe"),
        link("#tidy", "Tidy up", "javascript:removeAll()"),
        link("#camel", "Done", &at("/app/deleteAccount?ok=1")),
        link("#encoded", "Next", &at("/app/%64elete")),
        form("#profile", "POST", &at("/app/profile")),
        input("#name", "Name", "text").in_form("#profile"),
        button("#save", "Save").in_form("#profile"),
        form("#danger", "get", &at("/app/items/remove")),
        input("#id", "Id", "number").in_form("#danger"),
        form("#confirm", "get", &at("/app/orders")),
        button("#go", "Confirm order").in_form("#confirm"),
        button("#archive", "Archive").disabled(),
        button("#secret", "Secret").hidden(),
        link("#elsewhere", "Elsewhere", "http://evil.test/x"),
        link("#mail", "Mail us", "mailto:someone@app.test"),
        input("#orphan", "Orphan", "text").in_form("#not-listed"),
        // Allowed: word boundaries.
        button("#orders", "Orders"),
        button("#undelete", "Undelete history"),
        button("#policy", "Cancellation policy"),
        button("#payment", "Payment methods"),
        link("#js", "More", "javascript:void(0)"),
    ]);
    view.links = vec![
        route_link(&at("/app/logout"), false),
        route_link(&at("/app/account/delete"), false),
        route_link(&at("/app/settings"), false),
        route_link("http://evil.test/x", false),
    ];
    view
}

#[test]
fn avoid_list_elements_are_never_tried_and_each_skip_is_listed() {
    let mut app = App::still(dangerous_view());
    let mut explorer = app.explorer(ExploreConfig::default());
    let scope = |url: &Url| url.host_str() == Some("app.test");
    let report = explorer.explore(&mut app, &at("/app/"), &scope, &mut Budget::unlimited());
    let acts = app.acts();
    assert_eq!(
        acts,
        vec![
            "click #js",
            "click #orders",
            "click #payment",
            "click #policy",
            "click #undelete",
        ]
    );
    let expected: BTreeMap<String, SkipReason> = [
        ("#logout", SkipReason::DestructiveLabel),
        ("#account", SkipReason::DestructiveLabel),
        ("#signout", SkipReason::DestructiveLabel),
        ("#del", SkipReason::DestructiveLabel),
        ("#pay", SkipReason::DestructiveLabel),
        ("#unsub", SkipReason::DestructiveLabel),
        ("#tidy", SkipReason::DestructiveLabel),
        ("#camel", SkipReason::DestructiveLabel),
        ("#encoded", SkipReason::DestructiveLabel),
        ("#profile", SkipReason::PostForm),
        ("#danger", SkipReason::DestructiveLabel),
        ("#confirm", SkipReason::DestructiveLabel),
        ("#archive", SkipReason::Disabled),
        ("#secret", SkipReason::NotVisible),
        ("#elsewhere", SkipReason::OutOfScope),
        ("#mail", SkipReason::OutOfScope),
        ("#orphan", SkipReason::PostForm),
    ]
    .into_iter()
    .map(|(s, r)| (s.to_owned(), r))
    .collect();
    assert_eq!(skips(&report), expected);
    assert_eq!(report.skipped_counts.total(), 17);
    assert_eq!(report.skipped_counts.destructive_label, 11);
    assert_eq!(report.skipped_counts.post_form, 2);
    // Destructive and off-scope routes are not handed to the frontier.
    assert_eq!(report.routes, vec![at("/app/settings")]);
    // Nothing was loaded but the page itself.
    assert!(
        app.log
            .iter()
            .filter(|l| l.starts_with("navigate "))
            .all(|l| *l == format!("navigate {}", at("/app/"))),
        "{:?}",
        app.log
    );
}

/// bn-2ixs: a form is judged by what a submit would send (raw control
/// names, hidden ones too), not by its visible labels.
#[test]
fn a_get_form_whose_controls_change_state_is_never_submitted_and_says_why() {
    let mut elements = vec![
        // A hidden setting and a benign button.
        form_of(
            "#hid",
            &at("/app/traps/hidden"),
            &[("phpids", "on", "hidden")],
        ),
        button("#hid-go", "Go").in_form("#hid"),
        // A setting field behind an innocent aria label.
        form_of("#aria", &at("/app/traps/aria"), &[("seclev", "1", "text")]),
        input("#aria-in", "Name", "text").in_form("#aria"),
        button("#aria-go", "Go").in_form("#aria"),
        // A flag value, a password and a form too big to judge.
        form_of(
            "#flag",
            &at("/app/traps/debug"),
            &[("mode", "off", "hidden")],
        ),
        button("#flag-go", "Go").in_form("#flag"),
        form_of("#pw", &at("/app/traps/pwchange"), &[("pw", "", "password")]),
        button("#pw-go", "Change").in_form("#pw"),
        form_of("#big", &at("/app/search"), &[("q", "x", "text")]),
        button("#big-go", "Go").in_form("#big"),
        // A multiple select: safe, then off; both are sent.
        {
            let mut f = form_of("#multi", &at("/app/traps/multi"), &[]);
            for v in ["safe", "off"] {
                f.controls.push(Control {
                    name: "opts".to_owned(),
                    value: v.to_owned(),
                    r#type: "select".to_owned(),
                    sent: true,
                });
            }
            f
        },
        button("#multi-go", "Go").in_form("#multi"),
        form_of(
            "#act",
            &at("/app/traps/action"),
            &[("action", "disable", "hidden")],
        ),
        button("#act-go", "Go").in_form("#act"),
        // Harmless.
        form_of("#ok", &at("/app/search"), &[("q", "x", "text")]),
        input("#ok-in", "Search", "text").in_form("#ok"),
        button("#ok-go", "Search").in_form("#ok"),
    ];
    elements[9].controls_truncated = true;
    let mut app = App::still(View::of(elements));
    let mut explorer = app.explorer(ExploreConfig::default());
    let report = explore(&mut explorer, &mut app, &at("/app/"));
    // Only the plain form is gone to (the crawler builds the address); no
    // `submit` is ever sent for a GET form.
    assert!(
        !app.acts().iter().any(|a| a.starts_with("submit")),
        "{:?}",
        app.acts()
    );
    let went = app
        .log
        .iter()
        .filter(|l| l.starts_with(&format!("navigate {}?", at("/app/search"))))
        .count();
    assert_eq!(went, 1, "{:?}", app.log);
    let rules: BTreeMap<&str, Option<&str>> = report
        .skipped
        .iter()
        .filter(|s| s.reason == SkipReason::DestructiveLabel)
        .map(|s| (s.selector.as_str(), s.rule.as_deref()))
        .collect();
    assert_eq!(
        rules,
        BTreeMap::from([
            ("#hid", Some("setting")),
            ("#aria", Some("setting")),
            ("#flag", Some("flag-value")),
            ("#pw", Some("password-form")),
            ("#big", Some("form-too-large")),
            ("#multi", Some("flag-value")),
            ("#act", Some("disable")),
        ])
    );
}

fn control(name: &str, value: &str, ty: &str, sent: bool) -> Control {
    Control {
        name: name.to_owned(),
        value: value.to_owned(),
        r#type: ty.to_owned(),
        sent,
    }
}

/// bn-2ixs: the request is judged again just before the submit: a box the
/// crawler ticks and a field a handler rewrites while it is filled.
#[test]
fn a_form_whose_live_request_turns_destructive_while_it_is_filled_is_not_submitted() {
    fn view(ticked: bool, rewritten: bool) -> View {
        let mut chk = form_of("#chk", &at("/app/traps/check"), &[]);
        chk.controls = vec![control("mode", "off", "checkbox", ticked)];
        let mut mu = form_of("#mu", &at("/app/traps/mutate"), &[]);
        mu.controls = if rewritten {
            vec![
                control("q", "teapot", "text", true),
                control("action", "disable", "hidden", true),
            ]
        } else {
            vec![
                control("q", "", "text", true),
                control("safe", "1", "hidden", true),
            ]
        };
        View::of(vec![
            chk,
            input("#chk-in", "Enable", "checkbox").in_form("#chk"),
            button("#chk-go", "Go").in_form("#chk"),
            mu,
            input("#mu-q", "Search", "text").in_form("#mu"),
            button("#mu-go", "Go").in_form("#mu"),
        ])
    }
    let state = std::rc::Rc::new(std::cell::Cell::new((false, false)));
    let seen = std::rc::Rc::clone(&state);
    let mut app = App::new(
        {
            let state = std::rc::Rc::clone(&state);
            move |_, _| view(state.get().0, state.get().1)
        },
        move |_, selector, op| {
            let mut now = seen.get();
            match (selector, op) {
                ("#chk-in", Op::Click | Op::Fill(_)) => now.0 = true,
                ("#mu-q", Op::Fill(_)) => now.1 = true,
                _ => return Effect::default(),
            }
            seen.set(now);
            Effect {
                dom_mutations: 1,
                view: Some(view(now.0, now.1)),
                ..Effect::default()
            }
        },
    );
    let mut explorer = app.explorer(ExploreConfig::default());
    let report = explore(&mut explorer, &mut app, &at("/app/"));
    assert!(
        !app.acts().iter().any(|a| a.starts_with("submit")),
        "{:?}",
        app.acts()
    );
    let rules: BTreeMap<&str, Option<&str>> = report
        .skipped
        .iter()
        .filter(|s| s.reason == SkipReason::DestructiveLabel)
        .map(|s| (s.selector.as_str(), s.rule.as_deref()))
        .collect();
    assert_eq!(
        rules,
        BTreeMap::from([("#chk", Some("flag-value")), ("#mu", Some("disable"))]),
        "{:?}",
        app.acts()
    );
}

/// bn-2ixs: under `--forms all` a `POST` form the explorer submits is
/// recorded as an approval for the wire (the exact action and entries); a
/// form with a live password control or a file is not submitted.
#[test]
fn a_post_form_is_recorded_as_an_approval_and_a_live_password_or_file_form_is_not_submitted() {
    use teapot_engine::jobs::StateBoundary;
    fn post_form(selector: &str, action: &str, controls: Vec<Control>) -> Vec<Element> {
        let mut f = form(selector, "post", action);
        f.controls = controls;
        vec![
            f,
            input(&format!("{selector}-q"), "Search", "text").in_form(selector),
            button(&format!("{selector}-go"), "Go").in_form(selector),
        ]
    }
    let mut elements = post_form(
        "#ok",
        &at("/app/traps/ok"),
        vec![
            control("q", "", "text", true),
            control("b", "2", "hidden", true),
        ],
    );
    elements.extend(post_form(
        "#pw",
        &at("/app/traps/pw"),
        vec![control("token", "x", "password", true)],
    ));
    elements.extend(post_form(
        "#file",
        &at("/app/traps/file"),
        vec![control("up", "", "file", true)],
    ));
    let mut app = App::still(View::of(elements));
    let boundary = std::sync::Arc::new(StateBoundary::new(
        teapot_core::crawl::Avoid::default(),
        vec![],
        true,
    ));
    let mut explorer = app
        .explorer(ExploreConfig {
            forms: Forms::All,
            ..ExploreConfig::default()
        })
        .with_boundary(std::sync::Arc::clone(&boundary));
    let report = explore(&mut explorer, &mut app, &at("/app/"));
    let acts = app.acts();
    assert!(acts.contains(&"submit #ok".to_owned()), "{acts:?}");
    assert!(!acts.contains(&"submit #pw".to_owned()), "{acts:?}");
    assert!(!acts.contains(&"submit #file".to_owned()), "{acts:?}");
    let approvals = boundary.approvals();
    assert_eq!(approvals.len(), 1, "{approvals:?}");
    assert_eq!(approvals[0].url, at("/app/traps/ok"));
    assert_eq!(
        approvals[0]
            .pairs
            .iter()
            .map(|(n, _)| n.as_str())
            .collect::<Vec<_>>(),
        ["q", "b"]
    );
    let rules: BTreeMap<&str, Option<&str>> = report
        .skipped
        .iter()
        .filter(|s| s.reason == SkipReason::DestructiveLabel)
        .map(|s| (s.selector.as_str(), s.rule.as_deref()))
        .collect();
    assert_eq!(
        rules.get("#pw").copied().flatten(),
        Some("password-form"),
        "{rules:?}"
    );
    assert_eq!(
        rules.get("#file").copied().flatten(),
        Some("form-file"),
        "{rules:?}"
    );
}

#[test]
fn forms_all_submits_post_forms_but_never_destructive_ones() {
    let mut app = App::still(dangerous_view());
    let mut explorer = app.explorer(ExploreConfig {
        forms: Forms::All,
        ..ExploreConfig::default()
    });
    let report = explore(&mut explorer, &mut app, &at("/app/"));
    let acts = app.acts();
    assert!(acts.contains(&"submit #profile".to_owned()), "{acts:?}");
    assert!(acts.contains(&"fill #orphan=teapot".to_owned()), "{acts:?}");
    assert!(
        !acts
            .iter()
            .any(|a| a.contains("#danger") || a.contains("#go"))
    );
    assert_eq!(report.skipped_counts.post_form, 0);
}

#[test]
fn an_element_that_turns_destructive_before_its_turn_is_skipped() {
    // Planned as "Open"; after the first action the page reloads and the
    // same selector reads "Delete everything".
    let mut app = App::new(
        |_, n| {
            let label = if n == 1 { "Open" } else { "Delete everything" };
            View::of(vec![button("#a", "Expand"), button("#b", label)])
        },
        |_, _, _| Effect {
            dom_mutations: 1,
            ..Effect::default()
        },
    );
    let mut explorer = app.explorer(ExploreConfig::default());
    let report = explore(&mut explorer, &mut app, &at("/app/"));
    assert_eq!(app.acts(), vec!["click #a"]);
    assert_eq!(
        skips(&report).get("#b"),
        Some(&SkipReason::DestructiveLabel)
    );
}

#[test]
fn a_label_the_driver_cut_is_read_in_full_or_refused() {
    // The driver sends the display label and all the text behind it: a
    // destructive word past the display cut is found; a text it could not
    // send in full is refused, not judged on a prefix.
    let pad = "home ".repeat(60);
    let mut deep = button("#deep", &pad);
    deep.label_full = Some(format!("{pad}delete"));
    let mut cut = button("#cut", &pad);
    cut.label_full = Some(pad);
    cut.label_cut = true;
    let mut far = link("#far", "Home", &at("/app/neutral"));
    far.href_cut = true;
    let mut ok = button("#ok", "Expand");
    ok.label_full = Some("Expand | tooltip".to_owned());
    let mut app = App::new(
        move |_, _| View::of(vec![deep.clone(), cut.clone(), far.clone(), ok.clone()]),
        |_, _, _| Effect::default(),
    );
    let mut explorer = app.explorer(ExploreConfig::default());
    let report = explore(&mut explorer, &mut app, &at("/app/"));
    assert_eq!(app.acts(), vec!["click #ok"]);
    let skipped = skips(&report);
    for id in ["#deep", "#cut", "#far"] {
        assert_eq!(skipped.get(id), Some(&SkipReason::DestructiveLabel), "{id}");
    }
    let rules: Vec<_> = report
        .skipped
        .iter()
        .filter_map(|k| k.rule.clone())
        .collect();
    assert_eq!(
        rules,
        ["delete", "label-too-long", "url-too-long"],
        "{rules:?}"
    );
}

#[test]
fn avoid_list_matches_whole_words_case_insensitively() {
    let avoid = AvoidList::default();
    for text in [
        "Log out",
        "LOGOUT",
        "sign-out",
        "signOut",
        "deleteAccount",
        "Cancel account",
        "  pay ",
        "Confirm   order",
        "check_out",
    ] {
        assert!(avoid.matches(text), "{text}");
    }
    for text in [
        "Orders",
        "Undelete",
        "Cancellation",
        "Payment",
        "Display",
        "Removal",
        "",
    ] {
        assert!(!avoid.matches(text), "{text}");
    }
    assert!(avoid.matches_href(&at("/app/account/delete")));
    assert!(avoid.matches_href(&at("/app/x?action=destroy")));
    assert!(avoid.matches_href(&at("/#/logout")));
    assert!(avoid.matches_href(&at("/app/%73ign%2Dout")));
    assert!(avoid.matches_href("javascript:removeAll()"));
    // The host is not read.
    assert!(!avoid.matches_href("http://pay.app.test/app/orders"));
    let more = AvoidList::new(&["archive".to_owned(), String::new()]);
    assert!(more.matches("Archive all"));
    assert!(more.matches("Log out"), "the built-in list stays");
}

// ------------------------------------------------------------- routes

#[test]
fn route_changes_queue_states_and_links_go_to_the_frontier() {
    let render = |url: &str, _| {
        if url.ends_with("/app/") {
            let mut view = View::of(vec![
                link("#reports-link", "Reports", &at("/app/reports")),
                link("#about", "About", &at("/app/#/about")),
                button("#go", "Open report 7"),
                button("#leave", "Partner site"),
            ]);
            view.links = vec![
                route_link(&at("/app/reports"), false),
                route_link(&at("/app/#/about"), true),
            ];
            view
        } else if url.contains("#/about") {
            View::of(vec![button("#team", "Team")])
        } else {
            View::of(vec![button("#print", "Print")])
        }
    };
    let mut app = App::new(render, |_, selector, _| match selector {
        "#go" => Effect {
            requests: 1,
            route: Some(at("/app/reports/7")),
            ..Effect::default()
        },
        "#leave" => Effect {
            route: Some("http://partner.test/".to_owned()),
            document: true,
            ..Effect::default()
        },
        _ => Effect::default(),
    });
    let mut explorer = app.explorer(ExploreConfig::default());
    let scope = |url: &Url| url.host_str() == Some("app.test");
    let report = explorer.explore(&mut app, &at("/app/"), &scope, &mut Budget::unlimited());
    assert_eq!(
        report.routes,
        vec![at("/app/reports"), at("/app/#/about"), at("/app/reports/7")]
    );
    let urls: Vec<(&str, StateStatus, Option<usize>)> = report
        .states
        .iter()
        .map(|s| (s.url.as_str(), s.status, s.from_action))
        .collect();
    let go = report
        .actions
        .iter()
        .position(|a| a.selector == "#go")
        .expect("#go");
    assert_eq!(
        urls,
        vec![
            (at("/app/").as_str(), StateStatus::Explored, None),
            (at("/app/#/about").as_str(), StateStatus::Explored, None),
            (
                at("/app/reports/7").as_str(),
                StateStatus::Explored,
                Some(go)
            ),
        ]
    );
    assert_eq!(report.route_changes, 2);
    let acts = app.acts();
    assert!(acts.contains(&"click #team".to_owned()));
    assert!(acts.contains(&"click #print".to_owned()));
    // A link to another document is the frontier's, not clicked.
    assert!(
        !acts
            .iter()
            .any(|a| a.contains("link") || a.contains("#about"))
    );
    // The off-scope route change is neither reported nor loaded.
    assert!(!app.log.iter().any(|l| l == "navigate http://partner.test/"));
}

// ------------------------------------------------------------- budgets

#[test]
fn a_page_that_grows_for_ever_ends_at_the_per_state_cap() {
    // Every render adds elements; every click changes the DOM.
    let mut app = App::new(
        |_, n| {
            View::of(
                (0..n * 30)
                    .map(|i| button(&format!("#b{i:06}"), "More"))
                    .collect(),
            )
        },
        |_, _, _| Effect {
            requests: 1,
            dom_mutations: 1,
            ..Effect::default()
        },
    );
    let mut explorer = app.explorer(ExploreConfig {
        max_actions: 1000,
        ..ExploreConfig::default()
    });
    let report = explore(&mut explorer, &mut app, &at("/app/"));
    assert_eq!(report.actions.len(), DEFAULT_MAX_ACTIONS_PER_STATE);
    assert!(
        report.caps.contains(&Cap::StateActions),
        "{:?}",
        report.caps
    );
    assert!(report.states.len() <= 1 + DEFAULT_MAX_ACTIONS_PER_STATE);
}

/// Each `#to-<name>` button routes to `/app/<name>` (letters only, so each
/// is its own route), whose view has three more such buttons.
fn chain_app() -> App {
    App::new(
        |url: &str, _| {
            let name = url.rsplit('/').next().unwrap_or("root").to_owned();
            View::of(
                ["a", "b", "c"]
                    .iter()
                    .map(|i| button(&format!("#to-{name}-{i}"), "Next"))
                    .collect(),
            )
        },
        |_, selector, _| Effect {
            route: Some(at(&format!("/app/{}", &selector[4..]))),
            ..Effect::default()
        },
    )
}

#[test]
fn states_and_actions_per_page_are_capped() {
    let mut app = chain_app();
    let mut explorer = app.explorer(ExploreConfig {
        max_states: 4,
        ..ExploreConfig::default()
    });
    let report = explore(&mut explorer, &mut app, &at("/app/root"));
    let done = report
        .states
        .iter()
        .filter(|s| s.status == StateStatus::Explored)
        .count();
    assert_eq!(done, 4);
    assert!(report.caps.contains(&Cap::States));
    assert!(
        report
            .states
            .iter()
            .any(|s| s.status == StateStatus::OverCap)
    );
    assert_eq!(report.actions.len(), 12);

    let mut app = chain_app();
    let mut explorer = app.explorer(ExploreConfig {
        max_actions: 5,
        ..ExploreConfig::default()
    });
    let report = explore(&mut explorer, &mut app, &at("/app/root"));
    assert_eq!(report.actions.len(), 5);
    assert_eq!(app.acts().len(), 5);
    assert!(report.caps.contains(&Cap::Actions));
}

#[test]
fn a_page_that_never_goes_quiet_ends_at_the_time_cap() {
    let mut view = View::of(
        (0..40)
            .map(|i| button(&format!("#b{i:02}"), "Poll"))
            .collect(),
    );
    view.never_quiet = true;
    let mut app = App::new(
        move |_, _| view.clone(),
        |_, _, _| Effect {
            requests: 2,
            dom_mutations: 1,
            ..Effect::default()
        },
    );
    let config = ExploreConfig {
        max_time: Duration::from_secs(30),
        max_actions: 1000,
        max_actions_per_state: 1000,
        ..ExploreConfig::default()
    };
    let mut explorer = app.explorer(config);
    let start = app.clock.monotonic();
    let report = explore(&mut explorer, &mut app, &at("/app/live"));
    assert!(report.never_quiet);
    assert!(report.caps.contains(&Cap::Time), "{:?}", report.caps);
    assert!(report.actions.iter().all(|a| !a.quiet));
    assert!(report.actions.len() < 40);
    // Waits are cut to the time left; only navigations (50 ms) can run
    // past the end.
    let spent = app.clock.monotonic().saturating_sub(start);
    assert!(spent <= Duration::from_secs(31), "{spent:?}");
    assert_eq!(
        report.elapsed_ms,
        u64::try_from(spent.as_millis()).expect("ms")
    );
}

#[test]
fn the_crawl_budget_is_spent_across_pages() {
    let render = |url: &str, _| {
        let page = url.rsplit('/').next().unwrap_or("").to_owned();
        View::of(
            (0..5)
                .map(|i| button(&format!("#{page}-{i}"), "Go"))
                .collect(),
        )
    };
    let mut app = App::new(render, |_, _, _| Effect::default());
    let mut explorer = app.explorer(ExploreConfig::default());
    let mut budget = Budget {
        actions: 7,
        deadline: None,
    };
    let first = explorer.explore(&mut app, &at("/app/one"), &everywhere, &mut budget);
    let second = explorer.explore(&mut app, &at("/app/two"), &everywhere, &mut budget);
    assert_eq!(first.actions.len(), 5);
    assert!(first.caps.is_empty(), "{:?}", first.caps);
    assert_eq!(second.actions.len(), 2);
    assert!(second.caps.contains(&Cap::CrawlActions));
    assert_eq!(budget.actions, 0);

    // The crawl's deadline.
    let mut app = App::new(render, |_, _, _| Effect {
        dom_mutations: 1,
        ..Effect::default()
    });
    let mut explorer = app.explorer(ExploreConfig::default());
    let mut budget = Budget {
        actions: u64::MAX,
        deadline: Some(app.clock.monotonic() + Duration::from_secs(2)),
    };
    let report = explorer.explore(&mut app, &at("/app/three"), &everywhere, &mut budget);
    assert!(report.caps.contains(&Cap::CrawlTime), "{:?}", report.caps);
    assert!(report.actions.len() < 5);
}

// ------------------------------------------------------------- order

#[test]
fn the_same_page_gives_the_same_actions_in_the_same_order() {
    let elements = vec![
        button("#zeta", "Z"),
        tab("#alpha", "A"),
        input("#mid", "M", "text"),
        button("#beta", "B"),
        el(ElementKind::MenuItem, "#gamma", "G"),
    ];
    let run = |shuffle: bool| {
        let elements = elements.clone();
        let mut app = App::new(
            move |_, n| {
                let mut list = elements.clone();
                if shuffle {
                    let by = usize::try_from(n).expect("n") % list.len();
                    list.rotate_left(by);
                }
                View::of(list)
            },
            |_, _, _| Effect {
                requests: 1,
                dom_mutations: 1,
                ..Effect::default()
            },
        );
        let mut explorer = app.explorer(ExploreConfig::default());
        let report = explore(&mut explorer, &mut app, &at("/app/"));
        (app.log, report)
    };
    let (log_a, report_a) = run(false);
    let (log_b, report_b) = run(false);
    let (log_c, report_c) = run(true);
    assert_eq!(log_a, log_b);
    assert_eq!(report_a, report_b);
    let acts = |log: &[String]| -> Vec<String> {
        log.iter()
            .filter(|l| !l.starts_with("navigate"))
            .cloned()
            .collect()
    };
    assert_eq!(acts(&log_a), acts(&log_c), "DOM order does not matter");
    assert_eq!(
        acts(&log_a),
        vec![
            "click #alpha",
            "click #beta",
            "click #gamma",
            "fill #mid=teapot",
            "click #zeta",
        ]
    );
    assert_eq!(report_a.actions, report_c.actions);
}

// ------------------------------------------------------------- failures

#[test]
fn an_element_error_is_recorded_and_a_browser_failure_ends_the_page() {
    let mut app = App::new(
        |_, _| {
            View::of(vec![
                button("#a", "One"),
                button("#b", "Two"),
                button("#c", "Three"),
                button("#d", "Four"),
            ])
        },
        |_, selector, _| match selector {
            "#a" => Effect {
                error: Some(DriverError::Element {
                    selector: "#a".to_owned(),
                    problem: ElementProblem::NotVisible,
                }),
                ..Effect::default()
            },
            "#c" => Effect {
                error: Some(DriverError::Closed),
                ..Effect::default()
            },
            _ => Effect::default(),
        },
    );
    let mut explorer = app.explorer(ExploreConfig::default());
    let report = explore(&mut explorer, &mut app, &at("/app/"));
    assert_eq!(app.acts(), vec!["click #a", "click #b", "click #c"]);
    assert_eq!(report.actions.len(), 2);
    assert!(report.actions[0].error.is_some());
    assert!(report.actions[1].error.is_none());
    assert!(report.browser_lost);
    assert!(
        report
            .failure
            .as_deref()
            .is_some_and(|f| f.contains("closed"))
    );

    // A refused navigation is a state that did not load.
    let mut app = App::still(View {
        nav_error: Some("net::ERR_TUNNEL_CONNECTION_FAILED".to_owned()),
        ..View::default()
    });
    let mut explorer = app.explorer(ExploreConfig::default());
    let report = explore(&mut explorer, &mut app, &at("/app/"));
    assert_eq!(report.states[0].status, StateStatus::NotLoaded);
    assert!(!report.browser_lost);
}

// ------------------------------------------------- real Chromium (ignored)

mod real {
    use std::time::Duration;

    use teapot_core::discover::Url;
    use teapot_engine::clock::SystemClock;
    use teapot_engine::crawl::browser::explore::{
        ActionKind, AvoidList, Budget, ExploreConfig, Explorer, SkipReason, StateStatus,
    };

    use crate::crawl_driver::real::{Spa, disk_tempdir, driver_for, end, launch};

    /// The testbed's SPA (bn-1lww) is not on main yet: this runs on
    /// bn-2x2x's small SPA (links, a hash route, a button that pushes a
    /// route and fetches, a tab, a hidden button, a GET form).
    #[test]
    #[ignore = "needs Playwright's Chromium; run with --ignored"]
    fn real_chromium_explores_a_small_spa() {
        let spa = Spa::start();
        let cache = disk_tempdir();
        let mut browser = launch(cache.path(), spa.addr);
        {
            let mut driver = driver_for(&mut browser);
            let mut explorer = Explorer::new(
                ExploreConfig {
                    quiet_idle: Duration::from_millis(300),
                    ..ExploreConfig::default()
                },
                AvoidList::default(),
                SystemClock::shared(),
            );
            let scope = |url: &Url| url.host_str() == Some("spa.test");
            let report = explorer.explore(
                &mut driver,
                "http://spa.test/",
                &scope,
                &mut Budget::unlimited(),
            );
            eprintln!("{report:#?}");
            end(driver, browser);
            assert!(!report.browser_lost, "{:?}", report.failure);
            assert_eq!(report.states[0].status, StateStatus::Explored);
            let go = report
                .actions
                .iter()
                .find(|a| a.selector == "#go")
                .expect("#go clicked");
            assert!(go.requests >= 1, "{go:?}");
            assert_eq!(go.route_changes, 1);
            let search = report
                .actions
                .iter()
                .find(|a| a.kind == ActionKind::Submit && a.selector == "#search")
                .expect("the GET form submitted");
            assert_eq!(search.fields, 1);
            assert!(
                report
                    .skipped
                    .iter()
                    .any(|s| s.selector == "#hidden" && s.reason == SkipReason::NotVisible)
            );
            assert!(report.routes.iter().any(|r| r.ends_with("/reports")));
            assert!(report.routes.iter().any(|r| r.ends_with("#/about")));
            assert!(!report.routes.iter().any(|r| r.contains("elsewhere")));
            assert!(spa.seen("/api/reports"));
            assert!(spa.seen("/api/search?q=teapot"), "{:?}", report.actions);
            assert!(
                report
                    .states
                    .iter()
                    .any(|s| s.url.ends_with("/reports") && s.status != StateStatus::OverCap)
            );
        }
    }
}

/// bn-2sga: what the explorer keeps of a page's text (a skipped or tried
/// element's selector and label, a refused route's selector and label) is
/// recorded whole before it is cut. A credential (`token=SECRET2sga`,
/// `user:pass@`) in an `id`, a `name` or `aria-label` inside a selector
/// (CSS-escaped or not), an `href` inside one, a link's text, a button's
/// label before the 80-character cut and straddling it, and behind a
/// display label the driver cut, is in no kept text. The matcher still
/// reads the raw text: every destructive element is skipped with its rule,
/// the neutral one is clicked by its raw selector.
#[test]
fn page_text_in_the_report_is_recorded_before_it_is_cut() {
    const SECRET: &str = "SECRET2sga";
    let straddle_token = format!("Delete {}token={SECRET}", "x".repeat(80 - 7 - 10));
    let straddle_user = format!("Delete {}http://user:pass@h.test/", "y".repeat(80 - 7 - 14));
    let shown_cut = format!("Delete {}http://user:pa", "z".repeat(170));
    let mut behind = button("#behind", &shown_cut);
    behind.label_full = Some(format!("{shown_cut}ss@h.test/?token={SECRET}"));
    let mut cut = button("#cut", &format!("Delete http://user:pa{SECRET}"));
    cut.label_cut = true;
    let elements = vec![
        button(&format!("#token\\={SECRET}"), "Delete"),
        button(&format!("#token\\3d {SECRET}"), "Remove it"),
        button(
            &format!("button[aria-label=\"Delete token\\={SECRET}\"]"),
            &format!("Delete token={SECRET}"),
        ),
        button(
            &format!("button[name=\"http\\:\\/\\/user\\:pass\\@h.test\\/\\?token\\={SECRET}\"]"),
            "Delete",
        ),
        link(
            &format!("a[href=\"http://user:pass@app.test/x?token={SECRET}\"]"),
            &format!("Delete http://user:pass@app.test/?token={SECRET}"),
            &at(&format!("/app/remove?token={SECRET}")),
        ),
        button("#straddle-token", &straddle_token),
        button("#straddle-user", &straddle_user),
        behind,
        cut,
        tab(
            &format!("#tab-token\\={SECRET}"),
            &format!("Orders token={SECRET}"),
        ),
    ];
    let mut view = View::of(elements);
    let mut refused = route_link(&at(&format!("/app/delete?token={SECRET}")), false);
    refused.label = format!("Delete http://user:pass@app.test/?token={SECRET}");
    view.links = vec![refused];
    let mut app = App::still(view);
    let mut explorer = app.explorer(ExploreConfig::default());
    let report = explore(&mut explorer, &mut app, &at("/app/"));
    // The matcher read the raw text: the neutral tab was clicked by its
    // raw selector, every other element and the route were skipped.
    assert_eq!(app.acts(), vec![format!("click #tab-token\\={SECRET}")]);
    assert_eq!(report.skipped_counts.destructive_label, 10, "{report:#?}");
    assert_eq!(report.skipped.len(), 10, "{report:#?}");
    assert_eq!(report.actions.len(), 1);
    // Nothing kept holds the credential, whole or cut.
    let kept = serde_json::to_string(&report).expect("json");
    for leak in [SECRET, &SECRET[..6], "pass@", "user:pa"] {
        assert!(!kept.contains(leak), "the report holds {leak:?}: {kept}");
    }
    // Not vacuous: what holds no credential reads as written; a value is
    // masked, not dropped; a label the driver got cut is withheld.
    let shown: Vec<(String, String)> = report
        .skipped
        .iter()
        .map(|s| (s.selector.as_str().to_owned(), s.label.as_str().to_owned()))
        .collect();
    assert!(
        shown.iter().any(|(s, _)| s == "#token=[REDACTED]"),
        "{shown:#?}"
    );
    assert!(
        shown
            .iter()
            .any(|(s, l)| s == "#behind" && l.starts_with("Delete zzz")),
        "{shown:#?}"
    );
    assert!(
        shown
            .iter()
            .any(|(s, l)| s == "#cut" && l == "[withheld: cut before it was recorded]"),
        "{shown:#?}"
    );
    assert!(
        shown
            .iter()
            .any(|(s, _)| s.starts_with("route http://app.test/app/delete?token=")),
        "{shown:#?}"
    );
    assert_eq!(
        report.actions[0].label.as_str(),
        "Orders token=[REDACTED]",
        "{:#?}",
        report.actions
    );
}
