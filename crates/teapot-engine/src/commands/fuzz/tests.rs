use serde_json::json;
use teapot_api::commands::sessions::SessionSource;

use super::*;

fn args(target: &str) -> FuzzStartArgs {
    FuzzStartArgs {
        target: Some(target.to_owned()),
        at: vec!["query:id".to_owned()],
        payloads: vec!["range:1-10".to_owned()],
        ..FuzzStartArgs::default()
    }
}

#[test]
fn content_discovery_rejects_named_logins_before_planning() {
    let mut args = FuzzStartArgs {
        preset: Some(content::PRESET.to_owned()),
        target: Some("http://example.test/".to_owned()),
        ..FuzzStartArgs::default()
    };
    for flag in [None, Some("anon"), Some("NONE")] {
        args.session = flag.map(str::to_owned);
        assert!(check_options(&args).is_ok());
    }
    args.session = Some("local-login".to_owned());
    let error = check_options(&args).expect_err("named login is refused");
    assert!(error.message().contains("protect shared logins"));
}

#[test]
fn the_rerun_line_quotes_every_value_and_adds_what_is_asked() {
    let mut a = args("412");
    a.matching = Some("status:200 res.body:\"admin\"".to_owned());
    a.mode = Mode::Pitchfork;
    a.max_requests = Some(50);
    a.session = Some("alice".to_owned());
    assert_eq!(
        rerun(&a, &Rerun::MethodsAllYes).as_str(),
        "teapot fuzz start 412 --at query:id --match 'status:200 res.body:\"admin\"' \
         --max-requests 50 --mode pitchfork --payloads range:1-10 --session alice \
         --methods all --yes"
    );
    assert_eq!(
        rerun(&args("@last"), &Rerun::NoBaseline).as_str(),
        "teapot fuzz start @last --at query:id --baseline 0 --payloads range:1-10"
    );
}

#[test]
fn options_that_make_no_run_are_refused_with_the_reason() {
    let reason = |a: &FuzzStartArgs| check_options(a).expect_err("refused").reason().to_owned();
    assert!(check_options(&args("1")).is_ok());
    let mut none = args("1");
    none.at.clear();
    assert_eq!(reason(&none), "no-position");
    let mut both = args("1");
    both.raw_file = Some("t.req".to_owned());
    assert_eq!(reason(&both), "bad-option");
    let mut no_payloads = args("1");
    no_payloads.payloads.clear();
    assert_eq!(reason(&no_payloads), "bad-payloads");
    for edit in [
        |a: &mut FuzzStartArgs| a.baseline = Some(9),
        |a: &mut FuzzStartArgs| a.max_requests = Some(0),
        |a: &mut FuzzStartArgs| a.max_time = Some(0),
        |a: &mut FuzzStartArgs| a.rate = Some(0),
    ] {
        let mut a = args("1");
        edit(&mut a);
        assert_eq!(reason(&a), "bad-option");
    }
}

#[test]
fn a_lua_list_is_payloads_or_a_refusal() {
    assert_eq!(
        payloads_of("gen", &json!(["a", 7, 1.5])).expect("payloads"),
        vec![b"a".to_vec(), b"7".to_vec(), b"1.5".to_vec()]
    );
    assert!(payloads_of("gen", &json!({"a": 1})).is_err());
    assert!(payloads_of("gen", &json!(["a", true])).is_err());
    assert!(payloads_of("gen", &json!([["a"]])).is_err());
    let many: Vec<Value> = (0..MAX_PAYLOADS + 50).map(Value::from).collect();
    assert_eq!(
        payloads_of("gen", &Value::Array(many))
            .expect("payloads")
            .len(),
        MAX_PAYLOADS
    );
}

#[test]
fn a_method_word_is_read_and_bounded() {
    assert_eq!(method_of(b"POST /x HTTP/1.1\r\n"), "POST");
    assert_eq!(method_of(b""), "");
    assert_eq!(method_of(&[b'A'; 100]).len(), 16);
}

#[test]
fn a_url_is_a_destination_and_nothing_else_is() {
    let d = url_destination("http://127.0.0.1:8081/anything?x=1").expect("a destination");
    assert_eq!((d.host.as_str(), d.port), ("127.0.0.1", 8081));
    assert_eq!(url_destination("https://app.test/").expect("d").port, 443);
    assert!(url_destination("ftp://app.test/").is_err());
    assert!(url_destination("412").is_err());
    assert!(url_destination("http://").is_err());
}

/// `shown` with the counters the row holds (no engine account to read).
fn shown_row(row: &JobRow, totals: &Totals, engine: bool, units_left: Option<u64>) -> FuzzReport {
    super::shown(row, totals, engine, row.counters, units_left)
}

fn row(state: &str, reason: Option<&str>) -> JobRow {
    JobRow {
        id: 9,
        kind: JOB_KIND.to_owned(),
        state: state.to_owned(),
        instance: "e".to_owned(),
        started_at_ns: 1_800_000_000_000_000_000,
        ended_at_ns: (state != "running").then_some(1_800_000_001_000_000_000),
        session: None,
        scope: json!([]),
        settings: json!({
            "session": {"name": null, "source": "none"},
            "flow": 412,
            "method": "GET",
            "path": "/status?code=200",
            "mode": "sniper",
            "source": "points",
            "positions": [{"index": 0, "at": "p1:query:code", "location": "query"}],
            "payloads": ["range:400-499"],
            "planned": 100,
            "baseline_samples": 3,
            "max_requests": 1000,
            "state_changing": 0,
            "match": "status:450",
            "extract": [],
            "notes": []
        }),
        pass: None,
        max_requests: Some(1000),
        max_time_ns: None,
        counters: teapot_store::jobs::JobCounters {
            sent: 53,
            units: 53,
            ..Default::default()
        },
        end_reason: reason.map(str::to_owned),
        result: None,
        reference: None,
        run: None,
        accounting: None,
        pass_path: None,
        charges: Vec::new(),
        charge_next: 0,
    }
}

#[test]
fn a_report_reads_the_row_and_the_counts_and_says_interrupted_without_an_engine() {
    let totals = Totals {
        rows: 50,
        matched: 1,
        sent: 50,
        different: 49,
        statuses: vec![(404, 49), (200, 1)],
        ..Totals::default()
    };
    let live = shown_row(&row("running", None), &totals, true, Some(900));
    assert_eq!(live.state, "running");
    assert_eq!(
        (live.job, live.flow, live.planned),
        (Some(9), Some(412), 100)
    );
    assert_eq!(
        (live.sent, live.rows, live.matched, live.different),
        (53, 50, 1, 49)
    );
    assert_eq!(live.units_left, Some(900));
    assert_eq!(live.ended, None);
    assert_eq!(live.results, "teapot fuzz results 9");
    assert_eq!(
        live.statuses[0],
        StatusCount {
            status: 404,
            count: 49
        }
    );
    let gone = shown_row(&row("running", None), &totals, false, None);
    assert_eq!(gone.state, "interrupted");
    assert_eq!(gone.reason.as_deref(), Some(ENGINE_CRASHED));
    let done = shown_row(&row("completed", None), &totals, true, None);
    assert_eq!(done.state, "completed");
    assert!(done.ended.is_some());
    // A row of another version still reads.
    let mut odd = row("completed", None);
    odd.settings = json!({"unrelated": true});
    let read = shown_row(&odd, &totals, true, None);
    assert_eq!((read.job, read.max_requests), (Some(9), 1000));
    assert_eq!(read.session.source, SessionSource::None);
}

#[test]
fn a_wait_fails_with_the_class_of_how_the_run_ended() {
    let totals = Totals::default();
    let fail = |state: &str, reason: Option<&str>| {
        failure(&shown_row(&row(state, reason), &totals, true, None))
            .map(|e| (e.class(), e.reason().to_owned()))
    };
    assert_eq!(fail("completed", None), None);
    assert_eq!(fail("budget", Some("budget-requests")), None);
    assert_eq!(
        fail("failed", Some("original-blocked")),
        Some((ErrorClass::GateFailed, "original-blocked".to_owned()))
    );
    assert_eq!(
        fail("failed", Some("out-of-scope")),
        Some((ErrorClass::Refused, "send-refused".to_owned()))
    );
    assert_eq!(
        fail("pass-stop", Some("ceiling-reached")),
        Some((ErrorClass::Refused, "send-refused".to_owned()))
    );
    assert_eq!(
        fail("stopped", Some("operator")),
        Some((ErrorClass::System, "job-stopped".to_owned()))
    );
    assert_eq!(
        fail("failed", Some("outcome-unknown")),
        Some((ErrorClass::System, "job-failed".to_owned()))
    );
    // bn-228o: a refusing backend is a refusal only when nothing was sent.
    assert_eq!(
        fail("failed", Some("backend-refused")),
        Some((ErrorClass::System, "job-failed".to_owned()))
    );
    let mut unsent = row("failed", Some("backend-refused"));
    unsent.counters.sent = 0;
    let error = failure(&shown_row(&unsent, &totals, true, None)).expect("a failure");
    assert_eq!(
        (error.class(), error.reason()),
        (ErrorClass::Refused, "send-refused")
    );
}

#[test]
fn a_target_text_is_clipped_and_its_controls_removed() {
    assert_eq!(clip("a\u{1b}[31mb"), "a?[31mb");
    let long = "x".repeat(CLIP * 2);
    assert_eq!(clip(&long).len(), CLIP + 3);
}

#[test]
fn milliseconds_have_three_decimals() {
    assert!((millis(1_234_567) - 1.235).abs() < 1e-9);
    assert!(millis(0).abs() < 1e-12);
}
