//! CLI tests of `jobs list` and `jobs stop` (bn-19mi, M4,
//! notes/m4-layout.md).
//!
//! Each test makes a project with `projects init` and runs the binary with
//! private XDG directories. With no engine, job rows are written straight
//! into the store (as an engine that ran and ended, or died, leaves them).
//! The tests with an engine run the real engine in this process, on its own
//! runtime, and start a held job on it the way the lab tests of the jobs core
//! do (there is no crawl command yet that starts one): the binary then talks
//! to it over the control socket. Covered: list from the store (text and JSON
//! snapshots), the filters, paging and the `more` command, a crashed job
//! shown as `interrupted`; list live with the same columns; `stop` of a
//! running job (`stopped`, `operator`), of a finished job (a no-op with
//! advice), of an unknown id (exit 1, nearest ids), with no engine, and
//! `--all`; `Next:` lines run as printed; hostile text is escaped.

use std::future::{Future as _, poll_fn};
use std::path::PathBuf;
use std::pin::pin;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::task::Poll;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::commands::jobs::{JobStopped, JobsStop, JobsStopArgs};
use teapot_api::registry::Handler as _;
use teapot_engine::stop::{JobId, StopReason, Work, WorkKind};
use teapot_store::jobs::{JobCounters, JobEnd, JobState, NewJob, finish, insert, record_counters};
use teapot_store::project::ProjectDir;
use teapot_store::send_refs::Accounting;
use time::OffsetDateTime;
use time::macros::datetime;

use crate::exit_codes::{code, stderr, stdout};

const T0: OffsetDateTime = datetime!(2026-11-20 10:00:00 UTC);

struct Fixture {
    tmp: tempfile::TempDir,
    root: PathBuf,
}

/// How a stored job ended.
struct Ended {
    state: JobState,
    reason: Option<&'static str>,
    after_secs: i64,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("p");
        let fixture = Self { tmp, root };
        std::fs::create_dir_all(fixture.home().join("run")).expect("run dir");
        let out = fixture.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        fixture
    }

    fn home(&self) -> PathBuf {
        self.tmp.path().join("home")
    }

    /// Writes one job row: started `id` minutes after [`T0`], with `sent`
    /// requests, and its end if it has one (a row with none is left
    /// `running`, as a crash leaves it).
    fn job(&self, id: u64, kind: &str, session: Option<&str>, sent: u64, ended: Option<Ended>) {
        self.job_with(id, kind, session, sent, ended, json!({}));
    }

    /// [`Fixture::job`] with the stored result of a job that ended.
    fn job_with(
        &self,
        id: u64,
        kind: &str,
        session: Option<&str>,
        sent: u64,
        ended: Option<Ended>,
        result: Value,
    ) {
        let dir = ProjectDir::new(&self.root);
        let acquired = dir.acquire("test").expect("acquire");
        let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        let started = T0 + time::Duration::minutes(i64::try_from(id).expect("small"));
        insert(
            &conn,
            &NewJob {
                id,
                kind: kind.to_owned(),
                instance: "test-engine".to_owned(),
                started_at: started,
                session: session.map(str::to_owned),
                scope: json!([{"host": "shop.test"}]),
                settings: json!({}),
                pass: None,
                max_requests: Some(500),
                max_time: Some(Duration::from_secs(600)),
                reference: None,
                run: None,
                accounting: None,
                pass_path: None,
            },
        )
        .expect("insert");
        let counters = JobCounters {
            sent,
            refused: sent / 10,
            blocked: u64::from(sent > 100),
            errors: 0,
            units: sent,
            own_traffic_refused: 0,
        };
        match ended {
            None => {
                record_counters(&conn, id, &counters).expect("counters");
            }
            Some(end) => {
                finish(
                    &conn,
                    id,
                    &JobEnd {
                        state: end.state,
                        ended_at: started + time::Duration::seconds(end.after_secs),
                        reason: end.reason.map(str::to_owned),
                        result,
                        counters,
                    },
                )
                .expect("finish");
            }
        }
    }

    /// Four jobs: a completed crawl, a macro run that ran its request
    /// budget, an authorization compare an operator stopped, and a crawl an
    /// engine that died left running.
    fn four(&self) {
        let done = |state, reason, after_secs| {
            Some(Ended {
                state,
                reason,
                after_secs,
            })
        };
        self.job(1, "crawl", None, 40, done(JobState::Completed, None, 95));
        self.job(
            2,
            "macro-run",
            Some("alice"),
            500,
            done(JobState::Budget, Some("budget-requests"), 12),
        );
        self.job(
            3,
            "authz-compare",
            Some("bob"),
            7,
            done(JobState::Stopped, Some("operator"), 3),
        );
        self.job(4, "crawl", None, 130, None);
    }

    /// Writes a completed referenced job made without a pass. The CLI must
    /// keep its accounting explicitly unestablished instead of inferring a
    /// charge from the job counters.
    fn referenced(&self) {
        let dir = ProjectDir::new(&self.root);
        let acquired = dir.acquire("test").expect("acquire");
        let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        insert(
            &conn,
            &NewJob {
                id: 9,
                kind: "scan".to_owned(),
                instance: "test-engine".to_owned(),
                started_at: T0,
                session: None,
                scope: json!([]),
                settings: json!({}),
                pass: None,
                max_requests: Some(10),
                max_time: Some(Duration::from_secs(60)),
                reference: Some("nightly".to_owned()),
                run: None,
                accounting: Some(Accounting::NoPass),
                pass_path: None,
            },
        )
        .expect("job");
        finish(
            &conn,
            9,
            &JobEnd {
                state: JobState::Completed,
                ended_at: T0 + time::Duration::seconds(2),
                reason: None,
                result: json!({}),
                counters: JobCounters {
                    sent: 2,
                    units: 2,
                    ..JobCounters::default()
                },
            },
        )
        .expect("finish");
    }

    /// One final referenced job and one final referenced send in the same
    /// no-pass run, for the offline aggregate surface.
    fn run_members(&self) {
        let dir = ProjectDir::new(&self.root);
        let acquired = dir.acquire("test").expect("acquire");
        let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        insert(
            &conn,
            &NewJob {
                id: 10,
                kind: "scan".to_owned(),
                instance: "test-engine".to_owned(),
                started_at: T0,
                session: None,
                scope: json!([]),
                settings: json!({}),
                pass: None,
                max_requests: Some(10),
                max_time: Some(Duration::from_secs(60)),
                reference: Some("run-job".to_owned()),
                run: Some("batch-7".to_owned()),
                accounting: Some(Accounting::NoPass),
                pass_path: None,
            },
        )
        .expect("job");
        finish(
            &conn,
            10,
            &JobEnd {
                state: JobState::Completed,
                ended_at: T0 + time::Duration::seconds(1),
                reason: None,
                result: json!({}),
                counters: JobCounters {
                    sent: 2,
                    units: 2,
                    ..JobCounters::default()
                },
            },
        )
        .expect("finish");
        let at = i64::try_from(T0.unix_timestamp_nanos()).expect("time fits");
        teapot_store::send_refs::record_with_run(
            &conn,
            "run-send",
            "test-engine",
            at + 2,
            &Accounting::NoPass,
            Some("batch-7"),
        )
        .expect("send row");
        teapot_store::send_refs::dispatching(&conn, "run-send", 1, at + 3).expect("dispatching");
        teapot_store::send_refs::complete(
            &conn,
            "run-send",
            &[teapot_store::send_refs::RefHop {
                flow: None,
                outcome: "complete".to_owned(),
            }],
            1,
            at + 4,
        )
        .expect("complete");
    }

    fn vars(&self) -> [(&'static str, PathBuf); 5] {
        let home = self.home();
        [
            ("XDG_DATA_HOME", home.join("data")),
            ("XDG_STATE_HOME", home.join("state")),
            ("XDG_RUNTIME_DIR", home.join("run")),
            ("XDG_CONFIG_HOME", home.join("config")),
            ("XDG_CACHE_HOME", home.join("cache")),
        ]
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        command
            .args(args)
            .arg("--project")
            .arg(&self.root)
            .env("HOME", self.home())
            .env_remove("TEAPOT_FORMAT")
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.tmp.path())
            .stdin(Stdio::null());
        for (name, value) in self.vars() {
            command.env(name, value);
        }
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    fn redact(&self, text: &str) -> String {
        crate::test_support::normalize_temp_path(text, &self.root, "<project>")
    }

    fn text(&self, args: &[&str], want: i32) -> String {
        let out = self.run(args);
        assert_eq!(
            code(&out),
            want,
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        self.redact(&stdout(&out))
    }

    /// The JSON result (or, for a refusal, the error envelope, which is on
    /// stdout too under `--json`).
    fn json(&self, args: &[&str], want: i32) -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        assert_eq!(
            code(&out),
            want,
            "{all:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        // A refusal's envelope is on stderr, a result's on stdout.
        let text = self.redact(&if want == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        });
        serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{e}: {text}"))
    }

    /// Everything the command printed, stdout and stderr, redacted.
    fn all_output(&self, args: &[&str]) -> String {
        let out = self.run(args);
        self.redact(&format!("{}{}", stdout(&out), stderr(&out)))
    }
}

fn jobs(v: &Value) -> &Vec<Value> {
    v["jobs"].as_array().expect("jobs rows")
}

fn ids(v: &Value) -> Vec<u64> {
    jobs(v).iter().filter_map(|r| r["id"].as_u64()).collect()
}

fn row(v: &Value, id: u64) -> &Value {
    jobs(v)
        .iter()
        .find(|r| r["id"] == id)
        .unwrap_or_else(|| panic!("no row {id}: {v:#}"))
}

/// The command a `Next:` advice prints, as arguments after `teapot`.
fn next_command(v: &Value) -> Vec<String> {
    let advice = v["advice"].as_array().expect("advice");
    let next = advice
        .iter()
        .find(|a| a["type"] == "next")
        .unwrap_or_else(|| panic!("no next advice: {v:#}"));
    let command = next["command"].as_str().expect("command");
    command
        .split_whitespace()
        .skip(1)
        .map(str::to_owned)
        .collect()
}

fn has_control(text: &str) -> Option<char> {
    text.chars().find(|c| c.is_control() && *c != '\n')
}

// ---- no engine: the store ------------------------------------------------------------

#[test]
fn list_with_no_engine_reads_the_store_and_shows_a_crashed_job_as_interrupted() {
    let fx = Fixture::new();
    fx.four();
    let v = fx.json(&["jobs", "list"], 0);
    assert_eq!(ids(&v), [4, 3, 2, 1], "newest first");
    let crashed = row(&v, 4);
    assert_eq!(
        crashed["state"], "interrupted",
        "never running with no engine"
    );
    assert_eq!(crashed["reason"], "engine-crashed");
    assert_eq!(crashed["ended"], Value::Null);
    assert_eq!(crashed["elapsed_secs"], Value::Null);
    assert_eq!(crashed["live"], false);
    assert_eq!(crashed["sent"], 130);
    let budget = row(&v, 2);
    assert_eq!(budget["state"], "budget");
    assert_eq!(budget["reason"], "budget-requests");
    assert_eq!(budget["sent"], 500);
    assert_eq!(budget["max_requests"], 500);
    assert_eq!(budget["max_time_secs"], 600);
    assert_eq!(budget["elapsed_secs"], 12);
    assert_eq!(budget["session"], "alice");
    assert_eq!(budget["waiting"], 0);
    assert_eq!(row(&v, 1)["reason"], Value::Null);
    let types: Vec<&str> = v["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter_map(|a| a["type"].as_str())
        .collect();
    assert!(types.contains(&"engine-crashed"), "{types:?}");
    assert!(
        !types.contains(&"next"),
        "no job is running: no `jobs stop` is suggested: {v:#}"
    );
    let text = fx.text(&["jobs", "list"], 0);
    assert!(!text.contains("jobs stop"), "{text}");
    insta::assert_snapshot!("list-text", text);
    insta::assert_json_snapshot!("list-json", v);
    // No header on request.
    let bare = fx.text(&["jobs", "list", "--no-header"], 0);
    assert!(
        !bare.lines().next().expect("a row").starts_with("id"),
        "{bare}"
    );
}

#[test]
fn list_filters_by_state_and_kind() {
    let fx = Fixture::new();
    fx.four();
    let by = |args: &[&str]| ids(&fx.json(args, 0));
    assert_eq!(by(&["jobs", "list", "--state", "budget"]), [2]);
    assert_eq!(by(&["jobs", "list", "--state", "stopped"]), [3]);
    assert_eq!(by(&["jobs", "list", "--kind", "crawl"]), [4, 1]);
    assert_eq!(
        by(&["jobs", "list", "--kind", "crawl", "--state", "completed"]),
        [1]
    );
    assert_eq!(
        by(&["jobs", "list", "--state", "interrupted"]),
        [4],
        "a crashed job is found by the state it is shown in"
    );
    let none = fx.json(&["jobs", "list", "--state", "running"], 0);
    assert!(ids(&none).is_empty(), "no engine: nothing runs: {none:#}");
    let types: Vec<&str> = none["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter_map(|a| a["type"].as_str())
        .collect();
    assert!(types.contains(&"no-jobs"), "{types:?}");
    // A state that does not exist is a usage error naming the choices.
    let bad = fx.run(&["jobs", "list", "--state", "done"]);
    assert_eq!(code(&bad), 1, "{}{}", stdout(&bad), stderr(&bad));
}

#[test]
fn list_is_bounded_and_says_the_command_for_the_rest() {
    let fx = Fixture::new();
    fx.four();
    let page = fx.json(&["jobs", "list", "--limit", "3"], 0);
    assert_eq!(ids(&page), [4, 3, 2]);
    let more = page["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "more")
        .unwrap_or_else(|| panic!("no more advice: {page:#}"));
    let command = more["command"].as_str().expect("command");
    assert!(
        command.starts_with("teapot jobs list --before 2 --limit 3"),
        "{command}"
    );
    // The printed command runs as printed and gives the rest.
    let args: Vec<&str> = command.split_whitespace().skip(1).collect();
    let rest = fx.json(&args[..args.len() - 2], 0);
    assert_eq!(ids(&rest), [1]);
    assert!(
        !rest["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "more"),
        "{rest:#}"
    );
    for bad in ["0", "1001"] {
        let out = fx.run(&["jobs", "list", "--limit", bad]);
        assert_eq!(code(&out), 1, "--limit {bad}");
    }
    let empty = Fixture::new();
    let nothing = empty.json(&["jobs", "list"], 0);
    assert_eq!(ids(&nothing), Vec::<u64>::new());
}

// ---- stop: no engine, finished, unknown ------------------------------------------------

#[test]
fn show_reads_a_stored_race_result_with_or_without_a_finding_and_old_records() {
    let fx = Fixture::new();
    let end = || {
        Some(Ended {
            state: JobState::Completed,
            reason: None,
            after_secs: 3,
        })
    };
    let group = |status: u16, length: u64, success: bool, count: u64| {
        json!({"state": "answered", "status": status, "length": length,
               "success": success, "count": count, "flows": [1, 2]})
    };
    fx.job_with(
        1,
        "race",
        None,
        20,
        end(),
        json!({"requested": 20, "released": 20, "successes": 11, "release_spread_ns": 1200,
               "groups": [group(200, 31, true, 11), group(200, 40, false, 9)],
               "finding": null}),
    );
    // An older record: no timing, no groups.
    fx.job_with(
        2,
        "race",
        None,
        5,
        end(),
        json!({"requested": 5, "released": 5}),
    );
    fx.job(3, "crawl", None, 5, end());
    let v = fx.json(&["jobs", "show", "1"], 0);
    let race = &v["job"]["race"];
    assert_eq!(race["successes"], 11);
    assert_eq!(race["release_spread_ns"], 1200);
    assert_eq!(race["groups"][0]["length"], 31);
    assert_eq!(race["groups"][1]["length"], 40);
    assert!(race["finding"].is_null(), "{v:#}");
    let old = &fx.json(&["jobs", "show", "2"], 0)["job"]["race"];
    assert_eq!(old["released"], 5);
    assert!(old["successes"].is_null(), "{old:#}");
    assert!(old["release_spread_ns"].is_null(), "{old:#}");
    assert!(old["groups"].is_null(), "{old:#}");
    assert!(fx.json(&["jobs", "show", "3"], 0)["job"]["race"].is_null());
    fx.json(&["jobs", "show", "99"], 1);
}

#[test]
fn stop_of_a_finished_job_is_a_no_op_with_advice() {
    let fx = Fixture::new();
    fx.four();
    let v = fx.json(&["jobs", "stop", "2"], 0);
    let stopped = &v["stopped"];
    assert_eq!(stopped["engine_running"], false);
    let job = &stopped["jobs"][0];
    assert_eq!(job["id"], 2);
    assert_eq!(job["state"], "budget");
    assert_eq!(job["reason"], "budget-requests");
    assert_eq!(job["stopped_now"], false);
    assert_eq!(job["ended"], true);
    let note = v["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "already-ended")
        .unwrap_or_else(|| panic!("no already-ended advice: {v:#}"));
    let message = note["message"].as_str().expect("message");
    assert!(message.contains("not running either"), "{message}");
    assert!(message.contains("budget (budget-requests)"), "{message}");
    // Twice is the same.
    let again = fx.json(&["jobs", "stop", "2"], 0);
    assert_eq!(again["stopped"]["jobs"][0]["state"], "budget");
    let text = fx.text(&["jobs", "stop", "2"], 0);
    insta::assert_snapshot!("stop-finished-text", text);
}

#[test]
fn stop_with_no_engine_says_that_no_engine_is_running_and_the_job_is_not_either() {
    let fx = Fixture::new();
    fx.four();
    // The job an engine that died left running.
    let v = fx.json(&["jobs", "stop", "4"], 0);
    let job = &v["stopped"]["jobs"][0];
    assert_eq!(job["state"], "interrupted");
    assert_eq!(job["stopped_now"], false);
    let text = fx.text(&["jobs", "stop", "4"], 0);
    assert!(text.contains("no engine is running"), "{text}");
    assert!(text.contains("not running either"), "{text}");
    // --all: nothing runs.
    let all = fx.json(&["jobs", "stop", "--all"], 0);
    assert_eq!(all["stopped"]["engine_running"], false);
    assert_eq!(jobs_of_stopped(&all).len(), 0);
    let text = fx.text(&["jobs", "stop", "--all"], 0);
    assert!(text.contains("no engine runs"), "{text}");
}

fn jobs_of_stopped(v: &Value) -> &Vec<Value> {
    v["stopped"]["jobs"].as_array().expect("jobs")
}

#[test]
fn stop_of_an_unknown_id_exits_1_and_names_the_nearest_ids() {
    let fx = Fixture::new();
    fx.four();
    let v = fx.json(&["jobs", "stop", "9"], 1);
    assert_eq!(v["error"]["reason"], "no-such-job", "{v:#}");
    let message = v["error"]["message"].as_str().expect("message");
    assert!(message.contains("no job 9"), "{message}");
    assert!(message.contains("nearest ids are 2, 3, 4"), "{message}");
    assert!(
        v["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot jobs list")),
        "{v:#}"
    );
    let text = fx.all_output(&["jobs", "stop", "9"]);
    insta::assert_snapshot!("stop-unknown-text", text);
    // A project that has no job at all.
    let empty = Fixture::new();
    let v = empty.json(&["jobs", "stop", "1"], 1);
    assert!(
        v["error"]["message"]
            .as_str()
            .expect("message")
            .contains("no job has run"),
        "{v:#}"
    );
}

#[test]
fn stop_needs_an_id_or_all_and_not_both() {
    let fx = Fixture::new();
    fx.four();
    for args in [&["jobs", "stop"][..], &["jobs", "stop", "2", "--all"][..]] {
        let out = fx.run(args);
        assert_eq!(code(&out), 1, "{args:?}: {}{}", stdout(&out), stderr(&out));
    }
    let out = fx.run(&["jobs", "stop", "two"]);
    assert_eq!(code(&out), 1, "an id is a number");
}

// ---- escaping ------------------------------------------------------------------------

#[test]
fn hostile_kinds_sessions_and_reasons_are_escaped_in_text_and_intact_in_json() {
    let fx = Fixture::new();
    let kind = "crawl\u{1b}[2J\u{7}x";
    let session = "s\u{1b}]0;title\u{7}z";
    fx.job(
        1,
        kind,
        Some(session),
        3,
        Some(Ended {
            state: JobState::Failed,
            reason: Some("bad\u{1b}[31mreason\u{8}"),
            after_secs: 1,
        }),
    );
    fx.job(2, kind, None, 1, None);
    for args in [
        &["jobs", "list"][..],
        &["jobs", "stop", "1"][..],
        &["jobs", "stop", "2"][..],
        &["jobs", "stop", "--all"][..],
    ] {
        for format in ["text", "pretty"] {
            let mut all = args.to_vec();
            all.extend(["--format", format]);
            let out = fx.run(&all);
            assert_eq!(code(&out), 0, "{all:?}");
            for text in [stdout(&out), stderr(&out)] {
                assert_eq!(has_control(&text), None, "{all:?}: control in {text:?}");
            }
        }
    }
    let v = fx.json(&["jobs", "list"], 0);
    assert_eq!(row(&v, 1)["kind"], kind, "intact in JSON");
    assert_eq!(row(&v, 1)["session"], session);
    assert_eq!(row(&v, 1)["reason"], "bad\u{1b}[31mreason\u{8}");
    let stopped = fx.json(&["jobs", "stop", "1"], 0);
    assert_eq!(stopped["stopped"]["jobs"][0]["kind"], kind);
}

// ---- with an engine -------------------------------------------------------------------

/// A real engine on its own thread and runtime, for one project.
struct Engine {
    started: teapot_engine::engine::Started,
    thread: Option<
        std::thread::JoinHandle<
            Result<teapot_engine::engine::Stopped, teapot_engine::engine::EngineError>,
        >,
    >,
}

impl Engine {
    fn start(fx: &Fixture) -> Self {
        let mut env = teapot_core::dirs::Env::new();
        for (name, value) in fx.vars() {
            env = env.with(name, value);
        }
        let mut options = teapot_engine::engine::EngineOptions::new(ProjectDir::new(&fx.root), env);
        options.handle_signals = false;
        options.log = None;
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            teapot_engine::engine::run(options, |started| {
                tx.send(started.clone()).expect("send started");
            })
        });
        // A hang guard, not a performance bound.
        let started = rx
            .recv_timeout(Duration::from_secs(60))
            .expect("the engine started");
        Self {
            started,
            thread: Some(thread),
        }
    }

    /// Starts a job that holds until something ends it (a stop), the way a
    /// crawl would, and returns its id once its row is in the store.
    fn hold_job(&self, fx: &Fixture, kind: &'static str) -> u64 {
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx = Arc::clone(&self.started.engine);
        self.started
            .engine
            .tasks
            .0
            .try_spawn_with_cx(move |cx| async move {
                let job = ctx
                    .jobs
                    .start(
                        &cx,
                        teapot_engine::jobs::JobSpec::new(
                            kind,
                            json!({"seed": "https://shop.test/"}),
                        )
                        .max_requests(500),
                    )
                    .await
                    .expect("start");
                let _ = tx.send(job.id().0);
                while job.ending().is_none() {
                    asupersync::time::sleep(cx.now(), Duration::from_millis(20)).await;
                }
                drop(job);
            })
            .expect("spawn");
        let id = rx
            .recv_timeout(Duration::from_secs(60))
            .expect("the job started");
        // Hang guard: the row is written by the store writer a moment later.
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Ok(conn) = teapot_store::open::open_read(&ProjectDir::new(&fx.root))
                && teapot_store::jobs::get(&conn, id).ok().flatten().is_some()
            {
                return id;
            }
            assert!(Instant::now() < deadline, "the job row was not written");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A job whose request budget is spent while its one request is still
    /// open. It ends once a stop cuts that request.
    fn hold_spent_job(&self, fx: &Fixture, kind: &'static str) -> u64 {
        let (tx, rx) = mpsc::channel();
        let ctx = Arc::clone(&self.started.engine);
        self.started
            .engine
            .tasks
            .0
            .try_spawn_with_cx(move |cx| async move {
                let spec =
                    teapot_engine::jobs::JobSpec::new(kind, json!({"seed": "https://shop.test/"}))
                        .max_requests(1);
                let job = ctx.jobs.start(&cx, spec).await.expect("start");
                let target = teapot_engine::jobs::RequestTarget::new("https", "shop.test", 443);
                let mut open = job.admit(&cx, "open", &target).await.expect("admitted");
                open.connected();
                assert!(job.admit(&cx, "one more", &target).await.is_err());
                assert_eq!(job.ending(), Some(JobState::Budget));
                let _ = tx.send(job.id().0);
                while open.ticket().interruption().is_none() {
                    asupersync::time::sleep(cx.now(), Duration::from_millis(20)).await;
                }
                drop(open);
                drop(job);
            })
            .expect("spawn");
        let id = rx
            .recv_timeout(Duration::from_secs(60))
            .expect("the job spent its budget");
        assert_eq!(row(&fx.json(&["jobs", "list"], 0), id)["live"], true);
        id
    }

    fn stop(mut self) {
        self.started.shutdown.request();
        if let Some(thread) = self.thread.take() {
            thread
                .join()
                .expect("engine thread")
                .expect("engine stopped cleanly");
        }
    }
}

fn script_history(engine: &Engine, id: JobId, reason: StopReason) {
    let reasons: Vec<_> = engine
        .started
        .engine
        .stop
        .status()
        .history
        .into_iter()
        .filter(|stop| stop.job == Some(id))
        .map(|stop| stop.reason)
        .collect();
    assert_eq!(reasons, [reason]);
}

fn script_audit(fx: &Fixture, id: JobId, reason: StopReason) {
    let conn = teapot_store::open::open_read(&ProjectDir::new(&fx.root)).expect("open");
    assert!(
        teapot_store::jobs::get(&conn, id.0)
            .expect("job row")
            .is_none()
    );
    let stops: Vec<_> = teapot_store::audit::recent(&conn, 100)
        .expect("audit")
        .into_iter()
        .filter(|event| {
            event.command == "stop"
                && event.client == "engine"
                && serde_json::from_str::<Value>(&event.args).expect("args")["job"] == id.0
        })
        .map(|event| event.reason)
        .collect();
    assert_eq!(stops, [Some(reason.to_string())]);
}

#[test]
fn stop_of_a_live_lua_script_reports_its_end_without_a_row() {
    let fx = Fixture::new();
    let engine = Engine::start(&fx);
    std::fs::write(
        fx.tmp.path().join("held.lua"),
        "local t = require('teapot'); while true do t.flows.list('path:/held') end",
    )
    .expect("write Lua script");
    let mut child = fx
        .command(&["scripts", "run", "held.lua", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start Lua script");
    let deadline = Instant::now() + Duration::from_secs(30);
    let id = loop {
        if let Some((_, work)) = engine
            .started
            .engine
            .stop
            .in_flight()
            .into_iter()
            .find(|(_, work)| work.kind == WorkKind::Job && work.label.ends_with(" (held)"))
        {
            break work.job.expect("Lua job id");
        }
        assert!(
            child.try_wait().expect("poll script").is_none(),
            "script exited early"
        );
        assert!(Instant::now() < deadline, "Lua script never registered");
        std::thread::sleep(Duration::from_millis(10));
    };
    let args = ["jobs", "stop", &id.0.to_string()];
    let stopped = fx.json(&args, 0);
    assert_eq!(
        jobs_of_stopped(&stopped),
        &[json!({
            "id": id.0, "kind": "script", "state": "stopped", "reason": "operator",
            "stopped_now": true, "ended": true, "sent": 0,
        })]
    );
    let schema = fx.json(&["schema", "jobs", "stop"], 0);
    let errors = crate::json_schema::check(&schema["schema"]["result"], &stopped);
    assert!(errors.is_empty(), "{errors:#?}\n{stopped}");
    let out = child.wait_with_output().expect("Lua script ended");
    assert_eq!(code(&out), 4, "{}{}", stdout(&out), stderr(&out));
    let refused: Value = serde_json::from_str(stderr(&out).trim()).expect("Lua stop error");
    assert_eq!(refused["error"]["reason"], "operator");

    let again = fx.json(&args, 1);
    assert_eq!(again["error"]["reason"], "no-such-job");
    script_history(&engine, id, StopReason::Operator);
    engine.stop();
    script_audit(&fx, id, StopReason::Operator);
}

#[test]
fn stop_reports_the_ceiling_winner_and_does_not_wait_on_a_replacement_script() {
    let fx = Fixture::new();
    let engine = Engine::start(&fx);
    let ctx = Arc::clone(&engine.started.engine);
    let id = JobId(100);
    let (tx, rx) = mpsc::channel();
    engine
        .started
        .engine
        .tasks
        .0
        .try_spawn_with_cx(move |_cx| async move {
            let admit = || {
                ctx.stop
                    .admit_untracked_job(id, Work::new(WorkKind::Job, "script"))
                    .expect("script")
            };
            let life = admit();
            // Keep the ceiling-stopped script unwinding until the operator command
            // has observed its interruption and entered the wait.
            assert!(
                ctx.stop
                    .stop_job(id, StopReason::CeilingReached, "script ceiling")
                    .is_some()
            );
            let mut command = pin!(JobsStop::run(
                ctx.as_ref(),
                JobsStopArgs {
                    id: Some(id.0),
                    all: false
                }
            ));
            assert!(
                poll_fn(|task| Poll::Ready(command.as_mut().poll(task)))
                    .await
                    .is_pending()
            );
            drop(life);
            let replacement = admit();
            let result = command.await.expect("stop result");
            assert!(replacement.interruption().is_none());
            tx.send(result.value.jobs).expect("stop reply");
        })
        .expect("spawn");

    assert_eq!(
        rx.recv_timeout(Duration::from_secs(30))
            .expect("stop reply"),
        [JobStopped {
            id: id.0,
            kind: "script".to_owned(),
            state: "stopped".to_owned(),
            reason: Some("ceiling-reached".to_owned()),
            stopped_now: false,
            ended: true,
            sent: 0,
        }]
    );
    script_history(&engine, id, StopReason::CeilingReached);
    engine.stop();
    script_audit(&fx, id, StopReason::CeilingReached);
}

#[test]
fn stop_of_unregistered_script_work_reports_only_the_stop_it_made() {
    let fx = Fixture::new();
    let engine = Engine::start(&fx);
    let id = JobId(100);
    let ticket = engine
        .started
        .engine
        .stop
        .admit(Work::new(WorkKind::Job, "unregistered script").in_job(id))
        .expect("script work");
    let held = Arc::new(Mutex::new(Some(ticket)));
    let release = Arc::downgrade(&held);
    held.lock()
        .expect("held")
        .as_ref()
        .expect("ticket")
        .on_interrupt(Box::new(move |_| {
            release
                .upgrade()
                .expect("held")
                .lock()
                .expect("held")
                .take();
        }));

    let args = ["jobs", "stop", &id.0.to_string(), "--format", "text"];
    let stopped = fx.text(&args, 0);
    let row: Vec<_> = stopped
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|row| row.first() == Some(&args[2]))
        .unwrap_or_else(|| panic!("no script row: {stopped}"));
    assert_eq!(
        row,
        [
            args[2],
            "script",
            "stopped",
            "operator",
            "stopped-now",
            "ended",
            "0"
        ]
    );
    assert!(held.lock().expect("held").is_none());
    let missing = fx.json(&args[..3], 1);
    assert_eq!(missing["error"]["reason"], "no-such-job");
    script_history(&engine, id, StopReason::Operator);
    engine.stop();
    script_audit(&fx, id, StopReason::Operator);
}

/// bn-2yj11: the job keeps its budget end, and the reply says that the stop
/// cut its last request.
#[test]
fn stop_of_a_job_out_of_budget_says_what_it_cut() {
    let fx = Fixture::new();
    let engine = Engine::start(&fx);
    let note = |reply: &Value, kind: &str| {
        let advice = reply["advice"].as_array().expect("advice");
        let found = advice.iter().find(|a| a["type"] == kind);
        found.map(|a| a["message"].as_str().expect("message").to_owned())
    };

    let id = engine.hold_spent_job(&fx, "macro");
    let stopped = fx.json(&["jobs", "stop", &id.to_string()], 0);
    assert_eq!(
        jobs_of_stopped(&stopped),
        &[json!({
            "id": id, "kind": "macro", "state": "budget", "reason": "budget-requests",
            "stopped_now": true, "ended": true, "sent": 1,
        })]
    );
    assert_eq!(
        note(&stopped, "end-kept").as_deref(),
        Some(
            format!(
                "job {id} already had an end, budget (budget-requests), and keeps it; it was \
                 still finishing work it had admitted, and this stop cut that"
            )
            .as_str()
        ),
        "{stopped:#}"
    );
    let again = fx.json(&["jobs", "stop", &id.to_string()], 0);
    assert_eq!(jobs_of_stopped(&again)[0]["stopped_now"], false);
    assert!(note(&again, "already-ended").is_some(), "{again:#}");
    assert_eq!(note(&again, "end-kept"), None, "{again:#}");

    for kind in ["crawl", "scan", "fuzz"] {
        let id = engine.hold_spent_job(&fx, kind);
        let stopped = fx.json(&[kind, "stop", &id.to_string()], 0);
        assert_eq!(stopped[kind]["state"], "budget", "{stopped:#}");
        let said = note(&stopped, "end-kept").unwrap_or_else(|| panic!("{stopped:#}"));
        assert!(said.contains("budget (budget-requests)"), "{said}");
        assert_eq!(note(&stopped, "still-ending"), None, "{stopped:#}");
    }
    engine.stop();
}

#[test]
#[allow(clippy::too_many_lines, reason = "one scenario, read top to bottom")]
fn stop_of_a_running_job_ends_it_stopped_and_next_lines_run_as_printed() {
    let fx = Fixture::new();
    fx.job(
        1,
        "crawl",
        None,
        9,
        Some(Ended {
            state: JobState::Completed,
            reason: None,
            after_secs: 5,
        }),
    );
    let engine = Engine::start(&fx);
    let id = engine.hold_job(&fx, "crawl");
    assert!(id > 1, "ids are above every stored id");

    // Live: the running job has live numbers; the finished one comes from the store.
    let live = fx.json(&["jobs", "list"], 0);
    assert_eq!(ids(&live), [id, 1]);
    let running = row(&live, id);
    assert_eq!(running["state"], "running", "{live:#}");
    assert_eq!(running["live"], true);
    assert_eq!(running["max_requests"], 500);
    assert_eq!(running["sent"], 0);
    assert_eq!(row(&live, 1)["live"], false);
    let live_columns: Vec<&String> = running.as_object().expect("row").keys().collect();
    let stored_columns: Vec<&String> = row(&live, 1).as_object().expect("row").keys().collect();
    assert_eq!(
        live_columns, stored_columns,
        "the same columns, live or not"
    );
    let only_running = fx.json(&["jobs", "list", "--state", "running"], 0);
    assert_eq!(ids(&only_running), [id]);

    // The Next line of the list is `jobs stop <id>`, and runs as printed.
    let next = next_command(&live);
    assert_eq!(next[..3], ["jobs", "stop", &id.to_string()]);
    let root = fx.root.to_string_lossy().into_owned();
    let args: Vec<&str> = next
        .iter()
        .map(|a| {
            if a == "<project>" {
                root.as_str()
            } else {
                a.as_str()
            }
        })
        .collect();
    // The printed command carries `--project <path>`: run it as printed.
    let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(&args)
        .arg("--json")
        .env("HOME", fx.home())
        .env_remove("TEAPOT_FORMAT")
        .envs(fx.vars())
        .current_dir(fx.tmp.path())
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs");
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let stopped: Value = serde_json::from_str(stdout(&out).trim()).expect("json");
    let job = &stopped["stopped"]["jobs"][0];
    assert_eq!(stopped["stopped"]["engine_running"], true);
    assert_eq!(job["id"], id);
    assert_eq!(job["state"], "stopped", "{stopped:#}");
    assert_eq!(job["reason"], "operator");
    assert_eq!(job["stopped_now"], true);
    assert_eq!(job["ended"], true);

    // The row says the same, and the list is no longer running anything.
    let after = fx.json(&["jobs", "list"], 0);
    assert_eq!(row(&after, id)["state"], "stopped");
    assert_eq!(row(&after, id)["reason"], "operator");
    assert_eq!(row(&after, id)["live"], false);
    assert!(
        !after["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "next"),
        "no `jobs stop` for a job that is not running: {after:#}"
    );

    // Idempotent: a finished job is a no-op that says it ended.
    let again = fx.json(&["jobs", "stop", &id.to_string()], 0);
    let job = &again["stopped"]["jobs"][0];
    assert_eq!(job["state"], "stopped");
    assert_eq!(job["stopped_now"], false);
    let note = again["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "already-ended")
        .unwrap_or_else(|| panic!("{again:#}"));
    assert!(
        note["message"]
            .as_str()
            .expect("message")
            .contains("already ended"),
        "{note}"
    );

    // An unknown id, with an engine: exit 1 and the nearest ids.
    let unknown = fx.json(&["jobs", "stop", "900"], 1);
    assert_eq!(unknown["error"]["reason"], "no-such-job");
    assert!(
        unknown["error"]["message"]
            .as_str()
            .expect("message")
            .contains(&id.to_string()),
        "{unknown:#}"
    );

    // --all with nothing running.
    let idle = fx.json(&["jobs", "stop", "--all"], 0);
    assert_eq!(jobs_of_stopped(&idle).len(), 0, "{idle:#}");

    engine.stop();
    // The engine is gone: the same list, from the store.
    let offline = fx.json(&["jobs", "list"], 0);
    assert_eq!(row(&offline, id)["state"], "stopped");
}

#[test]
fn stop_all_stops_every_running_job() {
    let fx = Fixture::new();
    let engine = Engine::start(&fx);
    let a = engine.hold_job(&fx, "crawl");
    let b = engine.hold_job(&fx, "macro-run");
    let running = fx.json(&["jobs", "list", "--state", "running"], 0);
    assert_eq!(ids(&running), [b, a]);
    let kinds: Vec<&str> = jobs(&running)
        .iter()
        .filter_map(|r| r["kind"].as_str())
        .collect();
    assert_eq!(kinds, ["macro-run", "crawl"]);
    let v = fx.json(&["jobs", "stop", "--all"], 0);
    let stopped = jobs_of_stopped(&v);
    assert_eq!(stopped.len(), 2, "{v:#}");
    for job in stopped {
        assert_eq!(job["state"], "stopped", "{v:#}");
        assert_eq!(job["ended"], true);
    }
    let after = fx.json(&["jobs", "list", "--state", "running"], 0);
    assert!(ids(&after).is_empty(), "{after:#}");
    let stopped_list = fx.json(&["jobs", "list", "--state", "stopped"], 0);
    assert_eq!(ids(&stopped_list), [b, a]);
    engine.stop();
}

#[test]
fn lookup_keeps_a_no_pass_job_explicitly_unestablished() {
    let fx = Fixture::new();
    fx.referenced();
    let lookup = fx.json(&["jobs", "lookup", "nightly"], 0);
    let job = &lookup["lookup"];
    assert_eq!(job["ref"], "nightly");
    assert_eq!(job["job"], 9);
    assert_eq!(job["state"], "completed");
    let accounting = &job["accounting"];
    assert_eq!(accounting["established"], false, "{lookup:#}");
    assert_eq!(accounting["why"], "no-pass");
    assert_eq!(accounting["units"]["charged"], 0);
    assert_eq!(accounting["units"]["used"], 2);
    assert_eq!(accounting["units"]["unused"], 0);
    let charges = accounting["charges"].as_array().expect("charges");
    assert_eq!(charges.len(), 0);

    let missing = fx.json(&["jobs", "lookup", "missing"], 1);
    assert_eq!(missing["error"]["reason"], "unknown-ref");
    let invalid = fx.json(&["jobs", "lookup", "not valid"], 1);
    assert_eq!(invalid["error"]["reason"], "invalid-ref");
}

#[test]
fn runs_show_is_an_offline_json_snapshot_with_each_member_accounting() {
    let fx = Fixture::new();
    fx.run_members();
    let shown = fx.json(&["runs", "show", "batch-7"], 0);
    let run = &shown["run"];
    assert_eq!(run["run"], "batch-7", "{shown:#}");
    let members = run["members"].as_array().expect("members");
    assert_eq!(members.len(), 2, "{shown:#}");
    assert_eq!(
        members
            .iter()
            .map(|member| member["ref"].as_str().expect("ref"))
            .collect::<Vec<_>>(),
        ["run-job", "run-send"]
    );
    assert!(members.iter().all(|member| {
        member["established"] == false && member["accounting"]["why"] == "no-pass"
    }));
    for captured_field in ["flow", "request", "response", "body", "headers"] {
        assert!(
            members
                .iter()
                .all(|member| member.get(captured_field).is_none()),
            "runs show must not expose captured {captured_field} data: {shown:#}"
        );
    }
    assert_eq!(run["accounting"]["established"], false);
    assert_eq!(run["accounting"]["why"], "member-unestablished");
    assert_eq!(run["accounting"]["member_count"], 2);
    assert_eq!(run["accounting"]["units"]["used"], 3);

    let missing = fx.json(&["runs", "show", "missing"], 1);
    assert_eq!(missing["error"]["reason"], "unknown-run");
    let invalid = fx.json(&["runs", "show", "not/valid"], 1);
    assert_eq!(invalid["error"]["reason"], "invalid-run");
}
