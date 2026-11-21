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

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_store::jobs::{JobCounters, JobEnd, JobState, NewJob, finish, insert, record_counters};
use teapot_store::project::ProjectDir;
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
                        result: json!({}),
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

    fn run(&self, args: &[&str]) -> Output {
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
        command.output().expect("teapot runs")
    }

    fn redact(&self, text: &str) -> String {
        text.replace(self.root.to_string_lossy().as_ref(), "<project>")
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
