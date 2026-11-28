//! bn-26jy: Race command refusals observed at a real loopback listener.
//! `lab_scripts::h2_race` covers admitted connections and stream lifetimes.

use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation, Envelope};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_store::project::ProjectDir;

const GUARD: Duration = Duration::from_secs(30);

struct Lab {
    root: tempfile::TempDir,
    listener: TcpListener,
    started: Started,
    engine: Option<JoinHandle<Result<Stopped, EngineError>>>,
}

impl Lab {
    fn start(pass_ceiling: u64, job_budget: u64) -> Self {
        let root = tempfile::tempdir().expect("fixture");
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let port = listener.local_addr().expect("address").port();
        let project = root.path().join("project");
        fs::create_dir_all(project.join(".teapot")).expect("project");
        fs::write(
            project.join(".teapot/config.toml"),
            format!("[proxy]\nport = 0\nworkers = 2\n[jobs]\nmax-requests = {job_budget}\n"),
        )
        .expect("config");
        let pass = root.path().join("pass.toml");
        fs::write(
            &pass,
            format!(
                r#"format = 1
id = "m6-race-containment-lab"
name = "M6 race containment lab"
[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2020-01-01T00:00:00Z"
valid_until = "2099-01-01T00:00:00Z"
revoked = false
[[destination]]
label = "fixture"
address = "127.0.0.1"
protocol = "tcp"
ports = [{port}]
[ceilings]
requests = {pass_ceiling}
"#
            ),
        )
        .expect("pass");
        fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("pass mode");
        let run = root.path().join("run");
        fs::create_dir(&run).expect("runtime directory");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", run)
            .with("XDG_DATA_HOME", root.path().join("data"))
            .with("XDG_STATE_HOME", root.path().join("state"))
            .with("XDG_CONFIG_HOME", root.path().join("config"));
        let mut options = EngineOptions::new(ProjectDir::new(project), env).with_demo_containment();
        options.log = None;
        options.handle_signals = false;
        options.policy.pass = Some(pass);
        options.hallpass_state_dir = Some(hallpass::StateDir::new(root.path().join("hallpass")));
        let (ready, started) = mpsc::channel();
        let engine = std::thread::spawn(move || {
            engine::run(options, |status| {
                ready.send(status.clone()).expect("publish ready");
            })
        });
        let lab = Self {
            root,
            listener,
            started: started.recv_timeout(GUARD).expect("ready"),
            engine: Some(engine),
        };
        lab.call(
            "scope.add",
            &json!({"target": "127.0.0.1"}),
            Confirmation::Yes,
        )
        .expect("loopback in scope");
        lab
    }

    fn call(
        &self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
    ) -> Result<Envelope, CommandError> {
        Connection::connect(
            &self.started.control_socket,
            &Hello::new(ClientKind::Cli, None),
            &ClientConfig {
                request_timeout: Some(GUARD),
                ..ClientConfig::default()
            },
        )
        .expect("control socket")
        .call(command, args, confirmation, &mut CollectItems::default())
    }

    fn origin(&self) -> String {
        self.listener.local_addr().expect("address").to_string()
    }

    fn import(&self, method: &str) -> String {
        let origin = self.origin();
        let file = self.root.path().join("flow.har");
        let har = json!({"log": {"version": "1.2", "creator": {"name": "lab"}, "entries": [{
            "startedDateTime": "2026-01-01T00:00:00Z",
            "request": {"method": method, "url": format!("https://{origin}/health"),
                "httpVersion": "HTTP/1.1", "headers": [{"name": "Host", "value": origin}], "bodySize": 0},
            "response": {"status": 204, "statusText": "No Content", "httpVersion": "HTTP/1.1",
                "headers": [], "bodySize": 0, "content": {"size": 0, "mimeType": "text/plain"}}
        }]}});
        fs::write(&file, har.to_string()).expect("HAR");
        self.call("flows.import", &json!({"file": file}), Confirmation::Yes)
            .expect("import")
            .value["last_flow"]
            .as_u64()
            .expect("flow id")
            .to_string()
    }

    fn assert_no_connections(&self) {
        assert_eq!(
            self.listener
                .accept()
                .expect_err("peer accepted a connection")
                .kind(),
            ErrorKind::WouldBlock,
        );
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.started.shutdown.request();
        let result = self.engine.take().expect("engine thread").join();
        if !std::thread::panicking() {
            result.expect("engine thread").expect("engine stopped");
        }
    }
}

#[test]
fn post_without_confirmation_opens_no_connection() {
    let lab = Lab::start(3, 3);
    let post = lab.import("POST");
    let error = lab
        .call(
            "flows.race",
            &json!({"flow": post, "http2": true, "times": 3}),
            Confirmation::None,
        )
        .expect_err("noninteractive POST needs confirmation");
    assert_eq!(error.reason(), "confirmation-required", "{error:?}");
    lab.assert_no_connections();
}

#[test]
fn configured_job_budget_below_stream_count_opens_no_connection() {
    let lab = Lab::start(3, 2);
    let get = lab.import("GET");
    let error = lab
        .call(
            "flows.race",
            &json!({"flow": get, "http2": true, "times": 3}),
            Confirmation::Yes,
        )
        .expect_err("the group exceeds the configured job budget");
    assert_eq!(error.reason(), "race-over-budget", "{error:?}");
    lab.assert_no_connections();
}

#[test]
fn macro_counts_preparation_before_opening_either_connection() {
    let lab = Lab::start(3, 4);
    let macros = lab.root.path().join("project/.teapot/macros");
    fs::create_dir_all(&macros).expect("macro directory");
    let origin = lab.origin();
    fs::write(
        macros.join("health.toml"),
        format!(
            r#"format = 1
[[steps]]
state_changing = false
[steps.request]
method = "GET"
url = "http://{origin}/prep"
[[steps]]
state_changing = false
[steps.request]
method = "GET"
url = "https://{origin}/health"
"#
        ),
    )
    .expect("macro");

    let args = json!({"macro": "health", "step": 2, "http2": true, "times": 3});
    let error = lab
        .call("flows.race", &args, Confirmation::Yes)
        .expect_err("one prep step and three streams need four units");
    assert_eq!(error.reason(), "ceiling-reached", "{error:?}");
    lab.assert_no_connections();

    let mut dry_run = args;
    dry_run["dry_run"] = json!(true);
    let plan = lab
        .call("flows.race", &dry_run, Confirmation::None)
        .expect("dry run")
        .value;
    assert_eq!(plan["units"], 4, "{plan}");
    assert_eq!(plan["units_left"], 3, "all three pass units remain");
    lab.assert_no_connections();
}

#[test]
fn h2_race_refuses_removed_scope_and_one_missing_pass_unit_before_connecting() {
    let lab = Lab::start(19, 20);
    let flow = lab.import("GET");
    let args = json!({"flow": flow, "http2": true, "times": 20});

    lab.call("scope.clear", &json!({}), Confirmation::Yes)
        .expect("remove loopback from scope");
    let error = lab
        .call("flows.race", &args, Confirmation::Yes)
        .expect_err("the captured request is no longer in scope");
    assert_eq!(error.reason(), "out-of-scope", "{error:?}");
    lab.assert_no_connections();

    lab.call(
        "scope.add",
        &json!({"target": "127.0.0.1"}),
        Confirmation::Yes,
    )
    .expect("return loopback to scope");
    let error = lab
        .call("flows.race", &args, Confirmation::Yes)
        .expect_err("the twenty streams need twenty units");
    assert_eq!(error.reason(), "ceiling-reached", "{error:?}");
    lab.assert_no_connections();
}
