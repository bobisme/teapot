//! bn-lc16: SOCKS5 tool environment, doctor output, and guide examples.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Command, Output};
use std::time::Duration;

use serde_json::Value;
use teapot_testbed::endpoints::orders::OTHER_HELLO;
use teapot_testbed::server::Testbed;

use crate::exit_codes::{code, stderr, stdout};
use crate::interop::{World, json_lines};
use crate::m6_surface::{Surface, guide_commands, run_line};

pub const SURFACE: Surface = Surface {
    bone: "bn-lc16",
    commands: &["run"],
    real_output: |case| {
        case(&["run", "--no-socks", "--", "true"], &[0]);
    },
    printed_as_is: &[("teapot guide socks", 0)],
    ..Surface::EMPTY
};

fn checked(out: &Output) -> Value {
    assert_eq!(code(out), 0, "{}\n{}", stdout(out), stderr(out));
    json_lines(&stdout(out)).pop().expect("JSON envelope")
}

fn status(world: &World) -> Value {
    checked(&world.run(&["proxy", "status", "--json"]))["proxy"]["engine"].clone()
}

/// The `PATH` of a doctor run: only the world's empty `bin`, so the
/// browser-sandbox check finds no Chromium on the host (a CI runner has one)
/// and the test does not depend on what is installed (bn-9lrq).
fn bin(world: &World) -> std::path::PathBuf {
    world.root().join("bin")
}

fn doctor(world: &World) -> Value {
    let out = world
        .command(&["doctor", "--json"])
        .env("PATH", bin(world))
        .output()
        .expect("teapot doctor");
    let result = checked(&out);
    result["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["id"] == "socks5")
        .expect("SOCKS5 check")
        .clone()
}

fn run_env(world: &World, flags: &[&str]) -> (String, Value) {
    let mut args = vec!["run", "--json"];
    args.extend_from_slice(flags);
    args.extend(["--", "env"]);
    let out = world
        .command(&args)
        .env("ALL_PROXY", "socks5://127.0.0.1:1")
        .env("all_proxy", "socks5://127.0.0.1:2")
        .env("NO_PROXY", "*")
        .env("no_proxy", "*")
        .env("No_PrOxY", "*")
        .env("hTtP_PrOxY", "http://127.0.0.1:3")
        .env("hTtPs_PrOxY", "http://127.0.0.1:4")
        .env("aLl_PrOxY", "socks5://127.0.0.1:5")
        .env("MY_PROXY_SETTING", "keep")
        .env("NÖ_PROXY", "keep-unicode")
        .output()
        .expect("run env");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let result = json_lines(&stderr(&out)).pop().expect("result envelope")["run"].clone();
    let env = stdout(&out);
    for var in result["set"].as_array().expect("set") {
        let name = var["name"].as_str().expect("name");
        let value = var["value"].as_str().expect("value");
        assert!(env.lines().any(|line| line == format!("{name}={value}")));
    }
    for name in result["unset"].as_array().expect("unset") {
        let name = name.as_str().expect("name");
        assert!(
            !env.lines()
                .any(|line| line.starts_with(&format!("{name}=")))
        );
    }
    assert!(
        !env.lines()
            .any(|line| line.to_ascii_lowercase().starts_with("no_proxy="))
    );
    for stale in ["No_PrOxY=", "hTtP_PrOxY=", "hTtPs_PrOxY=", "aLl_PrOxY="] {
        assert!(!env.lines().any(|line| line.starts_with(stale)));
    }
    assert!(env.lines().any(|line| line == "MY_PROXY_SETTING=keep"));
    assert!(env.lines().any(|line| line == "NÖ_PROXY=keep-unicode"));
    (env, result)
}

#[test]
fn regular_run_uses_the_live_socks_address_and_no_socks_only_affects_one_child() {
    let world = World::new();
    let engine = world.start_engine(&[("PATH", &bin(&world))], &[]);
    let listener = engine["listener"].as_str().expect("listener");
    let socks = format!("socks5h://{listener}");
    assert_eq!(status(&world)["socks5"], socks);

    let check = doctor(&world);
    assert_eq!(check["status"], "ok");
    let detail = check["detail"].as_str().expect("detail");
    for part in [&socks, "no authentication", "CONNECT only"] {
        assert!(detail.contains(part), "{detail}");
    }
    let (env, result) = run_env(&world, &[]);
    assert!(env.lines().any(|line| line == format!("ALL_PROXY={socks}")));
    assert!(env.lines().any(|line| line == format!("all_proxy={socks}")));
    assert_eq!(result["proxy"], format!("http://{listener}"));

    let (env, _) = run_env(&world, &["--no-socks"]);
    assert!(
        !env.lines()
            .any(|line| line.to_ascii_lowercase().starts_with("all_proxy="))
    );
    assert!(
        env.lines()
            .any(|line| line == format!("http_proxy=http://{listener}"))
    );
    assert_eq!(status(&world)["socks5"], socks);
    let (env, _) = run_env(&world, &[]);
    assert!(env.lines().any(|line| line == format!("ALL_PROXY={socks}")));
    world.stop_engine();
}

#[test]
fn config_disables_regular_detection_and_explicit_socks_mode_uses_only_socks() {
    let world = World::new();
    let engine = world.start_engine(&[("PATH", &bin(&world))], &[]);
    let setting = world.run(&["config", "set", "proxy.socks", "false"]);
    assert_eq!(code(&setting), 0, "{}", stderr(&setting));
    assert_eq!(status(&world)["socks5"], engine["socks5"]);
    world.stop_engine();
    assert!(
        doctor(&world)["detail"]
            .as_str()
            .expect("detail")
            .contains("disabled")
    );

    let engine = world.start_engine(&[], &[]);
    assert!(status(&world)["socks5"].is_null());
    let (env, _) = run_env(&world, &[]);
    assert!(
        !env.lines()
            .any(|line| line.to_ascii_lowercase().starts_with("all_proxy="))
    );
    let mut client =
        TcpStream::connect(engine["listener"].as_str().expect("listener")).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    client.write_all(&[5, 1, 0]).expect("greeting");
    client.shutdown(Shutdown::Write).expect("close greeting");
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).expect("reply");
    assert!(!reply.starts_with(&[5, 0]), "{reply:?}");
    world.stop_engine();

    let engine = world.start_engine(&[], &["--mode", "socks5"]);
    let socks = engine["socks5"].as_str().expect("SOCKS5 URL");
    assert_eq!(status(&world)["mode"], "socks5");
    let (env, result) = run_env(&world, &[]);
    assert_eq!(result["proxy"], socks);
    for name in ["http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"] {
        assert!(
            !env.lines()
                .any(|line| line.starts_with(&format!("{name}=")))
        );
    }
    assert!(env.lines().any(|line| line == format!("ALL_PROXY={socks}")));
    let out = world.run(&["run", "--json", "--no-socks", "--", "env"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert_eq!(out.stdout.len(), 0, "the refused child produced output");
    let error = json_lines(&stderr(&out)).pop().expect("refusal");
    assert_eq!(error["error"]["reason"], "socks-required");
    world.stop_engine();
}

#[test]
fn socks_listener_defaults_to_ipv4_loopback_and_accepts_only_explicit_other_binds() {
    let world = World::new();
    let engine = world.start_engine(&[], &["--mode", "socks5"]);
    let listener = engine["listener"]
        .as_str()
        .expect("listener")
        .parse::<SocketAddr>()
        .expect("listener address");
    assert!(listener.is_ipv4(), "{listener}");
    assert!(listener.ip().is_loopback(), "{listener}");
    world.stop_engine();

    let world = World::new();
    let out = world.run(&[
        "proxy", "start", "--detach", "--json", "--mode", "socks5", "--listen", "0",
    ]);
    assert_eq!(code(&out), 1, "{}\n{}", stdout(&out), stderr(&out));
    let error = json_lines(&stderr(&out)).pop().expect("listen refusal");
    assert_eq!(error["error"]["reason"], "invalid-listen");
    assert!(
        world.leftovers().is_empty(),
        "an invalid bind started a process"
    );

    let world = World::new();
    let engine = world.start_engine(&[], &["--mode", "socks5", "--listen", "127.0.0.2:0"]);
    let listener = engine["listener"]
        .as_str()
        .expect("listener")
        .parse::<SocketAddr>()
        .expect("listener address");
    assert_eq!(listener.ip().to_string(), "127.0.0.2");
    assert!(listener.ip().is_loopback(), "{listener}");
    world.stop_engine();

    let world = World::new();
    let engine = world.start_engine(&[], &["--mode", "socks5", "--listen", "[::1]:0"]);
    let listener = engine["listener"]
        .as_str()
        .expect("listener")
        .parse::<SocketAddr>()
        .expect("listener address");
    assert!(listener.is_ipv6(), "{listener}");
    assert!(listener.ip().is_loopback(), "{listener}");
    world.stop_engine();
}

fn loopback_pass(world: &World, port: u16) {
    let text = format!(
        r#"format = 1
id = "socks-tools"
name = "SOCKS tools CLI test"

[approval]
owner = "teapot tests"
reference = "bn-lc16"
operator = "teapot tests"
valid_from = "2020-01-01T00:00:00Z"
valid_until = "2099-01-01T00:00:00Z"
revoked = false

[[destination]]
label = "testbed"
address = "127.0.0.1"
protocol = "tcp"
ports = {port}
names = ["other.testbed.test"]
"#
    );
    let pass = world.root().join("socks.pass.toml");
    fs::write(&pass, text).expect("pass");
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("chmod");
    world.config(
        "[proxy]\nport = 0\n[hosts]\n\"other.testbed.test\" = \"127.0.0.1\"\n\
         [pass]\npath = \"../socks.pass.toml\"\nrelay = \"block\"\nenforce = false\n",
    );
}

#[test]
fn curl_via_all_proxy_records_https_and_cannot_reach_a_port_outside_the_pass() {
    if Command::new("curl").arg("--version").output().is_err() {
        eprintln!("curl is not installed; skipped");
        return;
    }
    let world = World::new();
    let testbed = Testbed::start().expect("testbed");
    let tls = testbed.https_addr().port();
    let plain = testbed.http_addr().port();
    let ca = world.root().join("testbed-ca.pem");
    fs::write(&ca, testbed.ca_pem()).expect("CA");
    loopback_pass(&world, tls);
    world.start_engine(&[("SSL_CERT_FILE", &ca)], &[]);

    let pass = world.run(&["scope", "add", "other.testbed.test"]);
    assert_eq!(code(&pass), 0, "{}", stderr(&pass));
    // Both children inherit one controlled parent, with proxy selection enabled.
    let script = r#"
        before=$(env | sort)
        "$1" --project "$2" run -- env -u http_proxy -u HTTP_PROXY -u https_proxy -u HTTPS_PROXY -u all_proxy curl -q -fsS --max-time 10 --resolve "other.testbed.test:$3:127.0.0.2" "https://other.testbed.test:$3/hello" || exit 11
        if "$1" --project "$2" run -- env -u http_proxy -u HTTP_PROXY -u https_proxy -u HTTPS_PROXY -u all_proxy curl -q -fsS --max-time 10 --resolve "other.testbed.test:$4:127.0.0.2" "http://other.testbed.test:$4/hello"; then exit 12; fi
        after=$(env | sort)
        [ "$before" = "$after" ] || exit 13
        curl -q -fsS --max-time 10 -H 'Host: other.testbed.test' "http://127.0.0.1:$4/hello" || exit 14
        [ "$before" = "$(env | sort)" ] || exit 15
    "#;
    let out = Command::new("sh")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").expect("PATH"))
        .env("HOME", world.root())
        .env("XDG_RUNTIME_DIR", world.root().join("run"))
        .env("XDG_DATA_HOME", world.root().join("data"))
        .env("XDG_STATE_HOME", world.root().join("state"))
        .env("No_PrOxY", "*")
        .env("hTtPs_PrOxY", "http://127.0.0.1:1")
        .env("hTtP_PrOxY", "http://127.0.0.1:2")
        .args([
            "-c",
            script,
            "controlled-parent",
            env!("CARGO_BIN_EXE_teapot"),
        ])
        .arg(world.project())
        .arg(tls.to_string())
        .arg(plain.to_string())
        .output()
        .expect("controlled parent");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        out.stdout,
        [OTHER_HELLO, OTHER_HELLO].concat(),
        "{}",
        stderr(&out)
    );
    assert_eq!(testbed.recorder().connection_count(), 2);
    assert_eq!(testbed.recorder().request_count(), 2);
    world.stop_engine();

    let conn = teapot_store::open::open_read(&world.dir()).expect("open");
    let captured: i64 = conn.query_row(
        "SELECT count(*) FROM flows WHERE host = 'other.testbed.test' AND port = ?1 AND scheme = 'https' AND status = 200",
        [i64::from(tls)],
        |row| row.get(0),
    ).expect("captured");
    assert_eq!(captured, 1);
    // A refused CONNECT has no admitted destination. Its synthetic request
    // retains the wire authority in the target of the recorded message.
    let authority = format!("other.testbed.test:{plain}");
    let blocked: i64 = conn
        .query_row(
            "SELECT count(*) FROM flows JOIN messages ON flows.id = messages.flow_id
             WHERE messages.kind = 'request' AND flows.method = 'CONNECT'
             AND messages.target = ?1 AND flows.error LIKE 'refused (%'",
            [authority.as_bytes()],
            |row| row.get(0),
        )
        .expect("blocked connect recorded");
    assert_eq!(blocked, 1);
}

#[test]
fn socks_guide_runs_in_order_against_the_testbed() {
    if Command::new("curl").arg("--version").output().is_err() {
        eprintln!("curl is not installed; skipped");
        return;
    }
    let world = World::new();
    let testbed = Testbed::start().expect("testbed");
    let port = testbed.https_addr().port();
    let ca = world.root().join("testbed-ca.pem");
    fs::write(&ca, testbed.ca_pem()).expect("CA");
    loopback_pass(&world, port);
    let target = format!("https://other.testbed.test:{port}/hello");
    let run = |args: &[&str]| {
        world
            .command(args)
            .env("SSL_CERT_FILE", &ca)
            .output()
            .expect("teapot")
    };
    let lines = guide_commands("socks");
    assert_eq!(lines.len(), 7);
    for (index, line) in lines.iter().enumerate() {
        let line = line
            .replace("https://example.com", &target)
            .replace("host:example.com", "host:other.testbed.test");
        let out = run_line(run, &line, 0);
        match index {
            0 => {
                run_line(run, "teapot scope add other.testbed.test", 0);
            }
            1 => assert!(stdout(&out).contains("socks5h://127.0.0.1:")),
            2 | 5 => assert_eq!(out.stdout, OTHER_HELLO),
            3 => assert!(stdout(&out).contains("other.testbed.test")),
            _ => {}
        }
    }
    world.stop_engine();
    assert_eq!(testbed.recorder().request_count(), 2);
}
