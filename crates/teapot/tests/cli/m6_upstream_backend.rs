//! bn-2fg4: process tests of `teapot upstream backend set|unset|list`: the
//! built binary with no engine and a project in a temporary directory. They
//! check the JSON envelope, the exit codes and what is written to
//! `config.toml`.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

use crate::exit_codes::{code, stderr, stdout};
use crate::m6_surface::Surface;

pub const SURFACE: Surface = Surface {
    bone: "bn-2fg4",
    commands: &[
        "upstream.backend.list",
        "upstream.backend.set",
        "upstream.backend.unset",
    ],
    fixtures: &[(
        "upstream.backend.unset",
        &[&[
            "upstream",
            "backend",
            "set",
            "app.example.test",
            "impersonate",
        ]],
    )],
    no_captured: &[
        (
            "upstream.backend.list",
            "host keys and backend names the operator wrote in config.toml; never a byte a peer sent",
        ),
        (
            "upstream.backend.set",
            "the host key and backend name the caller typed",
        ),
        (
            "upstream.backend.unset",
            "the host key the caller typed and the backend name config.toml held",
        ),
    ],
    real_output: |case| {
        case(&["upstream", "backend", "list"], &[0]);
        case(
            &[
                "upstream",
                "backend",
                "set",
                "app.example.test",
                "impersonate",
            ],
            &[0],
        );
        case(&["upstream", "backend", "unset", "app.example.test"], &[0]);
    },
    printed_as_is: &[],
    printed_templates: &[
        (
            "teapot upstream backend set {} impersonate",
            "crates/teapot/tests/cli/m6_upstream_backend.rs",
        ),
        (
            "teapot upstream backend unset HOST",
            "crates/teapot/tests/cli/m6_upstream_backend.rs",
        ),
        (
            "teapot upstream backend set HOST impersonate",
            "crates/teapot/tests/cli/m6_upstream_backend.rs",
        ),
    ],
    ..Surface::EMPTY
};

struct Setup {
    tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Setup {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("acme");
        let setup = Self { tmp, dir };
        let out = setup.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        setup
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--project")
            .arg(&self.dir)
            .arg("--json")
            .env("HOME", self.tmp.path())
            .env_remove("XDG_DATA_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("FORMAT")
            .env("TERM", "xterm")
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    }

    fn ok(&self, args: &[&str]) -> Value {
        let out = self.run(args);
        assert_eq!(code(&out), 0, "{args:?}: {}{}", stdout(&out), stderr(&out));
        serde_json::from_str(stdout(&out).trim()).expect("JSON envelope")
    }

    fn fail(&self, args: &[&str], exit: i32) -> Value {
        let out = self.run(args);
        assert_eq!(
            code(&out),
            exit,
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        let value: Value = serde_json::from_str(stderr(&out).trim()).expect("JSON error");
        value["error"].clone()
    }

    fn config(&self) -> String {
        std::fs::read_to_string(self.dir.join(".teapot/config.toml")).expect("config")
    }

    fn write_config(&self, text: &str) {
        std::fs::write(self.dir.join(".teapot/config.toml"), text).expect("write config");
    }

    /// `upstream backend list` as `[(host, backend)]`.
    fn listed(&self) -> Vec<(String, String)> {
        let value = self.ok(&["upstream", "backend", "list"]);
        value["hosts"]
            .as_array()
            .expect("rows")
            .iter()
            .map(|row| {
                (
                    row["host"].as_str().expect("host").to_owned(),
                    row["backend"].as_str().expect("backend").to_owned(),
                )
            })
            .collect()
    }
}

fn pairs(rows: &[(&str, &str)]) -> Vec<(String, String)> {
    rows.iter()
        .map(|(h, b)| ((*h).to_owned(), (*b).to_owned()))
        .collect()
}

#[test]
fn a_second_host_keeps_the_first() {
    let s = Setup::new();
    assert_eq!(s.listed(), pairs(&[]));
    let first = s.ok(&[
        "upstream",
        "backend",
        "set",
        "app.example.test",
        "impersonate",
    ]);
    assert_eq!(first["backend"]["saved"], true);
    assert_eq!(first["backend"]["previous"], Value::Null);
    let second = s.ok(&[
        "upstream",
        "backend",
        "set",
        "api.example.test",
        "impersonate",
    ]);
    assert_eq!(second["backend"]["host"], "api.example.test");
    assert_eq!(
        s.listed(),
        pairs(&[
            ("api.example.test", "impersonate"),
            ("app.example.test", "impersonate"),
        ])
    );
    // A change to the first host's backend keeps the second.
    let changed = s.ok(&["upstream", "backend", "set", "app.example.test", "native"]);
    assert_eq!(changed["backend"]["previous"], "impersonate");
    assert_eq!(
        s.listed(),
        pairs(&[
            ("api.example.test", "impersonate"),
            ("app.example.test", "native"),
        ])
    );
    // Setting the value it has writes nothing.
    let same = s.ok(&["upstream", "backend", "set", "app.example.test", "native"]);
    assert_eq!(same["backend"]["saved"], false);
}

#[test]
fn set_keeps_other_entries_comments_and_sections_of_a_hand_written_file() {
    let s = Setup::new();
    s.write_config(
        "# mine\n[proxy]\nport = 0\n\n[upstream.backend]\n# the shop\n\"shop.example.test\" = \"impersonate\" # keep\n",
    );
    s.ok(&[
        "upstream",
        "backend",
        "set",
        "api.example.test",
        "impersonate",
    ]);
    let text = s.config();
    assert!(text.contains("# mine"), "{text}");
    assert!(text.contains("# the shop"), "{text}");
    assert!(text.contains("# keep"), "{text}");
    assert!(text.contains("port = 0"), "{text}");
    assert_eq!(
        s.listed(),
        pairs(&[
            ("api.example.test", "impersonate"),
            ("shop.example.test", "impersonate"),
        ])
    );
}

#[test]
fn set_works_beside_an_inline_map_written_by_config_set() {
    let s = Setup::new();
    let out = s.run(&[
        "config",
        "set",
        "upstream.backend",
        r#"{ "first.example.test" = "impersonate" }"#,
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    s.ok(&[
        "upstream",
        "backend",
        "set",
        "second.example.test",
        "impersonate",
    ]);
    assert_eq!(
        s.listed(),
        pairs(&[
            ("first.example.test", "impersonate"),
            ("second.example.test", "impersonate"),
        ])
    );
}

#[test]
fn unset_removes_one_host_and_keeps_the_rest() {
    let s = Setup::new();
    s.ok(&[
        "upstream",
        "backend",
        "set",
        "app.example.test",
        "impersonate",
    ]);
    s.ok(&[
        "upstream",
        "backend",
        "set",
        "api.example.test",
        "impersonate",
    ]);
    let gone = s.ok(&["upstream", "backend", "unset", "app.example.test"]);
    assert_eq!(gone["backend"]["host"], "app.example.test");
    assert_eq!(gone["backend"]["previous"], "impersonate");
    assert_eq!(gone["backend"]["backend"], Value::Null);
    assert_eq!(gone["backend"]["saved"], true);
    assert_eq!(s.listed(), pairs(&[("api.example.test", "impersonate")]));
    // An unknown host is an error that names the hosts that have an entry,
    // and writes nothing.
    let before = s.config();
    let err = s.fail(&["upstream", "backend", "unset", "app.example.test"], 1);
    assert_eq!(err["reason"], "no-backend-entry");
    assert!(
        err["message"]
            .as_str()
            .is_some_and(|m| m.contains("api.example.test")),
        "{err}"
    );
    assert_eq!(s.config(), before);
    // The last entry goes too.
    s.ok(&["upstream", "backend", "unset", "api.example.test"]);
    assert_eq!(s.listed(), pairs(&[]));
}

#[test]
fn list_is_empty_with_no_config_and_says_so() {
    let s = Setup::new();
    let value = s.ok(&["upstream", "backend", "list"]);
    assert_eq!(value["hosts"], json!([]));
    assert!(
        value["advice"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x["type"] == "nothing-set")),
        "{value}"
    );
}

#[test]
fn an_invalid_backend_name_is_refused_and_writes_nothing() {
    let s = Setup::new();
    s.ok(&[
        "upstream",
        "backend",
        "set",
        "app.example.test",
        "impersonate",
    ]);
    let before = s.config();
    for bad in ["chrome", "Impersonate", "", "native "] {
        let err = s.fail(&["upstream", "backend", "set", "app.example.test", bad], 1);
        assert_eq!(err["reason"], "invalid-backend", "{bad:?}: {err}");
        assert!(
            err["message"]
                .as_str()
                .is_some_and(|m| m.contains("native or impersonate")),
            "{err}"
        );
    }
    assert_eq!(s.config(), before);
}

#[test]
fn hosts_are_written_the_way_the_engine_looks_them_up() {
    let s = Setup::new();
    for (typed, key) in [
        ("App.Example.TEST", "app.example.test"),
        ("api.example.test.", "api.example.test"),
        ("BÜCHER.test", "xn--bcher-kva.test"),
        ("*.Cdn.Example.test", "*.cdn.example.test"),
    ] {
        let out = s.ok(&["upstream", "backend", "set", typed, "impersonate"]);
        assert_eq!(out["backend"]["host"], key, "{typed}");
    }
    assert_eq!(
        s.listed(),
        pairs(&[
            ("*.cdn.example.test", "impersonate"),
            ("api.example.test", "impersonate"),
            ("app.example.test", "impersonate"),
            ("xn--bcher-kva.test", "impersonate"),
        ])
    );
    // Another spelling of a host updates its entry; it does not add a second.
    let again = s.ok(&["upstream", "backend", "set", "APP.example.test.", "native"]);
    assert_eq!(again["backend"]["previous"], "impersonate");
    assert_eq!(s.listed().len(), 4);
    // The file reads back through the engine's own rules (a start would fail
    // on a key it read differently).
    let reload = s.ok(&["config", "reload"]);
    assert_eq!(reload["reload"]["valid"], true);
    // Unset takes any spelling too.
    s.ok(&["upstream", "backend", "unset", "App.Example.Test"]);
    assert_eq!(s.listed().len(), 3);
}

/// bn-228o: the impersonate backend carries names only, so storing it for an
/// address is refused, by both commands that can; native stays possible.
#[test]
fn impersonate_for_an_address_is_refused_and_one_already_stored_still_loads() {
    let s = Setup::new();
    let before = s.config();
    let whole = "{\"app.example.test\" = \"impersonate\", \"192.0.2.7\" = \"impersonate\"}";
    for (switch, address) in [
        (
            ["upstream", "backend", "set", "192.0.2.7", "impersonate"].as_slice(),
            "192.0.2.7",
        ),
        (
            &["upstream", "backend", "set", "2001:db8::7", "impersonate"],
            "2001:db8::7",
        ),
        (&["config", "set", "upstream.backend", whole], "192.0.2.7"),
    ] {
        let err = s.fail(switch, 1);
        assert_eq!(err["reason"], "impersonate-address-host", "{err}");
        let message = err["message"].as_str().expect("message");
        for said in [address, "needs a host name", "Nothing was changed"] {
            assert!(message.contains(said), "{said:?} in {message}");
        }
        assert_eq!(s.config(), before);
    }
    s.ok(&["upstream", "backend", "set", "192.0.2.7", "native"]);

    // A file that has one already loads; the list says what happens to it, and
    // so does setting it again.
    s.write_config("[upstream.backend]\n\"192.0.2.7\" = \"impersonate\"\n");
    assert_eq!(s.ok(&["config", "reload"])["reload"]["valid"], true);
    let listed = s.ok(&["upstream", "backend", "list"]);
    let told = listed["advice"].as_array().expect("advice");
    assert!(
        told.iter().any(|a| a["type"] == "impersonate-address-host"
            && a["message"]
                .as_str()
                .is_some_and(|m| m.contains("every request to 192.0.2.7 is refused"))),
        "{listed}"
    );
    let err = s.fail(
        &["upstream", "backend", "set", "192.0.2.7", "impersonate"],
        1,
    );
    assert!(
        err["message"]
            .as_str()
            .is_some_and(|m| m.contains("has this entry already")),
        "{err}"
    );
    assert!(
        err.to_string()
            .contains("teapot upstream backend unset 192.0.2.7"),
        "{err}"
    );
    s.ok(&["upstream", "backend", "unset", "192.0.2.7"]);
    assert_eq!(s.listed(), pairs(&[]));
}

#[test]
fn a_host_with_a_scheme_port_path_or_address_form_is_refused() {
    let s = Setup::new();
    let before = s.config();
    for bad in [
        "https://app.example.test",
        "app.example.test:8443",
        "app.example.test/login",
        "",
        "not a host",
    ] {
        let err = s.fail(&["upstream", "backend", "set", bad, "impersonate"], 1);
        assert_eq!(err["reason"], "invalid-host", "{bad:?}: {err}");
        let err = s.fail(&["upstream", "backend", "unset", bad], 1);
        assert_eq!(err["reason"], "invalid-host", "{bad:?}: {err}");
    }
    assert_eq!(s.config(), before);
}

#[test]
fn dry_run_shows_the_change_and_writes_nothing() {
    let s = Setup::new();
    s.ok(&[
        "upstream",
        "backend",
        "set",
        "app.example.test",
        "impersonate",
    ]);
    let before = s.config();
    let set = s.ok(&[
        "upstream",
        "backend",
        "set",
        "api.example.test",
        "impersonate",
        "--dry-run",
    ]);
    assert_eq!(set["backend"]["saved"], false);
    let unset = s.ok(&[
        "upstream",
        "backend",
        "unset",
        "app.example.test",
        "--dry-run",
    ]);
    assert_eq!(unset["backend"]["saved"], false);
    assert_eq!(s.config(), before);
}

/// A valid config of `MAX_CONFIG_LEN - 6` bytes: one more key does not fit.
fn nearly_full(s: &Setup) -> Vec<u8> {
    let mut text = vec![b'a'; 1_048_576 - 6 - 2];
    text.insert(0, b'#');
    text.push(b'\n');
    assert_eq!(text.len(), 1_048_570);
    std::fs::write(s.dir.join(".teapot/config.toml"), &text).expect("write config");
    text
}

#[test]
fn a_save_that_would_pass_the_read_cap_is_refused_and_the_file_is_untouched() {
    let s = Setup::new();
    let before = nearly_full(&s);
    let err = s.fail(
        &[
            "upstream",
            "backend",
            "set",
            "app.example.test",
            "impersonate",
        ],
        1,
    );
    assert_eq!(err["reason"], "config-invalid", "{err}");
    assert!(
        err["message"]
            .as_str()
            .is_some_and(|m| m.contains("would be larger")),
        "{err}"
    );
    assert_eq!(
        std::fs::read(s.dir.join(".teapot/config.toml")).expect("read"),
        before
    );
    // The project still loads.
    assert_eq!(s.listed(), pairs(&[]));
    // The same file, through `config set`.
    let err = s.fail(&["config", "set", "proxy.port", "8080"], 1);
    assert_eq!(err["reason"], "config-invalid", "{err}");
    assert_eq!(
        std::fs::read(s.dir.join(".teapot/config.toml")).expect("read"),
        before
    );
    s.ok(&["config", "reload"]);
}
