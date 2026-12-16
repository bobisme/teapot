//! Lab tests of bn-6keo (M3, notes/m3-layout.md).
//!
//! Script commands in the engine: the 8.1 `orders.dump` registered by a
//! loaded script, described for the registry without running Lua, run as a
//! job in the real check state, its Lua error with script and line, a
//! reload that removes it, a name that collides with a built-in, and a
//! caller that goes away cancelling the job.
//!
//! These run on the real asupersync runtime with the engine's Lua host
//! (`teapot_engine::lua::Lua`), as `lua_load.rs` does: both Lua states are
//! real OS threads. The host's runner is not attached to an engine here, so
//! an operation a command yields stays parked until it is cancelled, which
//! is what the cancellation case needs. The 30 s values are hang guards
//! only (rule 11).

use std::path::{Path, PathBuf};
use std::time::Duration;

use asupersync::Cx;
use asupersync::runtime::RuntimeBuilder;
use asupersync::time::{sleep, timeout};
use serde_json::json;
use teapot_api::registry::{Destructive, Effect, Exit, reason};
use teapot_engine::lua::Lua;
use teapot_engine::lua::loader::{ScriptDirs, ScriptStatus};
use teapot_store::config::lua::LuaConfig;

/// Only a hang guard (WORKER rule 11).
const HANG_GUARD: Duration = Duration::from_secs(30);

fn on_runtime<T>(scenario: impl AsyncFnOnce(&Cx) -> T) -> T {
    let rt = RuntimeBuilder::new()
        .worker_threads(2)
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let cx = Cx::current().expect("cx");
        scenario(&cx).await
    })
}

struct Dirs {
    _tmp: tempfile::TempDir,
    user: PathBuf,
}

impl Dirs {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let user = tmp.path().join("config/teapot/scripts");
        std::fs::create_dir_all(&user).expect("user");
        Self { _tmp: tmp, user }
    }

    fn script_dirs(&self) -> ScriptDirs {
        ScriptDirs {
            user: Some(self.user.clone()),
            project: None,
        }
    }
}

fn write(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(format!("{name}.lua")), text).expect("write");
}

/// Plan 8.1's command, with what this lab can run without flows: the same
/// `map` over a list, from a table instead of `t.flows.list`.
const ORDERS: &str = r#"local t = require("teapot")

t.command("orders.dump", { help = "List order IDs seen", mutates = false, level = 1 }, function(args)
  local paths = {}
  for i = 1, (args.count or 2) do paths[i] = "/v1/orders/" .. i end
  return paths
end)

t.command("orders.boom", { help = "Fails" }, function()
  error("no orders here")
end)

t.command("orders.wait", { help = "Waits on the store" }, function()
  return #t.flows.list("path:/v1/orders/*")
end)
"#;

#[test]
fn the_8_1_command_is_described_run_and_fails_with_its_line() {
    let dirs = Dirs::new();
    write(&dirs.user, "orders", ORDERS);
    let lua = Lua::start(&LuaConfig::default());
    on_runtime(async |cx| {
        lua.load_scripts(cx, dirs.script_dirs(), None)
            .await
            .expect("loads");
        // Described from the registration alone.
        let commands = lua.script_commands();
        let names: Vec<&str> = commands.iter().map(|e| e.command.name.as_str()).collect();
        assert_eq!(names, ["orders.dump", "orders.boom", "orders.wait"]);
        let dump = &commands[0];
        assert_eq!(dump.command.script, "orders");
        assert_eq!(dump.command.line, Some(3));
        let spec = dump.info.spec();
        assert_eq!(spec.summary, "List order IDs seen");
        assert_eq!(
            (spec.effect, spec.destructive),
            (Effect::ReadOnly, Destructive::Reversible)
        );
        // Undeclared: mutating, level 2.
        let boom = commands[1].info.spec();
        assert_eq!(
            (boom.effect, boom.destructive),
            (Effect::Mutating, Destructive::Confirm)
        );

        let out = lua
            .run_command("orders.dump", json!({"count": 3}))
            .await
            .expect("runs");
        assert_eq!(out.key, "result");
        assert_eq!(
            out.value,
            json!(["/v1/orders/1", "/v1/orders/2", "/v1/orders/3"])
        );

        let err = lua
            .run_command("orders.boom", json!({}))
            .await
            .expect_err("fails");
        assert_eq!(err.exit(), Exit::Usage);
        assert_eq!(err.reason(), "script-error");
        assert_eq!(
            err.message(),
            "orders.boom failed: orders:10: no orders here"
        );
    });
    lua.stop();
}

#[test]
fn after_a_reload_that_removes_it_the_command_is_unknown() {
    let dirs = Dirs::new();
    write(&dirs.user, "orders", ORDERS);
    let lua = Lua::start(&LuaConfig::default());
    on_runtime(async |cx| {
        lua.load_scripts(cx, dirs.script_dirs(), None)
            .await
            .expect("loads");
        assert!(lua.run_command("orders.dump", json!({})).await.is_ok());
        write(
            &dirs.user,
            "orders",
            "require('teapot').command('orders.list', function() return 1 end)",
        );
        lua.reload_scripts(cx, None).await.expect("reloads");
        let names: Vec<String> = lua
            .script_commands()
            .iter()
            .map(|e| e.command.name.clone())
            .collect();
        assert_eq!(names, ["orders.list"]);
        let err = lua
            .run_command("orders.dump", json!({}))
            .await
            .expect_err("gone");
        assert_eq!(err.reason(), reason::UNKNOWN_COMMAND);
        assert_eq!(
            lua.run_command("orders.list", json!({}))
                .await
                .expect("runs")
                .value,
            json!(1)
        );
    });
    lua.stop();
}

#[test]
fn a_name_that_collides_with_a_built_in_fails_the_load() {
    let dirs = Dirs::new();
    write(
        &dirs.user,
        "clash",
        "local t = require('teapot')\nt.command('flows.dump', function() end)\n",
    );
    write(&dirs.user, "orders", ORDERS);
    let lua = Lua::start(&LuaConfig::default());
    on_runtime(async |cx| {
        let set = lua
            .load_scripts(cx, dirs.script_dirs(), None)
            .await
            .expect("loads");
        let entry = set.entry("clash").expect("found");
        match &entry.status {
            ScriptStatus::Failed { error, .. } => {
                assert_eq!(error.line, Some(2), "{error}");
                assert!(
                    error.message.contains("collides with the built-in `flows`"),
                    "{error}"
                );
            }
            other => panic!("{other:?}"),
        }
        // The other script runs; the clash registered nothing.
        let names: Vec<String> = lua
            .script_commands()
            .iter()
            .map(|e| e.command.name.clone())
            .collect();
        assert!(names.iter().all(|n| n.starts_with("orders.")), "{names:?}");
    });
    lua.stop();
}

#[test]
fn a_caller_that_goes_away_cancels_the_job() {
    let dirs = Dirs::new();
    write(&dirs.user, "orders", ORDERS);
    let lua = Lua::start(&LuaConfig::default());
    on_runtime(async |cx| {
        lua.load_scripts(cx, dirs.script_dirs(), None)
            .await
            .expect("loads");
        // The runner is not attached: `t.flows.list` stays parked.
        let cut = timeout(
            cx.now(),
            Duration::from_millis(200),
            lua.run_command("orders.wait", json!({})),
        )
        .await;
        assert!(cut.is_err(), "the command was still waiting");
        // The dropped call cancelled its job.
        let began = cx.now();
        loop {
            let stats = lua.check_stats().expect("stats");
            if stats.cancelled == 1 && stats.jobs == 0 {
                break;
            }
            assert!(
                Duration::from_nanos(cx.now().duration_since(began)) < HANG_GUARD,
                "never cancelled: {stats:?}"
            );
            sleep(cx.now(), Duration::from_millis(5)).await;
        }
    });
    lua.stop();
}
