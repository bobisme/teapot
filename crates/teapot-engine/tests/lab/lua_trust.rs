//! Lab tests of bn-2o5i (M3, notes/m3-layout.md).
//!
//! A copied project runs nothing from its scripts, a one-byte change
//! disables within the watch interval, approval does not travel.
//!
//! These run the real Lua host (both states on their own threads) with the
//! real approval store in a private state directory, as the engine wires
//! them (`ScriptTrust::check`). What ran is seen two ways: a script's top
//! level writes a marker file (nothing of an untrusted script may run, not
//! even that), and a hook appends its mark to a trace file, read after the
//! hook call returned. No wall-clock bound is asserted (WORKER rule 11);
//! 30 s is a hang guard.

use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::runtime::RuntimeBuilder;
use teapot_engine::approval::ApprovalStore;
use teapot_engine::capture::bus::{BusConfig, EngineEvent, Event, EventBus, EventKind, Item};
use teapot_engine::lua::Lua;
use teapot_engine::lua::call::HookRequest;
use teapot_engine::lua::loader::{ScriptDirs, ScriptSet, ScriptStatus};
use teapot_engine::lua::trust::{ScriptTrust, Verdict};
use teapot_engine::obs::counters::Counters;
use teapot_engine::policy_lock::PolicyLock;
use teapot_lua::handoff::{HookEvent, HookOutcome};
use teapot_lua::hook::Work;
use teapot_lua::loader::ScriptFile;
use teapot_lua::script::Source;
use teapot_store::config::lua::LuaConfig;

/// Only a hang guard (WORKER rule 11).
const HANG_GUARD: Duration = Duration::from_secs(30);

pub fn on_runtime<T>(scenario: impl AsyncFnOnce(&Cx) -> T) -> T {
    let rt = RuntimeBuilder::new()
        .worker_threads(2)
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let cx = Cx::current().expect("cx");
        scenario(&cx).await
    })
}

pub fn host() -> Lua {
    Lua::start(&LuaConfig {
        hook_deadline: HANG_GUARD,
        ..LuaConfig::default()
    })
}

/// A user's config and state directories and one project, in a temp dir.
pub struct World {
    tmp: tempfile::TempDir,
    user: PathBuf,
    state: PathBuf,
}

impl World {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let user = tmp.path().join("config/teapot/scripts");
        std::fs::create_dir_all(&user).expect("user");
        let state = tmp.path().join("state/teapot");
        Self { tmp, user, state }
    }

    /// The scripts directory of the project at `rel`, created.
    pub fn project(&self, rel: &str) -> PathBuf {
        let dir = self.tmp.path().join(rel).join(".teapot/scripts");
        std::fs::create_dir_all(&dir).expect("project");
        dir
    }

    pub fn marker(&self, name: &str) -> PathBuf {
        self.tmp.path().join(format!("{name}.ran"))
    }

    pub fn trust(&self, project_id: &str, scripts: &Path) -> ScriptTrust {
        ScriptTrust::new(ApprovalStore::new(&self.state), project_id, scripts)
    }

    pub fn dirs(&self, project: &Path) -> ScriptDirs {
        ScriptDirs {
            user: Some(self.user.clone()),
            project: Some(project.to_owned()),
        }
    }
}

pub fn write(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(format!("{name}.lua")), text).expect("write");
}

/// Where the hooks of `marking` scripts write their marks.
fn trace_file(marker: &Path) -> PathBuf {
    marker.with_file_name("trace")
}

/// A script whose top level writes `marker` and whose hook appends `mark`
/// to the trace file beside it.
fn marking(marker: &Path, mark: &str) -> String {
    let trace = trace_file(marker);
    let (marker, trace) = (marker.display(), trace.display());
    format!(
        "local f = assert(io.open([[{marker}]], 'w'))\nf:write('ran')\nf:close()\n\
         local t = require('teapot')\nt.on('request', function()\n  \
         local g = assert(io.open([[{trace}]], 'a'))\n  g:write('{mark};')\n  g:close()\nend)\n"
    )
}

/// What the hooks of the set running now traced for one request.
async fn trace(w: &World, lua: &Lua, cx: &Cx) -> String {
    let file = trace_file(&w.marker("x"));
    let _ = std::fs::remove_file(&file);
    let set = lua.scripts();
    let Some(plan) = set.table.plan(HookEvent::Request, None) else {
        return String::new();
    };
    let reply = lua
        .hook()
        .call(
            cx,
            HookRequest {
                generation: plan.generation,
                event: plan.event,
                hooks: plan.hooks,
                flow: plan.flow,
            },
        )
        .await;
    assert!(
        !matches!(reply.outcome, HookOutcome::Failed { .. }),
        "{:?}",
        reply.outcome
    );
    std::fs::read_to_string(&file).unwrap_or_default()
}

pub fn status<'a>(set: &'a ScriptSet, name: &str, source: Source) -> &'a ScriptStatus {
    &set.scripts
        .iter()
        .find(|e| e.id.name == name && e.id.source == source)
        .unwrap_or_else(|| panic!("{name} ({source}) not listed: {:?}", set.scripts))
        .status
}

/// The scripts that run, as `source:name`, without the binary's bundled ones
/// (the passive packs, bn-3j26 and the other bundled checks).
pub fn running(set: &ScriptSet) -> Vec<String> {
    set.running
        .iter()
        .filter(|id| id.source != Source::Bundled)
        .map(|id| format!("{}:{}", id.source, id.name))
        .collect()
}

/// The project script `name` as discovery reads it now.
pub fn read(project: &Path, name: &str) -> ScriptFile {
    teapot_lua::loader::discover(&teapot_lua::loader::Places {
        bundled: &[],
        user: None,
        project: Some(project.to_owned()),
    })
    .scripts
    .into_iter()
    .find(|f| f.id.name == name)
    .unwrap_or_else(|| panic!("{name} not found"))
}

pub const UNTRUSTED: ScriptStatus = ScriptStatus::Untrusted {
    changed: false,
    would_override: None,
};

#[test]
fn a_copied_project_runs_nothing_from_its_scripts_not_even_the_top_level() {
    let w = World::new();
    let project = w.project("cloned");
    write(&project, "hook", &marking(&w.marker("hook"), "project"));
    write(&project, "lib-user", "-- a project script");
    std::fs::create_dir_all(project.join("lib")).expect("lib");
    std::fs::write(project.join("lib/m.lua"), "return 1").expect("module");
    let lua = host();
    let trust = w.trust("p-cloned", &project);
    lua.set_script_trust(trust.clone().check());
    on_runtime(async |cx| {
        let set = lua
            .load_scripts(cx, w.dirs(&project), None)
            .await
            .expect("load");
        assert!(!w.marker("hook").exists(), "the untrusted top level ran");
        assert_eq!(status(&set, "hook", Source::Project), &UNTRUSTED);
        assert_eq!(running(&set), [] as [String; 0]);
        assert_eq!(trace(&w, &lua, cx).await, "", "no project hook runs");

        // Control (the test can see a run): trusted, the same file runs.
        trust
            .trust(&PolicyLock::unlocked(), &read(&project, "hook"))
            .expect("trust");
        let set = lua.reload_scripts(cx, None).await.expect("reload");
        assert!(w.marker("hook").exists(), "the trusted top level ran");
        assert_eq!(status(&set, "hook", Source::Project), &ScriptStatus::Loaded);
        assert_eq!(trace(&w, &lua, cx).await, "project;");
        assert!(set.digests.contains_key("hook"));
        assert_eq!(set.digests.len(), 1, "user scripts carry none");
    });
    lua.stop();
}

#[test]
fn a_one_byte_change_disables_a_running_script_at_the_next_look() {
    let w = World::new();
    let project = w.project("shop");
    let text = marking(&w.marker("sign"), "sign");
    write(&project, "sign", &text);
    std::fs::create_dir_all(project.join("lib")).expect("lib");
    std::fs::write(project.join("lib/helper.lua"), "return 1").expect("module");
    write(&project, "other", &marking(&w.marker("other"), "other"));
    write(&w.user, "mine", &marking(&w.marker("mine"), "mine"));
    let lua = host();
    let trust = w.trust("p-shop", &project);
    for name in ["sign", "other"] {
        trust
            .trust(&PolicyLock::unlocked(), &read(&project, name))
            .expect("trust");
    }
    lua.set_script_trust(trust.check());
    let bus = EventBus::new(BusConfig::default(), Counters::shared());
    let events = bus.subscribe_thread(None);
    on_runtime(async |cx| {
        lua.load_scripts(cx, w.dirs(&project), Some(&bus))
            .await
            .expect("load");
        assert_eq!(trace(&w, &lua, cx).await, "mine;other;sign;");
        assert_eq!(lua.trust_tick(cx, Some(&bus)).await, [], "nothing changed");

        // One byte of `sign` changes on disk.
        write(&project, "sign", &text.replacen("sign;", "SIGN;", 1));
        let off = lua.trust_tick(cx, Some(&bus)).await;
        assert_eq!(off, [("sign".to_owned(), true)]);
        let set = lua.scripts();
        assert_eq!(
            status(&set, "sign", Source::Project),
            &ScriptStatus::Untrusted {
                changed: true,
                would_override: None
            }
        );
        assert_eq!(running(&set), ["user:mine", "project:other"]);
        // The other hooks still run; the changed one's does not.
        assert_eq!(trace(&w, &lua, cx).await, "mine;other;");

        // A reload does not load the changed file, and says why.
        std::fs::remove_file(w.marker("sign")).expect("rm");
        let set = lua.reload_scripts(cx, Some(&bus)).await.expect("reload");
        assert!(!w.marker("sign").exists(), "the changed top level ran");
        assert_eq!(
            status(&set, "sign", Source::Project),
            &ScriptStatus::Untrusted {
                changed: true,
                would_override: None
            }
        );
        let why = teapot_engine::lua::trust::untrusted_message("sign", true);
        assert!(why.contains("changed since it was trusted"), "{why}");
        assert!(why.contains("teapot scripts trust sign"), "{why}");

        // A module is part of what was trusted: changing it disables every
        // project script (each can require it).
        std::fs::write(project.join("lib/helper.lua"), "return 2").expect("module");
        let off = lua.trust_tick(cx, Some(&bus)).await;
        assert_eq!(off, [("other".to_owned(), true)]);
        assert_eq!(running(&lua.scripts()), ["user:mine"]);
        assert_eq!(trace(&w, &lua, cx).await, "mine;");
    });
    let mut items = Vec::new();
    events.drain_into(&mut items, usize::MAX);
    let disabled: Vec<(String, String)> = items
        .iter()
        .filter_map(|i| match i {
            Item::Event(Event {
                kind: EventKind::Engine(EngineEvent::ScriptDisabled { script, reason }),
                ..
            }) => Some((script.clone(), reason.clone())),
            _ => None,
        })
        .collect();
    let names: Vec<&str> = disabled.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(names, ["sign", "other"]);
    assert!(disabled[0].1.contains("teapot scripts trust sign"));
    lua.stop();
}

#[test]
fn untrusting_a_running_script_disables_it_and_the_watcher_never_trusts() {
    let w = World::new();
    let project = w.project("shop");
    write(&project, "sign", &marking(&w.marker("sign"), "sign"));
    let lua = host();
    let trust = w.trust("p-shop", &project);
    trust
        .trust(&PolicyLock::unlocked(), &read(&project, "sign"))
        .expect("trust");
    lua.set_script_trust(trust.clone().check());
    on_runtime(async |cx| {
        lua.load_scripts(cx, w.dirs(&project), None)
            .await
            .expect("load");
        assert_eq!(trace(&w, &lua, cx).await, "sign;");
        assert_eq!(trust.untrust("sign.lua").expect("untrust"), 1);
        assert_eq!(lua.trust_tick(cx, None).await, [("sign".to_owned(), false)]);
        assert_eq!(trace(&w, &lua, cx).await, "");
        // Trusted again by someone else: the watcher does not load it; a
        // reload does.
        trust
            .trust(&PolicyLock::unlocked(), &read(&project, "sign"))
            .expect("trust");
        assert_eq!(lua.trust_tick(cx, None).await, []);
        assert_eq!(trace(&w, &lua, cx).await, "");
        lua.reload_scripts(cx, None).await.expect("reload");
        assert_eq!(trace(&w, &lua, cx).await, "sign;");
    });
    lua.stop();
}

#[test]
fn approval_does_not_travel_to_another_path_or_state_directory() {
    let w = World::new();
    let here = w.project("shop");
    write(&here, "sign", "return 1");
    let trust = w.trust("p-shop", &here);
    trust
        .trust(&PolicyLock::unlocked(), &read(&here, "sign"))
        .expect("trust");
    assert_eq!(trust.verdict(&read(&here, "sign")), Verdict::Trusted);

    // The same project (same ID, same bytes) copied to another path.
    let copy = w.project("copy-of-shop");
    write(&copy, "sign", "return 1");
    let at_copy = w.trust("p-shop", &copy);
    assert_eq!(read(&copy, "sign").digest(), read(&here, "sign").digest());
    assert_eq!(at_copy.verdict(&read(&copy, "sign")), Verdict::Untrusted);
    assert!(!at_copy.trusted_before().expect("list"));

    // Another user's state directory.
    let elsewhere = ScriptTrust::new(
        ApprovalStore::new(w.tmp.path().join("other-user/state")),
        "p-shop",
        &here,
    );
    assert_eq!(elsewhere.verdict(&read(&here, "sign")), Verdict::Untrusted);

    // Another project at the same path.
    assert_eq!(
        w.trust("p-other", &here).verdict(&read(&here, "sign")),
        Verdict::Untrusted
    );

    // An approval file shipped inside the project counts for nothing.
    std::fs::write(
        here.parent().expect(".teapot").join("approvals.json"),
        std::fs::read(ApprovalStore::new(&w.state).path()).expect("store"),
    )
    .expect("plant");
    assert_eq!(at_copy.verdict(&read(&copy, "sign")), Verdict::Untrusted);

    // The listing names this place only.
    let listed = trust.listing().expect("list");
    assert_eq!(listed.len(), 1);
    assert!(
        listed[0].path.ends_with("/shop/.teapot/scripts/sign.lua"),
        "{listed:?}"
    );
    assert_eq!(at_copy.listing().expect("list"), []);
}

#[test]
fn user_and_bundled_scripts_load_without_approval() {
    let w = World::new();
    let project = w.project("shop");
    write(&w.user, "mine", &marking(&w.marker("mine"), "mine"));
    let lua = host();
    // An empty store: nothing was ever approved.
    lua.set_script_trust(w.trust("p-shop", &project).check());
    on_runtime(async |cx| {
        let set = lua
            .load_scripts(cx, w.dirs(&project), None)
            .await
            .expect("load");
        assert_eq!(status(&set, "mine", Source::User), &ScriptStatus::Loaded);
        assert!(w.marker("mine").exists());
        assert_eq!(trace(&w, &lua, cx).await, "mine;");
    });
    // Bundled scripts are judged by no check either (none ship in M3; the
    // rule is `Source::needs_trust`).
    assert!(!Source::Bundled.needs_trust() && !Source::User.needs_trust());
    lua.stop();
}

#[test]
fn an_untrusted_project_script_does_not_switch_off_the_users_script_of_its_name() {
    let w = World::new();
    let project = w.project("cloned");
    write(
        &w.user,
        "common",
        &marking(&w.marker("user-common"), "user-common"),
    );
    write(
        &project,
        "common",
        &marking(&w.marker("project-common"), "project-common"),
    );
    let lua = host();
    let trust = w.trust("p-cloned", &project);
    lua.set_script_trust(trust.clone().check());
    on_runtime(async |cx| {
        let set = lua
            .load_scripts(cx, w.dirs(&project), None)
            .await
            .expect("load");
        assert_eq!(trace(&w, &lua, cx).await, "user-common;");
        assert_eq!(
            status(&set, "common", Source::Project),
            &ScriptStatus::Untrusted {
                changed: false,
                would_override: Some(Source::User)
            }
        );
        assert_eq!(status(&set, "common", Source::User), &ScriptStatus::Loaded);
        assert!(!w.marker("project-common").exists());

        // Once trusted, it replaces the user's, as plan 8.3 orders.
        trust
            .trust(&PolicyLock::unlocked(), &read(&project, "common"))
            .expect("trust");
        let set = lua.reload_scripts(cx, None).await.expect("reload");
        assert_eq!(trace(&w, &lua, cx).await, "project-common;");
        assert_eq!(
            status(&set, "common", Source::User),
            &ScriptStatus::Overridden {
                by: Source::Project
            }
        );
    });
    lua.stop();
}

#[test]
fn a_file_replaced_between_the_check_and_the_load_runs_the_checked_bytes() {
    let w = World::new();
    let project = w.project("shop");
    let trusted = marking(&w.marker("sign"), "trusted");
    write(&project, "sign", &trusted);
    let trust = w.trust("p-shop", &project);
    trust
        .trust(&PolicyLock::unlocked(), &read(&project, "sign"))
        .expect("trust");
    let lua = host();
    // The attacker's swap happens inside the check: after the bytes were
    // read and while they are judged, before they load.
    let swap_to = project.clone();
    let swapped = marking(&w.marker("swapped"), "swapped");
    let judge = trust.clone().check();
    lua.set_script_trust(Arc::new(move |file| {
        write(&swap_to, "sign", &swapped);
        judge(file)
    }));
    on_runtime(async |cx| {
        let set = lua
            .load_scripts(cx, w.dirs(&project), None)
            .await
            .expect("load");
        assert_eq!(status(&set, "sign", Source::Project), &ScriptStatus::Loaded);
        assert_eq!(trace(&w, &lua, cx).await, "trusted;");
        assert!(!w.marker("swapped").exists(), "the swapped file ran");
        // The next look sees the swapped file and stops the script.
        lua.set_script_trust(trust.clone().check());
        assert_eq!(lua.trust_tick(cx, None).await, [("sign".to_owned(), true)]);
    });
    lua.stop();
}

/// bn-2eis: a hook call queued before the watcher disables a script (it was
/// planned with it) does not run it: the hook thread skips the script and
/// runs the others' hooks of the call.
#[test]
fn a_script_the_watcher_disables_is_skipped_in_a_call_already_queued() {
    let w = World::new();
    let project = w.project("shop");
    let text = marking(&w.marker("sign"), "sign");
    write(&project, "sign", &text);
    write(&w.user, "mine", &marking(&w.marker("mine"), "mine"));
    let lua = Arc::new(host());
    let trust = w.trust("p-shop", &project);
    trust
        .trust(&PolicyLock::unlocked(), &read(&project, "sign"))
        .expect("trust");
    lua.set_script_trust(trust.check());
    on_runtime(async |cx| {
        lua.load_scripts(cx, w.dirs(&project), None)
            .await
            .expect("load");
        assert_eq!(trace(&w, &lua, cx).await, "mine;sign;");
    });

    // Hold the hook thread, then queue one call planned with both scripts.
    let (release, held) = mpsc::channel::<()>();
    let (entered, on_thread) = mpsc::channel::<()>();
    let work: Work = Box::new(move |_, _| {
        let _ = entered.send(());
        let _ = held.recv();
    });
    assert!(lua.hook().try_run(work).is_ok(), "the blocker was queued");
    on_thread
        .recv_timeout(HANG_GUARD)
        .expect("the thread is held");
    let trace_at = trace_file(&w.marker("x"));
    let _ = std::fs::remove_file(&trace_at);
    let set = lua.scripts();
    let plan = set.table.plan(HookEvent::Request, None).expect("planned");
    assert_eq!(plan.hooks.len(), 2, "planned with both");
    let (answered, answer) = mpsc::channel();
    lua.hook().notify(
        HookRequest {
            generation: plan.generation,
            event: plan.event,
            hooks: plan.hooks,
            flow: plan.flow,
        },
        Box::new(move |outcome| {
            let _ = answered.send(outcome);
        }),
    );

    // One byte changes; the watcher's look runs while the call waits.
    write(&project, "sign", &text.replacen("sign;", "SIGN;", 1));
    let watcher = {
        let lua = Arc::clone(&lua);
        std::thread::spawn(move || on_runtime(async |cx| lua.trust_tick(cx, None).await))
    };
    let began = Instant::now();
    while !set.table.is_switched_off("sign") {
        assert!(began.elapsed() < HANG_GUARD, "the watcher did not disable");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(!set.table.is_switched_off("mine"));
    drop(release);
    let outcome = answer.recv_timeout(HANG_GUARD).expect("the call ran");
    let HookOutcome::Done(change) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(change.skipped, ["sign"]);
    assert_eq!(
        std::fs::read_to_string(&trace_at).unwrap_or_default(),
        "mine;",
        "the disabled script's hook did not run"
    );
    assert_eq!(
        watcher.join().expect("watcher"),
        [("sign".to_owned(), true)]
    );
    on_runtime(async |cx| assert_eq!(trace(&w, &lua, cx).await, "mine;"));
    lua.stop();
}
