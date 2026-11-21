//! Lab tests of bn-1jao (M4, notes/m4-layout.md): a script-declared
//! signature tags a fixture page and stops on reload without the script; a
//! bad regex fails the load; untrusted project scripts' signatures are not
//! loaded.
//!
//! The pages are served through the proxy of `challenge.rs` (the production
//! HTTP/1 loop on the virtual network, the classify stage over the shared
//! `Challenges`), by a custom origin whose page carries a marker only the
//! test's signature matches (the testbed's own challenge page cannot be
//! reached from the virtual network). The signatures reach the matcher the
//! way the engine does it: `Lua::bind_challenges` once, then every load and
//! reload of a real Lua host rebuilds it. All runs of a test record into one
//! store, so "a flow already tagged keeps its tag" is read from the store
//! after the later runs.

use asupersync::Cx;
use asupersync::runtime::RuntimeBuilder;
use std::path::{Path, PathBuf};
use teapot_core::challenge::{HeaderMatch, Signature};
use teapot_engine::approval::ApprovalStore;
use teapot_engine::challenge::Challenges;
use teapot_engine::lua::Lua;
use teapot_engine::lua::call::HookRequest;
use teapot_engine::lua::loader::{ScriptDirs, ScriptSet, ScriptStatus};
use teapot_engine::lua::trust::ScriptTrust;
use teapot_engine::pipeline::headers_phase::BodyLimits;
use teapot_engine::policy_lock::PolicyLock;
use teapot_lab::peer::{Peer, Step as PeerStep};
use teapot_lua::handoff::{HookEvent, HookOutcome};
use teapot_lua::loader::ScriptFile;
use teapot_lua::script::Source;
use teapot_store::config::challenge::ChallengeConfig;
use teapot_store::config::lua::LuaConfig;

use crate::challenge::{Origin, Store, fetch, has_tag, proxy_in};
use crate::lua_stage::ScriptHost;

/// Only a hang guard (WORKER rule 11).
const HANG_GUARD: std::time::Duration = std::time::Duration::from_secs(30);

/// A marker that no bundled signature and no ordinary page has.
const MARKER: &str = "acme shield 7f3";

const ACME: &str = r#"local t = require("teapot")
t.challenge.signature{
  id = "acme-wall", vendor = "acme",
  status = { 403 }, body = "acme shield 7f3", prefix_bytes = 512,
}
"#;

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

/// A user scripts directory, a project scripts directory and a state
/// directory in a temp dir.
struct World {
    _tmp: tempfile::TempDir,
    user: PathBuf,
    project: PathBuf,
    state: PathBuf,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let user = tmp.path().join("config/teapot/scripts");
        let project = tmp.path().join("shop/.teapot/scripts");
        std::fs::create_dir_all(&user).expect("user");
        std::fs::create_dir_all(&project).expect("project");
        let state = tmp.path().join("state/teapot");
        Self {
            _tmp: tmp,
            user,
            project,
            state,
        }
    }

    fn dirs(&self) -> ScriptDirs {
        ScriptDirs {
            user: Some(self.user.clone()),
            project: Some(self.project.clone()),
        }
    }
}

fn write(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(format!("{name}.lua")), text).expect("write");
}

/// A started host bound to a fresh `Challenges`, with `config` signatures.
fn host(config: Vec<Signature>) -> (Lua, Challenges) {
    let lua = Lua::start(&LuaConfig {
        hook_deadline: HANG_GUARD,
        ..LuaConfig::default()
    });
    let challenges = Challenges::bundled(ChallengeConfig::default());
    lua.bind_challenges(challenges.clone(), config)
        .expect("bind");
    (lua, challenges)
}

fn in_force(challenges: &Challenges, id: &str) -> bool {
    challenges.matcher().ids().any(|i| i == id)
}

fn status<'a>(set: &'a ScriptSet, name: &str) -> &'a ScriptStatus {
    &set.scripts
        .iter()
        .find(|e| e.id.name == name)
        .unwrap_or_else(|| panic!("{name} not listed: {:?}", set.scripts))
        .status
}

/// An origin that answers once with `status_line` and `body`.
fn page(status_line: &str, body: &str) -> Peer {
    Peer::script(vec![
        PeerStep::read_until(b"\r\n\r\n"),
        PeerStep::write(format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )),
        PeerStep::ReadToEnd,
    ])
}

/// One `GET` through the proxy, answered by `origin`; the client's bytes.
fn get(store: &Store, seed: u64, challenges: &Challenges, origin: Peer) -> String {
    let got = proxy_in(
        store,
        seed,
        challenges,
        None,
        BodyLimits::default(),
        Origin::Peer(origin),
        |_cx, net| async move { fetch(&net).await },
    );
    String::from_utf8_lossy(&got).into_owned()
}

fn marker_page() -> Peer {
    page(
        "403 Forbidden",
        &format!("<html><body>{MARKER}</body></html>"),
    )
}

#[test]
fn a_script_signature_tags_a_fixture_page_and_stops_when_the_script_is_removed() {
    let w = World::new();
    write(&w.user, "acme", ACME);
    let (lua, challenges) = host(Vec::new());
    assert!(!in_force(&challenges, "acme-wall"));
    on_runtime(async |cx| {
        let set = lua.load_scripts(cx, w.dirs(), None).await.expect("load");
        assert_eq!(status(&set, "acme"), &ScriptStatus::Loaded);
        let entry = set.entry("acme").expect("entry");
        assert_eq!(
            entry
                .registrations
                .signatures
                .iter()
                .map(|s| s.signature.id.as_str())
                .collect::<Vec<_>>(),
            ["acme-wall"]
        );
    });
    assert!(in_force(&challenges, "acme-wall"));
    // The bundled table is still all there.
    assert!(in_force(&challenges, "cloudflare-mitigated"));

    let store = Store::start();
    // 1. The page is tagged, whole and unchanged for the client.
    let text = get(&store, 1, &challenges, marker_page());
    assert!(
        text.starts_with("HTTP/1.1 403") && text.contains(MARKER),
        "{text}"
    );
    assert_eq!(challenges.held(), 1);
    // 2. The cost rule: an ordinary 200 is never held while the signature
    // names 403 only.
    let held = challenges.held();
    let text = get(&store, 2, &challenges, page("200 OK", "<html>hello</html>"));
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert_eq!(challenges.held(), held, "an ordinary 200 was held");
    // 3. The script is removed and the engine reloads: the same page is
    // served and no longer tagged.
    std::fs::remove_file(w.user.join("acme.lua")).expect("remove");
    on_runtime(async |cx| {
        let set = lua.reload_scripts(cx, None).await.expect("reload");
        assert!(set.entry("acme").is_none(), "{:?}", set.scripts);
    });
    assert!(!in_force(&challenges, "acme-wall"));
    let text = get(&store, 3, &challenges, marker_page());
    assert!(
        text.starts_with("HTTP/1.1 403") && text.contains(MARKER),
        "{text}"
    );
    lua.stop();

    let flows = store.flows();
    assert_eq!(flows.len(), 3, "{flows:?}");
    for tag in ["challenge", "challenge:acme"] {
        assert!(
            has_tag(&flows[0], tag),
            "{tag}: {:?}",
            flows[0].annotations.tags
        );
    }
    assert!(
        !has_tag(&flows[1], "challenge"),
        "{:?}",
        flows[1].annotations.tags
    );
    assert!(
        !has_tag(&flows[2], "challenge"),
        "{:?}",
        flows[2].annotations.tags
    );
    assert!(!has_tag(&flows[2], "challenge:acme"));
    // A flow already tagged keeps its tag after the reload.
    assert!(has_tag(&flows[0], "challenge:acme"));
}

#[test]
fn a_bad_regex_fails_the_load_with_the_line_and_message_and_the_matcher_stays() {
    let w = World::new();
    let (lua, challenges) = host(Vec::new());
    write(&w.user, "good", ACME);
    // A script that never loaded: nothing of it is in force.
    write(
        &w.user,
        "broken",
        "local t = require(\"teapot\")\n\nt.challenge.signature{ id = \"broken-one\", vendor = \"acme\", status = {403}, body = \"(unclosed\" }\n",
    );
    on_runtime(async |cx| {
        let set = lua.load_scripts(cx, w.dirs(), None).await.expect("load");
        assert_eq!(status(&set, "good"), &ScriptStatus::Loaded);
        let ScriptStatus::Failed {
            error,
            previous_running,
        } = status(&set, "broken")
        else {
            panic!("{:?}", set.scripts);
        };
        assert!(!previous_running);
        assert_eq!(error.line, Some(3), "{error:?}");
        assert!(
            error.message.contains("does not compile"),
            "{}",
            error.message
        );
    });
    assert!(
        in_force(&challenges, "acme-wall"),
        "the good script's signature"
    );
    assert!(!in_force(&challenges, "broken-one"));

    // A good script whose next revision is bad keeps its previous revision,
    // and the matcher keeps its previous signature.
    write(
        &w.user,
        "good",
        "local t = require(\"teapot\")\nt.challenge.signature{ id = \"acme-wall\", vendor = \"acme\", body = \"x\" }\n",
    );
    on_runtime(async |cx| {
        let set = lua.reload_scripts(cx, None).await.expect("reload");
        let ScriptStatus::Failed {
            error,
            previous_running,
        } = status(&set, "good")
        else {
            panic!("{:?}", set.scripts);
        };
        assert!(previous_running);
        assert_eq!(error.line, Some(2));
        assert!(
            error.message.contains("needs `status`"),
            "{}",
            error.message
        );
        assert_eq!(
            set.entry("good")
                .expect("entry")
                .registrations
                .signatures
                .len(),
            1
        );
    });
    assert!(in_force(&challenges, "acme-wall"));
    lua.stop();
}

#[test]
fn an_id_already_taken_is_refused_naming_both_places() {
    let w = World::new();
    let config = vec![Signature {
        id: "cfg-one".into(),
        vendor: "acme".into(),
        status: None,
        header: Some(HeaderMatch {
            name: "x-cfg".into(),
            value: "*".into(),
        }),
        body_prefix: None,
        prefix_bytes: 64,
    }];
    let (lua, challenges) = host(config);
    assert!(
        in_force(&challenges, "cfg-one"),
        "config signatures apply at once"
    );
    let sig = |id: &str| {
        format!(
            "local t = require(\"teapot\")\nt.challenge.signature{{ id = \"{id}\", vendor = \"acme\", header = {{ name = \"x\", value = \"*\" }} }}\n"
        )
    };
    write(&w.user, "a-first", &sig("shared"));
    write(&w.user, "b-second", &sig("shared"));
    write(&w.user, "c-config", &sig("cfg-one"));
    write(&w.user, "d-bundled", &sig("cloudflare-mitigated"));
    on_runtime(async |cx| {
        let set = lua.load_scripts(cx, w.dirs(), None).await.expect("load");
        assert_eq!(status(&set, "a-first"), &ScriptStatus::Loaded);
        for (name, wants) in [
            ("b-second", "script `a-first`"),
            ("c-config", "challenge.signatures[0]"),
            ("d-bundled", "bundled"),
        ] {
            let ScriptStatus::Failed { error, .. } = status(&set, name) else {
                panic!("{name}: {:?}", set.scripts);
            };
            assert_eq!(error.line, Some(2), "{name}");
            assert!(error.message.contains(wants), "{name}: {}", error.message);
        }
    });
    // Nothing was replaced or disabled: the bundled one is still the
    // bundled one, the config one is in force, the first script's too.
    assert!(in_force(&challenges, "cloudflare-mitigated"));
    assert!(in_force(&challenges, "cfg-one"));
    assert!(in_force(&challenges, "shared"));
    assert_eq!(
        challenges.matcher().len(),
        teapot_core::challenge::bundled_signatures().len() + 2
    );
    lua.stop();
}

#[test]
fn an_untrusted_project_scripts_signatures_are_not_loaded() {
    let w = World::new();
    write(&w.project, "acme", ACME);
    let (lua, challenges) = host(Vec::new());
    let trust = ScriptTrust::new(ApprovalStore::new(&w.state), "p-shop", &w.project);
    lua.set_script_trust(trust.clone().check());
    on_runtime(async |cx| {
        let set = lua.load_scripts(cx, w.dirs(), None).await.expect("load");
        assert!(
            matches!(status(&set, "acme"), ScriptStatus::Untrusted { .. }),
            "{:?}",
            set.scripts
        );
    });
    assert!(!in_force(&challenges, "acme-wall"));

    let store = Store::start();
    let text = get(&store, 1, &challenges, marker_page());
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");

    // Control: the repository's own trust helper approves the digest, the
    // reload loads the script, and the same page is tagged.
    let file: ScriptFile = teapot_lua::loader::discover(&teapot_lua::loader::Places {
        bundled: &[],
        user: None,
        project: Some(w.project),
    })
    .scripts
    .into_iter()
    .find(|f| f.id.name == "acme" && f.id.source == Source::Project)
    .expect("acme");
    trust.trust(&PolicyLock::unlocked(), &file).expect("trust");
    on_runtime(async |cx| {
        let set = lua.reload_scripts(cx, None).await.expect("reload");
        assert_eq!(status(&set, "acme"), &ScriptStatus::Loaded);
    });
    assert!(in_force(&challenges, "acme-wall"));
    let text = get(&store, 2, &challenges, marker_page());
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");
    lua.stop();

    let flows = store.flows();
    assert_eq!(flows.len(), 2, "{flows:?}");
    assert!(
        !has_tag(&flows[0], "challenge:acme"),
        "tagged while untrusted: {:?}",
        flows[0].annotations.tags
    );
    assert!(
        has_tag(&flows[1], "challenge:acme"),
        "{:?}",
        flows[1].annotations.tags
    );
}

/// A script that tries to declare a signature from inside a hook.
const LATE: &str = r#"local t = require("teapot")
t.on("request", function(flow)
  t.challenge.signature{ id = "late-one", vendor = "acme", status = { 403 }, body = "acme shield 7f3" }
end)
"#;

#[test]
fn a_signature_declared_from_inside_a_hook_is_a_lua_error_with_its_line_and_adds_nothing() {
    let host = ScriptHost::load(&[("late", LATE)]);
    let challenges = Challenges::bundled(ChallengeConfig::default());
    host.lua
        .bind_challenges(challenges.clone(), Vec::new())
        .expect("bind");

    // The flow still completes: the page reaches the client and is stored.
    let store = Store::start();
    let text = {
        let got = proxy_in(
            &store,
            1,
            &challenges,
            Some(&host),
            BodyLimits::default(),
            Origin::Peer(marker_page()),
            |_cx, net| async move { fetch(&net).await },
        );
        String::from_utf8_lossy(&got).into_owned()
    };
    assert!(
        text.starts_with("HTTP/1.1 403") && text.contains(MARKER),
        "{text}"
    );
    let flows = store.flows();
    assert_eq!(flows.len(), 1, "{flows:?}");
    assert!(!has_tag(&flows[0], "challenge:acme"));

    // The hook raised a Lua error that names the call's line.
    on_runtime(async |cx| {
        let plan = host
            .lua
            .scripts()
            .table
            .plan(HookEvent::Request, None)
            .expect("the request hook is planned");
        let reply = host
            .lua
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
        // The hook's failure is reported in the change (the flow goes on).
        let HookOutcome::Done(change) = reply.outcome else {
            panic!("the hook call should finish: {:?}", reply.outcome);
        };
        assert_eq!(change.failed.len(), 1, "{change:?}");
        let error = &change.failed[0];
        assert_eq!(error.script, "late");
        assert!(
            error
                .message
                .contains("only be called while a script loads")
                && error.message.contains("at line 3"),
            "{}",
            error.message
        );
    });
    // Nothing was added to the matcher.
    assert!(!in_force(&challenges, "late-one"));
    assert_eq!(
        challenges.matcher().len(),
        teapot_core::challenge::bundled_signatures().len()
    );
}
