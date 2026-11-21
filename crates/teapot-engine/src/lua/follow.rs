//! `scripts trust --follow`: approve the project's script changes as they
//! are saved, until this engine stops (plan 8.3; bn-1s43).
//!
//! # What is followed, and for how long
//!
//! Exactly the project script files named to `scripts trust --follow`, by
//! their approval key: the absolute path of the file in this engine's
//! project, with `.teapot` resolved (`super::trust::ScriptTrust::key`). A
//! file at another path, in another project, or a script added later is
//! not followed; neither is a user or bundled script (they need no trust).
//! The digest covers the script and every module it can require, so a
//! saved module is followed with the scripts that follow it.
//!
//! Held in memory by this engine only ([`Follow`]): never written to the
//! approval store, gone when the engine stops ([`super::Lua::stop`]), so
//! after a restart a file changed while followed is untrusted again
//! ("changed since trusted") until a person trusts it. `scripts untrust`
//! of a name stops following it.
//!
//! # How a saved change gets in
//!
//! The trust check the loader judges project scripts by ([`wrap`]) says
//! "trusted" for a followed file whatever its digest; the loader still
//! reads the bytes once and runs those bytes (bn-2o5i). Every trust-watcher
//! look ([`super::trust::WATCH_PERIOD`]) first runs [`super::Lua::follow_tick`]:
//! when a followed file's digest is not the one running, and not one a
//! load already tried, the scripts are reloaded. Each such load is logged
//! and written to the audit log as `scripts.trust` from the engine
//! (`client_id` `follow`, reason `followed-change`, the name and digest).
//!
//! Refused while the policy is locked (the policy-lock middleware refuses
//! every `scripts trust` but `--dry-run`; the policy is fixed at start, so
//! a locked engine never follows anything). Level 3: a person types the
//! confirmation at a terminal; never from a script.
//!
//! Owner: bn-1s43.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use asupersync::Cx;
use serde_json::json;
use teapot_api::registry::{
    AuditRecord, AuditSink as _, Client, ClientKind, Confirmation, Destructive, Exit,
};
use teapot_lua::loader::{self, Places};
use teapot_lua::script::{Digest, Source};

use super::loader::{LoadError, TrustCheck, off_worker};
use super::trust::{ScriptTrust, Verdict, open_nonblocking};
use crate::engine::EngineCtx;

/// The audit reason of a load of a followed change.
pub const FOLLOWED_CHANGE: &str = "followed-change";

/// One followed file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Followed {
    /// The approval key: the file's absolute path in this project.
    key: String,
    /// The digest a load last tried for it (not retried until it changes).
    tried: Option<Digest>,
}

/// The files this engine follows, by script name.
#[derive(Debug, Default)]
pub struct Follow {
    files: Mutex<BTreeMap<String, Followed>>,
}

impl Follow {
    /// Follows nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn files(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Followed>> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Follows the script `name` at the approval key `key`.
    pub fn add(&self, name: &str, key: String) {
        self.files()
            .insert(name.to_owned(), Followed { key, tried: None });
    }

    /// Stops following `name`; whether it was followed.
    pub fn remove(&self, name: &str) -> bool {
        self.files().remove(name).is_some()
    }

    /// Stops following everything (the engine stops).
    pub fn clear(&self) {
        self.files().clear();
    }

    /// The followed script names, in name order.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.files().keys().cloned().collect()
    }

    /// Whether `name` is followed.
    #[must_use]
    pub fn is_followed(&self, name: &str) -> bool {
        self.files().contains_key(name)
    }

    /// Whether the file at the approval key `key` is followed.
    #[must_use]
    pub fn covers(&self, key: &str) -> bool {
        self.files().values().any(|f| f.key == key)
    }

    fn snapshot(&self) -> Vec<(String, Followed)> {
        self.files()
            .iter()
            .map(|(n, f)| (n.clone(), f.clone()))
            .collect()
    }

    fn tried(&self, name: &str, digest: Digest) {
        if let Some(f) = self.files().get_mut(name) {
            f.tried = Some(digest);
        }
    }
}

/// The trust check of an engine that may follow: a followed project file
/// is trusted at any digest; every other file as `trust` judges it.
#[must_use]
pub fn wrap(follow: Arc<Follow>, trust: ScriptTrust) -> TrustCheck {
    let inner = trust.clone().check();
    Arc::new(move |file| {
        let followed = file.id.source == Source::Project
            && trust.key_for(file).is_some_and(|key| follow.covers(&key));
        if followed {
            Verdict::Trusted
        } else {
            inner(file)
        }
    })
}

impl super::Lua {
    /// The scripts this engine follows (`scripts trust --follow`).
    #[must_use]
    pub fn follow(&self) -> &Follow {
        &self.follow
    }

    /// The followed names, for `proxy status` and the TUI's pass line.
    #[must_use]
    pub fn followed_names(&self) -> Vec<String> {
        self.follow.names()
    }

    /// One follow look: reloads the scripts when a followed file's digest
    /// is not the one running and was not tried already. Returns the names
    /// whose change was loaded. Called by the trust watcher before its own
    /// look, so a saved change is loaded rather than disabled.
    pub async fn follow_tick(&self, cx: &Cx, engine: &EngineCtx) -> Vec<String> {
        let wanted = self.follow.snapshot();
        if wanted.is_empty() {
            return Vec::new();
        }
        let Some(project) = self.scripts.project_dir() else {
            return Vec::new();
        };
        let Some(found) = off_worker(cx, move || {
            loader::discover_opened(
                &Places {
                    bundled: &[],
                    user: None,
                    project: Some(project),
                },
                &mut |_| true,
                open_nonblocking,
            )
        })
        .await
        else {
            return Vec::new();
        };
        let set = self.scripts();
        let due: Vec<(String, Digest)> = wanted
            .iter()
            .filter_map(|(name, followed)| {
                let file = found
                    .scripts
                    .iter()
                    .find(|f| &f.id.name == name && f.id.source == Source::Project)?;
                let digest = file.digest();
                let running = set.digests.get(name) == Some(&digest);
                (!running && followed.tried != Some(digest)).then(|| (name.clone(), digest))
            })
            .collect();
        if due.is_empty() {
            return Vec::new();
        }
        match self.reload_scripts(cx, Some(&engine.bus)).await {
            Ok(_) => {}
            Err(LoadError::Busy) => return Vec::new(),
            Err(e) => {
                tracing::warn!(error = %e, "a followed script change was not loaded; the next look tries again");
                return Vec::new();
            }
        }
        let mut loaded = Vec::with_capacity(due.len());
        for (name, digest) in due {
            self.follow.tried(&name, digest);
            tracing::info!(
                script = %name.escape_debug(),
                digest = %digest.to_hex(),
                "a followed project script changed and was loaded (scripts trust --follow, until the engine stops)"
            );
            audit(engine, &name, &digest);
            loaded.push(name);
        }
        loaded
    }
}

/// The audit row of one followed change.
fn audit(engine: &EngineCtx, name: &str, digest: &Digest) {
    let record = AuditRecord {
        at: engine.clock.now_utc(),
        command: "scripts.trust".to_owned(),
        client: Client {
            kind: ClientKind::Engine,
            id: Some("follow".to_owned()),
        },
        args: json!({"names": [name], "follow": true, "digest": [digest.to_hex()]}),
        destructive: Destructive::HumanOnly,
        confirmation: Confirmation::None,
        pass: crate::policy_lock::pass_in_force(&engine.gate),
        exit: Exit::Success,
        reason: Some(FOLLOWED_CHANGE.to_owned()),
    };
    if let Err(e) =
        crate::commands::projects::EngineAudit::new(engine.capture.clone()).write(&record)
    {
        tracing::warn!(error = %e, "the audit row of a followed script change was not written");
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use teapot_lua::loader::ScriptFile;
    use teapot_lua::script::ScriptId;

    use super::*;
    use crate::approval::ApprovalStore;

    fn file(dir: &Path, name: &str, source: Source) -> ScriptFile {
        ScriptFile {
            id: ScriptId::new(name, source, Some(dir.join(format!("{name}.lua")))),
            text: b"return 1".to_vec(),
            modules: Some(Arc::default()),
        }
    }

    #[test]
    fn only_the_followed_file_of_this_project_is_trusted() {
        let tmp = tempfile::tempdir().expect("tmp");
        let scripts = tmp.path().join("p/.teapot/scripts");
        std::fs::create_dir_all(&scripts).expect("dir");
        let other = tmp.path().join("q/.teapot/scripts");
        std::fs::create_dir_all(&other).expect("dir");
        let trust = ScriptTrust::new(ApprovalStore::new(tmp.path().join("state")), "p1", &scripts);
        let follow = Arc::new(Follow::new());
        let check = wrap(Arc::clone(&follow), trust.clone());
        let hook = file(&scripts, "hook", Source::Project);
        assert_eq!(check(&hook), Verdict::Untrusted);
        follow.add("hook", trust.key("hook.lua").expect("key"));
        assert_eq!(check(&hook), Verdict::Trusted);
        // The same name elsewhere, or another file here: not followed.
        assert_eq!(
            check(&file(&other, "hook", Source::Project)),
            Verdict::Untrusted
        );
        assert_eq!(
            check(&file(&scripts, "sign", Source::Project)),
            Verdict::Untrusted
        );
        // A file not from the project's place is judged as before.
        let user = ScriptFile {
            id: ScriptId::new("hook", Source::User, Some(PathBuf::from("/u/hook.lua"))),
            ..hook.clone()
        };
        assert_eq!(check(&user), Verdict::Untrusted);
        assert!(follow.remove("hook"));
        assert_eq!(check(&hook), Verdict::Untrusted);
        assert_eq!(follow.names(), Vec::<String>::new());
    }
}
