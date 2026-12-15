//! Trust by digest for project scripts (plan 8.3, 13; bn-2o5i).
//!
//! The loader refuses any project script whose digest is not approved:
//! nothing in it runs, not even its top level. User and bundled scripts
//! need no approval (lead decision, bn-3pqx).
//!
//! # What is approved
//!
//! The digest is [`ScriptFile::digest`]: SHA-256 of the script file and of
//! every module file a project script can `require` (the bound is in
//! `teapot_lua::loader::discover`: the requirable files under the
//! subdirectories of `.teapot/scripts/`). Discovery reads those bytes once;
//! the trust check judges them and the loader runs the same bytes from
//! memory, so a file replaced between the check and the load, or while the
//! set runs, never runs unapproved.
//!
//! # Where approval is kept
//!
//! In the M2 approval store (`crate::approval`, bn-1f9), in the user's state
//! directory, owner-only, never in the project. The key is the project ID,
//! the kind `script` and the absolute path of the file, with the project's
//! `.teapot` directory resolved to its real location ([`ScriptTrust::key`]),
//! so the project cannot grant itself trust, and a copy of the project at
//! another path, or under another user's state directory, is not trusted.
//! Several digests may be approved for one path (earlier revisions); a path
//! with approved digests none of which is the file's is "changed since
//! trusted" ([`Verdict::Changed`]).
//!
//! # The watcher
//!
//! [`watch`] runs on the engine's runtime and every [`WATCH_PERIOD`] (the
//! pass watcher's period, `gate::watch::RECHECK_PERIOD`: the engine has no
//! separate config watcher) reads the project's scripts again and compares
//! each running project script's digest with the file's and with the store
//! ([`super::Lua::trust_tick`]). A script that changed, went away or lost
//! its approval is disabled at once ([`super::Lua::disable_scripts`]:
//! `EngineEvent::ScriptDisabled`, a log line). The watcher never trusts and
//! never loads anything: a changed script runs again only after `teapot
//! scripts trust` and a reload (or, for a file the engine follows, after
//! the follow look before it: `super::follow`, bn-1s43).
//!
//! Owner: bn-2o5i.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use asupersync::Cx;
use asupersync::time::sleep;
use teapot_lua::loader::{self, Places, ScriptFile};
use teapot_lua::script::{Digest, Source};

use super::loader::{TrustCheck, off_worker};
use crate::approval::{ApprovalError, ApprovalStore, Kind};
use crate::capture::bus::EventBus;
use crate::engine::EngineCtx;
use crate::policy_lock::PolicyLock;

/// How often the watcher reads the project's scripts again.
pub const WATCH_PERIOD: Duration = crate::gate::watch::RECHECK_PERIOD;

/// What trust says of one project script as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// This digest is approved for this file of this project: it may run.
    Trusted,
    /// Nothing was ever approved for this file here.
    Untrusted,
    /// Another revision of this file was approved: it changed since.
    Changed,
}

/// Why a project script does not run, with the command that fixes it.
#[must_use]
pub fn untrusted_message(name: &str, changed: bool) -> String {
    let name = teapot_api::shell::word(name);
    if changed {
        format!(
            "it changed since it was trusted, so it is not loaded; to run the new revision, check it and trust it: teapot scripts trust {name} --dry-run, then teapot scripts trust {name} (and teapot scripts reload in a running engine)"
        )
    } else {
        format!(
            "it is a project script and is not trusted, so nothing of it runs; to run it, check it and trust it at a terminal: teapot scripts trust {name} --dry-run, then teapot scripts trust {name}"
        )
    }
}

/// Opens a project script file without waiting.
///
/// `O_NONBLOCK` (a FIFO put in place between discovery's look and its open does not wait for a
/// writer; discovery then refuses what it opened, as it is not the regular
/// file it looked at), `O_NOFOLLOW` (a link is not followed) and
/// `O_CLOEXEC`. The engine passes it to `teapot_lua::loader::discover_opened`.
///
/// # Errors
///
/// The open's error.
pub fn open_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(std::fs::File::from(fd))
}

/// The approvals of one project's scripts.
#[derive(Debug, Clone)]
pub struct ScriptTrust {
    store: ApprovalStore,
    project_id: String,
    /// The project's scripts directory, with `.teapot` resolved; `None`
    /// when it cannot be resolved (then nothing is trusted).
    key_dir: Option<PathBuf>,
}

/// One approval of a project script, as `scripts trust --list` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approved {
    /// The file the approval names.
    pub path: String,
    /// The approved digests (lower-case hex).
    pub digests: BTreeSet<String>,
}

impl ScriptTrust {
    /// The approvals in `store` of the project `project_id` whose scripts
    /// directory is `scripts_dir` (`.teapot/scripts/`).
    #[must_use]
    pub fn new(store: ApprovalStore, project_id: impl Into<String>, scripts_dir: &Path) -> Self {
        // The key names the real place: `.teapot` resolved (a project
        // reached through a link is the same project), the last part as is
        // (a `.teapot/scripts` that is a link is refused by discovery).
        let key_dir = scripts_dir.parent().and_then(|store_dir| {
            let real = std::fs::canonicalize(store_dir).ok()?;
            Some(real.join(scripts_dir.file_name()?))
        });
        Self {
            store,
            project_id: project_id.into(),
            key_dir,
        }
    }

    /// The approval key of the script file named `file_name`
    /// (`sign.lua`): its absolute path, when it is UTF-8.
    #[must_use]
    pub fn key(&self, file_name: &str) -> Option<String> {
        let path = self.key_dir.as_ref()?.join(file_name);
        path.to_str().map(ToOwned::to_owned)
    }

    /// The approval key of `file`: a project script whose own directory
    /// resolves to this project's scripts directory (bn-1s43: strict, so a
    /// file of the same name anywhere else is never judged, trusted or
    /// followed as this project's, whatever a caller passes in).
    fn key_of(&self, file: &ScriptFile) -> Option<String> {
        if file.id.source != Source::Project {
            return None;
        }
        let path = file.id.path.as_deref()?;
        let dir = path.parent()?;
        let real = std::fs::canonicalize(dir.parent()?)
            .ok()?
            .join(dir.file_name()?);
        if Some(&real) != self.key_dir.as_ref() {
            return None;
        }
        self.key(path.file_name()?.to_str()?)
    }

    /// bn-1s43: the approval key of `file`, a project script in this
    /// project's scripts directory; `None` for any other file (see
    /// `key_of`).
    #[must_use]
    pub fn key_for(&self, file: &ScriptFile) -> Option<String> {
        self.key_of(file)
    }

    /// bn-1s43: the project these approvals are of.
    #[must_use]
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// bn-1s43: the state directory the approval store is in (where the
    /// kept texts of trusted revisions go too).
    #[must_use]
    pub fn state_dir(&self) -> PathBuf {
        self.store
            .path()
            .parent()
            .map_or_else(PathBuf::new, Path::to_path_buf)
    }

    /// What trust says of `file` as read. Fails closed: a damaged store, a
    /// path that cannot be named, or a script from another place is not
    /// trusted.
    #[must_use]
    pub fn verdict(&self, file: &ScriptFile) -> Verdict {
        let Some(key) = self.key_of(file) else {
            return Verdict::Untrusted;
        };
        let digest = file.digest().to_hex();
        match self.store.approved_at(&self.project_id, Kind::Script, &key) {
            Ok(set) if set.contains(&digest) => Verdict::Trusted,
            Ok(set) if !set.is_empty() => Verdict::Changed,
            Ok(_) => Verdict::Untrusted,
            Err(e) => {
                tracing::warn!(error = %e, "the approval store cannot be read; no project script is trusted");
                Verdict::Untrusted
            }
        }
    }

    /// The [`TrustCheck`] the loader calls.
    #[must_use]
    pub fn check(self) -> TrustCheck {
        Arc::new(move |file| self.verdict(file))
    }

    /// Records the approval of `file` at the digest it was read with.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::PolicyLocked`] while the policy is locked,
    /// [`ApprovalError::Invalid`] for a file that is not a project script or
    /// whose path cannot be named, or the store's error.
    pub fn trust(&self, lock: &PolicyLock, file: &ScriptFile) -> Result<Digest, ApprovalError> {
        let key = self.key_of(file).ok_or(ApprovalError::Invalid(
            "not a project script, or its path is not UTF-8",
        ))?;
        let digest = file.digest();
        self.store
            .approve_at(lock, &self.project_id, Kind::Script, &key, &digest.to_hex())?;
        Ok(digest)
    }

    /// Withdraws every approval of the script file `file_name`; how many.
    /// Allowed while locked: it only narrows what runs.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub fn untrust(&self, file_name: &str) -> Result<usize, ApprovalError> {
        let key = self.key(file_name).ok_or(ApprovalError::Invalid(
            "the project's scripts directory cannot be named",
        ))?;
        self.store
            .revoke_at(&self.project_id, Kind::Script, &key, None)
    }

    /// The digests approved for the script file `file_name`.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub fn approved(&self, file_name: &str) -> Result<BTreeSet<String>, ApprovalError> {
        let Some(key) = self.key(file_name) else {
            return Ok(BTreeSet::new());
        };
        self.store.approved_at(&self.project_id, Kind::Script, &key)
    }

    /// Whether any script of this project, at this place, was ever trusted
    /// (the first trust of a project needs a person; bn-1s43).
    ///
    /// # Errors
    ///
    /// The store's error.
    pub fn trusted_before(&self) -> Result<bool, ApprovalError> {
        Ok(!self.listing()?.is_empty())
    }

    /// Every approval of this project's scripts at this place, in path
    /// order (approvals of the same project at another path are not this
    /// place's and are left out).
    ///
    /// # Errors
    ///
    /// The store's error.
    pub fn listing(&self) -> Result<Vec<Approved>, ApprovalError> {
        let Some(dir) = self.key_dir.as_ref().and_then(|d| d.to_str()) else {
            return Ok(Vec::new());
        };
        let prefix = format!("{dir}/");
        Ok(self
            .store
            .listing(&self.project_id, Kind::Script)?
            .into_iter()
            .filter(|(path, _)| path.starts_with(&prefix))
            .map(|(path, digests)| Approved { path, digests })
            .collect())
    }
}

/// The trust watcher's state in the Lua host: stopped by `Lua::stop`.
#[derive(Debug, Default)]
pub struct Watch {
    stopped: AtomicBool,
    started: AtomicBool,
}

impl Watch {
    /// Not started.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stopped: AtomicBool::new(false),
            started: AtomicBool::new(false),
        }
    }

    /// Ends [`watch`] at its next look.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }
}

impl super::Lua {
    /// Uses the engine's approval store for project scripts and starts the
    /// trust watcher on its runtime. Called once from [`super::Lua::attach`],
    /// before the first load.
    pub(super) fn attach_trust(&self, engine: &Arc<EngineCtx>) {
        let trust = ScriptTrust::new(
            (*engine.approvals).clone(),
            engine.project_id.to_string(),
            &engine.project.scripts_dir(),
        );
        // bn-1s43: a file followed with `scripts trust --follow` is trusted
        // at any digest, by this engine only.
        self.set_script_trust(super::follow::wrap(Arc::clone(&self.follow), trust));
        if self.trust.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(engine);
        if let Err(e) = engine
            .tasks
            .0
            .try_spawn_with_cx(move |cx| async move { watch(&cx, weak).await })
        {
            tracing::warn!(error = ?e, "the script trust watcher did not start; a changed script is caught at the next reload only");
        }
    }

    /// One look of the trust watcher: reads the project's scripts again and
    /// disables each running project script whose file changed, went away
    /// or lost its approval. Returns the names it disabled (with whether
    /// the file changed). Nothing is ever loaded or trusted here.
    pub async fn trust_tick(&self, cx: &Cx, bus: Option<&EventBus>) -> Vec<(String, bool)> {
        let set = self.scripts();
        if set.digests.is_empty() {
            return Vec::new();
        }
        let Some(project) = self.scripts.project_dir() else {
            return Vec::new();
        };
        let trust = self.scripts.trust();
        let digests = set.digests.clone();
        // Reads the directory and every file in it: not on an async worker.
        // When the reads do not finish in time the files cannot be judged,
        // so every running project script is disabled (fail closed).
        let off = off_worker(cx, move || {
            let found = loader::discover_opened(
                &Places {
                    bundled: &[],
                    user: None,
                    project: Some(project),
                },
                &mut |_| true,
                open_nonblocking,
            );
            let mut off = Vec::new();
            for (name, running) in &digests {
                let now = found
                    .scripts
                    .iter()
                    .find(|f| &f.id.name == name && f.id.source == Source::Project);
                let why = match now {
                    None => Some(true),
                    Some(file) if file.digest() != *running => Some(true),
                    Some(file) => match trust(file) {
                        Verdict::Trusted => None,
                        Verdict::Changed => Some(true),
                        Verdict::Untrusted => Some(false),
                    },
                };
                if let Some(changed) = why {
                    off.push((name.clone(), changed));
                }
            }
            off
        })
        .await
        .unwrap_or_else(|| {
            set.digests
                .keys()
                .map(|name| (name.clone(), true))
                .collect()
        });
        if off.is_empty() {
            return off;
        }
        match self.disable_scripts(cx, &off, bus).await {
            Ok(_) => off,
            Err(e) => {
                tracing::debug!(error = %e, "the trust watcher will try again");
                Vec::new()
            }
        }
    }
}

/// How often [`watch`] looks whether the engine is stopping while it waits
/// for the next look at the files.
const STOP_POLL: Duration = Duration::from_millis(100);

/// The trust watcher: [`super::Lua::trust_tick`] every [`WATCH_PERIOD`]
/// until the engine stops (its shutdown, `Lua::stop`, or the engine gone).
pub async fn watch(cx: &Cx, engine: Weak<EngineCtx>) {
    let stopping =
        |engine: &EngineCtx| engine.shutdown.is_requested() || engine.lua.trust.is_stopped();
    loop {
        let mut waited = Duration::ZERO;
        while waited < WATCH_PERIOD {
            sleep(cx.now(), STOP_POLL).await;
            waited += STOP_POLL;
            if cx.is_cancel_requested() || engine.upgrade().is_none_or(|e| stopping(&e)) {
                return;
            }
        }
        let Some(engine) = engine.upgrade() else {
            return;
        };
        let bus = engine.bus.clone();
        // bn-17me: repeats of refused script sends whose period is over.
        engine.lua.refusals().flush_due();
        // bn-1s43: a followed file's saved change is loaded first, so the
        // look below does not disable it.
        engine.lua.follow_tick(cx, &engine).await;
        engine.lua.trust_tick(cx, Some(&bus)).await;
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use teapot_lua::loader::ScriptFile;
    use teapot_lua::script::{ScriptId, Source};

    use super::{ScriptTrust, Verdict};
    use crate::approval::ApprovalStore;
    use crate::policy_lock::PolicyLock;

    #[test]
    fn a_same_named_file_from_elsewhere_is_never_judged_as_this_projects() {
        // bn-1s43: the key is strict, not the file name joined to this
        // project's directory.
        let tmp = tempfile::tempdir().expect("tmp");
        let here = tmp.path().join("p/.teapot/scripts");
        let there = tmp.path().join("q/.teapot/scripts");
        fs::create_dir_all(&here).expect("dir");
        fs::create_dir_all(&there).expect("dir");
        let trust = ScriptTrust::new(ApprovalStore::new(tmp.path().join("state")), "p1", &here);
        let file = |dir: &std::path::Path| ScriptFile {
            id: ScriptId::new("hook", Source::Project, Some(dir.join("hook.lua"))),
            text: b"return 1".to_vec(),
            modules: Some(Arc::default()),
        };
        trust
            .trust(&PolicyLock::unlocked(), &file(&here))
            .expect("trusted here");
        assert_eq!(trust.verdict(&file(&here)), Verdict::Trusted);
        // The same bytes and name in another directory: not this project's.
        assert_eq!(trust.verdict(&file(&there)), Verdict::Untrusted);
        assert!(trust.key_for(&file(&there)).is_none());
        assert!(trust.trust(&PolicyLock::unlocked(), &file(&there)).is_err());
        // A path that does not resolve at all.
        let nowhere = std::path::PathBuf::from("/nonexistent/.teapot/scripts");
        assert_eq!(trust.verdict(&file(&nowhere)), Verdict::Untrusted);
    }

    use rustix::fs::{CWD, FileType, Mode};

    use super::open_nonblocking;

    #[test]
    fn the_engine_opener_does_not_wait_on_a_fifo_and_does_not_follow_a_link() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fifo = dir.path().join("hook.lua");
        rustix::fs::mknodat(CWD, &fifo, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)
            .expect("mkfifo");
        // With no writer, a plain open would wait here for ever.
        let opened = open_nonblocking(&fifo).expect("opens at once");
        assert!(std::os::unix::fs::FileTypeExt::is_fifo(
            &opened.metadata().expect("fstat").file_type()
        ));
        let real = dir.path().join("real.lua");
        fs::write(&real, "return 1").expect("write");
        let link = dir.path().join("link.lua");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(open_nonblocking(&link).is_err(), "a link is not followed");
        assert!(open_nonblocking(&real).is_ok(), "a regular file opens");
    }
}
