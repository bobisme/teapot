//! Handlers of `scripts trust`, `scripts trust --follow` and `scripts
//! untrust` (bn-1s43), over `crate::lua::trust` and `crate::lua::follow`.
//!
//! bn-2o5i wrote the first form: `scripts trust` (level 3 always, with
//! `--dry-run` and `--digest`), `scripts untrust` and `scripts approvals`,
//! with or without an engine. Each reads the project's scripts as the
//! loader does (`teapot_lua::loader::discover_trusted`: the file and every
//! module, once, links refused), so the digest trusted is the digest the
//! loader computes. Every name is checked before anything is recorded. A
//! running engine loads newly trusted scripts at once (a reload) and stops
//! untrusted ones at once (a trust watcher look).
//!
//! bn-1s43 adds, on top:
//!
//! - **What it registers**: `teapot_lua::lint::check` reads the file's
//!   source (the same static read as `scripts check`); nothing of the
//!   script runs to say what it registers.
//! - **The diff summary** of a script that changed since it was trusted,
//!   against the kept text of the revision trusted before ([`texts`], in
//!   the user's state directory, checked against the approved digests) and
//!   made by [`diff`], over the exact bytes the digest covers: the same
//!   bytes `--digest` pins and the same bytes recorded.
//! - **Level 2 for a re-trust** (`--changed`, `--yes` works off a terminal),
//!   only when all of these hold for every script named, checked before
//!   anything is recorded: an earlier revision was trusted at this path in
//!   this project (a person did that, at level 3, at least once); its text
//!   is kept and its digest is still approved; the diff is complete (every
//!   changed line shown whole and plain); and `--digest` pins the digest
//!   that diff was made against now. Otherwise exit 4 and the level-3 form.
//!   A level-3 trust keeps working for a re-trust as well.
//! - **`--follow`** (level 3, running engine only): `crate::lua::follow`.
//!
//! Owner: bn-1s43 (bn-2o5i: the first form). Types:
//! `teapot_api::commands::scripts_trust`.

mod diff;
mod texts;

use std::future::{Future, ready};
use std::path::PathBuf;
use teapot_api::registry::{ArgClass, CommandLine};

use crate::text::display_safe;
use asupersync::Cx;
use teapot_api::commands::scripts::ScriptRow;
use teapot_api::commands::scripts_trust::{
    ApprovalRow, DiffSummary, ScriptsApprovals, ScriptsTrust, ScriptsTrustArgs, ScriptsUntrust,
    ScriptsUntrustArgs, TrustRow,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, NoArgs, Reply};
use teapot_core::dirs::{self, Env};
use teapot_lua::loader::discover::{EXTENSION, check_name};
use teapot_lua::loader::{Discovered, Places, ScriptFile, discover_opened};
use teapot_store::open;

use super::Offline;
use super::pass::PassCtx;
use super::projects::existing;
use crate::approval::{ApprovalError, ApprovalStore};
use crate::engine::EngineCtx;
use crate::lua::trust::{ScriptTrust, Verdict};
use crate::policy_lock::PolicyLock;
use texts::{Kept, Texts};

/// First lines shown of a script.
const FIRST_LINES: usize = 8;

/// Longest first line shown, in characters.
const LINE_MAX: usize = 160;

/// What the trust handlers need beyond [`PassCtx`].
trait TrustCtx: PassCtx {
    /// The project's script trust and its scripts directory.
    fn script_trust(&self) -> Result<(ScriptTrust, PathBuf), CommandError>;

    /// The policy lock the approval store judges by.
    fn policy(&self) -> PolicyLock;

    /// Trust changed: put it in force. Offline there is nothing to tell.
    fn trust_changed(&self, _trusted: bool) -> impl Future<Output = Option<Advice>> + Send {
        async { None }
    }

    /// bn-1s43: follows the scripts `(name, approval key)` until the engine
    /// stops. Only a running engine can; offline it is refused.
    ///
    /// # Errors
    ///
    /// Offline: exit 2, `engine-not-running`.
    fn follow(&self, _files: &[(String, String)]) -> Result<(), CommandError> {
        Err(CommandError::system(
            "engine-not-running",
            "--follow is held by a running engine until it stops, and no engine runs for this project; nothing was trusted",
        )
        .with_fix("teapot proxy start"))
    }

    /// bn-1s43: whether the running engine follows `name`.
    fn followed(&self, _name: &str) -> bool {
        false
    }

    /// bn-1s43: stops following `name`; whether it was followed.
    fn unfollow(&self, _name: &str) -> bool {
        false
    }
}

impl TrustCtx for Offline {
    fn script_trust(&self) -> Result<(ScriptTrust, PathBuf), CommandError> {
        let env: Env = std::env::vars_os().collect();
        let state = dirs::state_dir(&env).map_err(|e| {
            CommandError::system(
                "state-dir-unknown",
                format!("cannot find the state directory: {e}"),
            )
            .with_fix("set HOME or XDG_STATE_HOME")
        })?;
        let dir = existing(self)?;
        let conn = open::open_read(&dir).map_err(|e| {
            CommandError::system("project-unreadable", e.to_string())
                .with_fix("teapot projects verify")
        })?;
        let id = open::project_id(&conn).map_err(|e| {
            CommandError::system("project-unreadable", e.to_string())
                .with_fix("teapot projects verify")
        })?;
        let scripts = dir.scripts_dir();
        Ok((
            ScriptTrust::new(ApprovalStore::new(state), id.to_string(), &scripts),
            scripts,
        ))
    }

    fn policy(&self) -> PolicyLock {
        // A locked engine's marker is checked through `lock_status`.
        PolicyLock::unlocked()
    }
}

/// The trust check of an offline process, for `scripts list` (bn-2o5i);
/// `None` when the project or its approval store cannot be read.
pub(super) fn offline_trust(ctx: &Offline) -> Option<crate::lua::loader::TrustCheck> {
    ctx.script_trust().ok().map(|(trust, _)| trust.check())
}

impl TrustCtx for EngineCtx {
    fn script_trust(&self) -> Result<(ScriptTrust, PathBuf), CommandError> {
        let scripts = self.project.scripts_dir();
        Ok((
            ScriptTrust::new(
                (*self.approvals).clone(),
                self.project_id.to_string(),
                &scripts,
            ),
            scripts,
        ))
    }

    fn policy(&self) -> PolicyLock {
        self.policy.clone()
    }

    fn follow(&self, files: &[(String, String)]) -> Result<(), CommandError> {
        if self.policy.is_locked() {
            return Err(approval_error(&ApprovalError::PolicyLocked));
        }
        for (name, key) in files {
            self.lua.follow().add(name, key.clone());
        }
        Ok(())
    }

    fn followed(&self, name: &str) -> bool {
        self.lua.follow().is_followed(name)
    }

    fn unfollow(&self, name: &str) -> bool {
        self.lua.follow().remove(name)
    }

    async fn trust_changed(&self, trusted: bool) -> Option<Advice> {
        let Some(cx) = Cx::current() else {
            return Some(reload_advice("the engine could not reload now"));
        };
        if trusted {
            match self.lua.reload_scripts(&cx, Some(&self.bus)).await {
                Ok(_) => None,
                Err(e) => Some(reload_advice(&e.to_string())),
            }
        } else {
            self.lua.trust_tick(&cx, Some(&self.bus)).await;
            None
        }
    }
}

fn reload_advice(why: &str) -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        "reload-needed",
        format!("trust was recorded, but the running engine did not reload ({why})"),
    )
    .with_command("teapot scripts reload")
}

fn approval_error(error: &ApprovalError) -> CommandError {
    match error {
        ApprovalError::PolicyLocked => {
            CommandError::refused("policy-locked", error.to_string()).with_fix("teapot proxy stop")
        }
        _ => {
            CommandError::system("approval-not-saved", error.to_string()).with_fix("teapot doctor")
        }
    }
}

/// The project's scripts as the loader reads them, every one taken.
fn read_scripts(dir: PathBuf) -> Discovered {
    discover_opened(
        &Places {
            bundled: &[],
            user: None,
            project: Some(dir),
        },
        &mut |_| true,
        crate::lua::trust::open_nonblocking,
    )
}

/// The names of `args`, checked, without repeats.
fn names(given: &[String]) -> Result<Vec<String>, CommandError> {
    if given.is_empty() {
        return Err(CommandError::usage(
            "no-script-named",
            "name the project scripts (the file names in .teapot/scripts/ without .lua)",
        )
        .with_fix("teapot scripts list"));
    }
    let mut out: Vec<String> = Vec::with_capacity(given.len());
    for name in given {
        let name = name.strip_suffix(".lua").unwrap_or(name);
        check_name(name).map_err(|why| CommandError::usage("bad-script-name", why))?;
        if !out.iter().any(|n| n == name) {
            out.push(name.to_owned());
        }
    }
    Ok(out)
}

/// The script `name` as read, or why it cannot be trusted.
fn find<'a>(found: &'a Discovered, name: &str) -> Result<&'a ScriptFile, CommandError> {
    if let Some(file) = found.scripts.iter().find(|f| f.id.name == name) {
        return Ok(file);
    }
    if let Some((_, error)) = found
        .problems
        .iter()
        .find(|(id, _)| id.name == name || id.name == "project")
    {
        return Err(CommandError::usage(
            "script-unreadable",
            format!(
                "project script `{name}` cannot be trusted: {}",
                display_safe(&error.message)
            ),
        )
        .with_fix("teapot scripts list"));
    }
    Err(CommandError::usage(
        "no-such-script",
        format!("there is no project script `{name}` (.teapot/scripts/{name}.{EXTENSION})"),
    )
    .with_fix("teapot scripts list"))
}

const fn state_word(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Trusted => "trusted",
        Verdict::Untrusted => "untrusted",
        Verdict::Changed => "changed",
    }
}

/// A row for `file` as read.
fn row(file: &ScriptFile, change: &str, verdict: Verdict) -> TrustRow {
    let text = String::from_utf8_lossy(&file.text);
    let first_lines = text
        .lines()
        .take(FIRST_LINES)
        .map(|line| {
            let line: String = line.chars().take(LINE_MAX).collect();
            display_safe(&line).into_owned()
        })
        .collect();
    TrustRow {
        name: file.id.name.clone(),
        change: change.to_owned(),
        state: state_word(verdict).to_owned(),
        digest: file.digest().to_hex(),
        size: file.size(),
        modules: file.modules.as_ref().map_or(0, |m| m.len() as u64),
        path: file.id.path.as_deref().map_or_else(String::new, |p| {
            display_safe(&p.to_string_lossy()).into_owned()
        }),
        first_lines,
        lines: text.lines().count() as u64,
        level: 0,
        level_note: None,
        diff: None,
        registers: Vec::new(),
        followed: false,
        preview: Vec::new(),
    }
}

/// What `scripts trust` says of one script beyond its file (bn-1s43).
struct Look {
    verdict: Verdict,
    /// 0 (nothing to trust), 2 or 3.
    level: u8,
    level_note: Option<String>,
    diff: Option<DiffSummary>,
    registers: Vec<String>,
}

/// The kept text of the revision of `file` trusted before, when its
/// digest is still approved for this path (so it is a revision a person
/// trusted, whatever the file in the state directory says).
fn trusted_before(trust: &ScriptTrust, store: &Texts, file: &ScriptFile) -> Option<(String, Kept)> {
    let key = trust.key_for(file)?;
    let kept = store.kept(trust.project_id(), &key)?;
    let digest = kept.digest_as(file);
    let name = file.id.path.as_deref()?.file_name()?.to_str()?;
    let approved = trust.approved(name).ok()?;
    approved.contains(&digest).then_some((digest, kept))
}

/// The diff of `file` against `kept`, file by file.
fn diff_of(against: String, kept: &Kept, file: &ScriptFile) -> DiffSummary {
    let script_name = file
        .id
        .path
        .as_deref()
        .and_then(|p| p.file_name())
        .map_or_else(
            || file.id.name.clone(),
            |n| n.to_string_lossy().into_owned(),
        );
    let now = file.modules.as_deref();
    let mut names: Vec<&str> = kept.modules.keys().map(String::as_str).collect();
    names.extend(now.into_iter().flatten().map(|(k, _)| k.as_str()));
    names.sort_unstable();
    names.dedup();
    let mut sides = Vec::with_capacity(names.len() + 1);
    sides.push(diff::Side {
        name: &script_name,
        old: Some(&kept.text),
        new: Some(&file.text),
    });
    for name in names {
        sides.push(diff::Side {
            name,
            old: kept.modules.get(name).map(Vec::as_slice),
            new: now.and_then(|m| m.get(name)).map(Vec::as_slice),
        });
    }
    diff::summary(against, &sides)
}

fn look(trust: &ScriptTrust, store: &Texts, file: &ScriptFile) -> Look {
    let verdict = trust.verdict(file);
    let registers = teapot_lua::lint::check(&file.text).registered;
    let mut out = Look {
        verdict,
        level: 3,
        level_note: None,
        diff: None,
        registers,
    };
    match verdict {
        Verdict::Trusted => out.level = 0,
        Verdict::Untrusted => {
            out.level_note = Some(
                "never trusted in this project at this path: a person trusts it at a terminal"
                    .to_owned(),
            );
        }
        Verdict::Changed => {
            let Some((against, kept)) = trusted_before(trust, store, file) else {
                out.level_note = Some(
                    "no text of the revision trusted before is kept, so no diff can be shown: a person trusts it at a terminal"
                        .to_owned(),
                );
                return out;
            };
            let diff = diff_of(against, &kept, file);
            if file.size() > texts::MAX_TEXT {
                out.level_note = Some(format!(
                    "it is larger than {} KiB, so no diff is kept for it: a person trusts it at a terminal",
                    texts::MAX_TEXT / 1024
                ));
            } else if diff.complete {
                out.level = 2;
            } else {
                out.level_note = Some(format!(
                    "the diff is not shown in full (more than {} changed lines, a line longer than {} characters, or characters other than printable ASCII); a person reads the file and trusts it at a terminal",
                    diff::SHOWN_MAX,
                    diff::LINE_MAX
                ));
            }
            out.diff = Some(diff);
        }
    }
    out
}

/// `row` with what `look` found. `follow`: the call is `--follow`.
fn looked(mut row: TrustRow, look: Look, followed: bool, follow: bool) -> TrustRow {
    row.level = look.level;
    row.level_note = look.level_note;
    row.diff = look.diff;
    row.registers = look.registers;
    row.followed = followed;
    row.preview = preview(&row, follow);
    row
}

/// What a person reads before trusting `row` (every part is already
/// escaped and bounded; see the fields).
fn preview(row: &TrustRow, follow: bool) -> Vec<String> {
    let mut out = vec![
        format!("project script {}: {}", row.name, row.path),
        format!(
            "  digest {}  {} bytes  {} module files  {} lines",
            row.digest, row.size, row.modules, row.lines
        ),
        // bn-339l: a person who runs sha256sum on the file gets another digest.
        "  the digest covers the script and every module it can require, so it is not the sha256sum of the file"
            .to_owned(),
    ];
    if row.registers.is_empty() {
        out.push(
            "  registers: nothing written out in the source (names built at run time are not seen)"
                .to_owned(),
        );
    } else {
        out.push(format!(
            "  registers (read from the source, not run): {}",
            row.registers.join("; ")
        ));
    }
    match (&row.diff, row.state.as_str()) {
        (Some(diff), _) => {
            out.push(format!(
                "  changed since trusted ({}); {} added, {} removed, in {} files{}",
                diff.against,
                diff.added,
                diff.removed,
                diff.files,
                if diff.complete {
                    ""
                } else {
                    "; NOT shown in full: read the file"
                }
            ));
            out.extend(diff.lines.iter().map(|l| format!("    {l}")));
        }
        (None, "trusted") => out.push("  already trusted at this digest".to_owned()),
        (None, state) => {
            out.push(if state == "changed" {
                "  changed since trusted; no text of the revision before is kept, so no diff: read the file. First lines:".to_owned()
            } else {
                "  never trusted here. First lines:".to_owned()
            });
            out.extend(row.first_lines.iter().map(|l| format!("    {l}")));
            if row.lines > row.first_lines.len() as u64 {
                out.push(format!(
                    "    ... {} more lines: read the whole file before you trust it",
                    row.lines - row.first_lines.len() as u64
                ));
            }
        }
    }
    if follow {
        out.push("  --follow: every saved change of this file, and of the modules its digest covers, will be trusted and loaded by the running engine until it stops; nothing is stored".to_owned());
    }
    out
}

/// Keeps the text of `file`, just trusted, for the next re-trust's diff; a
/// warning when it cannot.
fn keep_text(trust: &ScriptTrust, store: &Texts, file: &ScriptFile) -> Option<Advice> {
    let key = trust.key_for(file)?;
    match store.keep(trust.project_id(), &key, file) {
        Ok(true) => None,
        Ok(false) => Some(Advice::new(
            AdviceLevel::Info,
            "no-diff-next-time",
            format!(
                "{} is larger than {} KiB, so its text is not kept: when it changes, a person trusts it again at a terminal",
                display_safe(&file.id.name),
                texts::MAX_TEXT / 1024
            ),
        )),
        Err(e) => Some(Advice::new(
            AdviceLevel::Warn,
            "text-not-kept",
            format!(
                "{} is trusted, but its text could not be kept for the next diff ({e}); when it changes, a person trusts it again at a terminal",
                display_safe(&file.id.name)
            ),
        )),
    }
}

/// The note `scripts list` gives a project script the engine follows.
pub const FOLLOWED_NOTE: &str = "followed: each saved change is trusted and loaded until the engine stops (scripts trust --follow)";

/// bn-1s43: marks the rows of the scripts the engine follows, for
/// `scripts list`.
pub(super) fn mark_followed(ctx: &EngineCtx, rows: &mut [ScriptRow]) {
    for row in rows.iter_mut().filter(|r| r.source == "project") {
        if ctx.lua.follow().is_followed(&row.name) {
            row.note = Some(row.note.take().map_or_else(
                || FOLLOWED_NOTE.to_owned(),
                |note| format!("{note}; {FOLLOWED_NOTE}"),
            ));
        }
    }
}

/// The fix that shows what trusting `wanted` would do: `teapot scripts trust
/// NAME... --dry-run`, each name one quoted word.
fn dry_run_fix(wanted: &[String]) -> CommandLine {
    wanted
        .iter()
        .fold(CommandLine::fixed("teapot scripts trust"), |line, name| {
            line.with_tail_classed("{}", &[(ArgClass::Filter, name)])
        })
        .with_tail("--dry-run")
}

async fn trust<C: TrustCtx>(
    ctx: &C,
    args: ScriptsTrustArgs,
) -> Result<Reply<Vec<TrustRow>>, CommandError> {
    // bn-1s43: a dry run records nothing, so a locked engine answers it.
    let locked = ctx.lock_status().locked || ctx.policy().is_locked();
    if locked && !args.dry_run {
        return Err(approval_error(&ApprovalError::PolicyLocked));
    }
    if args.follow && args.changed {
        return Err(CommandError::usage(
            "follow-with-changed",
            "--follow and --changed do not go together: --follow trusts every saved change until the engine stops (level 3), --changed re-trusts one change you read (level 2)",
        )
        .with_fix("teapot scripts trust --help"));
    }

    let wanted = names(&args.names)?;
    let pinned = pins(&args.digest)?;
    if args.changed && !args.dry_run && pinned.is_empty() {
        return Err(CommandError::usage(
            "digest-required",
            "--changed re-trusts exactly the revision whose diff you read: give its --digest from --dry-run; nothing was trusted",
        )
        .with_fix(dry_run_fix(&wanted)));
    }
    let (store, dir) = ctx.script_trust()?;
    let kept = Texts::new(&store.state_dir());
    let found = read_scripts(dir);
    // Every name is checked before anything is recorded.
    let mut files = Vec::with_capacity(wanted.len());
    // bn-21o9: pins are one per name, in the order of the names (as the
    // look at a terminal and the dry run's `next` give them): each pins the
    // digest of its own script. As a set, two files swapped between the
    // look and the phrase would each match the other's pin and be trusted
    // under a name the person never saw them under.
    if !pinned.is_empty() && pinned.len() != wanted.len() {
        let form = wanted.iter().fold(String::new(), |mut out, name| {
            use std::fmt::Write as _;
            let _ = write!(out, " --digest <{name}>");
            out
        });
        return Err(CommandError::usage(
            "digest-per-name",
            format!(
                "give one --digest per script name, in the order of the names ({} names, {} digests); `teapot scripts trust {}{form}`; nothing was trusted",
                wanted.len(),
                pinned.len(),
                teapot_api::shell::line(&wanted),
            ),
        )
        .with_fix(dry_run_fix(&wanted)));
    }
    for (at, name) in wanted.iter().enumerate() {
        let file = find(&found, name)?;
        let digest = file.digest().to_hex();
        let pin_ok = pinned.get(at).is_none_or(|pin| *pin == digest);
        if !pin_ok {
            return Err(CommandError::usage(
                "digest-changed",
                format!(
                    "project script `{name}` is not at the digest you gave: it is {digest} now, so it changed since you looked; nothing was trusted"
                ),
            )
            .with_fix(CommandLine::with_classed("teapot scripts trust {} --dry-run", &[(ArgClass::Filter, &name)])));
        }
        files.push((file, look(&store, &kept, file)));
    }
    if args.dry_run {
        return Ok(dry_run(ctx, &wanted, files, locked, args.follow));
    }
    if args.changed {
        for (file, look) in &files {
            refuse_level_two(&file.id.name, look)?;
        }
    }
    if args.follow {
        return start_following(ctx, &store, &wanted, files).await;
    }
    let mut rows = Vec::with_capacity(files.len());
    let mut advice = Vec::new();
    let mut recorded = false;
    for (file, look) in files {
        let verdict = look.verdict;
        let change = if verdict == Verdict::Trusted {
            // Trusted before kept texts existed, or another revision is
            // kept: keep this one, the base of the next diff.
            let current = file.digest().to_hex();
            if trusted_before(&store, &kept, file).is_none_or(|(d, _)| d != current) {
                advice.extend(keep_text(&store, &kept, file));
            }
            "already-trusted"
        } else {
            store
                .trust(&ctx.policy(), file)
                .map_err(|e| approval_error(&e))?;
            advice.extend(keep_text(&store, &kept, file));
            recorded = true;
            "trusted"
        };
        let followed = ctx.followed(&file.id.name);
        rows.push(looked(row(file, change, verdict), look, followed, false));
    }
    let mut reply = Reply::new(rows);
    for a in advice {
        reply = reply.advise(a);
    }
    if recorded && let Some(advice) = ctx.trust_changed(true).await {
        reply = reply.advise(advice);
    }
    Ok(reply.next("teapot scripts list"))
}

/// `--follow`: the running engine trusts and loads each saved change of
/// the named files until it stops.
async fn start_following<C: TrustCtx>(
    ctx: &C,
    store: &ScriptTrust,
    wanted: &[String],
    files: Vec<(&ScriptFile, Look)>,
) -> Result<Reply<Vec<TrustRow>>, CommandError> {
    let mut follow = Vec::with_capacity(files.len());
    for (file, _) in &files {
        let key = store.key_for(file).ok_or_else(|| {
            CommandError::usage(
                "script-unreadable",
                format!(
                    "project script `{}` has a path that cannot be named, so it cannot be followed",
                    display_safe(&file.id.name)
                ),
            )
        })?;
        follow.push((file.id.name.clone(), key));
    }
    ctx.follow(&follow)?;
    let rows: Vec<TrustRow> = files
        .into_iter()
        .map(|(file, look)| {
            let verdict = look.verdict;
            looked(row(file, "following", verdict), look, true, true)
        })
        .collect();
    let mut reply = Reply::new(rows);
    if let Some(advice) = ctx.trust_changed(true).await {
        reply = reply.advise(advice);
    }
    Ok(reply
        .advise(Advice::new(
            AdviceLevel::Warn,
            "following",
            format!(
                "the running engine now trusts and loads every saved change of {} (the script files at these paths and the modules their digest covers) until it stops; nothing is stored, so after a restart a changed file is untrusted again; stop following with `teapot scripts untrust <name>` or by stopping the engine",
                wanted.join(", ")
            ),
        ))
        .next("teapot scripts list"))
}

/// The `--digest` pins, checked and lower-cased.
fn pins(given: &[String]) -> Result<Vec<String>, CommandError> {
    given
        .iter()
        .map(|d| {
            if teapot_lua::Digest::from_hex(d).is_none() {
                return Err(CommandError::usage(
                    "bad-digest",
                    format!(
                        "`{}` is not a digest (64 hex digits, from --dry-run)",
                        display_safe(d)
                    ),
                ));
            }
            Ok(d.to_ascii_lowercase())
        })
        .collect()
}

/// Refuses a `--changed` (level 2) trust of a script that is not a
/// re-trust with a diff shown in full.
fn refuse_level_two(name: &str, look: &Look) -> Result<(), CommandError> {
    let name = display_safe(name);
    match (look.verdict, look.level) {
        (Verdict::Trusted, _) | (Verdict::Changed, 2) => Ok(()),
        (Verdict::Untrusted, _) => Err(CommandError::refused(
            "first-trust-needs-a-person",
            format!(
                "project script `{name}` was never trusted in this project at this path, so --changed cannot trust it: a person trusts a script the first time, at a terminal; nothing was trusted"
            ),
        )
        .with_fix(CommandLine::with_classed("teapot scripts trust {} --dry-run", &[(ArgClass::Filter, &name)]))),
        (Verdict::Changed, _) => Err(CommandError::refused(
            "re-trust-needs-a-person",
            format!(
                "project script `{name}` cannot be re-trusted with --changed: {}; nothing was trusted",
                look.level_note.as_deref().unwrap_or("its diff is not shown in full")
            ),
        )
        .with_fix(CommandLine::with_classed("teapot scripts trust {} --dry-run", &[(ArgClass::Filter, &name)]))),
    }
}

/// The reply of `--dry-run`: the rows, and the command that trusts exactly
/// what was shown, at the level it needs.
fn dry_run<C: TrustCtx>(
    ctx: &C,
    wanted: &[String],
    files: Vec<(&ScriptFile, Look)>,
    locked: bool,
    follow: bool,
) -> Reply<Vec<TrustRow>> {
    let rows: Vec<TrustRow> = files
        .into_iter()
        .map(|(file, look)| {
            let verdict = look.verdict;
            let change = if verdict == Verdict::Trusted {
                "already-trusted"
            } else {
                "would-trust"
            };
            let followed = ctx.followed(&file.id.name);
            looked(row(file, change, verdict), look, followed, follow)
        })
        .collect();
    let pins: Vec<String> = rows
        .iter()
        .map(|r| format!("--digest {}", r.digest))
        .collect();
    let level_two = rows.iter().all(|r| r.level != 3) && rows.iter().any(|r| r.level == 2);
    let mut reply = Reply::new(rows).advise(Advice::new(
        AdviceLevel::Info,
        "dry-run",
        "nothing was trusted; read each file (and each diff) before trusting it; what a script registers is read from its source, not run, and does not see names built at run time or code in its modules",
    ));
    if locked {
        return reply
            .advise(Advice::new(
                AdviceLevel::Warn,
                "policy-locked",
                "the policy is locked, so nothing can be trusted until the engine is stopped and started again",
            ))
            .next(FIX_LOCKED);
    }
    if level_two {
        reply = reply
            .advise(Advice::new(
                AdviceLevel::Info,
                "re-trust",
                "each script changed since it was trusted and its whole diff is shown: --changed re-trusts exactly these digests at level 2 (--yes off a terminal)",
            ))
            .next(trust_line(wanted, &pins, true));
    } else {
        reply = reply.next(trust_line(wanted, &pins, false));
    }
    reply
}

/// What a dry run on a locked engine suggests.
const FIX_LOCKED: &str = "teapot proxy stop";

async fn untrust<C: TrustCtx>(
    ctx: &C,
    args: ScriptsUntrustArgs,
) -> Result<Reply<Vec<TrustRow>>, CommandError> {
    let wanted = names(&args.names)?;
    let (store, dir) = ctx.script_trust()?;
    let kept = Texts::new(&store.state_dir());
    let found = read_scripts(dir);
    let mut rows = Vec::with_capacity(wanted.len());
    let mut withdrew = false;
    for name in &wanted {
        let file = found.scripts.iter().find(|f| &f.id.name == name);
        // bn-1s43: following stops first, so the verdict is the store's.
        let unfollowed = ctx.unfollow(name);
        let verdict = file.map_or(Verdict::Untrusted, |f| store.verdict(f));
        let file_name = format!("{name}.{EXTENSION}");
        let removed = store.untrust(&file_name).map_err(|e| approval_error(&e))?;
        if let Some(key) = store.key(&file_name) {
            kept.forget(store.project_id(), &key);
        }
        let removed = removed + usize::from(unfollowed);
        withdrew |= removed > 0;
        let change = if removed > 0 {
            "untrusted"
        } else {
            "not-trusted"
        };
        rows.push(file.map_or_else(
            || TrustRow {
                name: name.clone(),
                change: change.to_owned(),
                state: state_word(verdict).to_owned(),
                digest: String::new(),
                size: 0,
                modules: 0,
                path: String::new(),
                first_lines: Vec::new(),
                lines: 0,
                level: 0,
                level_note: None,
                diff: None,
                registers: Vec::new(),
                followed: false,
                preview: Vec::new(),
            },
            |f| TrustRow {
                first_lines: Vec::new(),
                ..row(f, change, verdict)
            },
        ));
    }
    if withdrew {
        let _ = ctx.trust_changed(false).await;
    }
    Ok(Reply::new(rows).next("teapot scripts approvals"))
}

fn approvals<C: TrustCtx>(ctx: &C) -> Result<Reply<Vec<ApprovalRow>>, CommandError> {
    let (store, dir) = ctx.script_trust()?;
    let found = read_scripts(dir);
    let listed = store.listing().map_err(|e| approval_error(&e))?;
    let mut rows = Vec::new();
    for item in listed {
        let name = std::path::Path::new(&item.path)
            .file_stem()
            .map_or_else(String::new, |s| s.to_string_lossy().into_owned());
        let now = found
            .scripts
            .iter()
            .find(|f| f.id.name == name)
            .map(|f| f.digest().to_hex());
        for digest in item.digests {
            let state = match &now {
                None => "missing",
                Some(d) if *d == digest => "current",
                Some(_) => "old",
            };
            rows.push(ApprovalRow {
                name: display_safe(&name).into_owned(),
                state: state.to_owned(),
                digest,
                path: display_safe(&item.path).into_owned(),
            });
        }
    }
    Ok(Reply::new(rows).next("teapot scripts list"))
}

macro_rules! trust_handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for ScriptsTrust {
            async fn run(
                ctx: &$ctx,
                args: ScriptsTrustArgs,
            ) -> Result<Reply<Vec<TrustRow>>, CommandError> {
                trust(ctx, args).await
            }
        }

        impl Handler<$ctx> for ScriptsUntrust {
            async fn run(
                ctx: &$ctx,
                args: ScriptsUntrustArgs,
            ) -> Result<Reply<Vec<TrustRow>>, CommandError> {
                untrust(ctx, args).await
            }
        }

        impl Handler<$ctx> for ScriptsApprovals {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<Vec<ApprovalRow>>, CommandError>> + Send {
                ready(approvals(ctx))
            }
        }
    };
}

trust_handlers!(Offline);
trust_handlers!(EngineCtx);

/// `teapot scripts trust` with the names and then the pins, each word recorded
/// and quoted of its own; `--changed` between them at level 2.
fn trust_line(wanted: &[String], pins: &[String], changed: bool) -> CommandLine {
    let mut line = CommandLine::fixed("teapot scripts trust");
    for word in wanted {
        line = line.with_tail_classed("{}", &[(ArgClass::Filter, word)]);
    }
    if changed {
        line = line.with_tail("--changed");
    }
    // A pin is the flag and its digest (`--digest HEX`): word by word.
    for word in pins.iter().flat_map(|pin| pin.split(' ')) {
        line = line.with_tail_classed("{}", &[(ArgClass::Filter, &word)]);
    }
    line
}
