//! Handlers of `macros list|show|remove`, offline and live, from
//! `teapot_store::macros`.
//!
//! Owner: bn-2mm2 (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::macros`.
//!
//! # Engine or not
//!
//! Macro files are plain files in the project, like the script files
//! `scripts list` finds offline, and nothing here needs the engine's state
//! (a macro's last run is the latest `macros run` job row naming it,
//! bn-3v8u, read from `project.db` as `jobs list` reads it). So the
//! same functions serve the engine and the CLI's own process, and the CLI
//! runs them offline when no engine is up.
//!
//! # Hostile files
//!
//! A project can come from someone else. `list` never fails because one file
//! is broken: the file is a row with `status: broken`, a reason word, line
//! and column, and the command succeeds. Every text that comes from a file
//! or a directory (names, messages) is escaped before it goes into a
//! message; the table renderer escapes the cells. The loader refuses a
//! literal credential value, so no output can hold one: a row says which
//! step and field, never the value.

use std::fs;
use std::future::{Future, ready};
use std::io;
use teapot_api::registry::{ArgClass, CommandLine};

use teapot_api::commands::macros::{
    BROKEN, MacroRemoved, MacroRow, MacroShown, MacrosList, MacrosListArgs, MacrosRemove,
    MacrosRemoveArgs, MacrosShow, MacrosShowArgs, StepView, UNVERIFIED, VERIFIED,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply};
use teapot_core::macros::{Macro, Step, check_name};
use teapot_store::export::redact::Redactor;
use teapot_store::macros::{Loaded, MacroDir, MacroError};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::Offline;
use super::macros_run::{LastRun, last_run};
use super::projects::{ProjectCtx, located};
use crate::engine::EngineCtx;

/// Longest message or name a message quotes, in characters.
const CLIP: usize = 300;

/// `text` fit for a message: control characters escaped, clipped.
pub(crate) fn esc(text: &str) -> String {
    // bn-13yf: recorded before it is cut, so a cut never hides a credential
    // from the rules (user information past the cut, half an AWS key).
    let recorded = teapot_api::registry::message_for_record(text);
    let text = recorded.as_str();
    let mut out = String::new();
    for c in text.chars().take(CLIP) {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    if text.chars().count() > CLIP {
        out.push_str("...");
    }
    out
}

fn rfc3339(at: OffsetDateTime) -> Option<String> {
    at.format(&Rfc3339).ok()
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Why a file is broken: the reason word, where, and what.
struct Broken {
    reason: &'static str,
    line: Option<u32>,
    column: Option<u32>,
    message: String,
}

fn describe(error: &MacroError) -> Broken {
    let plain = |reason: &'static str| Broken {
        reason,
        line: None,
        column: None,
        message: esc(&error.to_string()),
    };
    match error {
        MacroError::Syntax {
            line,
            column,
            message,
            ..
        } => Broken {
            reason: "syntax",
            line: Some(count(*line)),
            column: Some(count(*column)),
            message: format!("line {line}, column {column}: {}", esc(message)),
        },
        MacroError::Invalid { problem, .. } => Broken {
            reason: "invalid",
            line: None,
            column: None,
            message: esc(&problem.to_string()),
        },
        MacroError::LiteralSecret { site, .. } => Broken {
            reason: "literal-secret",
            line: None,
            column: None,
            message: format!(
                "{} holds a literal credential value (not shown); {}",
                esc(&site.to_string()),
                teapot_store::macros::LITERAL_FIX
            ),
        },
        MacroError::Link { .. } => plain("link"),
        MacroError::NotRegular { .. } => plain("not-regular"),
        MacroError::Replaced { .. } => plain("replaced"),
        MacroError::TooLarge { .. } => plain("too-large"),
        MacroError::NotUtf8 { .. } => plain("not-utf8"),
        MacroError::BadName(_) => plain("bad-name"),
        _ => plain("io"),
    }
}

const fn status(loaded: &Loaded) -> &'static str {
    if loaded.mac.verified.is_some() {
        VERIFIED
    } else {
        UNVERIFIED
    }
}

fn row(name: &str, result: &Result<Loaded, MacroError>, last: Option<LastRun>) -> MacroRow {
    match result {
        Ok(loaded) => MacroRow {
            name: name.to_owned(),
            status: status(loaded).to_owned(),
            steps: Some(count(loaded.mac.steps.len())),
            state_changing: Some(count(loaded.mac.state_changing_steps().len())),
            // bn-3v8u: the latest `macros run` job of this macro.
            last_run: last.as_ref().map(|l| l.at.clone()),
            last_run_state: last.map(|l| l.state),
            verified_cleared: loaded.verified_cleared,
            reason: None,
            line: None,
            column: None,
            error: None,
        },
        Err(error) => {
            let broken = describe(error);
            MacroRow {
                name: name.to_owned(),
                status: BROKEN.to_owned(),
                steps: None,
                state_changing: None,
                last_run: last.as_ref().map(|l| l.at.clone()),
                last_run_state: last.map(|l| l.state),
                verified_cleared: false,
                reason: Some(broken.reason.to_owned()),
                line: broken.line,
                column: broken.column,
                error: Some(broken.message),
            }
        }
    }
}

/// A directory-level failure: the directory is a link, unreadable, or holds
/// too many files.
fn dir_error(error: &MacroError) -> CommandError {
    CommandError::refused("macros-directory", esc(&error.to_string()))
        .with_fix("teapot projects verify")
}

/// A name that cannot be a macro's, or a macro that is not there.
fn name_error(name: &str, error: &MacroError) -> CommandError {
    match error {
        MacroError::NotFound { .. } => CommandError::usage(
            "no-such-macro",
            format!(
                "there is no macro named `{}`; `macros list` shows the macros",
                esc(name)
            ),
        )
        .with_fix("teapot macros list"),
        MacroError::BadName(why) => CommandError::usage(
            "bad-macro-name",
            format!("`{}` is not a macro name: {}", esc(name), esc(why)),
        )
        .with_fix("teapot macros list"),
        other => dir_error(other),
    }
}

fn list(ctx: &impl ProjectCtx) -> Result<Reply<Vec<MacroRow>>, CommandError> {
    let project = located(ctx)?.dir;
    let dir = MacroDir::of(&project);
    let listed = dir.list(&Redactor::standard()).map_err(|e| dir_error(&e))?;
    // bn-3v8u: one read connection for every row's last run; none when the
    // project has no database yet.
    let conn = teapot_store::open::open_read(&project).ok();
    let rows: Vec<MacroRow> = listed
        .iter()
        .map(|l| row(&l.name, &l.result, last_run(conn.as_ref(), &l.name)))
        .collect();
    let mut reply = Reply::new(rows.clone());
    if rows.is_empty() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "no-macros",
            "no macros: they are the .toml files in .teapot/macros/",
        ));
    }
    for r in rows.iter().filter(|r| r.status == BROKEN) {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "macro-broken",
            format!(
                "{}: {}: {}",
                esc(&r.name),
                r.reason.as_deref().unwrap_or("unreadable"),
                r.error.as_deref().unwrap_or("")
            ),
        ));
    }
    if let Some(first) = rows.iter().find(|r| r.status != BROKEN) {
        reply = reply.next(CommandLine::with_classed(
            "teapot macros show {}",
            &[(ArgClass::Filter, &first.name)],
        ));
    }
    Ok(reply)
}

// ---- show ---------------------------------------------------------------------

fn step_view(index: usize, step: &Step) -> StepView {
    let mut references: Vec<String> = Vec::new();
    for (_, template) in step.templates(index) {
        for reference in template.references() {
            let text = reference.to_string();
            if !references.contains(&text) {
                references.push(text);
            }
        }
    }
    StepView {
        step: count(index + 1),
        method: step.request.method.clone(),
        url: step.request.url.as_str().to_owned(),
        state_changing: step.state_changing,
        compute: step.compute.as_ref().map(|c| c.command.clone()),
        extracts: step
            .extract
            .iter()
            .map(|e| format!("{} <- {} {}", e.name, e.from.name(), e.expr))
            .collect(),
        substitutes: step
            .substitute
            .iter()
            .map(|s| format!("{} = {}", s.at.as_str(), s.value.as_str()))
            .collect(),
        references,
    }
}

fn shown(mac: &Macro, loaded: &Loaded, file: String, last: Option<LastRun>) -> MacroShown {
    let mut references: Vec<String> = Vec::new();
    for (_, reference) in mac.references() {
        let text = reference.to_string();
        if !references.contains(&text) {
            references.push(text);
        }
    }
    let verified_at = mac.verified.as_ref().and_then(|v| rfc3339(v.at));
    // bn-15c9: a macro that names a session's secrets verifies only as that
    // session (`macro-foreign-secret` otherwise). Session names only, never a
    // value: one session is named in the command, several are asked about.
    let mut named: Vec<&str> = mac
        .secret_references()
        .into_iter()
        .map(|(session, _)| session)
        .collect();
    named.dedup();
    let macro_word = teapot_api::shell::word(&mac.name);
    let (verify, why) = match named.as_slice() {
        [] => (
            format!("`teapot macros verify {macro_word}`"),
            String::new(),
        ),
        [one] => (
            format!(
                "`teapot macros verify {macro_word} --session {}`",
                teapot_api::shell::word(one)
            ),
            format!(
                "; the macro names the secrets of session {one}, so it runs only as that session"
            ),
        ),
        many => (
            format!("`teapot macros verify {macro_word} --session SESSION`"),
            format!(
                "; the macro names the secrets of sessions {}; select the session it was made for",
                many.join(", ")
            ),
        ),
    };
    let reason = if mac.verified.is_some() {
        None
    } else if loaded.verified_cleared {
        Some(format!(
            "changed since it was verified; run {verify} again{why}"
        ))
    } else {
        Some(format!(
            "never verified; {verify} runs it and marks it{why}"
        ))
    };
    MacroShown {
        name: mac.name.clone(),
        status: status(loaded).to_owned(),
        verified_at,
        verified_cleared: loaded.verified_cleared,
        reason,
        // bn-3v8u: the latest `macros run` job of this macro.
        last_run: last.as_ref().map(|l| l.at.clone()),
        last_run_state: last.map(|l| l.state),
        step_count: count(mac.steps.len()),
        state_changing: mac.state_changing_steps().into_iter().map(count).collect(),
        references,
        secrets: mac
            .secret_references()
            .into_iter()
            .map(|(session, name)| format!("{session}.{name}"))
            .collect(),
        steps: mac
            .steps
            .iter()
            .enumerate()
            .map(|(i, s)| step_view(i, s))
            .collect(),
        file,
    }
}

/// Loads the macro `name` the way every verb of the group does (bn-211n
/// shares it): a name that is not one or a macro that is not there is a
/// usage error with the fix `macros list`, and a file that cannot be read
/// is a usage error naming the reason, line and column, never a value.
pub(super) fn load_macro(
    ctx: &impl ProjectCtx,
    name: &str,
) -> Result<(MacroDir, Loaded), CommandError> {
    let project = located(ctx)?.dir;
    let dir = MacroDir::of(&project);
    let loaded = dir
        .load(name, &Redactor::standard())
        .map_err(|e| load_error(name, &e))?;
    Ok((dir, loaded))
}

/// A macro that cannot be loaded by name: no such macro or a bad name
/// (exit 1, `teapot macros list`), or a broken file (exit 1,
/// `macro-broken`, with the reason, line and column). bn-3v8u: `macros run`
/// loads with it too.
pub(super) fn load_error(name: &str, error: &MacroError) -> CommandError {
    if matches!(error, MacroError::NotFound { .. } | MacroError::BadName(_)) {
        return name_error(name, error);
    }
    let broken = describe(error);
    let at = match (broken.line, broken.column) {
        (Some(l), Some(c)) => format!(" at line {l}, column {c}"),
        _ => String::new(),
    };
    CommandError::usage(
        "macro-broken",
        format!(
            "macro `{}` cannot be used ({}{at}); {}",
            esc(name),
            broken.reason,
            broken.message
        ),
    )
    .with_fix("teapot macros list")
}

fn show(ctx: &impl ProjectCtx, args: &MacrosShowArgs) -> Result<Reply<MacroShown>, CommandError> {
    let name = args.name.as_str();
    let (dir, loaded) = load_macro(ctx, name)?;
    let file = dir
        .path_of(name)
        .map_or_else(|_| String::new(), |p| esc(&p.display().to_string()));
    // bn-3v8u: the last run.
    let conn = teapot_store::open::open_read(&located(ctx)?.dir).ok();
    let view = shown(&loaded.mac, &loaded, file, last_run(conn.as_ref(), name));
    let mut reply = Reply::new(view.clone());
    if view.status == UNVERIFIED {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "macro-unverified",
            format!(
                "{}: {}",
                esc(name),
                view.reason.as_deref().unwrap_or("not verified")
            ),
        ));
    }
    Ok(reply.next("teapot macros list"))
}

// ---- remove -------------------------------------------------------------------

fn remove(
    ctx: &impl ProjectCtx,
    args: &MacrosRemoveArgs,
) -> Result<Reply<MacroRemoved>, CommandError> {
    let dir = MacroDir::of(&located(ctx)?.dir);
    let name = args.name.as_str();
    check_name(name).map_err(|why| name_error(name, &MacroError::BadName(why)))?;
    let path = dir.path_of(name).map_err(|e| name_error(name, &e))?;
    // Only a regular file directly in the macros directory goes: not the
    // directory when it is a link, not a link (it is left for the person),
    // not anything else.
    match fs::symlink_metadata(dir.dir()) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            return Err(CommandError::refused(
                "macros-directory",
                format!(
                    "{} is not a plain directory; nothing was removed",
                    esc(&dir.dir().display().to_string())
                ),
            )
            .with_fix("teapot projects verify"));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(name_error(
                name,
                &MacroError::NotFound {
                    name: name.to_owned(),
                    path,
                },
            ));
        }
        Err(e) => {
            return Err(CommandError::system(
                "macros-directory",
                esc(&e.to_string()),
            ));
        }
    }
    match fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(CommandError::refused(
                "macro-is-link",
                format!(
                    "{} is a symbolic link, not a macro file; nothing was removed (look at where it points, then delete the link yourself)",
                    esc(&path.display().to_string())
                ),
            )
            .with_fix("teapot macros list"));
        }
        Ok(m) if !m.is_file() => {
            return Err(CommandError::refused(
                "macro-not-regular",
                format!(
                    "{} is not a regular file; nothing was removed",
                    esc(&path.display().to_string())
                ),
            )
            .with_fix("teapot macros list"));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(name_error(
                name,
                &MacroError::NotFound {
                    name: name.to_owned(),
                    path,
                },
            ));
        }
        Err(e) => {
            return Err(CommandError::system(
                "macro-unreadable",
                esc(&e.to_string()),
            ));
        }
    }
    // A macro some session logs in with is never removed: `--yes` confirms
    // a removal, it does not override this, and a dry run reports it.
    let sessions = super::sessions::using_macro(ctx, name)?;
    if let Some(first) = sessions.first() {
        return Err(CommandError::usage(
            "macro-in-use",
            format!(
                "macro {name} is the login of session{} {}; nothing was removed",
                if sessions.len() == 1 { "" } else { "s" },
                sessions.join(", ")
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot sessions set {} --login none",
            &[(ArgClass::Filter, &first)],
        )));
    }
    if !args.dry_run {
        dir.remove(name).map_err(|e| name_error(name, &e))?;
    }
    Ok(Reply::new(MacroRemoved {
        name: name.to_owned(),
        dry_run: args.dry_run,
        file: esc(&path.display().to_string()),
        removed: !args.dry_run,
    })
    .next("teapot macros list"))
}

macro_rules! handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for MacrosList {
            fn run(
                ctx: &$ctx,
                _args: MacrosListArgs,
            ) -> impl Future<Output = Result<Reply<Vec<MacroRow>>, CommandError>> + Send {
                ready(list(ctx))
            }
        }

        impl Handler<$ctx> for MacrosShow {
            fn run(
                ctx: &$ctx,
                args: MacrosShowArgs,
            ) -> impl Future<Output = Result<Reply<MacroShown>, CommandError>> + Send {
                ready(show(ctx, &args))
            }
        }

        impl Handler<$ctx> for MacrosRemove {
            fn run(
                ctx: &$ctx,
                args: MacrosRemoveArgs,
            ) -> impl Future<Output = Result<Reply<MacroRemoved>, CommandError>> + Send {
                ready(remove(ctx, &args))
            }
        }
    };
}

handlers!(Offline);
handlers!(EngineCtx);
