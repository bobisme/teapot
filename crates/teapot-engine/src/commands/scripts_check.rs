//! Handler of `scripts check` (bn-26nu), over `teapot_lua::lint`.
//!
//! Offline and in the engine alike; runs nothing with side effects, even for
//! an untrusted project script: the files are read and their text is
//! analysed, never loaded into a Lua state that runs them.
//!
//! Without targets it checks the scripts a load would take (the user's
//! directory, then the project's, a later script replacing an earlier one of
//! the same name). A target is a script name from those, or a `.lua` file.
//!
//! Owner: bn-26nu. Types: `teapot_api::commands::scripts_check`.

use std::fs::File;
use std::future::{Future, ready};
use std::io::Read as _;
use std::path::Path;

use teapot_api::commands::scripts_check::{
    ScriptFinding, ScriptsCheck, ScriptsCheckArgs, ScriptsChecked, reasons,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply};
use teapot_core::dirs::{self, Env};
use teapot_lua::lint::{self, Severity};
use teapot_lua::loader::discover::{self, MAX_SCRIPT_BYTES, Places};

use super::Offline;
use super::projects::{ProjectCtx, existing};
use crate::engine::EngineCtx;

/// One script to check: its name, where it is, its bytes.
struct Target {
    name: String,
    file: String,
    text: Result<Vec<u8>, String>,
}

/// The places a load looks in, for the user of this process.
fn places(ctx: &impl ProjectCtx) -> Places<'static> {
    let env: Env = std::env::vars_os().collect();
    Places {
        bundled: &[],
        user: dirs::config_dir(&env).ok().map(|d| d.join("scripts")),
        // No project is not an error: only the user's scripts are checked.
        project: existing(ctx).ok().map(|p| p.scripts_dir()),
    }
}

/// Reads `path`, at most [`MAX_SCRIPT_BYTES`].
fn read(path: &Path) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut text = Vec::new();
    file.take(MAX_SCRIPT_BYTES + 1)
        .read_to_end(&mut text)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if text.len() as u64 > MAX_SCRIPT_BYTES {
        return Err(format!(
            "{} is larger than {MAX_SCRIPT_BYTES} bytes",
            path.display()
        ));
    }
    Ok(text)
}

fn looks_like_a_path(target: &str) -> bool {
    target.contains('/') || Path::new(target).extension().is_some_and(|x| x == "lua")
}

fn stem(path: &Path) -> String {
    path.file_stem()
        .map_or_else(|| "script".to_owned(), |s| s.to_string_lossy().into_owned())
}

/// The scripts to check.
fn targets(ctx: &impl ProjectCtx, args: &ScriptsCheckArgs) -> Result<Vec<Target>, CommandError> {
    let found = discover::discover(&places(ctx));
    let mut list: Vec<Target> = Vec::new();
    for script in &found.scripts {
        if !args.targets.is_empty() && !args.targets.contains(&script.id.name) {
            continue;
        }
        let file = script
            .id
            .path
            .as_ref()
            .map_or_else(|| script.id.name.clone(), |p| p.display().to_string());
        list.push(Target {
            name: script.id.name.clone(),
            file,
            text: Ok(script.text.clone()),
        });
    }
    if args.targets.is_empty() {
        // A file that cannot be read is a finding, not a silent gap.
        for (id, error) in &found.problems {
            list.push(Target {
                name: id.name.clone(),
                file: id
                    .path
                    .as_ref()
                    .map_or_else(|| id.name.clone(), |p| p.display().to_string()),
                text: Err(error.message.clone()),
            });
        }
        return Ok(list);
    }
    for target in &args.targets {
        if list.iter().any(|t| t.name == *target) {
            continue;
        }
        let path = Path::new(target);
        if !looks_like_a_path(target) {
            let names: Vec<&str> = found.scripts.iter().map(|s| s.id.name.as_str()).collect();
            let hint = teapot_core::filter::error::nearest(target, names.iter().copied())
                .map_or_else(String::new, |n| format!(" Did you mean `{n}`?"));
            return Err(CommandError::usage(
                reasons::NO_SUCH_SCRIPT,
                format!("no script is named `{}`.{hint}", target.escape_default()),
            )
            .with_fix("teapot scripts list"));
        }
        if !ctx.relative_paths_ok() && !path.is_absolute() {
            return Err(CommandError::usage(
                reasons::ABSOLUTE_PATH_NEEDED,
                format!(
                    "`{}` is relative, and the engine runs in another directory",
                    target.escape_default()
                ),
            )
            .with_fix("teapot scripts check <absolute path>"));
        }
        list.push(Target {
            name: stem(path),
            file: target.clone(),
            text: read(path),
        });
    }
    Ok(list)
}

fn finding(script: &Target, f: &lint::Finding) -> ScriptFinding {
    ScriptFinding {
        script: script.name.clone(),
        file: script.file.clone(),
        line: f.line,
        severity: f.severity.as_str().to_owned(),
        code: f.code.to_owned(),
        message: f.message.clone(),
        detail: f.detail.clone(),
        fix: f.fix.clone(),
    }
}

fn check(
    ctx: &impl ProjectCtx,
    args: &ScriptsCheckArgs,
) -> Result<Reply<ScriptsChecked>, CommandError> {
    let list = targets(ctx, args)?;
    let mut rows = Vec::new();
    let (mut errors, mut warnings, mut bad_scripts) = (0usize, 0usize, 0usize);
    let (mut hooks, mut commands) = (0usize, 0usize);
    for script in &list {
        let report = match &script.text {
            Ok(text) => lint::check(text),
            Err(why) => lint::Report {
                findings: vec![lint::Finding {
                    line: None,
                    severity: Severity::Error,
                    code: "unreadable",
                    message: why.clone(),
                    detail: None,
                    fix: None,
                }],
                ..lint::Report::default()
            },
        };
        errors += report.errors();
        warnings += report.warnings();
        bad_scripts += usize::from(report.errors() > 0);
        hooks += report.hooks;
        commands += report.commands;
        rows.extend(report.findings.iter().map(|f| finding(script, f)));
    }
    let summary = format!(
        "checked {} script{} ({hooks} hook{}, {commands} command{} written out in the source): {errors} error{}, {warnings} warning{}. \
         Nothing was run: names built at run time, helper functions and required modules are not seen, and the shared-state warning is a heuristic",
        list.len(),
        plural(list.len()),
        plural(hooks),
        plural(commands),
        plural(errors),
        plural(warnings),
    );
    let counted = ScriptsChecked {
        errors: u64::try_from(errors).unwrap_or(u64::MAX),
        warnings: u64::try_from(warnings).unwrap_or(u64::MAX),
        findings: rows,
    };
    let mut reply =
        Reply::new(counted).advise(Advice::new(AdviceLevel::Info, "static-check", summary));
    if list.is_empty() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "no-scripts",
            "no scripts found in the user's or the project's script directory; name a file to check it",
        ));
    }
    // bn-339l: no finding is not proof a hook works.
    if errors == 0 && warnings == 0 && !list.is_empty() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "static-only",
            "no findings, but the check is static: a hook can still fail at run time. Load the script (`teapot scripts reload`), send a request through it, then look at `teapot scripts list` (errors, last failure)",
        ));
    }
    if warnings > 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "warnings",
            format!(
                "{warnings} warning{} (they do not fail the check)",
                plural(warnings)
            ),
        ));
    }
    if errors > 0 {
        reply = reply.fail_gate(
            reasons::SCRIPT_ERRORS,
            format!(
                "{errors} error{} in {bad_scripts} script{}",
                plural(errors),
                plural(bad_scripts)
            ),
        );
    }
    Ok(reply)
}

const fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

impl Handler<Offline> for ScriptsCheck {
    fn run(
        ctx: &Offline,
        args: ScriptsCheckArgs,
    ) -> impl Future<Output = Result<Reply<ScriptsChecked>, CommandError>> + Send {
        ready(check(ctx, &args))
    }
}

impl Handler<EngineCtx> for ScriptsCheck {
    fn run(
        ctx: &EngineCtx,
        args: ScriptsCheckArgs,
    ) -> impl Future<Output = Result<Reply<ScriptsChecked>, CommandError>> + Send {
        ready(check(ctx, &args))
    }
}
