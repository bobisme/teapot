//! Handler of `scripts new` (bn-2wv9), from `teapot_lua::templates`.
//!
//! Offline and in the engine alike. Writes `<dir>/<name>.lua` with
//! `create_new`, so an existing file (or a symlink planted there) is never
//! overwritten or followed; the file is owner-only (0600), like the rest of
//! a project. The directory is the user's script directory, or the
//! project's with `in_project`.
//!
//! Owner: bn-2wv9. Types: `teapot_api::commands::scripts_new`.

use std::fs::{self, OpenOptions};
use std::future::{Future, ready};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;
use teapot_api::registry::{ArgClass, CommandLine};

use teapot_api::commands::scripts_new::{NewScript, ScriptsNew, ScriptsNewArgs, reasons};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply};
use teapot_core::dirs::{self, Env};
use teapot_lua::templates::{self, Kind, KindError};

use super::Offline;
use super::projects::{ProjectCtx, default_in_use, existing};
use crate::engine::EngineCtx;

fn directory(ctx: &impl ProjectCtx, in_project: bool) -> Result<PathBuf, CommandError> {
    if in_project {
        return Ok(existing(ctx)?.scripts_dir());
    }
    let env: Env = std::env::vars_os().collect();
    dirs::config_dir(&env)
        .map(|d| d.join("scripts"))
        .map_err(|e| {
            CommandError::usage(
                reasons::NO_DIRECTORY,
                format!("cannot find the user's config directory: {e}"),
            )
            .with_fix("teapot scripts new hook my-hook --in-project")
        })
}

fn new_script(
    ctx: &impl ProjectCtx,
    args: &ScriptsNewArgs,
) -> Result<Reply<NewScript>, CommandError> {
    let kind = Kind::parse(&args.kind).map_err(|e| match e {
        KindError::Unknown(_) => CommandError::usage(reasons::UNKNOWN_KIND, e.to_string())
            .with_fix("teapot scripts new --help"),
    })?;
    let name = args.name.as_deref().unwrap_or_else(|| kind.default_name());
    let text = templates::render(kind, name).map_err(|why| {
        CommandError::usage(reasons::BAD_NAME, why).with_fix(CommandLine::with_classed(
            "teapot scripts new {} {}",
            &[
                (ArgClass::Filter, &kind.as_str()),
                (ArgClass::Filter, &kind.default_name()),
            ],
        ))
    })?;
    let dir = directory(ctx, args.in_project)?;
    let path = dir.join(format!("{name}.lua"));
    let shown = path.display().to_string();
    // Refuse before creating the directory; `create_new` below is the real
    // guard against a race.
    let exists = fs::symlink_metadata(&path).is_ok();
    if exists {
        return Err(exists_error(name, kind, &shown));
    }
    if !args.dry_run {
        fs::create_dir_all(&dir).map_err(|e| write_error(&shown, &e))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    exists_error(name, kind, &shown)
                } else {
                    write_error(&shown, &e)
                }
            })?;
        file.write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| write_error(&shown, &e))?;
    }
    let mut reply = Reply::new(NewScript {
        name: name.to_owned(),
        kind: kind.as_str().to_owned(),
        source: if args.in_project { "project" } else { "user" }.to_owned(),
        file: shown.clone(),
        bytes: text.len() as u64,
        needs_trust: args.in_project,
        dry_run: args.dry_run,
    });
    if args.dry_run {
        return Ok(reply.advise(Advice::new(
            AdviceLevel::Info,
            "dry-run",
            format!("would write {shown}; nothing was written"),
        )));
    }
    // bn-339l: say when the file went to the default project. bn-20av: the
    // CLI adds the `--project` the printed commands then need.
    let why = if args.in_project && default_in_use(ctx) {
        " (the default project: no .teapot directory at or above the working directory)"
    } else {
        ""
    };
    reply = reply.advise(Advice::new(
        AdviceLevel::Info,
        "written",
        format!("wrote {shown}{why}; edit it, then check it"),
    ));
    reply = reply.next(CommandLine::with_classed(
        "teapot scripts check {}",
        &[(ArgClass::Filter, &name)],
    ));
    if args.in_project {
        let trust =
            CommandLine::with_classed("teapot scripts trust {}", &[(ArgClass::Filter, &name)]);
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Warn,
                "needs-trust",
                format!("a project script runs only after it is approved: run `{trust}` (a person at a terminal approves a project's first script)"),
            )
            .with_command(trust),
        );
    }
    Ok(reply.next("teapot scripts reload"))
}

fn exists_error(name: &str, kind: Kind, file: &str) -> CommandError {
    CommandError::usage(
        reasons::EXISTS,
        format!("{file} already exists; teapot never overwrites a script"),
    )
    .with_fix(CommandLine::with_classed(
        "teapot scripts new {} <another-name>  (or delete {}.lua first)",
        &[
            (ArgClass::Filter, &kind.as_str()),
            (ArgClass::Filter, &name),
        ],
    ))
}

fn write_error(file: &str, error: &std::io::Error) -> CommandError {
    CommandError::system(
        reasons::WRITE_FAILED,
        format!("cannot write {file}: {error}"),
    )
}

impl Handler<Offline> for ScriptsNew {
    fn run(
        ctx: &Offline,
        args: ScriptsNewArgs,
    ) -> impl Future<Output = Result<Reply<NewScript>, CommandError>> + Send {
        ready(new_script(ctx, &args))
    }
}

impl Handler<EngineCtx> for ScriptsNew {
    fn run(
        ctx: &EngineCtx,
        args: ScriptsNewArgs,
    ) -> impl Future<Output = Result<Reply<NewScript>, CommandError>> + Send {
        ready(new_script(ctx, &args))
    }
}
