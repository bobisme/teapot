//! bn-1922t: an engine whose project directory was moved refuses the commands
//! that work by path.
//!
//! The engine goes on with the directory it holds, but handlers open
//! `config.toml`, the database and the rest by the path it started with, and
//! a copy may be there by now. So every command is refused unless that path
//! still names the held directory; only [`ENGINE_ONLY`] commands, which never
//! look at the project, are let through (and without looking at the path, so
//! a file system that hangs cannot keep an engine from being stopped).

use teapot_api::commands::{clients, proxy};
use teapot_api::registry::{ArgClass, CommandError, CommandLine, Invocation, Middleware};
use teapot_store::project::{ProjectDir, StoreWatch};

/// The reason of the refusal (exit 2).
pub const PROJECT_MOVED: &str = "project-moved";

/// The commands that act on the engine alone.
///
/// A command goes here only when its engine handler, for any arguments, reads
/// and writes nothing by path. Not `resume`, which reads the pass, nor
/// `intercept queue resume`, which reads the files its arguments name.
pub const ENGINE_ONLY: &[&str] = &[
    proxy::STOP,
    "proxy.status",
    "version",
    "stop",
    clients::ATTACH,
    clients::SELECT,
    clients::LIST,
    "intercept.queue.list",
    "intercept.queue.show",
    "intercept.queue.drop",
];

/// The rule, as registry middleware.
pub struct MovedProject {
    /// The project by the path the engine started with.
    pub project: ProjectDir,
    /// The directory it holds.
    pub store: StoreWatch,
}

impl Middleware for MovedProject {
    fn before(&self, invocation: &Invocation<'_>) -> Result<(), CommandError> {
        if ENGINE_ONLY.contains(&invocation.name()) {
            return Ok(());
        }
        let root = self.project.root();
        // A path that cannot be examined is not a moved project: the command
        // says itself what it cannot read. (`projects remove` never removes
        // anything in an engine.)
        let Ok(Some(now)) = self.store.moved_from(root) else {
            return Ok(());
        };
        let error = CommandError::system(
            PROJECT_MOVED,
            format!(
                "the project of this engine was moved: the engine holds {}, and {}, where it \
                 started, is not that directory any more; nothing was read or changed",
                now.display(),
                root.display()
            ),
        );
        // The kernel's text may name nothing, or another directory.
        if !self.store.is_at(&now).unwrap_or(false) {
            return Err(error);
        }
        let Some(now) = now.to_str() else {
            return Err(error.with_note(
                "to stop the engine, run `teapot proxy stop` in the directory it holds, whose name is not UTF-8 and so is not shown exactly",
            ));
        };
        Err(error
            .with_note("then start it again where the project is now, or move the project back")
            .with_fix(CommandLine::with_classed(
                "teapot proxy stop --project {}",
                &[(ArgClass::Filter, &now)],
            )))
    }
}
