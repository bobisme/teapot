//! Command declaration for the loopback demo (bn-3pxi).
//!
//! Registration and launch await the demo-only egress containment boundary.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{Command, CommandSpec, Example};

/// The command's dotted name.
pub const NAME: &str = "demo";

/// Arguments for the demo launcher.
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is its own command-line switch"
)]
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct DemoArgs {
    /// Print the origin and keep the demo running headlessly.
    #[serde(default)]
    pub print_url: bool,
    /// Start the demo in the background: print one JSON response and return
    /// while the demo keeps running. Stop it with `proxy stop`.
    #[serde(default)]
    pub detach: bool,
    /// Reset launcher-owned demo-1; unknown directories are retained.
    #[serde(default)]
    pub reset: bool,
    /// Start a new demo project instead of resuming the most recent one.
    #[serde(default)]
    pub new: bool,
    /// `--pass FILE` (global flag): start the demo engine with this pass,
    /// as `proxy start` does. The pass must cover the practice app's
    /// loopback address and port.
    #[serde(default)]
    pub pass: Option<String>,
    /// Enforcement is refused for the loopback demo.
    #[serde(default)]
    pub enforce: Option<bool>,
}

/// Details of a started demo.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DemoStarted {
    /// The HTTP origin of the bundled local testbed.
    pub url: String,
    /// The persistent project directory.
    pub project: String,
    /// The local proxy listener.
    pub proxy: String,
    /// The project was resumed: an earlier demo project was reused with its
    /// flows and sessions. False for a new or reset project.
    #[serde(default)]
    pub resumed: bool,
}

/// Start the bundled practice app and a scoped project.
#[derive(Debug)]
pub struct Demo;

impl Command for Demo {
    type Args = DemoArgs;
    type Output = DemoStarted;
    const SPEC: CommandSpec = CommandSpec::new(NAME, "Start a local practice app", "demo")
        .about(
            "Starts the bundled practice app on loopback. Resumes the most recent demo \
                project, with its flows and sessions, or makes the first one; --new makes a \
                new demo project, and --project NAME_OR_PATH resumes that demo project (a \
                resumed project keeps the practice app's port when it is free). The output \
                says which project and whether it was resumed. The project remains \
                available after the demo exits. --reset reuses only a launcher-owned demo-1 \
                and retains unknown directories. --pass FILE starts the engine with that \
                pass, as proxy start does; the pass must list 127.0.0.1 and the practice \
                app's port, which a resumed project keeps. With no terminal, \
                prints a quick start and runs until stopped. --print-url runs headlessly \
                and prints the URL. --detach starts it in the background, prints one \
                response and returns; the demo keeps running until `teapot proxy stop \
                --project PROJECT` (the response names the project and the command). \
                --enforce is unavailable for loopback targets.",
        )
        .mutating()
        .offline()
        .examples(&[
            Example::new("Open the demo", "teapot demo"),
            Example::new("Start a fresh demo project", "teapot demo --new"),
            Example::new("Practise a pass", "teapot demo --pass engagement.pass.toml"),
            Example::new("Start headlessly", "teapot demo --print-url --json"),
            Example::new("Start in the background and return", "teapot demo --detach --json"),
        ])
        .workflow(&[
            Example::new("Start and read the local addresses", "teapot demo --print-url --json")
                .output(
                    r#"{"demo":{"url":"http://127.0.0.1:49152/app/demo","project":"/home/me/.local/share/teapot/demo-1","proxy":"127.0.0.1:8080"},"advice":[...]}"#,
                ),
            Example::new(
                "Inspect the captured practice traffic afterwards",
                "teapot flows list --project /home/me/.local/share/teapot/demo-1 --json",
            ),
        ]);
}
