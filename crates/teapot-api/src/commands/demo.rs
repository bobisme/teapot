//! Command declaration for the loopback demo (bn-3pxi).
//!
//! Registration and launch await the demo-only egress containment boundary.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{Command, CommandSpec, Example};

/// The command's dotted name.
pub const NAME: &str = "demo";

/// Arguments for the demo launcher.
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
}

/// Start the bundled practice app and a scoped project.
#[derive(Debug)]
pub struct Demo;

impl Command for Demo {
    type Args = DemoArgs;
    type Output = DemoStarted;
    const SPEC: CommandSpec = CommandSpec::new(NAME, "Start a local practice app", "demo")
        .about(
            "Starts the bundled practice app on loopback in a new demo project. \
                The project remains available after the demo exits. --reset reuses only a \
                launcher-owned demo-1 and retains unknown directories. With no terminal, \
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
