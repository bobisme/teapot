//! `guide [topic]`: task recipes, end to end.
//!
//! Owner: bn-2nv.
//!
//! A topic is a short sequence of real command lines with a comment on each,
//! for one task ("capture traffic", "read what was captured"). The recipes are
//! data here, so the tests can hold them to the same rules as the help
//! examples: every command line parses with the real argument parser, every
//! command a recipe names is registered, and every registered command is in
//! some recipe, so a new command cannot be left out of the guide.
//!
//! The command runs the same in the CLI's own process and in an engine (it
//! reads no project), so the handler is written once for every context.

use std::fmt::Write as _;
use std::future::{Future, ready};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::all;
use crate::registry::{
    ArgHint, Command, CommandError, CommandInfo, CommandSpec, Example, Handler, Reply, reason,
};

/// The command's dotted name.
pub const NAME: &str = "guide";

/// One step of a recipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// What the step does and when to take it.
    pub comment: &'static str,
    /// A command line that works as written, starting with `teapot `.
    pub command: &'static str,
}

/// A recipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Topic {
    /// The name `teapot guide <name>` takes.
    pub name: &'static str,
    /// Title.
    pub title: &'static str,
    /// One line: what it gets done.
    pub summary: &'static str,
    /// The steps, in order.
    pub steps: &'static [Step],
}

const fn step(comment: &'static str, command: &'static str) -> Step {
    Step { comment, command }
}

/// Every recipe, in the order `teapot guide` lists them.
pub const TOPICS: &[Topic] = &[
    Topic {
        name: "start",
        title: "Set up a project and check the installation",
        summary: "make a project, check that teapot can run here, learn the commands",
        steps: &[
            step(
                "Check the installation; every failed check names its fix",
                "teapot doctor",
            ),
            step(
                "Which build is this (put it in bug reports)",
                "teapot version",
            ),
            step(
                "Make a project here (a .teapot directory; safe to repeat)",
                "teapot projects init",
            ),
            step("See it", "teapot projects show"),
            step("Every project teapot knows", "teapot projects list"),
            step(
                "Where the settings live, and what can be set",
                "teapot config path",
            ),
            step(
                "The commands, with their effect and destructive level",
                "teapot schema",
            ),
            step(
                "Any command's own help has examples and an agent workflow",
                "teapot flows list --help",
            ),
        ],
    },
    Topic {
        name: "capture",
        title: "Capture traffic through the proxy",
        summary: "trust the CA, start the engine, send traffic through it, stop it",
        steps: &[
            step(
                "The CA that signs intercepted certificates",
                "teapot ca show",
            ),
            step("How to trust it on this machine", "teapot ca install"),
            step(
                "Write the certificate to a file for another tool",
                "teapot ca export ./teapot-ca.pem",
            ),
            step(
                "Start the engine in the background",
                "teapot proxy start --detach --listen 127.0.0.1:8080",
            ),
            step(
                "A browser already set up to use it",
                "teapot browser https://app.example.test/",
            ),
            step(
                "Or run one command through it",
                "teapot run -- curl -s https://app.example.test/",
            ),
            step("Is it healthy", "teapot proxy status --json"),
            step(
                "After a disk or writer failure, restart capture",
                "teapot proxy capture resume",
            ),
            step("Stop it", "teapot proxy stop"),
            // M2 (notes/m2-layout.md): one step per new command, under your slot; bn-1c0 regroups them.
            // bn-2bn: intercept.
            step(
                "Pause the requests to look at",
                "teapot intercept rules add 'host:app.example.test method:POST'",
            ),
            step("Read the intercept rules", "teapot intercept rules list"),
            step("Stop pausing on one", "teapot intercept rules remove 1"),
            step("Is intercepting on", "teapot intercept status"),
            step("Turn every intercept rule off", "teapot intercept off"),
            step("And on again", "teapot intercept on"),
            step(
                "Wait for a paused flow",
                "teapot intercept queue list --wait --json",
            ),
            step("Read it whole", "teapot intercept queue show 1 --json"),
            step(
                "Let it go, edited",
                "teapot intercept queue resume 1 --set json:qty=-1",
            ),
            step("Or drop it", "teapot intercept queue drop 1"),
            // bn-2us: rules.
            step(
                "Change traffic as it passes: add a header to one host's requests",
                "teapot rules add set-header host:api.example.test 'X-Test: 1'",
            ),
            step(
                "See the rules in run order, with the flows each matched",
                "teapot rules list",
            ),
            step("Switch a rule off, or on again", "teapot rules toggle 1"),
            step("Delete a rule", "teapot rules remove 1"),
            step(
                "A map-local rule reads a file, so you approve it at a terminal",
                "teapot rules approve fixture",
            ),
            step("Withdraw that approval", "teapot rules revoke fixture"),
        ],
    },
    Topic {
        name: "inspect",
        title: "Read what was captured",
        summary: "find flows, read one, follow new ones, take them elsewhere",
        steps: &[
            step(
                "The newest flows, filtered",
                "teapot flows list host:app.example.test status:5xx --limit 20",
            ),
            step(
                "One flow in full; bodies are cut with the command to get the rest",
                "teapot flows show 412",
            ),
            step(
                "Only the response headers of the newest flow",
                "teapot flows show @last --part headers",
            ),
            step(
                "Follow new flows as they finish (needs the engine)",
                "teapot flows tail host:app.example.test",
            ),
            step(
                "A curl command to replay it",
                "teapot flows export 412 --as curl",
            ),
            step(
                "A redacted HAR to share",
                "teapot flows export host:app.example.test --output ./app.har",
            ),
            step(
                "The shape of what `flows list --json` prints",
                "teapot schema flows list --json",
            ),
            // M2 (notes/m2-layout.md): one step per new command, under your slot; bn-1c0 regroups them.
            // bn-21q: flows replay.
            step(
                "Send a flow again with one value changed (needs the engine)",
                "teapot flows replay 412 --set json:items[0].qty=-1",
            ),
            // bn-2tc: requests send.
            step(
                "Send a request that was never captured (scope and the pass still decide)",
                "teapot requests send POST https://app.example.test/api/items --body '{\"qty\":1}'",
            ),
            // bn-1w9: flows diff.
            step(
                "Compare two flows, such as a flow and its replay",
                "teapot flows diff 412 431",
            ),
            // bn-24ts: flows values.
            step(
                "See which tags, sessions or hosts the project holds",
                "teapot flows values tag",
            ),
            // bn-2p7: flows import.
            step(
                "Read a HAR from a browser or another tool as flows (nothing is sent)",
                "teapot flows import ./capture.har --tag browser",
            ),
            // bn-pfv: flows tag|note|delete.
            step(
                "Tag flows to come back to (then `flows list tag:todo`)",
                "teapot flows tag 412 todo",
            ),
            step(
                "Write down what you found",
                "teapot flows note 412 'token is reflected in the error page'",
            ),
            step(
                "See what a delete would remove, then delete (off a terminal it needs --yes)",
                "teapot flows delete host:ads.example.com --dry-run",
            ),
            // bn-3g0: decode, encode.
            step(
                "Find out what an encoded value is",
                "teapot decode eyJ1c2VyIjoiYWxpY2UifQ==",
            ),
            step(
                "Encode a changed value again",
                "teapot encode '{\"user\":\"bob\"}' --as base64",
            ),
        ],
    },
    Topic {
        name: "limits",
        title: "Keep testing inside an engagement",
        summary: "attach a pass, pin names, check what a target would be allowed",
        steps: &[
            step(
                "Attach the engagement's pass file",
                "teapot pass attach engagement.pass.toml",
            ),
            step("How teapot applies it", "teapot pass show"),
            step(
                "Would this target be allowed, and why not",
                "teapot pass check app.example.test:443",
            ),
            step(
                "Names the pass lists that could be pinned",
                "teapot hosts suggest",
            ),
            step(
                "Pin a name to the address the pass allows",
                "teapot hosts add app.example.test=192.0.2.10",
            ),
            step("What is pinned", "teapot hosts list"),
            step("Unpin it", "teapot hosts remove app.example.test"),
            step(
                "Start the engine under the pass, with its policy locked",
                "teapot proxy start --pass engagement.pass.toml --enforce --detach",
            ),
            step(
                "Detach the pass (refused while the policy is locked)",
                "teapot pass detach --yes",
            ),
            // M2 (notes/m2-layout.md): one step per new command, under your slot; bn-1c0 regroups them.
            // bn-3hf: scope.
            step(
                "Put a host and its subdomains in scope, so teapot may send to them",
                "teapot scope add example.com --subdomains",
            ),
            step(
                "Take the names the attached pass lists, after reviewing them",
                "teapot scope add --from-pass --dry-run",
            ),
            step("What is in scope", "teapot scope list"),
            step(
                "Take one entry out",
                "teapot scope remove example.com --subdomains",
            ),
            step("Empty the scope", "teapot scope clear"),
            // bn-1ih: stop, resume.
            step(
                "Halt every job and all traffic teapot sends, at once",
                "teapot stop --json",
            ),
            step(
                "After a revoked pass is lifted, let originated traffic go again",
                "teapot resume",
            ),
        ],
    },
    Topic {
        name: "housekeeping",
        title: "Settings, backups and the CA",
        summary: "change settings, back a project up and verify it, replace the CA",
        steps: &[
            step("Every setting and its value", "teapot config list"),
            step("Read one", "teapot config get proxy.port"),
            step(
                "Change one (written atomically)",
                "teapot config set proxy.port 9090",
            ),
            step("Remove it again", "teapot config unset proxy.port"),
            step(
                "After editing config.toml by hand, tell the engine",
                "teapot config reload",
            ),
            step("Copy the project", "teapot projects backup ~/backups/acme"),
            step(
                "Check the copy is whole (exit 3 means damage)",
                "teapot projects verify --project ~/backups/acme",
            ),
            step("Preview replacing the CA", "teapot ca regenerate --dry-run"),
            step("Replace it", "teapot ca regenerate --yes"),
            step(
                "Preview deleting a project",
                "teapot projects remove --dry-run",
            ),
            step("Delete it", "teapot projects remove --yes"),
        ],
    },
    Topic {
        name: "agents",
        title: "How an agent should drive teapot",
        summary: "the output contract, exit codes and how to find any command's shape",
        steps: &[
            step("List the topics", "teapot guide"),
            step("Every command with its effect", "teapot schema"),
            step(
                "The arguments, result and error shapes of one command",
                "teapot schema flows show --json",
            ),
            step(
                "Add --json for the envelope {\"<key>\": ..., \"advice\": [...]} on stdout",
                "teapot flows list --json",
            ),
            step(
                "Errors are {\"error\": {...}} on stderr with a `fix` command; the exit code says which kind",
                "teapot flows show nonexistent --json",
            ),
            step(
                "Captured data is escaped in text output; --raw turns that off",
                "teapot flows show 412 --raw",
            ),
            step(
                "Anything that changes state can be previewed",
                "teapot config set proxy.port 9090 --dry-run",
            ),
            // M2 (notes/m2-layout.md): one step per new command, under your slot; bn-1c0 regroups them.
            // bn-1nb: clients (provisional).
            step(
                "Act on what a person selected in the TUI (@sel; name the TUI when several are attached)",
                "teapot clients list",
            ),
            step(
                "@sel of one TUI: the reply states the flow ID it resolved to",
                "teapot flows show @sel --client tui-1",
            ),
            step(
                "A TUI holds this open to be attached (it gives the client ID)",
                "teapot clients attach --json",
            ),
            step(
                "And publishes its selection with",
                "teapot clients select tui-1 --flow 12",
            ),
        ],
    },
];

/// The topic named `name`.
#[must_use]
pub fn topic(name: &str) -> Option<&'static Topic> {
    TOPICS.iter().find(|t| t.name == name)
}

/// The registered command a command line runs: the one with the most words
/// that start the line's words (`teapot flows list host:x` runs `flows.list`;
/// `teapot proxy capture resume` runs `proxy.capture.resume`).
#[must_use]
pub fn command_of<'a>(infos: &'a [CommandInfo], line: &str) -> Option<&'a CommandInfo> {
    let words: Vec<&str> = line.strip_prefix("teapot ")?.split_whitespace().collect();
    infos
        .iter()
        .filter(|info| {
            let name: Vec<&str> = info.name().split('.').collect();
            words.len() >= name.len() && words[..name.len()] == name[..]
        })
        .max_by_key(|info| info.name().len())
}

/// The words of a help or recipe command line, as a shell would split it.
///
/// Single and double quotes group, a backslash escapes the next character
/// outside single quotes. The examples are written for a shell, so tests that
/// run them split them with this.
#[must_use]
pub fn split_command_line(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('\''), c) => word.push(c),
            (_, '\\') => {
                if let Some(next) = chars.next() {
                    word.push(next);
                }
            }
            (None, '\'' | '"') => {
                quote = Some(c);
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started || !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (_, c) => word.push(c),
        }
    }
    if started || !word.is_empty() {
        words.push(word);
    }
    words
}

/// Arguments of `teapot guide`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct GuideArgs {
    /// The topic. Without it, the topics are listed.
    #[serde(default)]
    pub topic: Option<String>,
}

/// One topic in the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TopicBrief {
    /// The name `teapot guide <name>` takes.
    pub topic: String,
    /// One line: what it gets done.
    pub summary: String,
    /// The command to read it.
    pub command: String,
}

/// One step, as data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct StepOut {
    /// What the step does and when to take it.
    pub comment: String,
    /// The command line.
    pub command: String,
}

/// One recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TopicDetail {
    /// The name.
    pub topic: String,
    /// Title.
    pub title: String,
    /// One line: what it gets done.
    pub summary: String,
    /// The steps, in order.
    pub steps: Vec<StepOut>,
    /// The commands the steps run, as typed (`flows list`), without repeats.
    pub commands: Vec<String>,
    /// The recipe as text: what text output prints, ready to read.
    pub content: String,
}

/// What `teapot guide` prints: the topics, or one recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum GuideOutput {
    /// Without a topic.
    Topics(Vec<TopicBrief>),
    /// With a topic.
    One(Box<TopicDetail>),
}

/// `teapot guide [topic]`.
#[derive(Debug)]
pub struct Guide;

impl Command for Guide {
    type Args = GuideArgs;
    type Output = GuideOutput;
    const SPEC: CommandSpec =
        CommandSpec::new("guide", "Walk through a task, command by command", "guide")
            .about(
                "Without a topic, lists the task recipes. With one, prints its steps: each is a \
             command line that works as written, with a comment on when to take it. Every \
             command teapot has is in some recipe. Read-only; reads no project and works \
             with no engine running.",
            )
            .args(&[ArgHint::positional("topic").value_name("TOPIC")])
            .columns(&["topic", "summary"])
            .document("content")
            .examples(&[
                Example::new("The topics", "teapot guide"),
                Example::new("Capture traffic", "teapot guide capture"),
                Example::new("A recipe as data", "teapot guide inspect --json"),
            ])
            .workflow(&[
                Example::new("Pick a topic", "teapot guide"),
                Example::new("Read it", "teapot guide capture"),
                Example::new(
                    "Run its steps, then look up one command's shape",
                    "teapot schema flows list",
                ),
            ]);
}

fn render(topic: &Topic) -> String {
    let mut out = format!("{}\n", topic.title);
    for (n, s) in topic.steps.iter().enumerate() {
        let _ = write!(out, "\n{}. {}\n   {}\n", n + 1, s.comment, s.command);
    }
    out
}

/// Answers `teapot guide` for `infos`, the public commands.
///
/// # Errors
///
/// Exit 1 `unknown-topic` when no topic has that name.
pub fn answer(infos: &[CommandInfo], name: Option<&str>) -> Result<GuideOutput, CommandError> {
    let Some(name) = name else {
        return Ok(GuideOutput::Topics(
            TOPICS
                .iter()
                .map(|t| TopicBrief {
                    topic: t.name.to_owned(),
                    summary: t.summary.to_owned(),
                    command: format!("teapot guide {}", t.name),
                })
                .collect(),
        ));
    };
    let Some(t) = topic(name) else {
        let names: Vec<&str> = TOPICS.iter().map(|t| t.name).collect();
        return Err(CommandError::usage(
            "unknown-topic",
            format!("no topic named {name}; the topics are {}", names.join(", ")),
        )
        .with_fix("teapot guide"));
    };
    let mut commands: Vec<String> = Vec::new();
    for s in t.steps {
        if let Some(info) = command_of(infos, s.command) {
            let typed = info.name().replace('.', " ");
            if !commands.contains(&typed) {
                commands.push(typed);
            }
        }
    }
    Ok(GuideOutput::One(Box::new(TopicDetail {
        topic: t.name.to_owned(),
        title: t.title.to_owned(),
        summary: t.summary.to_owned(),
        steps: t
            .steps
            .iter()
            .map(|s| StepOut {
                comment: s.comment.to_owned(),
                command: s.command.to_owned(),
            })
            .collect(),
        commands,
        content: render(t),
    })))
}

impl<C: Sync> Handler<C> for Guide {
    fn run(
        _ctx: &C,
        args: GuideArgs,
    ) -> impl Future<Output = Result<Reply<GuideOutput>, CommandError>> + Send {
        ready(
            all()
                .map_err(|e| CommandError::system(reason::INTERNAL, e.to_string()))
                .and_then(|infos| answer(&infos, args.topic.as_deref()))
                .map(|out| {
                    let next = match &out {
                        GuideOutput::Topics(list) => list.first().map(|t| t.command.clone()),
                        GuideOutput::One(_) => None,
                    };
                    let reply = Reply::new(out);
                    match next {
                        Some(command) => reply.next(command),
                        None => reply,
                    }
                }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_like_a_shell() {
        assert_eq!(
            split_command_line(r#"teapot flows list --filter 'a b' "c d" e\ f ''"#),
            [
                "teapot", "flows", "list", "--filter", "a b", "c d", "e f", ""
            ]
        );
    }

    #[test]
    fn topic_names_are_unique_and_steps_start_with_teapot() {
        let mut names: Vec<&str> = TOPICS.iter().map(|t| t.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), TOPICS.len());
        for t in TOPICS {
            assert!(!t.steps.is_empty(), "{}", t.name);
            for s in t.steps {
                assert!(s.command.starts_with("teapot "), "{}", s.command);
            }
        }
    }
}
