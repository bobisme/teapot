//! `templates list` (plan 9.10): types. The handler is
//! `teapot_engine::commands::templates`; reading and judging a template is
//! `teapot_core::nuclei`.
//!
//! Owner: bn-2c0uw. Nothing runs a template yet, and the help and the
//! [`NOT_RUNNABLE`] advice of every reply say so; bn-3b79g takes both out.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, PathForm, ValueHint};

/// The dotted name of `templates list`.
pub const LIST: &str = "templates.list";

/// Rows given when `--limit` is not.
pub const DEFAULT_LIMIT: u32 = 100;
/// The most rows one call gives.
pub const MAX_LIMIT: u32 = 50_000;

/// The advice of every reply until templates can be run.
pub const NOT_RUNNABLE: &str = "templates-not-runnable";

/// Reasons `templates list` fails with (kebab-case, stable).
pub mod reasons {
    /// DIR is not a directory that can be read, or a part of it is a link.
    pub const UNREADABLE: &str = "templates-unreadable";
    /// DIR holds more files, bytes or levels than one call reads.
    pub const TOO_MANY: &str = "templates-too-many";
    /// The call was given up.
    pub const CANCELLED: &str = "cancelled";
}

/// Arguments of `teapot templates list`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct TemplatesListArgs {
    /// The directory: a checkout of a template collection, or a part of it.
    /// Payload files are looked up from it, so give the whole checkout.
    pub dir: String,
    /// Only templates with one of these tags (comma-separated, repeatable).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Only templates of these severities: unknown, info, low, medium, high,
    /// critical (comma-separated, repeatable).
    #[serde(default)]
    pub severity: Vec<String>,
    /// List the templates teapot does not support, each with the reason,
    /// instead of those it does.
    #[serde(default)]
    pub unsupported: bool,
    /// Rows to give (default 100, at most 50000). The counts are always of
    /// everything.
    #[serde(default = "default_limit")]
    pub limit: u32,
}

const fn default_limit() -> u32 {
    DEFAULT_LIMIT
}

/// How many templates are unsupported for one reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReasonCount {
    /// The reason: `self-contained`, `other-protocol`, `timing`, ...
    pub reason: String,
    /// What it means.
    pub meaning: String,
    /// Templates counted under it, each under its first reason only.
    pub count: u64,
}

/// One template. Its texts are the template's own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TemplateRow {
    /// `id`; null if the file gives none.
    pub id: Option<String>,
    /// `info.severity`; null if the file cannot be read.
    pub severity: Option<String>,
    /// `info.name`.
    pub name: Option<String>,
    /// `info.tags`.
    pub tags: Vec<String>,
    /// The file, relative to DIR.
    pub path: String,
    /// The check ID its findings will have. Null if it is not supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    /// Requests, before payloads multiply them. Null if it is not supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requests: Option<u64>,
    /// What a run will need: `methods-all` (it sends more than GET and HEAD),
    /// `oob` (an out-of-band server).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs: Vec<String>,
    /// Why it is not supported, as in `reasons`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// What exactly in it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The result of `templates list`. `supported`, `unsupported` and
/// `filtered_out` add up to `files`, and the counts of `reasons` to
/// `unsupported`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TemplatesListed {
    /// Template files (`*.yaml`) found under DIR, links and unreadable ones too.
    pub files: u64,
    /// Those teapot supports.
    pub supported: u64,
    /// Those it does not. A file that says no tags or severity, because it
    /// cannot be read, is counted here whatever the filters are.
    pub unsupported: u64,
    /// Those that `--tags` or `--severity` leave out.
    pub filtered_out: u64,
    /// More rows than `--limit` gives.
    pub more: bool,
    /// Why the unsupported ones are.
    pub reasons: Vec<ReasonCount>,
    /// The templates, by path.
    pub rows: Vec<TemplateRow>,
}

/// `teapot templates list`.
#[derive(Debug)]
pub struct TemplatesList;

impl Command for TemplatesList {
    type Args = TemplatesListArgs;
    type Output = TemplatesListed;
    const SPEC: CommandSpec = CommandSpec::new(
        LIST,
        "List the Nuclei templates of a directory, and which of them teapot supports",
        "templates",
    )
    .about(
        "Reads the Nuclei templates (`*.yaml`) under DIR, which you supply: teapot ships none. \
         Nothing can run a template yet: this lists what a later `templates run` will take. \
         Supported are HTTP templates with path or raw requests, variables, payloads, the \
         matchers status, size, word, regex, binary and dsl, the extractors regex, kval, dsl \
         and json paths, and a flow that only joins requests. Every request has to go to the \
         target, whatever values the template gives it; if only a run could tell, it is \
         unsupported. Anything else, even one unknown \
         key or function, makes the whole template unsupported, so none is ever run in part. \
         `reasons` counts them by their first reason, and --unsupported lists each with what \
         exactly it is. Filters: --tags and --severity. supported, unsupported and \
         filtered_out add up to files; a file that cannot be read counts as unsupported \
         whatever the filters are. -n/--limit bounds the rows, never the counts. \
         Templates are untrusted input: a file may have 512 KiB, 32 levels and 50,000 values, \
         no YAML alias or tag, and patterns that compile in about half a second together. One \
         call takes at most 50,000 templates, 200,000 names, 512 MiB, 16 levels of \
         directories and some 15 s of compiling, and refuses a DIR with more. Links are not followed: \
         one under DIR counts as unreadable, and a DIR that is one or goes through one is \
         refused with what the link says. Names that start with a dot are left out, and nothing outside DIR is \
         opened: payload files are looked up from DIR, so give the whole checkout and not \
         only its http directory. Nothing is sent and nothing is stored. Texts of templates \
         are escaped. Read-only; needs no project and no running engine.",
    )
    .args(&[
        ArgHint::positional("dir")
            .value_name("DIR")
            .hint(ValueHint::DirPath)
            .path(PathForm::File),
        ArgHint::flag("tags").value_name("TAG,..."),
        ArgHint::flag("severity").value_name("SEVERITY,..."),
        ArgHint::flag("unsupported"),
        ArgHint::flag("limit").short('n').value_name("N"),
    ])
    .rows_field("rows")
    .columns(&["id?", "severity", "path", "needs?", "reason?", "detail?", "name"])
    .ascii_text()
    .examples(&[
        Example::new(
            "What of your checkout teapot supports",
            "teapot templates list ./nuclei-templates",
        ),
        Example::new(
            "Which ones it does not, and why",
            "teapot templates list ./nuclei-templates --unsupported --limit 1000",
        ),
        Example::new(
            "By tag and severity, as JSON",
            "teapot templates list ./nuclei-templates --tags exposure,config --severity medium,high --json",
        ),
    ])
    .workflow(&[
        Example::new(
            "Count what is supported",
            "teapot templates list ./nuclei-templates --limit 1 --json",
        )
        .output(
            r#"{"templates":{"files":3,"supported":1,"unsupported":2,"filtered_out":0,"more":false,"reasons":[{"reason":"other-protocol","meaning":"uses another protocol than HTTP","count":2}],"rows":[{"id":"git-config","severity":"medium",...}]},"advice":[...]}"#,
        ),
        Example::new(
            "Read the reasons",
            "teapot templates list ./nuclei-templates --unsupported --json",
        ),
    ]);
}
