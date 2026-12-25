//! Nuclei templates: reading one file and judging whether teapot supports it
//! (plan 9.10, bn-2c0uw). The format, the supported part and the reasons are in
//! `notes/nuclei-templates.md`.
//!
//! [`judge`] gives a typed [`Template`] that later steps run as it is, or the
//! first [`Reason`] why teapot does not take it. Every construct has to be one
//! that this module knows: an unknown key, function, variable or value is a
//! reason, so a template is never run in part.
//!
//! A template is hostile input. The file is read under [`LIMITS`], by the YAML
//! reader and the budget of [`crate::api_doc`]; a pattern is compiled with a
//! bound, to see that it can be, and dropped. Nothing here opens a file or a
//! connection: a payload file is only named, and whoever opens it has to keep to
//! the directory the user gave.

pub mod expr;
mod pattern;
mod place;
mod read;
#[cfg(test)]
mod tests;

use crate::api_doc::{self, DocError, Limits};

pub use expr::{Expr, Flow, Part, Text};

/// The limits of one file. The public collection needs 9 levels and, but for a
/// few files, 170 values.
pub const LIMITS: Limits = Limits {
    max_bytes: 512 * 1024,
    max_depth: 32,
    max_nodes: 50_000,
    max_scalar: 256 * 1024,
    max_expanded: 1024 * 1024,
    ..Limits::DEFAULT
};

/// Most bytes of a compiled pattern.
pub const MAX_PATTERN: usize = 1 << 20;

/// Most that the patterns of one template may cost together ([`Judged::cost`]).
///
/// It is about half a second. In the public collection the supported ones need up to 17 MiB, but
/// for one with 700 patterns, which would take 5 s.
pub const MAX_COST: u64 = 128 << 20;

/// Longest `id`: `nuclei.` and it have to fit in a check ID.
pub const MAX_ID: usize = 57;

/// Longest name kept, and most tags and the longest of them.
const MAX_NAME: usize = 200;
const MAX_TAGS: usize = 64;
const MAX_TAG: usize = 64;

/// Why teapot does not take a template. In this order: a template with several
/// is counted under the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Why {
    /// It names the hosts it goes to itself.
    SelfContained,
    /// Another protocol than `http`, or a workflow.
    OtherProtocol,
    /// A `flow` that is a real script.
    FlowScript,
    /// A request for another host than the target, or for one that only a run tells.
    OtherHost,
    /// It judges how long an answer took.
    Timing,
    /// A value that the user would have to give, or that nothing defines.
    MissingValue,
    /// Malformed requests, sent as they are.
    Unsafe,
    /// A function teapot does not have.
    Function,
    /// A pattern that teapot's engine does not take.
    Pattern,
    /// A jq expression beyond a path, or `XPath`.
    Query,
    /// A key, a type or a value teapot does not know.
    Construct,
    /// An expression teapot cannot read.
    Expression,
    /// Its payload file is not there, not inside the directory, or too long.
    PayloadFile,
    /// Another template has its ID.
    DuplicateId,
    /// Not a Nuclei template: a part is missing or has the wrong form.
    Malformed,
    /// Not YAML, or not the part of it that templates need.
    NotYaml,
    /// Over a limit of [`LIMITS`].
    TooLarge,
    /// A link, not a regular file, or not readable.
    Unreadable,
}

impl Why {
    /// Every one, in order.
    pub const ALL: [Self; 18] = [
        Self::SelfContained,
        Self::OtherProtocol,
        Self::FlowScript,
        Self::OtherHost,
        Self::Timing,
        Self::MissingValue,
        Self::Unsafe,
        Self::Function,
        Self::Pattern,
        Self::Query,
        Self::Construct,
        Self::Expression,
        Self::PayloadFile,
        Self::DuplicateId,
        Self::Malformed,
        Self::NotYaml,
        Self::TooLarge,
        Self::Unreadable,
    ];

    /// Its name in output, stable.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SelfContained => "self-contained",
            Self::OtherProtocol => "other-protocol",
            Self::FlowScript => "flow-script",
            Self::OtherHost => "other-host",
            Self::Timing => "timing",
            Self::MissingValue => "missing-value",
            Self::Unsafe => "unsafe",
            Self::Function => "function",
            Self::Pattern => "pattern",
            Self::Query => "query",
            Self::Construct => "construct",
            Self::Expression => "expression",
            Self::PayloadFile => "payload-file",
            Self::DuplicateId => "duplicate-id",
            Self::Malformed => "malformed",
            Self::NotYaml => "not-yaml",
            Self::TooLarge => "too-large",
            Self::Unreadable => "unreadable",
        }
    }

    /// What it means, in a few words.
    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::SelfContained => "goes to hosts it names itself",
            Self::OtherProtocol => "uses another protocol than HTTP",
            Self::FlowScript => "its flow is a script",
            Self::OtherHost => "asks another host than the target, or may do so",
            Self::Timing => "judges how long an answer takes",
            Self::MissingValue => "needs a value it does not define",
            Self::Unsafe => "sends malformed requests",
            Self::Function => "uses a function teapot does not have",
            Self::Pattern => "has a pattern teapot's engine does not take",
            Self::Query => "uses a jq filter or XPath",
            Self::Construct => "uses something teapot does not know",
            Self::Expression => "has an expression teapot cannot read",
            Self::PayloadFile => "its payload file cannot be used",
            Self::DuplicateId => "has the ID of another template",
            Self::Malformed => "is not a complete template",
            Self::NotYaml => "is not YAML that teapot takes",
            Self::TooLarge => "is over a size limit",
            Self::Unreadable => "is a link or cannot be read",
        }
    }
}

/// Why one template is not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason {
    /// The kind, which counts are by.
    pub why: Why,
    /// What exactly. May quote the template: foreign text.
    pub detail: String,
}

impl Reason {
    /// A reason. What `detail` quotes of a template has to be cut already.
    #[must_use]
    pub fn new(why: Why, detail: &str) -> Self {
        Self {
            why,
            detail: detail.to_owned(),
        }
    }
}

/// How bad a finding of the template would be, as its author says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[allow(missing_docs, reason = "the names say it")]
pub enum Severity {
    Unknown,
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Every one, from the least.
    pub const ALL: [Self; 6] = [
        Self::Unknown,
        Self::Info,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Critical,
    ];

    /// Its name in templates and output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// The severity with this name, in any case.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        let is = |severity: &Self| severity.as_str().eq_ignore_ascii_case(name.trim());
        Self::ALL.into_iter().find(is)
    }
}

/// Who a template is. Foreign text, but for the ID, which is letters, digits,
/// `-` and `_`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// `id`.
    pub id: String,
    /// `info.name`, cut if it is long.
    pub name: String,
    /// `info.severity`.
    pub severity: Severity,
    /// `info.tags`, in lower case.
    pub tags: Vec<String>,
}

impl Info {
    /// The check ID of its findings: `nuclei.cve-2021-44228`.
    #[must_use]
    pub fn check_id(&self) -> String {
        let id = self.id.to_ascii_lowercase().replace('_', "-");
        format!("nuclei.{id}")
    }
}

/// A template that teapot supports.
#[derive(Debug, Clone, PartialEq)]
pub struct Template {
    /// `variables`.
    pub variables: Vec<(String, Text)>,
    /// `http`.
    pub blocks: Vec<Block>,
    /// Which of them run; without it all do, in order.
    pub flow: Option<Flow>,
    /// It uses an out-of-band address, so it needs a project with `[oob]`.
    pub oob: bool,
}

impl Template {
    /// Requests it sends at most once each, before payloads multiply them.
    #[must_use]
    pub fn requests(&self) -> usize {
        self.blocks.iter().map(|block| block.requests.len()).sum()
    }

    /// Whether a request is not a GET or HEAD.
    #[must_use]
    pub fn changes_state(&self) -> bool {
        let mut requests = self.blocks.iter().flat_map(|block| &block.requests);
        requests.any(|request| !matches!(request.method.as_str(), "GET" | "HEAD"))
    }

    /// The payload files it names, relative to the directory the user gave.
    pub fn payload_files(&self) -> impl Iterator<Item = &str> {
        let payloads = self.blocks.iter().flat_map(|block| &block.payloads);
        payloads.filter_map(|(_, payloads)| match payloads {
            Payloads::File(path) => Some(path.as_str()),
            Payloads::List(_) => None,
        })
    }
}

/// One entry of `http`: requests, and what is read from their answers.
#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    /// The requests of `path` or `raw`.
    pub requests: Vec<Request>,
    /// `headers` of the `path` requests.
    pub headers: Vec<(String, Text)>,
    /// `body` of the `path` requests.
    pub body: Option<Text>,
    /// `payloads` by name.
    pub payloads: Vec<(String, Payloads)>,
    /// `attack`: how several payloads are combined.
    pub attack: Option<Attack>,
    /// `matchers`.
    pub matchers: Vec<Matcher>,
    /// `matchers-condition: and`.
    pub all_matchers: bool,
    /// `extractors`.
    pub extractors: Vec<Extractor>,
    /// Which redirects are followed, and how many at most if it says so.
    pub redirects: Redirects,
    /// `max-redirects`.
    pub max_redirects: Option<u32>,
    /// `max-size`: most bytes read of a body.
    pub max_size: Option<u64>,
    /// `stop-at-first-match`.
    pub stop_at_first_match: bool,
    /// Cookies are kept between requests, unless `disable-cookie`. `cookie-reuse` does
    /// not change it, as with Nuclei.
    pub cookies: bool,
}

/// One request.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    /// In capitals; for a raw request that fills it in, the placeholder.
    pub method: String,
    /// What is sent.
    pub form: Form,
}

/// The two ways to write a request.
#[derive(Debug, Clone, PartialEq)]
pub enum Form {
    /// `path`: a URL, sent with the block's headers and body.
    Path(Text),
    /// `raw`: request line, headers and body as text, with line feeds.
    Raw(Text),
}

/// The values of one payload name.
#[derive(Debug, Clone, PartialEq)]
pub enum Payloads {
    /// Given in the template.
    List(Vec<Text>),
    /// The lines of a file, relative to the directory the user gave; only names
    /// joined by `/`.
    File(String),
}

/// How several payloads are combined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attack {
    /// One value in every place.
    BatteringRam,
    /// The first with the first, the second with the second.
    Pitchfork,
    /// Each with each.
    ClusterBomb,
}

/// Which redirects are followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Redirects {
    /// None.
    #[default]
    None,
    /// `host-redirects`: those to the same host.
    SameHost,
    /// `redirects`: every one that the scope and the pass allow.
    All,
}

/// One entry of `matchers`.
#[derive(Debug, Clone, PartialEq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent keys of the format, each true or false"
)]
pub struct Matcher {
    /// What it compares.
    pub test: Test,
    /// `part`: what of the answer it looks at.
    pub part: String,
    /// `condition: and`: every value has to match.
    pub all: bool,
    /// `negative`: it matches if this does not.
    pub negative: bool,
    /// `internal`: for `flow` alone; its match is no finding.
    pub internal: bool,
    /// `case-insensitive`.
    pub any_case: bool,
    /// `name`.
    pub name: Option<String>,
}

/// What a matcher compares.
#[derive(Debug, Clone, PartialEq)]
#[allow(missing_docs, reason = "named like the types of the format")]
pub enum Test {
    Status(Vec<u16>),
    Size(Vec<u64>),
    Word(Vec<Text>),
    Regex(Vec<Text>),
    Binary(Vec<Vec<u8>>),
    Dsl(Vec<Expr>),
}

/// One entry of `extractors`.
#[derive(Debug, Clone, PartialEq)]
pub struct Extractor {
    /// How it finds the value.
    pub from: Source,
    /// `part`.
    pub part: String,
    /// `name`: later requests and expressions use the value by it.
    pub name: Option<String>,
    /// `internal`: the value is not shown.
    pub internal: bool,
    /// `case-insensitive`.
    pub any_case: bool,
}

/// How an extractor finds its value.
#[derive(Debug, Clone, PartialEq)]
pub enum Source {
    /// The group of the first pattern that matches.
    Regex {
        /// The patterns.
        patterns: Vec<Text>,
        /// `group`.
        group: usize,
    },
    /// Headers and cookies by name, `_` for `-`.
    Kval(Vec<String>),
    /// Paths into a JSON body.
    Json(Vec<Vec<Step>>),
    /// Expressions.
    Dsl(Vec<Expr>),
}

/// One step of a path into JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// `.key`.
    Key(String),
    /// `[0]`.
    At(usize),
    /// `[]`: every item.
    Each,
}

/// What [`judge`] found.
#[derive(Debug, Clone, PartialEq)]
pub struct Judged {
    /// Who it is, if the file says so.
    pub info: Option<Info>,
    /// The template, or why teapot does not take it.
    pub template: Result<Template, Reason>,
    /// What its patterns cost to compile, in bytes of the compiled ones: 1 MiB takes
    /// about 3 ms. Nearly all the time that a template can take is in this.
    pub cost: u64,
}

/// Reads one template file and judges it.
#[must_use]
pub fn judge(bytes: &[u8]) -> Judged {
    match api_doc::yaml_text(bytes, LIMITS) {
        Ok(root) => read::template(&root, bytes),
        Err(error) => {
            let why = match error {
                DocError::TooLarge { .. }
                | DocError::TooDeep { .. }
                | DocError::TooManyNodes { .. }
                | DocError::ScalarTooLarge { .. }
                | DocError::Expansion { .. } => Why::TooLarge,
                _ => Why::NotYaml,
            };
            Judged {
                info: None,
                template: Err(Reason::new(why, &error.to_string())),
                cost: 0,
            }
        }
    }
}
