//! Handler of `findings export` (offline too), over
//! `teapot_store::export::findings`. Owner: bn-2zjr (M5,
//! notes/m5-layout.md). Types: `teapot_api::commands::findings_export`.
//!
//! The command reads the project's store (a page of findings at a time, the
//! evidence flows of each as it goes) and writes one document. Like `flows
//! export` it is read-only and works with no engine: a running engine
//! answers it from the same store, after it has committed the flows it
//! captured.
//!
//! - **Redaction.** The default is redacted: the evidence flows embedded in
//!   the export go through `teapot_store::export::redact::Redactor` as `flows
//!   export --as har` does. `--no-redact` keeps them as stored and the reply
//!   carries a `not-redacted` warning (standard error in text mode).
//!   `--bodies` embeds bodies; without it only their sizes.
//! - **Approval header.** From the gate in force (`PassCtx::current_gate`):
//!   `unbound` without a pass, else the pass id, name, owner, reference,
//!   window and digest. The operator is `[report] operator` of `config.toml`,
//!   read when the command runs, else left out.
//! - **Files.** `--output` writes mode 0600 through a temporary file and a
//!   rename; a regular file at the path is replaced, as `flows export` does
//!   (it has no flag that refuses). A running engine takes absolute paths
//!   only, because its working directory is not the caller's.

use std::future::Future;
use std::path::{Path, PathBuf};

use crate::text::display_safe;
use teapot_api::commands::findings_export::{
    FindingsExport, FindingsExportArgs, FindingsExportFormat, FindingsExportResult,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply, reason};
use teapot_core::findings::{FindingState, Severity, UnknownName};
use teapot_store::config::report::Report;
use teapot_store::config::{Config, SECTIONS};
use teapot_store::export::findings::{
    self as export, Approval, ExportError, Format, Options, PassFacts, Selection, Summary,
};
use teapot_store::export::redact::Redactor;
use teapot_store::query::FlowReader;

use super::Offline;
use super::flows::{Settle, query_error};
use super::pass::PassCtx;
use super::projects::{ProjectCtx, existing};
use crate::engine::EngineCtx;
use crate::gate::status::GateState;

/// The most values one list flag takes.
const MAX_LIST: usize = 32;

fn safe(text: &str) -> String {
    display_safe(text).into_owned()
}

/// A bad flag value, with the stable reasons `findings list` uses.
fn bad_value(error: &UnknownName, flag: &str) -> CommandError {
    let reason = match flag {
        "severity" => "bad-severity",
        "min-severity" => "bad-min-severity",
        _ => "bad-state",
    };
    CommandError::usage(
        reason,
        format!(
            "--{flag}: `{}` is not a {}; allowed: {}{}",
            error.name.escape_debug(),
            error.what,
            error.expected,
            if flag == "state" { ", all" } else { "" }
        ),
    )
    .with_fix("teapot findings export --min-severity medium")
}

/// The states `--state` names, as `findings list` reads it: none given is
/// `open`, and `all` is every state.
fn states(values: &[String]) -> Result<Vec<FindingState>, CommandError> {
    let words = words(values, "state")?;
    if words.is_empty() {
        return Ok(vec![FindingState::Open]);
    }
    let mut out = Vec::new();
    for word in words {
        if word == "all" {
            return Ok(Vec::new());
        }
        let state = word
            .parse::<FindingState>()
            .map_err(|e| bad_value(&e, "state"))?;
        if !out.contains(&state) {
            out.push(state);
        }
    }
    Ok(out)
}

/// The words of a list flag: repeated, or separated by commas.
fn words<'a>(values: &'a [String], flag: &str) -> Result<Vec<&'a str>, CommandError> {
    let out: Vec<&str> = values
        .iter()
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|w| !w.is_empty())
        .collect();
    if out.len() > MAX_LIST {
        return Err(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            format!("--{flag} takes at most {MAX_LIST} values"),
        )
        .with_fix("teapot findings export --min-severity medium"));
    }
    Ok(out)
}

/// The filter, as `findings list` maps it onto `FindingQuery`.
fn selection(args: &FindingsExportArgs) -> Result<Selection, CommandError> {
    let severities = words(&args.severity, "severity")?
        .into_iter()
        .map(|w| w.parse::<Severity>().map_err(|e| bad_value(&e, "severity")))
        .collect::<Result<Vec<_>, _>>()?;
    let min_severity = args
        .min_severity
        .as_deref()
        .map(str::trim)
        .map(|w| {
            w.parse::<Severity>()
                .map_err(|e| bad_value(&e, "min-severity"))
        })
        .transpose()?;
    let states = states(&args.state)?;
    let checks = words(&args.check, "check")?
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    Ok(Selection {
        severities,
        min_severity,
        checks,
        states,
        host: args.host.clone(),
        job: args.job,
        group: args.group.clone(),
    })
}

/// A path argument: relative to the caller's directory offline; a running
/// engine (whose working directory is not the caller's) takes absolute paths
/// only.
fn output_path(ctx: &impl ProjectCtx, arg: &str) -> Result<PathBuf, CommandError> {
    let path = Path::new(arg);
    if path.is_absolute() {
        return Ok(path.to_owned());
    }
    if !ctx.relative_paths_ok() {
        return Err(CommandError::usage(
            "absolute-path-needed",
            format!(
                "`{}` is relative, and the engine runs in another directory",
                teapot_api::registry::clipped_for_record(arg, 256)
            ),
        )
        .with_fix("teapot findings export --output /absolute/path/findings.json"));
    }
    let cwd = std::env::current_dir()
        .map_err(|e| CommandError::system("cwd-unreadable", e.to_string()))?;
    Ok(cwd.join(path))
}

/// The approval header: the gate in force and `[report] operator`.
fn approval<C: PassCtx>(ctx: &C, advice: &mut Vec<Advice>) -> Result<Approval, CommandError> {
    let dir = existing(ctx)?;
    let config = Config::load_with(&dir.config_path(), SECTIONS)
        .map_err(|e| CommandError::system("config-invalid", e.to_string()))?;
    let operator = config
        .section::<Report>()
        .map_err(|e| CommandError::system("config-invalid", e.to_string()))?
        .resolve()
        .map_err(|e| CommandError::system("config-invalid", e.to_string()))?
        .operator;
    let (gate, _) = ctx.current_gate()?;
    let status = gate.status();
    let pass = status.pass.as_ref().map(|p| PassFacts {
        id: safe(&p.id),
        name: safe(&p.name),
        owner: safe(&p.owner),
        reference: safe(&p.reference),
        valid_from: p.valid_from.clone(),
        valid_until: p.valid_until.clone(),
        window: p.window.to_owned(),
        digest: p.current_digest.clone(),
    });
    match status.state {
        GateState::Unbound => advice.push(Advice::new(
            AdviceLevel::Info,
            "unbound",
            "no pass is attached, so the approval header says `unbound`: the report is not tied to an approved engagement",
        )),
        GateState::Stopped | GateState::Invalid => advice.push(Advice::new(
            AdviceLevel::Warn,
            "pass-not-usable",
            format!(
                "the pass is {}: the approval header says so",
                status.state.as_str()
            ),
        )),
        GateState::Bound => {}
    }
    Ok(Approval {
        state: status.state.as_str().to_owned(),
        pass,
        operator,
    })
}

fn export_error(error: &ExportError, path: Option<&Path>) -> CommandError {
    match error {
        ExportError::TooLarge { .. } => CommandError::usage("export-too-large", error.to_string())
            .with_fix("teapot findings export --output /absolute/path/findings.json"),
        ExportError::Io(e) => {
            let target = path.map_or_else(String::new, |p| format!(" {}", p.display()));
            CommandError::system("export-write-failed", format!("cannot write{target}: {e}"))
        }
        ExportError::Query(_) | ExportError::Sql(_) => {
            CommandError::system("store-unreadable", error.to_string())
                .with_fix("teapot projects verify")
        }
        ExportError::Json(_) => CommandError::system("export-failed", error.to_string()),
    }
}

fn run<C: PassCtx>(
    ctx: &C,
    args: &FindingsExportArgs,
) -> Result<Reply<FindingsExportResult>, CommandError> {
    let selection = selection(args)?;
    let path = args
        .output
        .as_deref()
        .map(|p| output_path(ctx, p))
        .transpose()?;
    let dir = existing(ctx)?;
    let reader = FlowReader::open(&dir).map_err(query_error)?;
    let mut advice = Vec::new();
    let approval = approval(ctx, &mut advice)?;
    let options = Options {
        redactor: (!args.no_redact).then(Redactor::standard),
        bodies: args.bodies,
    };
    let format = match args.format {
        FindingsExportFormat::Json => Format::Json,
        FindingsExportFormat::Sarif => Format::Sarif,
        FindingsExportFormat::Markdown => Format::Markdown,
    };
    let (summary, content) = if let Some(path) = &path {
        let summary =
            export::export_to_file(&reader, format, &selection, &approval, &options, path)
                .map_err(|e| export_error(&e, Some(path)))?;
        (summary, None)
    } else {
        let (summary, bytes) =
            export::export_to_bytes(&reader, format, &selection, &approval, &options)
                .map_err(|e| export_error(&e, None))?;
        // The documents are built from `str` and `serde_json`: UTF-8.
        (summary, Some(String::from_utf8_lossy(&bytes).into_owned()))
    };
    advise(&mut advice, &summary, &options);
    let approval_text = approval.pass.as_ref().map_or_else(
        || approval.state.clone(),
        |p| format!("{}: {}", approval.state, p.id),
    );
    let result = FindingsExportResult {
        format: format.as_str().to_owned(),
        version: export::EXPORT_VERSION,
        matched: summary.matched,
        findings: summary.exported,
        evidence_flows: summary.evidence_flows,
        evidence_omitted: summary.evidence_omitted,
        redacted: options.redactor.is_some(),
        bodies: options.bodies,
        approval: approval_text,
        bytes: summary.bytes,
        mode: path.as_ref().map(|_| "0600".to_owned()),
        path: path.as_ref().map(|p| p.display().to_string()),
        content,
    };
    let mut reply = Reply::new(result);
    for a in advice {
        reply = reply.advise(a);
    }
    Ok(reply)
}

/// The notes of an export: what was redacted, what is left out.
fn advise(advice: &mut Vec<Advice>, summary: &Summary, options: &Options) {
    if options.redactor.is_some() {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "redacted",
            format!(
                "redacted: {} evidence flow(s) are embedded with cookies, authorization, configured sensitive fields and URL parameters and secret formats masked as [REDACTED]{}; --no-redact keeps them",
                summary.evidence_flows,
                if options.bodies {
                    ""
                } else {
                    ", and no bodies (--bodies adds them)"
                }
            ),
        ));
    } else {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "not-redacted",
            "this export is not redacted: its evidence flows hold cookies, tokens and other credentials from the project; do not share it",
        ));
    }
    if summary.matched == 0 {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "no-findings",
            "no finding matches the filter: the export holds none",
        ));
    }
    if summary.exported != summary.matched {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "export-changed",
            format!(
                "{} finding(s) matched when the export began and {} were written: findings changed while it ran; export again for a consistent set",
                summary.matched, summary.exported
            ),
        ));
    }
    if summary.evidence_omitted > 0 {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "evidence-omitted",
            format!(
                "{} evidence row(s) are left out: a finding shows at most {} (its evidence_total says how many it has)",
                summary.evidence_omitted,
                export::MAX_EVIDENCE_PER_FINDING
            ),
        ));
    }
    for note in &summary.notes {
        advice.push(Advice::new(AdviceLevel::Warn, "export-note", note.clone()));
    }
}

macro_rules! export_handler {
    ($ctx:ty) => {
        impl Handler<$ctx> for FindingsExport {
            fn run(
                ctx: &$ctx,
                args: FindingsExportArgs,
            ) -> impl Future<Output = Result<Reply<FindingsExportResult>, CommandError>> + Send
            {
                async move {
                    // The evidence flows a running engine has captured are
                    // committed before they are read.
                    ctx.settled().await;
                    run(ctx, &args)
                }
            }
        }
    };
}

export_handler!(Offline);
export_handler!(EngineCtx);
