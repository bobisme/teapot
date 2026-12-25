//! `token edit` and `token sign` handlers (plan 9.14), offline and on the
//! engine.
//!
//! Owner: bn-2znx (notes/m6-5-layout.md). The token comes through
//! [`super::token::take`], as `token decode` takes it (text, or `--from`
//! with the same complete-search rule); the editing and signing are
//! `teapot_core::token::sign`. bn-2r2w adds `--apply`.
//!
//! The made token is the output: in the reply, or with `--output` only in
//! the file (mode 0600). No error, advice or log line here holds a byte of
//! the token, a value or the key; the key lives for one call and is never
//! written anywhere. Every wire-derived string of the reply goes through
//! `select` as `token decode`'s do: `alg` through `alg_label`, a path
//! through `wire_label`, the header and claims through `withhold_tokens`.
//!
//! `--apply FLOW` (bn-2r2w) is [`super::token_apply`], on the engine only;
//! the offline handlers refuse it (exit 2).

use std::path::{Path, PathBuf};

use teapot_api::commands::token::TokenInput;
use teapot_api::commands::token::reasons as token_reasons;
use teapot_api::commands::token_edit::{
    Applying, EDITED, MadeToken, SIGNED, TokenChange, TokenChanges, TokenEdit, TokenEditArgs,
    TokenSign, TokenSignArgs, UNCHANGED, reasons,
};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Handler, Reply, Withheld, clipped_for_record,
    reason as registry_reason,
};
use teapot_core::token::select;
use teapot_core::token::sign::{
    self, Alg, Change, EditError, KeyError, Made, MakeError, Signing, Target,
};
use teapot_store::export::write_private_file;

use super::Offline;
use super::flows::Settle;
use super::projects::ProjectCtx;
use super::token::{Origin, Taken, json_reason, take, token_error, unsupported_header};
use crate::engine::EngineCtx;

const EDIT_FIX: &str = "teapot token edit --help";
const SIGN_FIX: &str = "teapot token sign --help";

pub(crate) fn make_error(error: &MakeError, fix: &'static str) -> CommandError {
    let reason = match error {
        MakeError::Token(e) => return token_error(e),
        MakeError::Signing => {
            return CommandError::system("signing-failed", error.to_string());
        }
        MakeError::UnsupportedHeader => return unsupported_header(),
        MakeError::Json { error, .. } => json_reason(*error),
        MakeError::TooLarge { what: "token", .. } => token_reasons::TOKEN_TOO_LARGE,
        MakeError::Edit(EditError::TooMany { .. } | EditError::ValuesTooLarge)
        | MakeError::TooLarge { .. } => reasons::EDIT_TOO_LARGE,
        MakeError::Edit(_) => reasons::BAD_EDIT,
        MakeError::Alg(_) | MakeError::HeaderAlg(_) => reasons::ALG_REFUSED,
        MakeError::Key(KeyError::TooLarge) => reasons::KEY_TOO_LARGE,
        MakeError::Key(k) if k.is_mismatch() => reasons::KEY_MISMATCH,
        MakeError::Key(_) => reasons::BAD_KEY,
    };
    CommandError::usage(reason, error.to_string()).with_fix(fix)
}

/// The changes of a call, numbered in the order they apply. The count is
/// checked before any is read.
fn changes<'a>(
    given: TokenChanges<'a>,
    fix: &'static str,
) -> Result<Vec<Change<'a>>, CommandError> {
    if given.len() > sign::MAX_CHANGES {
        let error = MakeError::Edit(EditError::TooMany { count: given.len() });
        return Err(make_error(&error, fix));
    }
    let mut out = Vec::with_capacity(given.len());
    let set = |out: &mut Vec<Change<'a>>, target, text: &'a str| {
        let number = out.len() + 1;
        Change::set(target, text, number)
            .map(|c| out.push(c))
            .map_err(|e| make_error(&MakeError::Edit(e), fix))
    };
    for text in given.set_header {
        set(&mut out, Target::Header, text)?;
    }
    out.extend(given.unset_header.iter().map(|path| Change::Unset {
        target: Target::Header,
        path,
    }));
    for text in given.set {
        set(&mut out, Target::Claims, text)?;
    }
    out.extend(given.unset.iter().map(|path| Change::Unset {
        target: Target::Claims,
        path,
    }));
    Ok(out)
}

/// `--output` as an absolute path: a relative one only where the handler
/// runs in the caller's directory (the CLI makes it absolute first).
fn output_path(
    ctx: &impl ProjectCtx,
    arg: &str,
    fix: &'static str,
) -> Result<PathBuf, CommandError> {
    let path = Path::new(arg);
    if path.is_absolute() {
        return Ok(path.to_owned());
    }
    if !ctx.relative_paths_ok() {
        return Err(CommandError::usage(
            "absolute-path-needed",
            format!(
                "`{}` is relative, and the engine runs in another directory",
                clipped_for_record(arg, 256).escape_debug()
            ),
        )
        .with_fix(fix));
    }
    let cwd = std::env::current_dir()
        .map_err(|e| CommandError::system("cwd-unreadable", e.to_string()))?;
    Ok(cwd.join(path))
}

/// The changes as output lists them, `alg` set by signing last.
fn listed(changes: &[Change<'_>], alg_set: bool) -> Vec<TokenChange> {
    let mut listed: Vec<TokenChange> = changes
        .iter()
        .map(|c| TokenChange {
            part: c.target().name().to_owned(),
            op: c.op().to_owned(),
            path: select::wire_label(c.path().as_bytes()),
            by: "you".to_owned(),
        })
        .collect();
    if alg_set {
        listed.push(TokenChange {
            part: Target::Header.name().to_owned(),
            op: "set".to_owned(),
            path: "/alg".to_owned(),
            by: "signing".to_owned(),
        });
    }
    listed
}

/// A flow's token: where it was, and advice on the flow's other tokens.
fn from_flow(out: &mut MadeToken, advice: &mut Vec<Advice>, origin: Origin) {
    if let Origin::Flow {
        id,
        occurrence,
        location,
        candidates,
        gaps,
        ..
    } = origin
    {
        "flow".clone_into(&mut out.source);
        out.flow = Some(id.0);
        out.location = Some(location);
        out.occurrence = Some(occurrence);
        if candidates.len() > 1 {
            advice.push(Advice::new(
                AdviceLevel::Info,
                "more-tokens",
                format!(
                    "flow {id} holds {} tokens; this is number {occurrence} (`token decode --from {id}` lists them)",
                    candidates.len()
                ),
            ));
        }
        if !gaps.is_empty() {
            advice.push(Advice::new(
                AdviceLevel::Warn,
                "search-incomplete",
                format!(
                    "not every token in flow {id} could be checked ({})",
                    gaps.join("; ")
                ),
            ));
        }
    }
}

pub(crate) fn write_failed(path: &Path, error: &std::io::Error) -> CommandError {
    CommandError::system(
        reasons::WRITE_FAILED,
        format!("cannot write {}: {error}", path.display()),
    )
}

/// Writes `token`, the one of `reply`, to the file at `path` alone.
pub(crate) fn write_token(
    mut reply: Reply<MadeToken>,
    token: &str,
    path: &Path,
) -> Result<Reply<MadeToken>, CommandError> {
    write_private_file(path, format!("{token}\n").as_bytes())
        .map_err(|e| write_failed(path, &e))?;
    // The token is in the file and nowhere else: not in this reply.
    reply.value.token = None;
    reply.value.path = Some(path.display().to_string());
    reply.value.mode = Some("0600".to_owned());
    Ok(reply.advise(Advice::new(
        AdviceLevel::Info,
        "written",
        format!(
            "the token is in {}, mode 0600, and not in this reply",
            path.display()
        ),
    )))
}

/// The reply for a made token. Writes nothing ([`write_token`]).
pub(crate) fn reply(taken: Taken, made: &Made, changes: &[Change<'_>]) -> Reply<MadeToken> {
    let others: Vec<&str> = taken.others.iter().map(String::as_str).collect();
    let t = &made.token;
    let listed = listed(changes, made.alg_set);
    let signed = made.signed.is_some();
    // Decided by the bytes: a change that sets a value to the one it had
    // leaves the token as it was, and its signature as it was.
    let unchanged = !made.header_changed && !made.claims_changed;
    let (trust, kind) = match (signed, unchanged) {
        (true, _) => (SIGNED, "your-key"),
        (false, true) => (UNCHANGED, "unchanged"),
        (false, false) => (EDITED, "unsigned"),
    };
    let mut out = MadeToken {
        token: Some(made.text.clone()),
        signed,
        verified: false,
        trust: trust.to_owned(),
        alg: select::alg_label(t).map(str::to_owned),
        key: made.key.clone(),
        source: "supplied".to_owned(),
        flow: None,
        location: None,
        occurrence: None,
        changes: listed,
        header: select::withhold_tokens(&t.header, &others),
        claims: select::withhold_tokens(&t.payload, &others),
        signature_bytes: t.signature_len,
        bytes: made.text.len(),
        path: None,
        mode: None,
        applied: None,
    };
    let mut advice = vec![Advice::new(AdviceLevel::Warn, kind, trust)];
    from_flow(&mut out, &mut advice, taken.origin);
    let mut reply = Reply::new(out);
    for a in advice {
        reply = reply.advise(a);
    }
    reply
}

/// One `token edit` or `token sign` call, its flags read: what a plain call
/// and `--apply` both start from.
pub(crate) struct Making<'a> {
    /// Where the token comes from.
    pub(crate) input: TokenInput<'a>,
    /// The changes, in the order they apply.
    pub(crate) changes: Vec<Change<'a>>,
    /// `token sign`'s algorithm and key.
    pub(crate) signing: Option<Signing<'a>>,
    /// `--output`, absolute.
    pub(crate) path: Option<PathBuf>,
    /// `--apply` and `--plan`.
    pub(crate) applying: Applying<'a>,
    /// The fix of a usage error.
    pub(crate) fix: &'static str,
}

fn edit_making<'a>(
    ctx: &impl ProjectCtx,
    args: &'a TokenEditArgs,
) -> Result<Making<'a>, CommandError> {
    let given = args.changes();
    if given.is_empty() {
        return Err(CommandError::usage(
            registry_reason::INVALID_ARGUMENTS,
            "say what to change: --set, --unset, --set-header or --unset-header",
        )
        .with_fix(EDIT_FIX));
    }
    let changes = changes(given, EDIT_FIX)?;
    let path = args
        .output
        .as_deref()
        .map(|p| output_path(ctx, p, EDIT_FIX))
        .transpose()?;
    Ok(Making {
        input: args.input(),
        changes,
        signing: None,
        path,
        applying: args.applying(),
        fix: EDIT_FIX,
    })
}

fn sign_making<'a>(
    ctx: &impl ProjectCtx,
    args: &'a TokenSignArgs,
) -> Result<Making<'a>, CommandError> {
    let chosen = args
        .alg
        .as_deref()
        .map(|name| {
            Alg::parse(name).map_err(|e| {
                CommandError::usage(reasons::ALG_REFUSED, format!("--alg: {e}")).with_fix(SIGN_FIX)
            })
        })
        .transpose()?;
    let changes = changes(args.changes(), SIGN_FIX)?;
    let path = args
        .output
        .as_deref()
        .map(|p| output_path(ctx, p, SIGN_FIX))
        .transpose()?;
    Ok(Making {
        input: args.input(),
        changes,
        signing: Some(Signing {
            alg: chosen,
            key: args.key.expose(),
        }),
        path,
        applying: args.applying(),
        fix: SIGN_FIX,
    })
}

/// A plain call: the token made, nothing sent.
async fn made(
    ctx: &(impl ProjectCtx + Settle),
    making: Making<'_>,
) -> Result<Reply<MadeToken>, CommandError> {
    if making.applying.plan {
        return Err(CommandError::usage(
            registry_reason::INVALID_ARGUMENTS,
            "--plan shows what --apply FLOW would send; it goes with --apply",
        )
        .with_fix(making.fix));
    }
    let taken = take(ctx, making.input).await?;
    let made = sign::make(&taken.text, &making.changes, making.signing)
        .map_err(|e| make_error(&e, making.fix))?;
    let reply = reply(taken, &made, &making.changes);
    match &making.path {
        Some(path) => write_token(reply, &made.text, path),
        None => Ok(reply),
    }
}

/// Offline: `--apply` sends, and only the engine sends.
async fn offline(
    ctx: &Offline,
    making: Result<Making<'_>, CommandError>,
) -> Result<Reply<MadeToken>, CommandError> {
    let making = making?;
    if making.applying.flow.is_some() {
        return Err(CommandError::system(
            "engine-not-running",
            "--apply sends the flow's request, and only a running engine sends; none runs for this project (without --apply nothing is sent and no engine is needed)",
        )
        .with_fix("teapot proxy start"));
    }
    made(ctx, making).await
}

/// On the engine: `--apply` sends ([`super::token_apply`]).
async fn engine(
    ctx: &EngineCtx,
    making: Result<Making<'_>, CommandError>,
) -> Result<Reply<MadeToken>, CommandError> {
    let making = making?;
    if making.applying.flow.is_some() {
        return super::token_apply::apply(ctx, making).await;
    }
    made(ctx, making).await
}

impl Handler<Offline> for TokenEdit {
    async fn run(ctx: &Offline, args: TokenEditArgs) -> Result<Reply<MadeToken>, CommandError> {
        offline(ctx, edit_making(ctx, &args)).await
    }

    /// Only `--apply` is confirmed, and it needs an engine.
    async fn confirm_check(
        ctx: &Offline,
        args: &TokenEditArgs,
        _: &mut Withheld,
    ) -> Result<(), CommandError> {
        offline(ctx, edit_making(ctx, args)).await.map(drop)
    }
}

impl Handler<Offline> for TokenSign {
    async fn run(ctx: &Offline, args: TokenSignArgs) -> Result<Reply<MadeToken>, CommandError> {
        offline(ctx, sign_making(ctx, &args)).await
    }

    /// As `token edit`'s.
    async fn confirm_check(
        ctx: &Offline,
        args: &TokenSignArgs,
        _: &mut Withheld,
    ) -> Result<(), CommandError> {
        offline(ctx, sign_making(ctx, args)).await.map(drop)
    }
}

impl Handler<EngineCtx> for TokenEdit {
    async fn run(ctx: &EngineCtx, args: TokenEditArgs) -> Result<Reply<MadeToken>, CommandError> {
        engine(ctx, edit_making(ctx, &args)).await
    }

    async fn confirm_check(
        ctx: &EngineCtx,
        args: &TokenEditArgs,
        known: &mut Withheld,
    ) -> Result<(), CommandError> {
        super::token_apply::check(ctx, edit_making(ctx, args)?, known).await
    }

    fn confirm_detail(_ctx: &EngineCtx, args: &TokenEditArgs) -> Option<String> {
        super::token_apply::confirm_detail(args.applying(), args.occurrence)
    }
}

impl Handler<EngineCtx> for TokenSign {
    async fn run(ctx: &EngineCtx, args: TokenSignArgs) -> Result<Reply<MadeToken>, CommandError> {
        engine(ctx, sign_making(ctx, &args)).await
    }

    async fn confirm_check(
        ctx: &EngineCtx,
        args: &TokenSignArgs,
        known: &mut Withheld,
    ) -> Result<(), CommandError> {
        super::token_apply::check(ctx, sign_making(ctx, args)?, known).await
    }

    fn confirm_detail(_ctx: &EngineCtx, args: &TokenSignArgs) -> Option<String> {
        super::token_apply::confirm_detail(args.applying(), args.occurrence)
    }
}
