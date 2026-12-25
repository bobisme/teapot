//! Registry tests: sample commands round-trip through the registry with schema
//! output, errors map to the five exit codes, and mutating commands are
//! audited with secrets as references.

#![allow(
    clippy::unused_async_trait_impl,
    reason = "sample handlers stand in for the engine's async handlers"
)]

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::macros::datetime;

use super::*;

/// Polls a future that never waits (the sample handlers do no I/O).
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("sample handler waited"),
    }
}

/// The context the sample handlers get: counts handler runs.
#[derive(Default)]
struct Ctx {
    runs: AtomicUsize,
}

// ---- Sample commands ----------------------------------------------------

/// How a session is checked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
enum CheckMode {
    #[default]
    Status,
    Body,
}

/// Arguments of `teapot sessions create`.
#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
struct SessionsCreateArgs {
    /// Session name.
    name: String,
    /// Cookie header value for the session.
    #[serde(default)]
    cookie: Option<Secret<String>>,
    /// Extra header, `Name: value`; repeat for more.
    #[serde(default)]
    header: Vec<String>,
    /// How to check the session is still valid.
    #[serde(default)]
    check: CheckMode,
    /// Maximum requests per second.
    #[serde(default = "default_rate")]
    rate: u32,
    /// Show what would change and change nothing.
    #[serde(default)]
    dry_run: bool,
}

const fn default_rate() -> u32 {
    10
}

/// A created session.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
struct Session {
    name: String,
    headers: usize,
    has_cookie: bool,
}

struct SessionsCreate;

impl Command for SessionsCreate {
    type Args = SessionsCreateArgs;
    type Output = Session;
    const SPEC: CommandSpec = CommandSpec::new(
        "sessions.create",
        "Create a session from a cookie or headers",
        "session",
    )
    .mutating()
    .args(&[
        ArgHint::positional("name").value_name("NAME"),
        ArgHint::flag("header").short('H'),
    ])
    .examples(&[Example::new(
        "Session from a cookie",
        "teapot sessions create admin --cookie 'sid=abc'",
    )])
    .workflow(&[
        Example::new(
            "Create it",
            "teapot sessions create admin --cookie 'sid=abc' --json",
        )
        .output(r#"{"session":{"name":"admin","headers":0,"has_cookie":true},"advice":[]}"#),
        Example::new("Check it", "teapot sessions check admin"),
    ]);
}

impl Handler<Ctx> for SessionsCreate {
    async fn run(ctx: &Ctx, args: SessionsCreateArgs) -> Result<Reply<Session>, CommandError> {
        ctx.runs.fetch_add(1, Ordering::SeqCst);
        if args.name == "fail" {
            return Err(SampleError::Disk.into());
        }
        let session = Session {
            has_cookie: args.cookie.as_ref().is_some_and(|c| !c.expose().is_empty()),
            headers: args.header.len(),
            name: args.name,
        };
        Ok(Reply::new(session).next("teapot sessions check admin"))
    }
}

/// A module error type, converted with `?`.
#[derive(Debug, thiserror::Error)]
enum SampleError {
    #[error("disk full")]
    Disk,
}

impl Failure for SampleError {
    fn class(&self) -> ErrorClass {
        ErrorClass::System
    }
    fn reason(&self) -> &'static str {
        "disk-full"
    }
    fn fix(&self) -> Option<CommandLine> {
        Some(CommandLine::fixed("teapot doctor"))
    }
}

/// Arguments of `teapot items delete`.
#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
struct DeleteArgs {
    /// Item IDs.
    ids: Vec<u64>,
    /// Show what would be deleted.
    #[serde(default)]
    dry_run: bool,
}

struct ItemsDelete;

impl Command for ItemsDelete {
    type Args = DeleteArgs;
    type Output = Vec<u64>;
    const SPEC: CommandSpec = CommandSpec::new("items.delete", "Delete items", "deleted")
        .mutating()
        .destructive(Destructive::Confirm)
        .args(&[ArgHint::positional("ids")])
        .examples(&[Example::new("Delete two", "teapot items delete 1 2 --yes")])
        .workflow(&[Example::new("Preview", "teapot items delete 1 2 --dry-run")]);

    fn destructive(args: &DeleteArgs) -> Destructive {
        if args.dry_run {
            Destructive::Reversible
        } else {
            Self::SPEC.destructive
        }
    }
}

impl Handler<Ctx> for ItemsDelete {
    async fn run(ctx: &Ctx, args: DeleteArgs) -> Result<Reply<Vec<u64>>, CommandError> {
        ctx.runs.fetch_add(1, Ordering::SeqCst);
        Ok(args.ids.into())
    }

    async fn confirm_check(
        _: &Ctx,
        args: &DeleteArgs,
        known: &mut Withheld,
    ) -> Result<(), CommandError> {
        known.add(TOKEN);
        if args.ids.contains(&405) {
            let why = format!("no item at {SIGNATURE}.test or {TOKEN}");
            let line = CommandLine::with_classed(
                "teapot items list {}",
                &[(ArgClass::Filter, &SIGNATURE)],
            );
            return Err(CommandError::usage("no-such-item", why)
                .with_fix(line.clone())
                .with_advice(Advice::next(line.clone()))
                .with_advice(Advice::new(AdviceLevel::Info, "seen", SIGNATURE).with_command(line))
                .with_advice(Advice::next("teapot items list")));
        }
        if args.ids.contains(&404) {
            return Err(CommandError::usage("no-such-item", "there is no item 404"));
        }
        Ok(())
    }
}

/// Arguments of `teapot ca export`.
#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
struct ExportArgs {
    /// Include the private key.
    #[serde(default)]
    with_key: bool,
}

struct CaExport;

impl Command for CaExport {
    type Args = ExportArgs;
    type Output = String;
    const SPEC: CommandSpec = CommandSpec::new("ca.export", "Export the CA certificate", "ca")
        .destructive(Destructive::HumanOnly)
        .examples(&[Example::new("Certificate only", "teapot ca export")])
        .workflow(&[Example::new("Export", "teapot ca export --json")]);

    fn destructive(args: &ExportArgs) -> Destructive {
        if args.with_key {
            Destructive::HumanOnly
        } else {
            Destructive::Reversible
        }
    }
}

impl Handler<Ctx> for CaExport {
    async fn run(_ctx: &Ctx, _args: ExportArgs) -> Result<Reply<String>, CommandError> {
        Ok(Reply::new("PEM".to_owned()))
    }
}

/// `teapot flows tail`: streams flows, then a summary.
struct FlowsTail;

/// Arguments of `teapot flows tail`.
#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
struct TailArgs {
    /// Stop after this many.
    #[serde(default)]
    limit: Option<u32>,
}

/// One streamed flow.
#[derive(Debug, Serialize, JsonSchema)]
struct FlowItem {
    id: u64,
}

/// What a finished tail reports.
#[derive(Debug, Serialize, JsonSchema)]
struct TailSummary {
    sent: u32,
}

impl Command for FlowsTail {
    type Args = TailArgs;
    type Output = TailSummary;
    const SPEC: CommandSpec = CommandSpec::new("flows.tail", "Stream new flows", "tail")
        .args(&[ArgHint::flag("limit").short('n')])
        .examples(&[Example::new("Five flows", "teapot flows tail -n 5")])
        .workflow(&[Example::new("Follow", "teapot flows tail --json")]);
}

impl Streaming for FlowsTail {
    type Item = FlowItem;
}

impl StreamHandler<Ctx> for FlowsTail {
    async fn run(
        _ctx: &Ctx,
        args: TailArgs,
        mut items: Items<'_, FlowItem>,
    ) -> Result<Reply<TailSummary>, CommandError> {
        let mut sent = 0;
        for id in 0..args.limit.unwrap_or(3) {
            if items.send(&FlowItem { id: u64::from(id) }).is_err() {
                break;
            }
            sent += 1;
        }
        Ok(Reply::new(TailSummary { sent }))
    }
}

/// `teapot scan start --wait`: a gate.
struct ScanStart;

impl Command for ScanStart {
    type Args = NoArgs;
    type Output = Vec<String>;
    const SPEC: CommandSpec = CommandSpec::new("scan.start", "Start a scan", "findings")
        .mutating()
        .examples(&[Example::new("Scan", "teapot scan start")])
        .workflow(&[Example::new("Scan", "teapot scan start --json")]);
}

impl Handler<Ctx> for ScanStart {
    async fn run(_ctx: &Ctx, _args: NoArgs) -> Result<Reply<Vec<String>>, CommandError> {
        Ok(Reply::new(vec!["sqli".to_owned()])
            .fail_gate("findings-at-or-above-threshold", "1 finding at high"))
    }
}

// ---- Helpers ----------------------------------------------------------------

/// A lock-like middleware: refuses the listed commands with exit 4.
struct Lock(&'static [&'static str]);

impl Middleware for Lock {
    fn before(&self, invocation: &Invocation<'_>) -> Result<(), CommandError> {
        if self.0.contains(&invocation.name()) {
            return Err(CommandError::refused(
                "policy-locked",
                format!(
                    "{} is refused while the policy is locked",
                    invocation.name()
                ),
            )
            .with_fix("teapot proxy stop"));
        }
        Ok(())
    }
}

fn registry() -> Registry<Ctx> {
    let mut r = Registry::new();
    r.register::<SessionsCreate>().expect("sessions.create");
    r.register::<ItemsDelete>().expect("items.delete");
    r.register::<CaExport>().expect("ca.export");
    r.register_streaming::<FlowsTail>().expect("flows.tail");
    r.register::<ScanStart>().expect("scan.start");
    r
}

fn request(command: &str, args: Value) -> Request {
    Request::new(
        command,
        args,
        Client::new(ClientKind::Cli),
        datetime!(2026-11-19 12:00 UTC),
    )
}

fn invoke(r: &Registry<Ctx>, req: &Request) -> Result<Envelope, CommandError> {
    block_on(r.invoke(&Ctx::default(), req, &mut NoItems))
}

struct CallerMetadata;

impl Command for CallerMetadata {
    type Args = NoArgs;
    type Output = String;
    const SPEC: CommandSpec =
        CommandSpec::new("caller.metadata", "Inspect caller metadata", "caller")
            .destructive(Destructive::Confirm)
            .examples(&[Example::new("Inspect", "teapot caller metadata --yes")])
            .workflow(&[Example::new(
                "Inspect",
                "teapot caller metadata --yes --json",
            )]);
}

impl Handler<Ctx> for CallerMetadata {
    async fn run(_: &Ctx, _: NoArgs) -> Result<Reply<String>, CommandError> {
        Err(CommandError::system(
            "missing-context",
            "request metadata required",
        ))
    }

    async fn run_with_request<'a>(
        _: &'a Ctx,
        _: NoArgs,
        request: &'a Request,
    ) -> Result<Reply<String>, CommandError> {
        Ok(Reply::new(format!(
            "{:?}:{:?}:{}",
            request.client.kind,
            request.confirmation,
            request.client.id.as_deref().unwrap_or("")
        )))
    }
}

#[test]
fn handler_receives_the_specific_confirmed_request() {
    let mut r = Registry::new();
    r.register::<CallerMetadata>().expect("register");
    let mut req = request("caller.metadata", json!({}));
    req.client = Client {
        kind: ClientKind::Socket,
        id: Some("connection-1".to_owned()),
    };
    assert_eq!(exit_of(&r, &req), 1, "confirmation must run first");
    req.confirmation = Confirmation::Yes;
    assert_eq!(
        invoke(&r, &req).expect("runs").value,
        json!("Socket:Yes:connection-1")
    );
}

fn exit_of(r: &Registry<Ctx>, req: &Request) -> u8 {
    match invoke(r, req) {
        Ok(envelope) => envelope.exit.code(),
        Err(error) => error.exit().code(),
    }
}

// ---- Round trip and schema ------------------------------------------------

#[test]
fn sample_command_round_trips_with_schema() {
    let r = registry();
    let req = request(
        "sessions.create",
        json!({"name": "admin", "cookie": "sid=abc", "header": ["X-A: 1", "X-B: 2"]}),
    );
    let envelope = invoke(&r, &req).expect("runs");
    assert_eq!(envelope.exit, Exit::Success);
    let body = serde_json::to_value(&envelope).expect("serializes");
    assert_eq!(
        body,
        json!({
            "session": {"name": "admin", "headers": 2, "has_cookie": true},
            "advice": [{"level": "info", "type": "next",
                        "message": "teapot sessions check admin",
                        "command": "teapot sessions check admin"}]
        })
    );
    assert_eq!(envelope.to_value(), body);
    // A socket client parses the body back into the same envelope.
    assert_eq!(Envelope::from_value(body).expect("parses"), envelope);

    let info = r.get("sessions.create").expect("registered");
    insta::assert_json_snapshot!("sessions_create_schema", info.schema());
    insta::assert_json_snapshot!("sessions_create_args", info.args());
}

#[test]
fn typed_request_round_trips() {
    let r = registry();
    let args = SessionsCreateArgs {
        name: "user".to_owned(),
        cookie: Some(Secret::new("sid=1".to_owned())),
        ..SessionsCreateArgs::default()
    };
    let req = Request::typed::<SessionsCreate>(
        &args,
        Client::new(ClientKind::Tui),
        datetime!(2026-11-19 12:00 UTC),
    )
    .expect("serializes");
    let envelope = invoke(&r, &req).expect("runs");
    assert_eq!(
        envelope.value,
        json!({"name": "user", "headers": 0, "has_cookie": true})
    );
}

#[test]
fn derived_args_carry_what_clap_needs() {
    let r = registry();
    let info = r.get("sessions.create").expect("registered");
    let names: Vec<&str> = info.args().iter().map(|a| a.name.as_str()).collect();
    // Positional first, then flags.
    assert_eq!(names[0], "name");
    let name = info.arg("name").expect("name");
    assert_eq!(
        (name.position, name.required, name.kind),
        (Some(0), true, ArgKind::Single)
    );
    assert_eq!(name.value_name, "NAME");
    let header = info.arg("header").expect("header");
    assert_eq!(
        (header.kind, header.short, header.required),
        (ArgKind::Repeated, Some('H'), false)
    );
    let check = info.arg("check").expect("check");
    assert_eq!(
        check.value,
        ValueType::Choice(vec!["status".to_owned(), "body".to_owned()])
    );
    assert_eq!(check.default, Some(json!("status")));
    let rate = info.arg("rate").expect("rate");
    assert_eq!(
        (rate.value.clone(), rate.default.clone()),
        (ValueType::Integer, Some(json!(10)))
    );
    let dry = info.arg("dry_run").expect("dry_run");
    assert_eq!((dry.kind, dry.long.as_str()), (ArgKind::Switch, "dry-run"));
    assert!(info.arg("cookie").expect("cookie").secret);
    assert!(!name.secret);
    assert_eq!(
        info.arg("cookie").and_then(|a| a.help.as_deref()),
        Some("Cookie header value for the session.")
    );

    let tail = r.get("flows.tail").expect("registered");
    assert!(tail.is_streaming());
    assert!(tail.schema().item.is_some());
    let ids = r
        .get("items.delete")
        .and_then(|i| i.arg("ids"))
        .expect("ids");
    assert_eq!(
        (ids.kind, ids.value.clone(), ids.required),
        (ArgKind::Repeated, ValueType::Integer, true)
    );
}

#[test]
fn streaming_command_yields_items_then_envelope() {
    let r = registry();
    let mut items = CollectItems::default();
    let req = request("flows.tail", json!({"limit": 2}));
    let envelope = block_on(r.invoke(&Ctx::default(), &req, &mut items)).expect("runs");
    assert_eq!(items.0, vec![json!({"id": 0}), json!({"id": 1})]);
    assert_eq!(
        envelope.to_value(),
        json!({"tail": {"sent": 2}, "advice": []})
    );

    // A receiver that has gone stops the stream.
    let envelope = block_on(r.invoke(&Ctx::default(), &req, &mut NoItems)).expect("runs");
    assert_eq!(envelope.value, json!({"sent": 0}));
}

// ---- Exit codes -------------------------------------------------------------

#[test]
fn errors_map_to_the_five_exit_codes() {
    let mut r = registry();
    r.add_middleware(Lock(&["ca.export"]));

    // 0
    assert_eq!(
        exit_of(&r, &request("sessions.create", json!({"name": "a"}))),
        0
    );
    // 1: unknown command, unknown argument, bad type, missing required.
    let unknown = invoke(&r, &request("nope.list", json!({}))).expect_err("unknown");
    assert_eq!(
        (unknown.exit(), unknown.reason()),
        (Exit::Usage, reason::UNKNOWN_COMMAND)
    );
    let bad = invoke(
        &r,
        &request("sessions.create", json!({"name": "a", "nmae": 1})),
    )
    .expect_err("unknown arg");
    assert_eq!(
        (bad.exit().code(), bad.reason()),
        (1, reason::UNKNOWN_ARGUMENT)
    );
    assert_eq!(bad.fix(), Some("teapot sessions create --help"));
    let bad = invoke(&r, &request("sessions.create", json!({"name": 5}))).expect_err("type");
    assert_eq!(
        (bad.exit().code(), bad.reason()),
        (1, reason::INVALID_ARGUMENTS)
    );
    let bad = invoke(&r, &request("sessions.create", json!({}))).expect_err("missing");
    assert_eq!(bad.exit().code(), 1);
    let bad = invoke(&r, &request("sessions.create", json!([1]))).expect_err("not object");
    assert_eq!(bad.exit().code(), 1);
    // 2: the handler's own error, converted with `?`.
    let sys = invoke(&r, &request("sessions.create", json!({"name": "fail"}))).expect_err("2");
    assert_eq!(
        (sys.exit().code(), sys.reason(), sys.fix()),
        (2, "disk-full", Some("teapot doctor"))
    );
    // 3: a gate failed; the result is still there.
    let gate = invoke(&r, &request("scan.start", Value::Null)).expect("result");
    assert_eq!(gate.exit.code(), 3);
    assert_eq!(gate.value, json!(["sqli"]));
    assert_eq!(gate.advice[0].kind, "gate-failed");
    assert_eq!(
        Envelope::from_value(gate.to_value()).expect("parses").exit,
        Exit::GateFailed
    );
    // 4: refused by middleware.
    let refused = invoke(&r, &request("ca.export", json!({}))).expect_err("locked");
    assert_eq!(
        (refused.exit().code(), refused.reason()),
        (4, "policy-locked")
    );

    // Every code converts to a process exit code and back.
    for code in 0..=4 {
        assert_eq!(Exit::from_code(code).map(Exit::code), Some(code));
    }
    assert_eq!(Exit::from_code(5), None);
}

#[test]
fn destructive_levels_need_their_confirmation() {
    let r = registry();
    let ctx = Ctx::default();
    // Level 2 without --yes: exit 1, nothing run, with the fix.
    let req = request("items.delete", json!({"ids": [1]}));
    let err = block_on(r.invoke(&ctx, &req, &mut NoItems)).expect_err("needs --yes");
    assert_eq!(
        (err.exit().code(), err.reason()),
        (1, reason::CONFIRMATION_REQUIRED)
    );
    // bn-slr6: the whole call, so the fix runs as printed.
    assert_eq!(err.fix(), Some("teapot items delete 1 --yes"));
    assert_eq!(ctx.runs.load(Ordering::SeqCst), 0);
    // --dry-run lowers the level; --yes satisfies level 2.
    let dry = request("items.delete", json!({"ids": [1], "dry_run": true}));
    assert!(block_on(r.invoke(&ctx, &dry, &mut NoItems)).is_ok());
    let yes = req.confirmed(Confirmation::Yes);
    assert!(block_on(r.invoke(&ctx, &yes, &mut NoItems)).is_ok());
    // Level 3 depends on the arguments, and --yes is not enough for it.
    assert_eq!(exit_of(&r, &request("ca.export", json!({}))), 0);
    let key = request("ca.export", json!({"with_key": true}));
    let err = invoke(&r, &key.clone().confirmed(Confirmation::Yes)).expect_err("human only");
    assert_eq!(
        (err.exit().code(), err.reason()),
        (4, reason::HUMAN_CONFIRMATION_REQUIRED)
    );
    assert!(invoke(&r, &key.confirmed(Confirmation::Typed)).is_ok());
}

/// bn-2tajq: nobody is told to confirm what cannot work. A confirmed call goes to its
/// handler, which checks for itself.
#[test]
fn a_call_that_cannot_work_is_refused_before_it_is_to_be_confirmed() {
    let r = registry();
    let ctx = Ctx::default();
    let req = request("items.delete", json!({"ids": [1, 404]}));
    let err = block_on(r.invoke(&ctx, &req, &mut NoItems)).expect_err("no item 404");
    assert_eq!((err.reason(), err.fix()), ("no-such-item", None));
    assert_eq!(ctx.runs.load(Ordering::SeqCst), 0);
    let yes = req.confirmed(Confirmation::Yes);
    assert!(block_on(r.invoke(&ctx, &yes, &mut NoItems)).is_ok());
}

const SIGNATURE: &str = "aaaaaaaaaaaaaaaa";
const TOKEN: &str = "e30.e30.aaaaaaaaaaaaaaaa";

/// cr-3b3odd th-1zizpl: the registry withholds what the check came to know, also a
/// token's signature on its own, which looks like nothing. A command that held it is
/// gone, and the rest of the refusal stays.
#[test]
fn a_refusal_before_the_confirmation_shows_no_secret_the_check_came_to_know() {
    let r = registry();
    let req = request("items.delete", json!({"ids": [405]}));
    let err = block_on(r.invoke(&Ctx::default(), &req, &mut NoItems)).expect_err("no item 405");
    let shown = err.to_envelope().to_value();
    assert!(!shown.to_string().contains(SIGNATURE), "{shown:#}");
    assert!(err.message().starts_with("no item at "), "{shown:#}");
    assert_eq!(err.fix(), None);
    let advice: Vec<_> = err
        .advice()
        .iter()
        .map(|a| (&*a.kind, a.command.as_deref()))
        .collect();
    assert_eq!(
        advice,
        [("seen", None), ("next", Some("teapot items list"))]
    );
}

/// cr-3b3odd: what a command answers has no secret that was added, in a value at any depth,
/// an advice or a command, and is otherwise the same.
#[test]
fn an_answer_shows_no_secret_that_the_call_knows() {
    const LINE: &str = "MIGHAgEAMBMGByqG";
    let mut known = Withheld::default();
    known.add(TOKEN);
    known.add(LINE);
    let answer = |path: &str, note: &str| {
        let filter: &[(ArgClass, &dyn std::fmt::Display)] = &[(ArgClass::Filter, &path)];
        let line = CommandLine::with_classed("teapot items list {}", filter);
        let value = json!({"path": path, "rows": [{"note": note}], "count": 3, "end": null});
        let seen = Advice::new(AdviceLevel::Info, "seen", note).with_command(line.clone());
        Reply::new(value)
            .advise(seen)
            .next(line)
            .next("teapot items list")
    };

    let plain = answer("/orders/7", "nothing of note");
    assert_eq!(known.answer(Ok(plain.clone())), Ok(plain));
    let quoted = format!("the key has {LINE} in it");
    let shown = known
        .answer(Ok(answer(SIGNATURE, &quoted)))
        .expect("a reply");
    let text = format!("{shown:?}");
    assert!(!text.contains(SIGNATURE) && !text.contains(LINE), "{text}");
    assert_eq!(shown.value["count"], 3);
    let advice: Vec<_> = shown
        .advice
        .iter()
        .map(|a| (&*a.kind, a.command.as_deref()))
        .collect();
    assert_eq!(
        advice,
        [("seen", None), ("next", Some("teapot items list"))]
    );

    let refused = CommandError::usage("no-such-item", quoted).with_fix("teapot items list");
    let refused = known.answer::<Value>(Err(refused)).expect_err("a refusal");
    assert!(!refused.message().contains(LINE), "{refused}");
    assert_eq!(refused.fix(), Some("teapot items list"));
}

/// bn-2tajq: the line without its secret argument is not the call as typed.
#[test]
fn a_line_that_lacks_a_secret_argument_is_marked() {
    let info = CommandInfo::of::<SessionsCreate>().expect("info");
    for (args, lacks) in [
        (json!({"name": "admin"}), false),
        (json!({"name": "admin", "cookie": null}), false),
        (json!({"name": "admin", "cookie": "sid=abc"}), true),
    ] {
        let (line, redacted, _) = recorded_line(&info, &args, false, &Known::EMPTY);
        assert_eq!(
            (line.as_str(), redacted),
            ("teapot sessions create admin", lacks)
        );
    }
}

// ---- A context lowers a level, never raises it (bn-29js) ------------------------

/// Arguments of the three level commands: what the context answers.
#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
struct LevelArgs {
    /// The level `confirm_level` answers: 1 none, 2 confirm; absent: the
    /// declared one.
    #[serde(default)]
    answer: Option<u8>,
}

const fn level_of(answer: Option<u8>, declared: Destructive) -> Destructive {
    match answer {
        Some(1) => Destructive::Reversible,
        Some(2) => Destructive::Confirm,
        _ => declared,
    }
}

/// Declared level 1 (reversible): a context answer of 2 must be clamped.
struct LevelsRaise;

impl Command for LevelsRaise {
    type Args = LevelArgs;
    type Output = u8;
    const SPEC: CommandSpec = CommandSpec::new("levels.raise", "Declared reversible", "level")
        .mutating()
        .destructive(Destructive::Confirm)
        .examples(&[Example::new("Run", "teapot levels raise")])
        .workflow(&[Example::new("Run", "teapot levels raise")]);

    fn destructive(_: &LevelArgs) -> Destructive {
        Destructive::Reversible
    }
}

impl Handler<Ctx> for LevelsRaise {
    async fn run(ctx: &Ctx, _: LevelArgs) -> Result<Reply<u8>, CommandError> {
        ctx.runs.fetch_add(1, Ordering::SeqCst);
        Ok(1.into())
    }

    fn confirm_level(_: &Ctx, args: &LevelArgs, declared: Destructive) -> Destructive {
        level_of(args.answer, declared)
    }
}

/// Declared level 2: the context may lower it.
struct LevelsLower;

impl Command for LevelsLower {
    type Args = LevelArgs;
    type Output = u8;
    const SPEC: CommandSpec = CommandSpec::new("levels.lower", "Declared confirm", "level")
        .mutating()
        .destructive(Destructive::Confirm)
        .examples(&[Example::new("Run", "teapot levels lower")])
        .workflow(&[Example::new("Run", "teapot levels lower")]);
}

impl Handler<Ctx> for LevelsLower {
    async fn run(ctx: &Ctx, _: LevelArgs) -> Result<Reply<u8>, CommandError> {
        ctx.runs.fetch_add(1, Ordering::SeqCst);
        Ok(2.into())
    }

    fn confirm_level(_: &Ctx, args: &LevelArgs, declared: Destructive) -> Destructive {
        level_of(args.answer, declared)
    }
}

/// Declared level 2 and the default `confirm_level`.
struct LevelsDefault;

impl Command for LevelsDefault {
    type Args = LevelArgs;
    type Output = u8;
    const SPEC: CommandSpec = CommandSpec::new("levels.keep", "Declared confirm", "level")
        .mutating()
        .destructive(Destructive::Confirm)
        .examples(&[Example::new("Run", "teapot levels keep")])
        .workflow(&[Example::new("Run", "teapot levels keep")]);
}

impl Handler<Ctx> for LevelsDefault {
    async fn run(ctx: &Ctx, _: LevelArgs) -> Result<Reply<u8>, CommandError> {
        ctx.runs.fetch_add(1, Ordering::SeqCst);
        Ok(3.into())
    }
}

fn levels() -> Registry<Ctx> {
    let mut r = Registry::new();
    r.register::<LevelsRaise>().expect("raise");
    r.register::<LevelsLower>().expect("lower");
    r.register::<LevelsDefault>().expect("keep");
    r
}

#[test]
fn a_context_cannot_raise_the_level_above_the_declared_one() {
    let r = levels();
    let ctx = Ctx::default();
    // Declared level 1, the context answers 2: clamped, it runs unconfirmed.
    let req = request("levels.raise", json!({"answer": 2}));
    assert!(block_on(r.invoke(&ctx, &req, &mut NoItems)).is_ok());
    assert_eq!(ctx.runs.load(Ordering::SeqCst), 1);
}

#[test]
fn a_context_can_lower_confirm_to_none_and_otherwise_confirm_holds() {
    let r = levels();
    let ctx = Ctx::default();
    // Lowered: runs without --yes.
    let lowered = request("levels.lower", json!({"answer": 1}));
    assert!(block_on(r.invoke(&ctx, &lowered, &mut NoItems)).is_ok());
    assert_eq!(ctx.runs.load(Ordering::SeqCst), 1);
    // The context answers the declared level: --yes is needed.
    let kept = request("levels.lower", json!({"answer": 2}));
    let err = block_on(r.invoke(&ctx, &kept, &mut NoItems)).expect_err("needs --yes");
    assert_eq!(err.reason(), reason::CONFIRMATION_REQUIRED);
    assert_eq!(ctx.runs.load(Ordering::SeqCst), 1, "nothing ran");
    assert!(block_on(r.invoke(&ctx, &kept.confirmed(Confirmation::Yes), &mut NoItems)).is_ok());
}

#[test]
fn the_default_confirm_level_keeps_the_declared_level() {
    let r = levels();
    let ctx = Ctx::default();
    let req = request("levels.keep", json!({}));
    let err = block_on(r.invoke(&ctx, &req, &mut NoItems)).expect_err("needs --yes");
    assert_eq!(err.reason(), reason::CONFIRMATION_REQUIRED);
    assert_eq!(ctx.runs.load(Ordering::SeqCst), 0);
    assert!(block_on(r.invoke(&ctx, &req.confirmed(Confirmation::Yes), &mut NoItems)).is_ok());
}

#[test]
fn sibling_exit_codes_translate() {
    assert_eq!(Exit::from_sibling_tool(Some(0)), Exit::Success);
    assert_eq!(Exit::from_sibling_tool(Some(2)), Exit::Refused);
    assert_eq!(Exit::from_sibling_tool(Some(2)).code(), 4);
    assert_eq!(Exit::from_sibling_tool(Some(1)), Exit::System);
    assert_eq!(Exit::from_sibling_tool(Some(137)), Exit::System);
    assert_eq!(Exit::from_sibling_tool(None), Exit::System);
}

#[test]
fn error_envelope_round_trips() {
    let error = CommandError::refused("out-of-scope", "evil.example is not in scope")
        .with_fix("teapot scope add evil.example");
    let body = error.to_envelope().to_value();
    assert_eq!(
        body,
        json!({"error": {"code": 4, "reason": "out-of-scope",
                         "message": "evil.example is not in scope",
                         "fix": "teapot scope add evil.example"},
               "advice": []})
    );
    let parsed = Envelope::from_value(body).expect("envelope");
    assert_eq!(CommandError::from_envelope(&parsed), Some(error));
    insta::assert_json_snapshot!("error_schema", error_schema());
    // bn-2vt5: the names of left-out arguments round-trip too.
    let error = CommandError::usage(reason::INVALID_ARGUMENTS, "missing required argument <KEY>")
        .with_missing(vec!["key".to_owned()]);
    let body = error.to_envelope().to_value();
    assert_eq!(body["error"]["missing"], json!(["key"]));
    let parsed = Envelope::from_value(body).expect("envelope");
    assert_eq!(CommandError::from_envelope(&parsed), Some(error));
}

/// bn-2vt5: a socket call that leaves out a required argument is told
/// which one, by name.
#[test]
fn a_missing_argument_is_named() {
    let err = invoke(&registry(), &request("sessions.create", json!({}))).expect_err("missing");
    assert_eq!(err.reason(), reason::INVALID_ARGUMENTS);
    assert_eq!(err.missing(), ["name"]);
    assert!(err.message().contains("name"), "{}", err.message());
}

#[test]
fn envelope_shape_is_enforced_on_parse() {
    assert_eq!(
        Envelope::from_value(json!([])),
        Err(EnvelopeError::NotAnObject)
    );
    assert_eq!(
        Envelope::from_value(json!({"items": []})),
        Err(EnvelopeError::NoAdvice)
    );
    assert_eq!(
        Envelope::from_value(json!({"a": 1, "b": 2, "advice": []})),
        Err(EnvelopeError::CollectionKeys(2))
    );
}

// ---- Audit ------------------------------------------------------------------

#[test]
fn mutating_command_writes_an_audit_entry_with_secret_as_reference() {
    let sink = Arc::new(MemorySink::new());
    let mut r = registry();
    r.add_middleware(AuditLog::new(sink.clone()).with_pass(|| {
        Some(PassInForce {
            id: "pass-1".to_owned(),
            digest: "sha256:00".to_owned(),
        })
    }));
    let req = request(
        "sessions.create",
        json!({"name": "admin", "cookie": "sid=TOPSECRET", "header": ["X: 1"]}),
    );
    invoke(&r, &req).expect("runs");

    let records = sink.records();
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.command, "sessions.create");
    assert_eq!(record.exit, Exit::Success);
    assert_eq!(record.reason, None);
    assert_eq!(record.at, datetime!(2026-11-19 12:00 UTC));
    assert_eq!(record.pass.as_ref().map(|p| p.id.as_str()), Some("pass-1"));
    assert_eq!(
        record.args,
        // bn-13yf round 10: arguments of no class are recorded as their size.
        json!({
            "name": "[REDACTED 5 bytes]",
            "cookie": {"secret": "cookie"},
            "header": ["[REDACTED 4 bytes]"]
        })
    );
    // The value appears nowhere in what the sink would store.
    let stored = serde_json::to_string(record).expect("serializes");
    assert!(!stored.contains("TOPSECRET"), "{stored}");
    assert!(
        stored.contains(r#""at":"2026-11-19T12:00:00Z""#),
        "{stored}"
    );
}

#[test]
fn audit_skips_read_only_and_records_failures_and_refusals() {
    let sink = Arc::new(MemorySink::new());
    let mut r = registry();
    // Audit added before the lock: it still sees the lock's refusal.
    r.add_middleware(AuditLog::new(sink.clone()));
    r.add_middleware(Lock(&["items.delete"]));

    invoke(&r, &request("flows.tail", json!({"limit": 0}))).expect("read-only runs");
    invoke(&r, &request("ca.export", json!({}))).expect("read-only, level 1");
    assert_eq!(sink.records().len(), 0);

    let _ = invoke(&r, &request("items.delete", json!({"ids": [1]})));
    let _ = invoke(&r, &request("sessions.create", json!({"name": "fail"})));
    // Read-only but level 3 with these arguments: audited.
    let _ = invoke(&r, &request("ca.export", json!({"with_key": true})));
    // Arguments that do not parse were never attempted: not audited.
    let _ = invoke(&r, &request("sessions.create", json!({"name": 1})));

    let got: Vec<(String, u8, Option<String>)> = sink
        .records()
        .into_iter()
        .map(|r| (r.command, r.exit.code(), r.reason))
        .collect();
    assert_eq!(
        got,
        vec![
            (
                "items.delete".to_owned(),
                4,
                Some("policy-locked".to_owned())
            ),
            (
                "sessions.create".to_owned(),
                2,
                Some("disk-full".to_owned())
            ),
            (
                "ca.export".to_owned(),
                4,
                Some(reason::HUMAN_CONFIRMATION_REQUIRED.to_owned())
            ),
        ]
    );
}

#[test]
fn refused_command_does_not_run() {
    let mut r = registry();
    r.add_middleware(Lock(&["sessions.create"]));
    let ctx = Ctx::default();
    let req = request("sessions.create", json!({"name": "a"}));
    let err = block_on(r.invoke(&ctx, &req, &mut NoItems)).expect_err("refused");
    assert_eq!(err.exit(), Exit::Refused);
    assert_eq!(ctx.runs.load(Ordering::SeqCst), 0);
}

#[test]
fn secret_debug_is_redacted() {
    let s = Secret::new("hunter2".to_owned());
    assert_eq!(format!("{s:?}"), "Secret(<redacted>)");
}

// ---- Declaration checks -------------------------------------------------

macro_rules! sample {
    ($ty:ident, $args:ty, $spec:expr) => {
        struct $ty;
        impl Command for $ty {
            type Args = $args;
            type Output = ();
            const SPEC: CommandSpec = $spec;
        }
    };
}

const EX: &[Example] = &[Example::new("x", "teapot x y")];

#[derive(Serialize, Deserialize, JsonSchema)]
struct TokenArgs {
    token: String,
}

#[derive(Serialize, Deserialize, JsonSchema)]
struct NestedArgs {
    inner: TailArgs,
}

#[derive(Serialize, Deserialize, JsonSchema)]
struct FlagArgs {
    force: bool,
}

#[derive(Serialize, Deserialize, JsonSchema)]
struct TwoArgs {
    #[serde(default)]
    first: Option<String>,
    second: String,
}

sample!(
    BadName,
    NoArgs,
    CommandSpec::new("X.y", "x", "xs").examples(EX).workflow(EX)
);
sample!(
    BadSummary,
    NoArgs,
    CommandSpec::new("x.y", "Does x.", "xs")
        .examples(EX)
        .workflow(EX)
);
sample!(
    Reserved,
    NoArgs,
    CommandSpec::new("x.y", "x", "advice")
        .examples(EX)
        .workflow(EX)
);
sample!(
    NoExamples,
    NoArgs,
    CommandSpec::new("x.y", "x", "xs").workflow(EX)
);
sample!(
    WrongExample,
    NoArgs,
    CommandSpec::new("x.y", "x", "xs")
        .examples(&[Example::new("x", "teapot x yz")])
        .workflow(EX)
);
sample!(
    NoWorkflow,
    NoArgs,
    CommandSpec::new("x.y", "x", "xs").examples(EX)
);
sample!(
    Unmarked,
    TokenArgs,
    CommandSpec::new("x.y", "x", "xs").examples(EX).workflow(EX)
);
sample!(
    Nested,
    NestedArgs,
    CommandSpec::new("x.y", "x", "xs").examples(EX).workflow(EX)
);
sample!(
    Required,
    FlagArgs,
    CommandSpec::new("x.y", "x", "xs").examples(EX).workflow(EX)
);
sample!(
    BadHint,
    NoArgs,
    CommandSpec::new("x.y", "x", "xs")
        .args(&[ArgHint::flag("nope")])
        .examples(EX)
        .workflow(EX)
);
sample!(
    BadOrder,
    TwoArgs,
    CommandSpec::new("x.y", "x", "xs")
        .args(&[ArgHint::positional("first"), ArgHint::positional("second")])
        .examples(EX)
        .workflow(EX)
);
sample!(
    NotStruct,
    String,
    CommandSpec::new("x.y", "x", "xs").examples(EX).workflow(EX)
);

#[test]
fn broken_declarations_are_refused() {
    use RegistryError as E;
    assert!(matches!(CommandInfo::of::<BadName>(), Err(E::BadName(_))));
    assert!(matches!(
        CommandInfo::of::<BadSummary>(),
        Err(E::BadSummary(_))
    ));
    assert!(matches!(
        CommandInfo::of::<Reserved>(),
        Err(E::BadCollection(..))
    ));
    assert!(matches!(
        CommandInfo::of::<NoExamples>(),
        Err(E::BadExamples(..))
    ));
    assert!(matches!(
        CommandInfo::of::<WrongExample>(),
        Err(E::BadExamples(..))
    ));
    assert!(matches!(
        CommandInfo::of::<NoWorkflow>(),
        Err(E::BadWorkflow(..))
    ));
    assert!(matches!(
        CommandInfo::of::<Unmarked>(),
        Err(E::UnmarkedSecret(..))
    ));
    assert!(matches!(
        CommandInfo::of::<Nested>(),
        Err(E::UnsupportedArgument(..))
    ));
    assert!(matches!(
        CommandInfo::of::<Required>(),
        Err(E::RequiredFlag(..))
    ));
    assert!(matches!(
        CommandInfo::of::<BadHint>(),
        Err(E::UnknownHint(..))
    ));
    assert!(matches!(
        CommandInfo::of::<BadOrder>(),
        Err(E::BadPositional(..))
    ));
    assert!(matches!(
        CommandInfo::of::<NotStruct>(),
        Err(E::ArgsNotObject(_))
    ));

    let mut r = registry();
    assert_eq!(
        r.register::<SessionsCreate>(),
        Err(E::Duplicate("sessions.create"))
    );
}

#[test]
fn registry_lists_commands_by_name() {
    let names: Vec<&str> = registry().commands().map(CommandInfo::name).collect();
    assert_eq!(
        names,
        [
            "ca.export",
            "flows.tail",
            "items.delete",
            "scan.start",
            "sessions.create"
        ]
    );
}

impl Handler<Ctx> for BadName {
    async fn run(_ctx: &Ctx, _args: NoArgs) -> Result<Reply<()>, CommandError> {
        Ok(().into())
    }
}

#[test]
fn register_refuses_a_broken_declaration() {
    let mut r: Registry<Ctx> = Registry::new();
    assert_eq!(r.register::<BadName>(), Err(RegistryError::BadName("X.y")));
    assert_eq!(r.commands().count(), 0);
}

/// Arguments of `teapot run -- <cmd…>` with a repeated secret.
#[derive(Serialize, Deserialize, JsonSchema)]
struct RunArgs {
    /// Values to inject; secret.
    #[serde(default)]
    env_secret: Vec<Secret<String>>,
    /// The command and its arguments.
    command: Vec<String>,
}

sample!(
    RunCmd,
    RunArgs,
    CommandSpec::new("run", "Run a command through the proxy", "run")
        .mutating()
        .args(&[ArgHint::trailing("command")])
        .examples(&[Example::new(
            "curl",
            "teapot run -- curl -k https://example.com"
        )])
        .workflow(&[Example::new(
            "curl",
            "teapot run -- curl https://example.com"
        )])
);

#[test]
fn trailing_argument_and_repeated_secret() {
    let info = CommandInfo::of::<RunCmd>().expect("valid");
    let command = info.arg("command").expect("command");
    assert_eq!(
        (
            command.position,
            command.trailing,
            command.kind,
            command.hint
        ),
        (Some(0), true, ArgKind::Repeated, ValueHint::CommandName)
    );
    assert!(info.arg("env_secret").expect("env_secret").secret);
    let redacted = info.for_record(&json!({
        "env_secret": ["A=1", "B=2"],
        "command": ["curl", "-k"],
        "stray": "dropped"
    }));
    assert_eq!(
        redacted,
        json!({
            "env_secret": {"secret": "env_secret"},
            "command": ["[REDACTED 4 bytes]", "[REDACTED 2 bytes]"]
        })
    );
}

const fn assert_send<T: Send>(_: &T) {}

/// The socket server awaits `invoke` on asupersync's multi-thread runtime, so
/// its future must be `Send`.
#[test]
fn invoke_future_is_send() {
    let r = registry();
    let ctx = Ctx::default();
    let req = request("flows.tail", json!({}));
    let mut sink = NoItems;
    let future = r.invoke(&ctx, &req, &mut sink);
    assert_send(&future);
    drop(future);
}

// bn-f6h6: a command whose caller goes away keeps its audit row.

const HOLD_EX: &[Example] = &[Example::new("Hold", "teapot waits hold")];

sample!(
    WaitsHold,
    NoArgs,
    CommandSpec::new("waits.hold", "Wait until the caller goes", "wait")
        .mutating()
        .examples(HOLD_EX)
        .workflow(HOLD_EX)
);

impl Handler<Ctx> for WaitsHold {
    async fn run(ctx: &Ctx, _args: NoArgs) -> Result<Reply<()>, CommandError> {
        ctx.runs.fetch_add(1, Ordering::SeqCst);
        std::future::pending().await
    }
}

/// The socket server drops a command's future when its client goes (a
/// `--wait` ended by Ctrl-C, or by Esc in the TUI). The audit row is still
/// written, once, with the reason `cancelled`; a command that ends writes
/// its own row and no second one.
#[test]
fn a_command_dropped_before_it_ends_is_audited_as_cancelled() {
    let sink = Arc::new(MemorySink::new());
    let mut r = registry();
    r.register::<WaitsHold>().expect("waits.hold");
    r.add_middleware(AuditLog::new(sink.clone()));
    let ctx = Ctx::default();
    let req = request("waits.hold", json!({}));
    let mut items = NoItems;
    {
        let mut future = pin!(r.invoke(&ctx, &req, &mut items));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut cx).is_pending(), "it waits");
        assert_eq!(ctx.runs.load(Ordering::SeqCst), 1, "the handler runs");
        assert!(
            sink.records().is_empty(),
            "nothing is written while it runs"
        );
    }
    let records = sink.records();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].command, "waits.hold");
    assert_eq!(records[0].exit, Exit::System);
    assert_eq!(records[0].reason.as_deref(), Some(reason::CANCELLED));

    // A command that ends is recorded once, as before.
    invoke(&r, &request("sessions.create", json!({"name": "admin"}))).expect("runs");
    assert_eq!(sink.records().len(), 2);
    assert_eq!(sink.records()[1].reason, None);
}

// ---- bn-3o32: a confirmation error repeats the call as the audit log records it

const T1: &str = "T1user-3c7e1a9d5b";
const T2: &str = "T2token-8a2d6f4b0c";
const T3: &str = "T3akia-AKIAK6MARKQ7Z3X9W2V4";

fn marked(text: &str) -> Vec<&'static str> {
    [T1, T2, T3, "AKIAK6MARKQ7Z3X9W2V4"]
        .into_iter()
        .filter(|m| text.contains(m))
        .collect()
}

#[test]
fn a_confirmation_error_shows_the_call_as_recorded_and_says_it_is_not_runnable() {
    use crate::commands::flows_annotate::FlowsDelete;
    use crate::commands::rules::RulesAdd;
    // A filter with user information, a sensitive parameter name and a
    // secret-formatted value under a neutral name.
    let filter = format!("url:http://bob:{T1}@h.test/a?token={T2}&ref=AKIAK6MARKQ7Z3X9W2V4");
    let info = CommandInfo::of::<FlowsDelete>().expect("flows delete");
    let err = confirm(
        &info,
        Destructive::Confirm,
        &request("flows.delete", json!({ "target": filter })),
    )
    .expect_err("needs --yes");
    let shown = format!("{} {:?}", err.message(), err.fix());
    assert!(marked(&shown).is_empty(), "{shown}");
    assert_eq!(err.fix(), None, "a changed line is no fix: {shown}");
    assert!(shown.contains("teapot flows delete"), "{shown}");
    assert!(shown.contains("redacted in that command"), "{shown}");
    // Control: a filter with nothing to redact keeps its runnable fix.
    let err = confirm(
        &info,
        Destructive::Confirm,
        &request("flows.delete", json!({ "target": "host:h.test" })),
    )
    .expect_err("needs --yes");
    assert_eq!(err.fix(), Some("teapot flows delete host:h.test --yes"));

    // A command only a person confirms: the destination of a rule.
    let info = CommandInfo::of::<RulesAdd>().expect("rules add");
    let args = json!({
        "kind": "map-remote",
        "filter": "host:h.test",
        "args": [format!("http://bob:{T1}@staging.test/?token={T2}")],
    });
    let err =
        confirm(&info, Destructive::HumanOnly, &request("rules.add", args)).expect_err("a person");
    let shown = format!("{} {:?}", err.message(), err.fix());
    assert!(marked(&shown).is_empty(), "{shown}");
    assert_eq!(err.fix(), None, "{shown}");
    assert!(shown.contains("redacted in that command"), "{shown}");
}

#[test]
fn a_filter_is_recorded_without_user_information_or_secret_values() {
    let filter = format!(
        "host:h.test path:/a?token={T2}&x=1 res.header.authorization:\"Bearer {T1}\" url:http://bob:{T1}@h.test/ ref=AKIAK6MARKQ7Z3X9W2V4"
    );
    let recorded = redaction::filter_for_record(&filter);
    assert!(marked(&recorded).is_empty(), "{recorded}");
    // What names no credential is kept, so a filter stays readable.
    assert!(
        recorded.contains("host:h.test path:/a?token="),
        "{recorded}"
    );
    assert_eq!(
        redaction::filter_for_record("host:h.test status:200"),
        "host:h.test status:200"
    );
}

#[test]
fn the_words_of_a_filter_are_one_text_to_the_record() {
    use crate::commands::flows::FlowsList;
    let info = CommandInfo::of::<FlowsList>().expect("flows list");
    // `bearer` and its token come as two words: neither alone is a credential.
    let row = info.for_record(&json!({ "filter": ["bearer", "opaque-token-123456"] }));
    let shown = row.to_string();
    assert!(!shown.contains("opaque-token-123456"), "{shown}");
    // Words that hold nothing stay words.
    let row = info.for_record(&json!({ "filter": ["host:h.test", "status:200"] }));
    assert_eq!(row["filter"], json!(["host:h.test", "status:200"]));
    // A change in the word count is one record.
    let (words, changed) = redaction::filter_words_for_record(&[
        "authorization:bearer".to_owned(),
        "T9secret-abcdef".to_owned(),
    ]);
    assert!(changed);
    assert!(
        words.iter().all(|w| !w.contains("T9secret-abcdef")),
        "{words:?}"
    );
}

/// Every printed command line is built from a call's arguments in the
/// registry's order of flags. For every example of every registered command:
/// parse it, build the line the registry prints for those arguments, parse
/// that, and require the same arguments back (values compared, not order)
/// and the same line again. A line the CLI's parser would read differently,
/// or refuse, fails here.
#[test]
fn every_registered_commands_printed_line_parses_back_to_its_arguments() {
    let infos = crate::commands::all().expect("registry");
    let catalog = argv::Catalog::new(infos.clone(), Vec::new()).expect("catalog");
    let (mut checked, mut commands) = (0, std::collections::BTreeSet::new());
    for info in &infos {
        for example in info.spec().examples {
            let Some(text) = example.command.strip_prefix("teapot ") else {
                continue;
            };
            // Placeholders and shell syntax are not a line to parse.
            let Ok(first) = catalog.parse_line(text) else {
                continue;
            };
            let (line, redacted, _) = recorded_line(first.info, &first.args, false, &Known::EMPTY);
            // A line recording changed, or that lacks a secret argument, is marked
            // and never offered to run.
            if redacted {
                continue;
            }
            let text2 = line.strip_prefix("teapot ").expect("a teapot line");
            let again = catalog.parse_line(text2).unwrap_or_else(|e| {
                panic!(
                    "`{line}` (from `{}`) does not parse: {e:?}",
                    example.command
                )
            });
            assert_eq!(again.info.name(), first.info.name(), "{line}");
            let (want, got) = (
                first.args.as_object().cloned().unwrap_or_default(),
                again.args.as_object().cloned().unwrap_or_default(),
            );
            for (key, value) in &got {
                assert_eq!(
                    want.get(key),
                    Some(value),
                    "{key} in `{line}` (from `{}`)",
                    example.command
                );
            }
            let (line2, _, _) = recorded_line(again.info, &again.args, false, &Known::EMPTY);
            assert_eq!(line, line2, "from `{}`", example.command);
            commands.insert(info.name());
            checked += 1;
        }
    }
    assert!(checked > 100, "only {checked} examples round-tripped");
    assert!(commands.len() > 80, "only {} commands", commands.len());
}

/// bn-13yf: on a printed line ([`CommandInfo::for_line`]) the elements of a
/// repeated argument with no class are one text, and so are two adjacent
/// positional ones: a credential split across them (`Bearer` and its token,
/// a Digest answer word by word) withholds every element, the count kept
/// (TESTMARKER-13yf-split-across-args). The record
/// ([`CommandInfo::for_record`]) keeps each as its size.
#[test]
fn a_credential_split_across_unclassed_arguments_is_withheld() {
    use crate::commands::flows_annotate::FlowsTag;
    let info = CommandInfo::of::<FlowsTag>().expect("flows tag");
    let args = json!({ "target": "999", "tags": ["Bearer", "OPAQUE-TOKEN-X1"] });
    let row = info.for_line(&args);
    assert_eq!(row["tags"], json!([WITHHELD_TEXT, WITHHELD_TEXT]), "{row}");
    let row = info.for_record(&args);
    assert_eq!(
        row["tags"],
        json!(["[REDACTED 6 bytes]", "[REDACTED 15 bytes]"]),
        "{row}"
    );
    let row = info.for_line(&json!({
        "target": "999",
        "tags": ["Digest", "username=X2u,", "realm=X3r,", "nonce=X4n,", "response=X5p"],
    }));
    let shown = row.to_string();
    for m in ["X2u", "X3r", "X4n", "X5p"] {
        assert!(!shown.contains(m), "{shown}");
    }
    // Across the target and the first tag.
    let row = info.for_line(&json!({ "target": "Bearer", "tags": ["OPAQUE-TOKEN-X6"] }));
    assert!(!row.to_string().contains("OPAQUE-TOKEN-X6"), "{row}");
    // Tags that hold nothing stay as they are on the line.
    let row = info.for_line(&json!({ "target": "999", "tags": ["reviewed", "state:ok"] }));
    assert_eq!(row["tags"], json!(["reviewed", "state:ok"]), "{row}");
}

const WITHHELD_TEXT: &str = "[REDACTED]";

/// th-2j54c8 (round 5): a message is recorded as text, and a run with no
/// white space is one word. The resolved-call message keeps its selectors
/// through the record; compact JSON of the same list would not.
#[test]
fn a_resolved_call_message_keeps_its_selectors_through_the_record() {
    let replaced = [
        Replacement {
            arg: "flow".into(),
            item: None,
            part: None,
            typed: "@last".into(),
            id: 3,
        },
        Replacement {
            arg: "flows".into(),
            item: Some(1),
            part: Some(2),
            typed: "@sel:tui-2".into(),
            id: 9,
        },
    ];
    let text = resolved_call_text(&replaced).expect("text");
    let error = CommandError::usage(reason::CONFIRMATION_REQUIRED, "asks")
        .with_advice(Advice::new(AdviceLevel::Info, RESOLVED_CALL, text.clone()));
    let kept = &error.advice()[0].message;
    assert_eq!(kept, &text);
    let back: Vec<Replacement> = serde_json::from_str(kept).expect("JSON");
    assert_eq!(back, replaced);
    // The compact form is one word: the recorder reads a colon before the
    // `@` of the selector as a credential.
    let compact = serde_json::to_string(&replaced).expect("text");
    let error = CommandError::usage(reason::CONFIRMATION_REQUIRED, "asks").with_advice(
        Advice::new(AdviceLevel::Info, RESOLVED_CALL, compact.clone()),
    );
    assert_ne!(error.advice()[0].message, compact);
}

// bn-2b6i8: the audited commands in flight.

/// Fails a row that is written when its command is not counted any more.
struct Counted(InFlight, MemorySink);

impl AuditSink for Counted {
    fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
        assert_eq!(self.0.commands(), [record.command.as_str()]);
        self.1.write(record)
    }
}

/// A command counts until its row is handed in, whether it ended, was refused
/// by a middleware before the audit log, or its caller went away. Once closed
/// an audited command does not run; one that is not audited does.
#[test]
fn an_audited_command_is_in_flight_until_its_row_is_handed_in() {
    let in_flight = InFlight::default();
    let sink = Arc::new(Counted(in_flight.clone(), MemorySink::new()));
    let mut r = registry();
    r.register::<WaitsHold>().expect("waits.hold");
    r.set_in_flight(in_flight.clone());
    r.add_middleware(Lock(&["items.delete"]));
    r.add_middleware(AuditLog::new(sink.clone()));
    let ctx = Ctx::default();

    let create = request("sessions.create", json!({"name": "admin"}));
    invoke(&r, &create).expect("runs");
    invoke(&r, &request("items.delete", json!({"ids": [1]}))).expect_err("locked");
    assert_eq!(sink.1.records().len(), 2);
    assert_eq!(in_flight.commands(), [""; 0]);

    let req = request("waits.hold", json!({}));
    let mut items = NoItems;
    let mut held = Box::pin(r.invoke(&ctx, &req, &mut items));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(held.as_mut().poll(&mut cx).is_pending());
    assert_eq!(in_flight.commands(), ["waits.hold"]);
    in_flight.close();
    let late = invoke(&r, &create).expect_err("refused");
    assert_eq!(late.reason(), "engine-stopping");
    invoke(&r, &request("flows.tail", json!({}))).expect("not audited");
    assert_eq!(sink.1.records().len(), 2);
    drop(held);
    assert_eq!(sink.1.records().len(), 3);
    assert_eq!(in_flight.commands(), [""; 0]);
}
