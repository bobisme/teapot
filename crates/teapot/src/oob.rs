//! `teapot oob serve|client add|client list|client remove|unmatched`: the
//! out-of-band interaction server, its clients and the requests it could
//! not match (bn-gwy8, bn-2gse, plan 9.12, `notes/oob-layout.md`,
//! `docs/oob.md`).
//!
//! Front-end commands, not registry commands, like `engine pipe`: these
//! never start, find or talk to an engine, and need no project. They work
//! on the data directory alone (`--data`, default the state directory's
//! `oob/`). The server is `teapot_oob::server`. The noun's other verbs
//! (`status`, `mint`, `poll`, `show`, `export`, bn-a4rr) are registry
//! commands that go through the engine; [`merged`] puts both in one help.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::{Arg, ArgAction, ArgMatches, Command};
use signal_hook::consts::{SIGINT, SIGTERM};
use teapot_api::registry::{CommandError, Exit, argv};
use teapot_oob::delegation::SystemResolver;
use teapot_oob::server::{self, Config, DomainConfig, HttpsConfig, Limits, StartError};
use teapot_oob::store::{Store, StoreError};

use crate::errors;
use crate::format::{Format, Style};
use crate::globals::{self, Env};

/// The noun.
pub const NOUN: &str = "oob";

/// The verbs this module runs; the noun's others are registry commands.
const VERBS: [&str; 3] = ["client", "serve", "unmatched"];

const SUMMARY: &str = "Catch the callbacks of blind payloads";

const HELP: &str = "\
The out-of-band interaction server catches the requests a target makes \
when a blind payload works (server-side request forgery, for one). Run it \
on a host you control, outside any worker's network namespace. There is no \
default public server: a payload host name tells a third party which target \
is being tested.

`serve` listens on two addresses: --http for the targets (any request, \
answered with a fixed `ok`; a request whose first path segment is a minted \
label is recorded with its raw bytes and their SHA-256) and --api for the \
clients (HTTPS with a self-signed certificate, pinned by its sha256: \
fingerprint). With --domain, a label is also matched as the leftmost label \
of the Host (LABEL.DOMAIN), --dns answers DNS for the domain and records \
queries for LABEL.DOMAIN, and --https serves the interaction listener over \
TLS with your certificate. `client add` makes a client and prints its \
secret once. `unmatched` shows the requests that carried no known label. \
`serve`, `client` and `unmatched` never start or reach an engine.

A project uses one server, named by oob.server, oob.pin and oob.client \
(a session secret that holds the client secret). `status`, `mint` and \
`poll` reach the server through the engine, under the pass; `show` and \
`export` read the interactions `poll` copied into the project. See \
docs/oob.md.";

const SERVE_HELP: &str = "\
Serves until interrupted (Ctrl-C or SIGTERM). Prints the bound addresses, \
their class (loopback, private, public or wildcard) and the API pin. A \
wildcard address is taken only when written out (0.0.0.0:80, [::]:80).

Limits: 256 connections, a 32 KiB head, a 64 KiB body, 10 s per request, \
30 s idle, 100 requests per connection, 1000 interactions per label, and \
--max-store bytes in all. Past a limit a request is cut or refused and \
counted, never evicted; GET /v1/health shows every limit.

DNS (--dns, with --domain, --ns and --public-ip): authoritative only, for \
names at or under the domain; any other name is refused, and the server \
never asks another server for anyone. A and AAAA answer with --public-ip, \
the apex answers NS and SOA with --ns. 50 queries a second per source and \
500 in all; a UDP answer fits 512 bytes. At start and on GET /v1/health (at \
most once a minute) it asks the system resolver for the domain's NS \
records and says whether the delegation is right.

HTTPS (--https, with --domain, --https-cert and --https-key): your PEM \
certificate chain and key. The key must be yours and not readable by group \
or others (chmod 600). No certificate is made or fetched.

Exit codes: 0 stopped by a signal, 1 a bad flag, 2 the data directory is \
in use or unsafe, the HTTPS key or certificate is refused, or an address \
cannot be bound.";

const UNMATCHED_HELP: &str = "\
Reads the data directory's store directly, not the API: it needs no secret, \
no engine and no project, opens the database read-only (it migrates nothing, \
and reads a store of an older version as it is), and works while `serve` runs. A \
request with no known label is counted per source address; for the first \
4096 addresses the first 4 KiB of the first request is kept. This shows \
them, newest first: the source, the listener it came to, whether the source \
is verified (it came over TCP; a UDP source is a claim, and none is kept), \
when, how many requests came from it, and the first bytes, escaped (`\\r`, \
`\\n`, `\\x1b`) so that nothing in them reaches your terminal as a \
control character. A row kept before the store recorded the listener shows \
`unknown`.";

/// The `oob` noun as this module parses it: `serve`, `client` and
/// `unmatched`.
fn command() -> Command {
    // As every noun in the root help: its verbs. The summary heads the
    // noun's own help.
    Command::new(NOUN)
        .about("client, serve")
        .before_help(SUMMARY)
        .after_help(HELP)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .arg(data_arg())
        .subcommands(verbs())
}

/// The registry's `oob` noun with this module's verbs added, for the help
/// tree: one noun, every verb, sorted, its about the list of verbs.
#[must_use]
pub fn merged(registry: &Command) -> Command {
    // `--data` belongs to `serve` and `client` only: on the noun it would
    // reach the registry verbs, which do not take it.
    let mut subs: Vec<Command> = registry.get_subcommands().cloned().collect();
    subs.extend(verbs().into_iter().map(|v| v.arg(data_arg())));
    subs.sort_by(|a, b| a.get_name().cmp(b.get_name()));
    // A registry verb keeps the place it had among the registry's: give
    // each its place in the sorted list.
    let subs: Vec<Command> = subs
        .into_iter()
        .enumerate()
        .map(|(at, c)| c.display_order(at))
        .collect();
    let names: Vec<&str> = subs
        .iter()
        .filter(|c| !c.is_hide_set())
        .map(Command::get_name)
        .collect();
    Command::new(NOUN)
        .about(names.join(", "))
        .before_help(SUMMARY)
        .after_help(HELP)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommands(subs)
}

fn data_arg() -> Arg {
    Arg::new("data")
        .long("data")
        .value_name("DIR")
        .value_parser(clap::value_parser!(PathBuf))
        .global(true)
        .help("Data directory [default: the state directory's oob/]")
}

/// `serve` and `client`.
fn verbs() -> Vec<Command> {
    let name = || {
        Arg::new("name")
            .value_name("NAME")
            .required(true)
            .help("Client name: 1 to 64 of a-z, 0-9, - and _")
    };
    vec![
            Command::new("serve")
                .about("Run the interaction server in the foreground")
                .after_help(SERVE_HELP)
                .arg(
                    Arg::new("http")
                        .long("http")
                        .value_name("ADDR:PORT")
                        .required(true)
                        .value_parser(clap::value_parser!(SocketAddr))
                        .help("The interaction listener (plain HTTP): one address, so one IP family"),
                )
                .arg(
                    Arg::new("api")
                        .long("api")
                        .value_name("ADDR:PORT")
                        .required(true)
                        .value_parser(clap::value_parser!(SocketAddr))
                        .help("The API listener (HTTPS, pinned)"),
                )
                .arg(
                    Arg::new("public-http")
                        .long("public-http")
                        .value_name("URL")
                        .help("The base of callback URLs, http://HOST[:PORT] [default: the bound --http address]"),
                )
                .arg(
                    Arg::new("max-store")
                        .long("max-store")
                        .value_name("SIZE")
                        .value_parser(parse_size)
                        .help("Most bytes stored, e.g. 512MiB [default: 1GiB]"),
                )
                .args(domain_args()),
            Command::new("client")
                .about("Add, list and remove API clients")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    Command::new("add")
                        .about("Add a client and print its secret (shown once) and the pin")
                        .arg(name()),
                )
                .subcommand(Command::new("list").about("List the clients"))
                .subcommand(
                    Command::new("remove")
                        .about("Remove a client; its secret is refused at once")
                        .arg(name()),
                ),
            Command::new("unmatched")
                .about("Show the requests that carried no known label")
                .after_help(UNMATCHED_HELP)
                .arg(
                    Arg::new("limit")
                        .long("limit")
                        .value_name("N")
                        .value_parser(clap::value_parser!(usize))
                        .default_value("20")
                        .help("Most sources shown, newest first (at most 4096)"),
                )
                .arg(
                    Arg::new("bytes")
                        .long("bytes")
                        .value_name("N")
                        .value_parser(clap::value_parser!(usize))
                        .default_value("256")
                        .help("Most bytes shown of each first request (at most 4096)"),
                ),
    ]
}

/// The bn-bze7 flags of `serve`: everything under `--domain`.
fn domain_args() -> [Arg; 7] {
    [
        Arg::new("domain")
            .long("domain")
            .value_name("NAME")
            .help("Match LABEL.NAME in Host and DNS (needed by every flag below)"),
        Arg::new("dns")
            .long("dns")
            .value_name("ADDR:PORT")
            .requires("domain")
            .value_parser(clap::value_parser!(SocketAddr))
            .help("The DNS listener, UDP and TCP (needs --ns and --public-ip)"),
        Arg::new("ns")
            .long("ns")
            .value_name("NAME")
            .action(ArgAction::Append)
            .requires("dns")
            .help("A name server of the domain, for the NS and SOA answers (repeatable)"),
        Arg::new("public-ip")
            .long("public-ip")
            .value_name("IP")
            .action(ArgAction::Append)
            .requires("dns")
            .value_parser(clap::value_parser!(IpAddr))
            .help("The address A and AAAA answers give (repeatable)"),
        Arg::new("https")
            .long("https")
            .value_name("ADDR:PORT")
            .requires_all(["domain", "https-cert", "https-key"])
            .value_parser(clap::value_parser!(SocketAddr))
            .help("The HTTPS interaction listener (needs --https-cert and --https-key)"),
        Arg::new("https-cert")
            .long("https-cert")
            .value_name("FILE")
            .requires("https")
            .value_parser(clap::value_parser!(PathBuf))
            .help("Its PEM certificate chain, leaf first"),
        Arg::new("https-key")
            .long("https-key")
            .value_name("FILE")
            .requires("https")
            .value_parser(clap::value_parser!(PathBuf))
            .help("Its PEM private key: yours, mode 0600"),
    ]
}

/// `512MiB`, `1GiB`, `4096`: bytes.
fn parse_size(text: &str) -> Result<u64, String> {
    // The digits, then the unit: no slicing of the given text.
    let unit = text.trim_start_matches(|c: char| c.is_ascii_digit());
    let digits = text.strip_suffix(unit).unwrap_or_default();
    let unit = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kib" => 1024,
        "m" | "mib" => 1024 * 1024,
        "g" | "gib" => 1024 * 1024 * 1024,
        _ => return Err("a size is a number of bytes, or one with KiB, MiB or GiB".to_owned()),
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(unit))
        .filter(|&n| n > 0)
        .ok_or_else(|| {
            "a size is a positive number of bytes, or one with KiB, MiB or GiB".to_owned()
        })
}

fn parser() -> Command {
    Command::new("teapot")
        .version(env!("CARGO_PKG_VERSION"))
        .max_term_width(100)
        .subcommand_required(true)
        .arg(
            Arg::new("format")
                .long("format")
                .value_name("FORMAT")
                .value_parser(argv::FORMATS.to_vec())
                .global(true)
                .help("Output format"),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .action(ArgAction::SetTrue)
                .global(true)
                .help("JSON output"),
        )
        .subcommand(command())
}

/// Whether `args` run `teapot oob serve|client|unmatched ...`: the first
/// word that is neither a flag nor a flag's value is `oob`, and the next is
/// `serve`, `client` or `unmatched`. `teapot oob` alone, its help and its other verbs are the
/// registry's.
#[must_use]
pub fn wanted(args: &[OsString]) -> bool {
    let mut words = args.iter().skip(1).map(|a| a.to_string_lossy());
    let mut noun = false;
    while let Some(word) = words.next() {
        if let Some(long) = word.strip_prefix("--") {
            let takes_value =
                (noun && long == "data") || argv::global_flag(long).is_some_and(|g| g.takes_value);
            if !long.contains('=') && takes_value {
                words.next();
            }
            continue;
        }
        if word.starts_with('-') {
            continue;
        }
        if noun {
            return VERBS.contains(&word.as_ref());
        }
        if word != NOUN {
            return false;
        }
        noun = true;
    }
    false
}

/// Runs `teapot oob ...`; the exit code.
pub fn run(args: &[OsString], env: &Env, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Exit {
    if let Some(help) = globals::help_asked(parser(), args) {
        let _ = write!(stdout, "{help}");
        let _ = stdout.flush();
        return Exit::Success;
    }
    let style = globals::prescan(args, env);
    let matches = match parser().try_get_matches_from(args) {
        Ok(m) => m,
        Err(e) => {
            use clap::error::ErrorKind;
            if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                let _ = write!(stdout, "{}", e.render());
                let _ = stdout.flush();
                return Exit::Success;
            }
            if e.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
                let _ = write!(stderr, "{}", e.render());
                let _ = stderr.flush();
                return Exit::Usage;
            }
            // clap's message up to its usage line, on one line: the
            // missing flag is named on the line after the first.
            let rendered = e.render().to_string();
            let first: Vec<&str> = rendered
                .lines()
                .take_while(|l| !l.starts_with("Usage:"))
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            let message = teapot_api::registry::message_for_record(&first.join(" "));
            let message = message.trim_start_matches("error: ").to_owned();
            let error =
                CommandError::usage(teapot_api::registry::reason::INVALID_ARGUMENTS, message)
                    .with_fix("teapot oob --help");
            return errors::report(stderr, &error, &style);
        }
    };
    let Some(("oob", oob)) = matches.subcommand() else {
        return Exit::Usage;
    };
    let result = data_dir(oob, env).and_then(|data| match oob.subcommand() {
        Some(("serve", m)) => serve(m, &data, &style, stdout),
        Some(("unmatched", m)) => unmatched(m, &data, &style, stdout),
        Some(("client", m)) => match m.subcommand() {
            Some(("add", m)) => client_add(m, &data, &style, stdout),
            Some(("list", _)) => client_list(&data, &style, stdout),
            Some(("remove", m)) => client_remove(m, &data, &style, stdout),
            _ => Err(CommandError::usage(
                teapot_api::registry::reason::INVALID_ARGUMENTS,
                "teapot oob client takes add, list or remove",
            )),
        },
        _ => Err(CommandError::usage(
            teapot_api::registry::reason::INVALID_ARGUMENTS,
            "teapot oob takes serve, client or unmatched",
        )),
    });
    match result {
        Ok(()) => Exit::Success,
        Err(e) => errors::report(stderr, &e, &style),
    }
}

fn data_dir(m: &ArgMatches, env: &Env) -> Result<PathBuf, CommandError> {
    if let Some(dir) = m.get_one::<PathBuf>("data") {
        return Ok(dir.clone());
    }
    teapot_core::dirs::state_dir(&env.vars)
        .map(|d| d.join("oob"))
        .map_err(|e| CommandError::system("no-state-dir", e.to_string()))
}

fn store_error(e: &StoreError) -> CommandError {
    let reason = match e {
        StoreError::Locked(_) => "oob-in-use",
        StoreError::Missing(_) => "oob-no-data",
        StoreError::NotOwned { .. } | StoreError::NotADirectory(_) | StoreError::NotAFile(_) => {
            "oob-unsafe-data"
        }
        StoreError::ClientExists(_) => "oob-client-exists",
        StoreError::BadClientName => "oob-client-name",
        _ => "oob-store",
    };
    match e {
        StoreError::ClientExists(_) | StoreError::BadClientName => {
            CommandError::usage(reason, e.to_string())
        }
        _ => CommandError::system(reason, e.to_string()),
    }
}

fn json(style: &Style) -> bool {
    style.format == Format::Json
}

fn emit(stdout: &mut dyn Write, text: &str) -> Result<(), CommandError> {
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|e| CommandError::system("stdout", e.to_string()))
}

fn serve(
    m: &ArgMatches,
    data: &std::path::Path,
    style: &Style,
    stdout: &mut dyn Write,
) -> Result<(), CommandError> {
    let (Some(http), Some(api)) = (
        m.get_one::<SocketAddr>("http").copied(),
        m.get_one::<SocketAddr>("api").copied(),
    ) else {
        return Err(CommandError::usage(
            teapot_api::registry::reason::INVALID_ARGUMENTS,
            "serve needs --http and --api",
        ));
    };
    let mut limits = Limits::default();
    if let Some(&bytes) = m.get_one::<u64>("max-store") {
        limits.store_bytes = bytes;
    }
    let config = Config {
        data: data.to_owned(),
        http,
        api,
        public_http: m.get_one::<String>("public-http").cloned(),
        limits,
    };
    let domain = domain_config(m);
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [SIGINT, SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&stop))
            .map_err(|e| CommandError::system("signals-failed", e.to_string()))?;
    }
    let resolver = Arc::new(SystemResolver::system());
    let running = server::start_with(&config, domain.as_ref(), resolver).map_err(|e| match &e {
        StartError::Store(s) => store_error(s),
        StartError::Address { .. }
        | StartError::SameAddress
        | StartError::SameAddresses(..)
        | StartError::PublicHttp => CommandError::usage("oob-address", e.to_string()),
        StartError::Domain(_)
        | StartError::Ns(_)
        | StartError::PublicIp(_)
        | StartError::Needs { .. }
        | StartError::Zone(_) => CommandError::usage("oob-domain", e.to_string()),
        // The fix is a shell command (chmod, chown), not a teapot one.
        StartError::Https(h) => {
            CommandError::system("oob-https-cert", format!("{e}; fix: {}", h.fix()))
        }
        StartError::Bind { .. } => CommandError::system("bind-failed", e.to_string()),
        _ => CommandError::system("oob-start", e.to_string()),
    })?;
    let text = started_text(&running, data, style);
    emit(stdout, &text)?;
    while !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100));
    }
    running.shutdown();
    Ok(())
}

/// What `serve` prints once it runs.
fn started_text(running: &server::Server, data: &std::path::Path, style: &Style) -> String {
    let class = |a: SocketAddr| server::class_of(a).as_str();
    let listener = |a: Option<SocketAddr>| {
        a.map(|a| serde_json::json!({"addr": a.to_string(), "class": class(a)}))
    };
    let delegation = running.delegation();
    if json(style) {
        let mut value = serde_json::json!({
            "data": data,
            "http": {"addr": running.http().to_string(), "class": class(running.http())},
            "api": {"addr": running.api().to_string(), "class": class(running.api())},
            "pin": running.pin().to_string(),
            "public_http": running.public_http(),
            "warnings": running.warnings(),
        });
        // bn-bze7: only with --domain, so the bn-gwy8 output is unchanged.
        if let Some(domain) = running.domain() {
            value["domain"] = serde_json::json!(domain);
            value["https"] = serde_json::json!(listener(running.https()));
            value["dns"] = serde_json::json!(listener(running.dns()));
            value["delegation"] = serde_json::json!(delegation);
        }
        format!("{value}\n")
    } else {
        let mut text = format!(
            "teapot oob serve\ndata: {}\ninteractions: http://{} ({})\napi: https://{} ({})\npin: {}\ncallbacks: {}/<label>/\n",
            data.display(),
            running.http(),
            class(running.http()),
            running.api(),
            class(running.api()),
            running.pin(),
            running.public_http(),
        );
        if let Some(domain) = running.domain() {
            let _ = writeln!(text, "domain: {domain} (callbacks: LABEL.{domain})");
            if let Some(a) = running.https() {
                let _ = writeln!(text, "https: https://{a} ({})", class(a));
            }
            if let Some(a) = running.dns() {
                let _ = writeln!(text, "dns: {a} udp+tcp ({})", class(a));
            }
            if let Some(d) = &delegation {
                let _ = writeln!(text, "delegation: {}", d.status);
                for line in d
                    .problem
                    .iter()
                    .chain(d.ns.iter().filter_map(|n| n.problem.as_ref()))
                {
                    let _ = writeln!(text, "warning: {line}");
                }
                for fix in d
                    .fix
                    .iter()
                    .chain(d.ns.iter().filter_map(|n| n.fix.as_ref()))
                {
                    let _ = writeln!(text, "fix: {fix}");
                }
            }
        }
        for warning in running.warnings() {
            let _ = writeln!(text, "warning: {warning}");
        }
        text.push_str("Serving until interrupted (Ctrl-C).\n");
        text
    }
}

/// `--domain` and the flags under it; `None` without it (clap refuses the
/// others without it).
fn domain_config(m: &ArgMatches) -> Option<DomainConfig> {
    let domain = m.get_one::<String>("domain")?;
    let https = match (
        m.get_one::<SocketAddr>("https"),
        m.get_one::<PathBuf>("https-cert"),
        m.get_one::<PathBuf>("https-key"),
    ) {
        (Some(&addr), Some(cert), Some(key)) => Some(HttpsConfig {
            addr,
            cert: cert.clone(),
            key: key.clone(),
        }),
        _ => None,
    };
    Some(DomainConfig {
        dns: m.get_one::<SocketAddr>("dns").copied(),
        ns: m
            .get_many::<String>("ns")
            .map_or_else(Vec::new, |v| v.cloned().collect()),
        public_ip: m
            .get_many::<IpAddr>("public-ip")
            .map_or_else(Vec::new, |v| v.copied().collect()),
        https,
        ..DomainConfig::new(domain)
    })
}

/// Most sources `unmatched --limit` shows: the store keeps no more.
const UNMATCHED_MAX_LIMIT: usize = 4096;

/// Most bytes `unmatched --bytes` shows of a request: the store keeps no
/// more.
const UNMATCHED_MAX_BYTES: usize = 4096;

/// The first `most` of `bytes`, escaped by the server's one conversion of
/// a target's bytes to text ([`teapot_oob::wire::escaped`]: `\r`, `\n`,
/// `\xNN`, so no control character or byte over 0x7e reaches a terminal);
/// whether any were left out. `--bytes` counts the request's bytes, so the
/// text is not bounded again here.
fn escaped(bytes: &[u8], most: usize) -> (String, bool) {
    let shown = bytes.get(..most).unwrap_or(bytes);
    let (text, _) = teapot_oob::wire::escaped(shown, usize::MAX);
    (text, shown.len() < bytes.len())
}

fn unmatched(
    m: &ArgMatches,
    data: &std::path::Path,
    style: &Style,
    stdout: &mut dyn Write,
) -> Result<(), CommandError> {
    let bound = |name: &str, most: usize| -> Result<usize, CommandError> {
        let value = m.get_one::<usize>(name).copied().unwrap_or(most);
        if (1..=most).contains(&value) {
            Ok(value)
        } else {
            Err(CommandError::usage(
                teapot_api::registry::reason::INVALID_ARGUMENTS,
                format!("--{name} is 1 to {most}"),
            ))
        }
    };
    let limit = bound("limit", UNMATCHED_MAX_LIMIT)?;
    let most = bound("bytes", UNMATCHED_MAX_BYTES)?;
    let store = Store::open_read_only(data).map_err(|e| store_error(&e))?;
    let (rows, total) = store.unmatched_rows(limit).map_err(|e| store_error(&e))?;
    let verified = |v: Option<bool>| match v {
        Some(true) => "verified",
        Some(false) => "unverified",
        None => "unknown",
    };
    let text = if json(style) {
        let rows: Vec<serde_json::Value> = rows
            .iter()
            .map(|r| {
                let (first, cut) = escaped(&r.first_raw, most);
                serde_json::json!({
                    "source": r.source,
                    "protocol": r.protocol,
                    "source_verified": r.source_verified,
                    "first_at": r.first_at,
                    "requests": r.count,
                    "kept_bytes": r.first_raw.len(),
                    "first_bytes": first,
                    "first_bytes_cut": cut,
                })
            })
            .collect();
        format!(
            "{}\n",
            serde_json::json!({"sources": total, "shown": rows.len(), "unmatched": rows})
        )
    } else if rows.is_empty() {
        "No request without a known label is kept.\n".to_owned()
    } else {
        let mut text = format!("{} of {total} sources, newest first\n", rows.len());
        for r in &rows {
            let (first, cut) = escaped(&r.first_raw, most);
            let _ = writeln!(
                text,
                "\n{}  {}  {}  first at {}  {} request{}",
                r.source,
                r.protocol.as_deref().unwrap_or("unknown"),
                verified(r.source_verified),
                r.first_at,
                r.count,
                if r.count == 1 { "" } else { "s" },
            );
            let _ = writeln!(text, "  {first}");
            let left = r.first_raw.len().saturating_sub(most);
            if cut {
                let _ = writeln!(text, "  ({left} more bytes kept, not shown)");
            }
        }
        text
    };
    emit(stdout, &text)
}

fn client_add(
    m: &ArgMatches,
    data: &std::path::Path,
    style: &Style,
    stdout: &mut dyn Write,
) -> Result<(), CommandError> {
    let name = m.get_one::<String>("name").cloned().unwrap_or_default();
    // Before anything is made on disk.
    teapot_oob::store::check_client_name(&name).map_err(|e| store_error(&e))?;
    let mut store = Store::open(data, true).map_err(|e| store_error(&e))?;
    let secret = store
        .add_client(&name, time::OffsetDateTime::now_utc())
        .map_err(|e| store_error(&e))?;
    let pin = store.api_cert().map_err(|e| store_error(&e))?.pin();
    // bn-gg3q: the one reply that issues the client secret, shown once.
    let secret = secret.issue_to_reply();
    let text = if json(style) {
        format!(
            "{}\n",
            serde_json::json!({"client": name, "secret": secret, "pin": pin.to_string()})
        )
    } else {
        format!(
            "client: {name}\nsecret: {}\npin: {pin}\nThe secret is shown only now; only its hash is stored.\n",
            secret.shown()
        )
    };
    emit(stdout, &text)
}

fn client_list(
    data: &std::path::Path,
    style: &Style,
    stdout: &mut dyn Write,
) -> Result<(), CommandError> {
    let store = Store::open_read_only(data).map_err(|e| store_error(&e))?;
    let clients = store.clients().map_err(|e| store_error(&e))?;
    let text = if json(style) {
        format!("{}\n", serde_json::json!({ "clients": clients }))
    } else if clients.is_empty() {
        "No clients. Add one with `teapot oob client add NAME`.\n".to_owned()
    } else {
        let mut text = String::from("NAME\tADDED\tLABELS\n");
        for c in &clients {
            let _ = writeln!(text, "{}\t{}\t{}", c.name, c.created_at, c.labels);
        }
        text
    };
    emit(stdout, &text)
}

fn client_remove(
    m: &ArgMatches,
    data: &std::path::Path,
    style: &Style,
    stdout: &mut dyn Write,
) -> Result<(), CommandError> {
    let name = m.get_one::<String>("name").cloned().unwrap_or_default();
    let mut store = Store::open(data, false).map_err(|e| store_error(&e))?;
    if !store.remove_client(&name).map_err(|e| store_error(&e))? {
        return Err(CommandError::usage(
            "oob-no-client",
            format!("there is no client named {name}"),
        )
        .with_fix("teapot oob client list"));
    }
    let text = if json(style) {
        format!("{}\n", serde_json::json!({ "removed": name }))
    } else {
        format!("removed client {name}; its secret is refused from now\n")
    };
    emit(stdout, &text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("4096"), Ok(4096));
        assert_eq!(parse_size("512MiB"), Ok(512 * 1024 * 1024));
        assert_eq!(parse_size("1g"), Ok(1024 * 1024 * 1024));
        assert_eq!(parse_size("2KiB"), Ok(2048));
        for bad in [
            "",
            "0",
            "MiB",
            "1TB",
            "-1",
            "1.5GiB",
            "99999999999999999999GiB",
        ] {
            assert!(parse_size(bad).is_err(), "{bad}");
        }
    }

    /// bn-1lnmj: `serve`, `client` and `unmatched` refuse most global flags, but not
    /// when only their help is asked for. Nothing runs that did not run without it.
    #[test]
    fn help_works_whatever_global_flags_are_given() {
        let run = |words: &[&str]| {
            let args: Vec<OsString> = [&["teapot"], words]
                .concat()
                .iter()
                .map(OsString::from)
                .collect();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let exit = run(&args, &Env::default(), &mut out, &mut err);
            (exit, String::from_utf8(out).expect("UTF-8"), err.is_empty())
        };
        for verb in [
            &["serve"][..],
            &["client"],
            &["client", "add"],
            &["unmatched"],
        ] {
            let plain = run(&[&["oob"], verb, &["--help"]].concat());
            assert!(
                plain.0 == Exit::Success && plain.1.contains("Usage:"),
                "{plain:?}"
            );
            for flag in argv::GLOBALS {
                let long = format!("--{}", flag.long);
                let given = match (flag.long, flag.takes_value) {
                    ("format", _) => vec!["--format", "json"],
                    (_, true) => vec![long.as_str(), "serve"],
                    (_, false) => vec![long.as_str()],
                };
                assert_eq!(
                    run(&[&given[..], &["oob"], verb, &["--help"]].concat()),
                    plain
                );
                assert_eq!(run(&[&["oob"], verb, &given, &["--help"]].concat()), plain);
            }
            let short = [&["--project=x", "oob"], verb, &["-h"]].concat();
            assert_eq!(run(&short).0, Exit::Success);
        }

        for not_help in [
            &["--project", "x", "oob", "client", "list"][..],
            &["oob", "client", "list", "--project", "--help"],
        ] {
            let (exit, out, no_error) = run(not_help);
            assert_eq!(
                (exit, out.as_str(), no_error),
                (Exit::Usage, "", false),
                "{not_help:?}"
            );
        }
    }

    #[test]
    fn the_noun_is_found_past_global_flags() {
        let args = |a: &[&str]| a.iter().map(OsString::from).collect::<Vec<_>>();
        assert!(wanted(&args(&["teapot", "oob", "serve"])));
        assert!(wanted(&args(&[
            "teapot", "--json", "oob", "client", "list"
        ])));
        assert!(wanted(&args(&["teapot", "oob", "--data", "d", "serve"])));
        assert!(!wanted(&args(&["teapot", "flows", "oob"])));
        assert!(!wanted(&args(&["teapot"])));
        // bn-a4rr: the noun's other verbs and its help are the registry's.
        assert!(!wanted(&args(&["teapot", "oob"])));
        assert!(!wanted(&args(&["teapot", "oob", "--help"])));
        assert!(!wanted(&args(&["teapot", "oob", "poll", "--json"])));
        assert!(!wanted(&args(&[
            "teapot",
            "--project",
            "serve",
            "oob",
            "status"
        ])));
    }
}
