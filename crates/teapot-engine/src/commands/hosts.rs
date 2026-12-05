//! `hosts add|remove|list|suggest` handlers; suggest never pins without
//! confirmation.
//!
//! Owner: bn-2sh.
//!
//! The pins are the `[hosts]` section of `config.toml` (`teapot_store::config::hosts`).
//! `add` and `remove` edit that one key and keep the rest of the file as the
//! person wrote it ([`set_pin`], [`remove_pin`]), then save atomically, like
//! `config set`. Names are written in canonical form by the same reader the
//! gate uses, so `App.Example.Test.` is stored as `app.example.test`.
//!
//! A running engine reads its pins at start (its resolver is built then), so a
//! change made while one runs says so and takes effect at the next start.
//!
//! # `suggest`
//!
//! Plan 9.5: with a pass attached, resolve each hostname the pass carries and
//! offer to pin the ones whose address the pass lists; the operator confirms
//! each. `suggest` is read-only and pins nothing: each suggestion carries the
//! `hosts add` command that pins it, and running that command is the
//! confirmation. The pass's text never decides what a name means: a name is
//! offered only for addresses the system resolver returns and the pass lists.
//! Candidates are each destination's `names` and its informational `hostname`
//! (which grants nothing but is a good guess).
//!
//! Lookups use the system resolver's blocking `getaddrinfo` on a helper thread
//! (the CLI's offline path has no reactor), bounded by [`LOOKUP_GUARD`]. After
//! one lookup times out the rest are not tried.

use std::future::{Future, ready};
use std::net::IpAddr;
use std::sync::mpsc;
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine};

use crate::text::display_safe;
use teapot_api::commands::hosts::{
    HostsAdd, HostsAddArgs, HostsList, HostsRemove, HostsRemoveArgs, HostsSuggest, Pin, PinChange,
    Suggestion,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, NoArgs, Reply};
use teapot_core::names::canonical::{CanonicalName, WireHost, canonicalize_server_name};
use teapot_store::config::hosts::{Hosts, remove_pin, set_pin};
use teapot_store::config::{Config, ConfigError, ConfigLock, SECTIONS};

use super::Offline;
use super::pass::PassCtx;
use super::projects::{ProjectCtx, existing, located};
use crate::engine::EngineCtx;
use crate::upstream::resolve::ResolveError;

/// How long one system lookup may take before it is given up on. A hang guard:
/// the resolver's own timeouts are shorter.
pub(crate) const LOOKUP_GUARD: Duration = Duration::from_secs(15);

/// Most names `suggest` looks up in one call.
const SUGGEST_MAX: usize = 128;

/// The result of looking a name up.
pub(crate) type Lookup<'a> = &'a dyn Fn(&str) -> Result<Vec<IpAddr>, ResolveError>;

fn config_error(error: &ConfigError) -> CommandError {
    match error {
        ConfigError::Io { .. } => CommandError::system("config-unreadable", error.to_string()),
        ConfigError::Section { name, .. } if name == "hosts" => {
            CommandError::usage("invalid-pin", error.to_string()).with_fix("teapot hosts list")
        }
        _ => {
            CommandError::usage("config-invalid", error.to_string()).with_fix("teapot config path")
        }
    }
}

/// `config.toml` for reading (a missing file is an empty one) or for editing.
fn load(ctx: &impl ProjectCtx, must_exist: bool) -> Result<Config, CommandError> {
    let path = if must_exist {
        existing(ctx)?.config_path()
    } else {
        located(ctx)?.dir.config_path()
    };
    Config::load_with(&path, SECTIONS).map_err(|e| config_error(&e))
}

/// The pins of the project's `config.toml` (what the next engine starts
/// with).
pub(crate) fn pins(ctx: &impl ProjectCtx) -> Result<Hosts, CommandError> {
    load(ctx, false)?
        .section::<Hosts>()
        .map_err(|e| config_error(&e))
}

fn texts(addrs: &[IpAddr]) -> Vec<String> {
    addrs.iter().map(ToString::to_string).collect()
}

/// A name as the gate reads it, for a pin.
fn pin_name(raw: &str) -> Result<CanonicalName, CommandError> {
    let bad = |why: String| {
        CommandError::usage(
            "invalid-name",
            format!("`{}` is not a name: {why}", safe(raw)),
        )
        .with_fix("teapot hosts add app.example.test=192.0.2.10")
    };
    match canonicalize_server_name(raw.as_bytes()) {
        Ok(WireHost::Name(name)) => Ok(name),
        Ok(_) => Err(bad(
            "it is an IP address, and an address needs no pin".to_owned()
        )),
        Err(e) => Err(bad(e.to_string())),
    }
}

fn safe(text: &str) -> String {
    display_safe(text).into_owned()
}

/// `NAME=ADDR[,ADDR...]`.
fn parse_pin(raw: &str) -> Result<(CanonicalName, Vec<IpAddr>), CommandError> {
    let usage = || {
        CommandError::usage(
            "invalid-pin",
            format!(
                "`{}` is not NAME=ADDR (several addresses: NAME=ADDR,ADDR)",
                safe(raw)
            ),
        )
        .with_fix("teapot hosts add app.example.test=192.0.2.10")
    };
    let (name, addrs) = raw.split_once('=').ok_or_else(usage)?;
    let name = pin_name(name.trim())?;
    let mut parsed = Vec::new();
    for part in addrs.split(',') {
        let part = part.trim();
        let ip = part.parse::<IpAddr>().map_err(|_| {
            CommandError::usage(
                "invalid-pin",
                format!("`{}` is not an IP address", safe(part)),
            )
            .with_fix("teapot hosts add app.example.test=192.0.2.10")
        })?;
        parsed.push(ip);
    }
    Ok((name, parsed))
}

fn restart_advice() -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        "restart-to-apply",
        "the running engine reads pins at start-up; restart it to apply this \
         (teapot proxy stop, then teapot proxy start)",
    )
}

// ---- Commands -----------------------------------------------------------------

fn list(ctx: &impl ProjectCtx) -> Result<Reply<Vec<Pin>>, CommandError> {
    let hosts = pins(ctx)?;
    let out: Vec<Pin> = hosts
        .iter()
        .map(|(name, addrs)| Pin {
            name: name.as_str().to_owned(),
            addresses: texts(addrs),
        })
        .collect();
    let none = out.is_empty();
    let reply = Reply::new(out);
    Ok(if none {
        reply
            .advise(Advice::new(
                AdviceLevel::Info,
                "nothing-pinned",
                "no name is pinned; names resolve through the system resolver",
            ))
            .next("teapot hosts add NAME=ADDR")
    } else {
        reply.next("teapot hosts remove <name>")
    })
}

fn add(ctx: &impl ProjectCtx, args: &HostsAddArgs) -> Result<Reply<PinChange>, CommandError> {
    let (name, addrs) = parse_pin(&args.pin)?;
    let _held = ConfigLock::acquire(&existing(ctx)?.config_path()).map_err(|e| config_error(&e))?;
    let mut config = load(ctx, true)?;
    let existing_pin = config
        .section::<Hosts>()
        .map_err(|e| config_error(&e))?
        .get(&name)
        .map(<[IpAddr]>::to_vec);
    if let Some(old) = &existing_pin
        && *old != addrs
        && !args.replace
    {
        return Err(CommandError::usage(
            "already-pinned",
            format!(
                "{name} is already pinned to {}; pinning it again would change what it means",
                texts(old).join(",")
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot hosts add {}={} --replace",
            &[
                (ArgClass::Filter, &name),
                (ArgClass::Filter, &texts(&addrs).join(",")),
            ],
        )));
    }
    let previous = set_pin(&mut config, &name, &addrs).map_err(|e| config_error(&e))?;
    config.validate().map_err(|e| config_error(&e))?;
    let changed = previous.as_deref() != Some(addrs.as_slice());
    let saved = changed && !args.dry_run;
    if saved {
        config.save().map_err(|e| config_error(&e))?;
    }
    let reply = Reply::new(PinChange {
        name: name.as_str().to_owned(),
        addresses: texts(&addrs),
        previous: previous.as_deref().map_or_else(Vec::new, texts),
        saved,
        config: config.path().display().to_string(),
    });
    let reply = if name.as_str() == args.pin.split('=').next().unwrap_or_default() {
        reply
    } else {
        reply.advise(Advice::new(
            AdviceLevel::Info,
            "name-canonicalized",
            format!("pinned as {name}, the form the gate asks with"),
        ))
    };
    let reply = if saved && ctx.engine_running() {
        reply.advise(restart_advice())
    } else {
        reply
    };
    Ok(reply.next("teapot hosts list"))
}

fn remove(ctx: &impl ProjectCtx, args: &HostsRemoveArgs) -> Result<Reply<PinChange>, CommandError> {
    let name = pin_name(args.name.trim())?;
    let _held = ConfigLock::acquire(&existing(ctx)?.config_path()).map_err(|e| config_error(&e))?;
    let mut config = load(ctx, true)?;
    let Some(previous) = remove_pin(&mut config, &name).map_err(|e| config_error(&e))? else {
        let hosts = config.section::<Hosts>().map_err(|e| config_error(&e))?;
        let listed: Vec<&str> = hosts.iter().map(|(n, _)| n.as_str()).collect();
        let known = if listed.is_empty() {
            "no name is pinned".to_owned()
        } else {
            format!("pinned: {}", listed.join(", "))
        };
        return Err(
            CommandError::usage("not-pinned", format!("{name} is not pinned; {known}"))
                .with_fix("teapot hosts list"),
        );
    };
    config.validate().map_err(|e| config_error(&e))?;
    let saved = !args.dry_run;
    if saved {
        config.save().map_err(|e| config_error(&e))?;
    }
    let reply = Reply::new(PinChange {
        name: name.as_str().to_owned(),
        addresses: Vec::new(),
        previous: texts(&previous),
        saved,
        config: config.path().display().to_string(),
    });
    let reply = if saved && ctx.engine_running() {
        reply.advise(restart_advice())
    } else {
        reply
    };
    Ok(reply.next("teapot hosts list"))
}

/// The system resolver's answer for `name`, on a helper thread so a hung
/// lookup cannot hold the caller past [`LOOKUP_GUARD`].
pub(crate) fn system_lookup(name: &str) -> Result<Vec<IpAddr>, ResolveError> {
    use std::net::ToSocketAddrs as _;

    let (tx, rx) = mpsc::channel();
    let asked = name.to_owned();
    // The thread is detached on purpose: a lookup stuck in getaddrinfo cannot
    // be cancelled, and it holds nothing the caller needs.
    let spawned = std::thread::Builder::new()
        .name("teapot-lookup".to_owned())
        .spawn(move || {
            let answer = (asked.as_str(), 0_u16)
                .to_socket_addrs()
                .map(|found| found.map(|a| a.ip()).collect::<Vec<_>>());
            let _ = tx.send(answer);
        });
    if let Err(e) = spawned {
        return Err(ResolveError::Failed {
            name: name.to_owned(),
            source: e,
        });
    }
    match rx.recv_timeout(LOOKUP_GUARD) {
        Ok(Ok(addrs)) if addrs.is_empty() => Err(ResolveError::NoAddresses {
            name: name.to_owned(),
        }),
        Ok(Ok(addrs)) => Ok(distinct(addrs)),
        Ok(Err(e)) => Err(ResolveError::from_io(name, e)),
        Err(_) => Err(ResolveError::Failed {
            name: name.to_owned(),
            source: std::io::Error::new(std::io::ErrorKind::TimedOut, "the lookup did not answer"),
        }),
    }
}

/// Keeps the order, drops duplicates, bounds the list (as the connector's
/// system resolver does).
pub(crate) fn distinct(addrs: impl IntoIterator<Item = IpAddr>) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for ip in addrs {
        if out.len() == crate::upstream::system_resolver::MAX_ANSWERS {
            break;
        }
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// Where a candidate name sits in the pass.
struct Candidate {
    raw: String,
    destination: String,
    from: &'static str,
    /// Index of the destination in the pass.
    index: usize,
}

fn candidates(pass: &hallpass::Pass) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = Vec::new();
    for (index, d) in pass.destinations.iter().enumerate() {
        let mut push = |raw: &str, from: &'static str| {
            if out.len() < SUGGEST_MAX && !out.iter().any(|c| c.raw == raw && c.index == index) {
                out.push(Candidate {
                    raw: raw.to_owned(),
                    destination: d.label.clone(),
                    from,
                    index,
                });
            }
        };
        for name in &d.names {
            push(name.as_str(), "names");
        }
        if let Some(hostname) = &d.hostname {
            push(hostname, "hostname");
        }
    }
    out
}

/// Whether destination `index` lists `ip` for `name`: the address is inside
/// its network and the name is allowed by its `names` (an empty list allows
/// any).
fn lists(pass: &hallpass::Pass, index: usize, ip: IpAddr, name: &CanonicalName) -> bool {
    let d = &pass.destinations[index];
    d.network.contains(ip)
        && (d.names.is_empty() || d.names.iter().any(|n| n.as_str() == name.as_str()))
}

/// The suggestions for `pass`, given what `hosts` pins and how names resolve.
pub(crate) fn suggestions(
    pass: &hallpass::Pass,
    hosts: &Hosts,
    lookup: Lookup<'_>,
) -> Vec<Suggestion> {
    let mut out = Vec::new();
    let mut timed_out = false;
    for c in candidates(pass) {
        let mut s = Suggestion {
            name: safe(&c.raw),
            status: "invalid-name".to_owned(),
            addresses: Vec::new(),
            unlisted: Vec::new(),
            destination: safe(&c.destination),
            from: c.from.to_owned(),
            command: None,
            detail: None,
        };
        let name = match canonicalize_server_name(c.raw.as_bytes()) {
            Ok(WireHost::Name(name)) => name,
            Ok(_) => {
                s.detail = Some("an address, not a name".to_owned());
                out.push(s);
                continue;
            }
            Err(e) => {
                s.detail = Some(e.to_string());
                out.push(s);
                continue;
            }
        };
        name.as_str().clone_into(&mut s.name);
        if timed_out {
            "unresolved".clone_into(&mut s.status);
            s.detail = Some("skipped: an earlier lookup did not answer".to_owned());
            out.push(s);
            continue;
        }
        match lookup(name.as_str()) {
            Err(e) => {
                "unresolved".clone_into(&mut s.status);
                timed_out = matches!(&e, ResolveError::Failed { source, .. } if source.kind() == std::io::ErrorKind::TimedOut);
                s.detail = Some(safe(&e.to_string()));
            }
            Ok(found) => {
                let (listed, unlisted): (Vec<IpAddr>, Vec<IpAddr>) = found
                    .into_iter()
                    .map(|ip| ip.to_canonical())
                    .partition(|ip| lists(pass, c.index, *ip, &name));
                s.addresses = texts(&listed);
                s.unlisted = texts(&unlisted);
                if listed.is_empty() {
                    "unlisted".clone_into(&mut s.status);
                    s.detail = Some(
                        "no address it resolves to is one this destination lists; do not pin it"
                            .to_owned(),
                    );
                } else if hosts.get(&name) == Some(listed.as_slice()) {
                    "pinned".clone_into(&mut s.status);
                } else {
                    "suggested".clone_into(&mut s.status);
                    let pin = CommandLine::with_classed(
                        "teapot hosts add {}",
                        &[(
                            ArgClass::Filter,
                            &format!("{name}={}", texts(&listed).join(",")),
                        )],
                    );
                    if hosts.get(&name).is_some() {
                        s.detail = Some("pinned to other addresses now".to_owned());
                        s.command = Some(pin.with_tail("--replace"));
                    } else {
                        s.command = Some(pin);
                    }
                }
            }
        }
        out.push(s);
    }
    out
}

fn suggest<C: PassCtx>(
    ctx: &C,
    lookup: Lookup<'_>,
) -> Result<Reply<Vec<Suggestion>>, CommandError> {
    let Some(loaded) = super::pass::pass_in_use(ctx)? else {
        return Err(CommandError::usage(
            "no-pass",
            "no pass is attached, so there is nothing to suggest from",
        )
        .with_fix("teapot pass attach <file>"));
    };
    let hosts = pins(ctx)?;
    let out = suggestions(&loaded.pass, &hosts, lookup);
    let any = out.iter().any(|s| s.status == "suggested");
    let reply = Reply::new(out);
    Ok(if any {
        reply.advise(Advice::new(
            AdviceLevel::Info,
            "confirm-each",
            "nothing is pinned until you run a suggestion's command",
        ))
    } else {
        reply.advise(Advice::new(
            AdviceLevel::Info,
            "nothing-to-pin",
            "no name in the pass resolves to an address it lists and you have not pinned",
        ))
    })
}

macro_rules! hosts_handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for HostsList {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<Vec<Pin>>, CommandError>> + Send {
                ready(list(ctx))
            }
        }
        impl Handler<$ctx> for HostsAdd {
            fn run(
                ctx: &$ctx,
                args: HostsAddArgs,
            ) -> impl Future<Output = Result<Reply<PinChange>, CommandError>> + Send {
                ready(add(ctx, &args))
            }
        }
        impl Handler<$ctx> for HostsRemove {
            fn run(
                ctx: &$ctx,
                args: HostsRemoveArgs,
            ) -> impl Future<Output = Result<Reply<PinChange>, CommandError>> + Send {
                ready(remove(ctx, &args))
            }
        }
        impl Handler<$ctx> for HostsSuggest {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<Vec<Suggestion>>, CommandError>> + Send {
                ready(suggest(ctx, &system_lookup))
            }
        }
    };
}

hosts_handlers!(Offline);
hosts_handlers!(EngineCtx);

#[cfg(test)]
mod tests;
