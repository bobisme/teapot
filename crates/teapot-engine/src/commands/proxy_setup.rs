//! `proxy setup` handler (bn-1wcr): opens or closes the setup listener
//! (`crate::setup_listener`) and builds the reply.
//!
//! The order of the checks is the bone's: the arguments, then enforcement,
//! before anything is bound; the confirmation is the registry's (level 2).
//! The level is lowered for a call that cannot open anything (`--stop`, bad
//! arguments, enforcement, a session already open), so it is refused or done
//! without a question first.
//!
//! Owner: bn-1wcr (M6.5, notes/m6-5-layout.md).

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use teapot_api::commands::proxy_setup::{
    ENFORCED, MAX_MINUTES, ProxySetup, ProxySetupArgs, ProxySetupCommand, SetupOutcome, SetupStatus,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Destructive, Handler, Reply};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::engine::EngineCtx;
use crate::setup_listener::{OpenRequest, SetupError, one_address};

fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339)
        .unwrap_or_else(|_| at.unix_timestamp().to_string())
}

/// `ADDR`, `ADDR:PORT`, `[V6]` or `[V6]:PORT`; no port is port 0.
///
/// The address comes back canonical and classified by
/// [`crate::setup_listener::one_address`]: this is what both the handler and
/// [`Handler::confirm_level`] read.
///
/// # Errors
///
/// `invalid-address` (exit 1) for anything else, and for an address that is
/// not one address of this machine (unspecified, multicast, broadcast, in
/// any spelling).
pub fn parse_address(text: &str) -> Result<SocketAddr, CommandError> {
    let text = text.trim();
    let bare = text
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .unwrap_or(text);
    let parsed = text
        .parse::<SocketAddr>()
        .ok()
        .or_else(|| bare.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 0)));
    let Some(addr) = parsed else {
        return Err(invalid_address(text));
    };
    one_address(addr).map_err(|e| setup_error(&e))
}

fn invalid_address(text: &str) -> CommandError {
    CommandError::usage(
        "invalid-address",
        format!(
            "--address {text} is not an IP address with an optional port (192.168.1.20, 192.168.1.20:8090, fd00::20 or [fd00::20]:8090)"
        ),
    )
    .with_fix("teapot proxy setup --address 192.168.1.20")
}

/// The opening request `args` make; the usage error when they make none.
fn request(args: &ProxySetupArgs) -> Result<OpenRequest, CommandError> {
    if !(1..=MAX_MINUTES).contains(&args.minutes) {
        return Err(CommandError::usage(
            "invalid-minutes",
            format!("--minutes is 1 to {MAX_MINUTES}, not {}", args.minutes),
        )
        .with_fix("teapot proxy setup --address 192.168.1.20 --minutes 15"));
    }
    let Some(text) = args.address.as_deref() else {
        return Err(CommandError::usage(
            "address-required",
            "proxy setup needs --address: the one address of this machine the device can reach",
        )
        .with_fix("teapot proxy setup --address 192.168.1.20"));
    };
    let addr = parse_address(text)?;
    Ok(OpenRequest {
        addr,
        ttl: Duration::from_secs(u64::from(args.minutes) * 60),
    })
}

fn setup_error(error: &SetupError) -> CommandError {
    let message = error.to_string();
    match error {
        SetupError::Enforced => {
            CommandError::refused(ENFORCED, message).with_fix("teapot ca export ./teapot-ca.pem")
        }
        SetupError::Running { .. } => {
            CommandError::system("setup-running", message).with_fix("teapot proxy setup --stop")
        }
        SetupError::Unspecified(_) | SetupError::Multicast(_) | SetupError::Broadcast(_) => {
            CommandError::usage("invalid-address", message)
                .with_fix("teapot proxy setup --address 192.168.1.20")
        }
        SetupError::OtherFamily { .. } => {
            CommandError::usage("invalid-address", message).with_fix("ip -br addr")
        }
        SetupError::InUse(_) => CommandError::system("address-in-use", message)
            .with_fix("teapot proxy setup --address 192.168.1.20"),
        SetupError::Bind { .. } => {
            CommandError::system("cannot-listen", message).with_fix("ip -br addr")
        }
        SetupError::Random | SetupError::Mask(_) | SetupError::Spawn(_) => {
            CommandError::system("setup-failed", message).with_fix("teapot doctor")
        }
    }
}

/// The `setup` field of `proxy status`.
#[must_use]
pub fn status(ctx: &EngineCtx) -> SetupStatus {
    let open = ctx.setup.status();
    SetupStatus {
        active: open.is_some(),
        address: open.map(|o| o.addr.to_string()),
        expires_at: open.map(|o| rfc3339(o.expires_at)),
    }
}

impl Handler<EngineCtx> for ProxySetupCommand {
    async fn run(ctx: &EngineCtx, args: ProxySetupArgs) -> Result<Reply<ProxySetup>, CommandError> {
        let proxy_listener = ctx.listener.to_string();
        if args.stop {
            if args.address.is_some() {
                return Err(CommandError::usage(
                    "invalid-arguments",
                    "--stop closes the setup listener; it takes no --address",
                )
                .with_fix("teapot proxy setup --stop"));
            }
            let closed = ctx.setup.close().await;
            return Ok(Reply::new(ProxySetup {
                state: if closed.is_some() {
                    SetupOutcome::Stopped
                } else {
                    SetupOutcome::NotServing
                },
                url: None,
                address: closed.map(|a| a.to_string()),
                expires_at: None,
                ca_sha256: None,
                proxy_listener,
            })
            .next("teapot proxy status"));
        }
        // Enforcement first: the refusal holds whatever the address.
        if ctx.setup.under_enforcement() {
            return Err(setup_error(&SetupError::Enforced));
        }
        let request = request(&args)?;
        let opened = ctx
            .setup
            .open(&ctx.tasks.0, request)
            .map_err(|e| setup_error(&e))?;
        let ca_sha256 = ctx
            .minter
            .get()
            .map(|m| crate::setup_page::ca_sha256(m.authority()));
        let mut reply = Reply::new(ProxySetup {
            state: SetupOutcome::Serving,
            url: Some(opened.url.issue_to_reply()),
            address: Some(opened.addr.to_string()),
            expires_at: Some(rfc3339(opened.expires_at)),
            ca_sha256,
            proxy_listener,
        })
        .advise(Advice::new(
            AdviceLevel::Info,
            "setup-url-secret",
            "the URL holds a secret path and is shown only here: open it on the device; \
             anyone with it and a route to the address gets the public certificate, never the key",
        ));
        if ctx.listener.ip().to_canonical().is_loopback() {
            reply = reply.advise(Advice::new(
                AdviceLevel::Warn,
                "proxy-on-loopback",
                format!(
                    "the proxy listens on {} (loopback), so the device cannot use it; \
                     setup does not change that: stop the engine and start it with \
                     `proxy start --listen ADDR:PORT` on an address the device reaches",
                    ctx.listener
                ),
            ));
        }
        Ok(reply.next("teapot proxy setup --stop"))
    }

    fn confirm_detail(ctx: &EngineCtx, args: &ProxySetupArgs) -> Option<String> {
        let request = request(args).ok()?;
        Some(format!(
            "will open a listener on {} for {} minutes that serves the setup page and \
             teapot's public CA certificate (never the key) to any device that can reach \
             that address and has the URL; it relays nothing and the proxy listener ({}) \
             stays as it is",
            request.addr, args.minutes, ctx.listener
        ))
    }

    fn confirm_level(ctx: &EngineCtx, args: &ProxySetupArgs, declared: Destructive) -> Destructive {
        // A call that opens nothing is refused or done without a question.
        let opens = !args.stop
            && !ctx.setup.under_enforcement()
            && ctx.setup.status().is_none()
            && request(args).is_ok();
        if opens {
            declared
        } else {
            Destructive::Reversible
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_take_an_optional_port_and_brackets() {
        let ok = |t: &str| parse_address(t).expect(t).to_string();
        assert_eq!(ok("192.168.1.20"), "192.168.1.20:0");
        assert_eq!(ok("192.168.1.20:8090"), "192.168.1.20:8090");
        assert_eq!(ok("fd00::20"), "[fd00::20]:0");
        assert_eq!(ok("[fd00::20]"), "[fd00::20]:0");
        assert_eq!(ok("[fd00::20]:8090"), "[fd00::20]:8090");
        // Canonical: a mapped address is its IPv4 address.
        assert_eq!(ok("[::ffff:192.168.1.20]:8090"), "192.168.1.20:8090");
        assert_eq!(ok("::ffff:127.0.0.1"), "127.0.0.1:0");
        for bad in [
            "",
            "host.example",
            "192.168.1.20:x",
            "fd00::20:8090:x",
            "[fd00::20",
            // Not one address, in any spelling.
            "0.0.0.0",
            "::",
            "[::]:8090",
            "[::ffff:0.0.0.0]:8090",
            "::ffff:0:0",
            "[::ffff:0:0]",
            "224.0.0.1",
            "[::ffff:224.0.0.1]:80",
            "ff02::1",
            "255.255.255.255:80",
        ] {
            let e = parse_address(bad).expect_err(bad);
            assert_eq!(e.reason(), "invalid-address", "{bad}");
        }
    }

    #[test]
    fn minutes_are_bounded_and_an_address_is_required() {
        let args = |address: Option<&str>, minutes| ProxySetupArgs {
            address: address.map(ToOwned::to_owned),
            minutes,
            stop: false,
        };
        assert_eq!(
            request(&args(None, 15)).expect_err("none").reason(),
            "address-required"
        );
        for minutes in [0, MAX_MINUTES + 1] {
            assert_eq!(
                request(&args(Some("10.0.0.1"), minutes))
                    .expect_err("range")
                    .reason(),
                "invalid-minutes"
            );
        }
        let r = request(&args(Some("10.0.0.1"), 2)).expect("ok");
        assert_eq!(r.ttl, Duration::from_secs(120));
    }
}
