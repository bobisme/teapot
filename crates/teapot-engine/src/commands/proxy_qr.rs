//! `proxy qr` handler (bn-2id7): the running setup listener as it is bound
//! (`crate::setup_listener`), for the CLI to draw as a QR code.
//!
//! Every value comes from the engine's own state: the session's URL,
//! address, expiry and the proxy address its page names, as the listener was
//! opened, read together; the proxy listener's bound address; the
//! fingerprint of the root the page serves.
//! Enforcement is checked first, as in `proxy setup`. The reply's URL is the
//! one place the secret leaves the engine besides `proxy setup`'s own reply.
//!
//! Owner: bn-2id7 (M6.5, notes/m6-5-layout.md).

use std::future::{Future, ready};
use std::net::SocketAddr;

use teapot_api::commands::proxy_qr::{NOT_RUNNING, ProxyQr, ProxyQrArgs, ProxyQrCommand};
use teapot_api::commands::proxy_setup::ENFORCED;
use teapot_api::registry::{ArgClass, CommandError, CommandLine, Handler, Reply};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::engine::EngineCtx;
use crate::setup_listener::{SetupError, one_address};

fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339)
        .unwrap_or_else(|_| at.unix_timestamp().to_string())
}

/// The refusal under enforcement: `proxy setup`'s, word for word.
fn enforced() -> CommandError {
    CommandError::refused(ENFORCED, SetupError::Enforced.to_string())
        .with_fix("teapot ca export ./teapot-ca.pem")
}

/// The fix when nothing is open: `proxy setup` on the proxy's own address
/// when that is one a device can reach, else on an example LAN address.
fn not_running(proxy: SocketAddr) -> CommandError {
    let address = one_address(SocketAddr::new(proxy.ip(), 0))
        .ok()
        .map(|a| a.ip())
        .filter(|ip| !ip.is_loopback())
        .map_or_else(|| "192.168.1.20".to_owned(), |ip| ip.to_string());
    CommandError::system(
        NOT_RUNNING,
        "no setup listener is open: `proxy setup --address ADDR` opens one, then `proxy qr` shows its URL",
    )
    .with_fix(CommandLine::with_classed(
        "teapot proxy setup --address {}",
        &[(ArgClass::Kept, &address)],
    ))
}

/// The reply: the open session, or why there is none.
fn shown(ctx: &EngineCtx) -> Result<Reply<ProxyQr>, CommandError> {
    // First: under enforcement no setup listener can be open, and the
    // answer is the same as `proxy setup`'s, whatever address is meant.
    if ctx.setup.under_enforcement() {
        return Err(enforced());
    }
    let Some(session) = ctx.setup.session() else {
        return Err(not_running(ctx.listener));
    };
    let ca_sha256 = ctx
        .minter
        .get()
        .map(|m| crate::setup_page::ca_sha256(m.authority()));
    Ok(Reply::new(ProxyQr {
        url: session.url.issue_to_reply(),
        address: session.addr.to_string(),
        expires_at: rfc3339(session.expires_at),
        proxy: session.proxy.to_string(),
        proxy_listener: ctx.listener.to_string(),
        ca_sha256,
        code: None,
    })
    .next("teapot proxy setup --stop"))
}

impl Handler<EngineCtx> for ProxyQrCommand {
    fn run(
        ctx: &EngineCtx,
        _args: ProxyQrArgs,
    ) -> impl Future<Output = Result<Reply<ProxyQr>, CommandError>> + Send {
        ready(shown(ctx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fix_names_the_proxy_address_only_when_a_device_can_reach_it() {
        let fix = |proxy: &str| {
            not_running(proxy.parse().expect("addr"))
                .fix_line()
                .expect("fix")
                .as_str()
                .to_owned()
        };
        assert_eq!(
            fix("10.0.0.7:8080"),
            "teapot proxy setup --address 10.0.0.7"
        );
        assert_eq!(
            fix("[fd00::7]:8080"),
            "teapot proxy setup --address fd00::7"
        );
        for unusable in ["127.0.0.1:8080", "0.0.0.0:8080", "[::]:8080", "[::1]:8080"] {
            assert_eq!(
                fix(unusable),
                "teapot proxy setup --address 192.168.1.20",
                "{unusable}"
            );
        }
        assert_eq!(
            not_running("127.0.0.1:1".parse().expect("addr")).reason(),
            NOT_RUNNING
        );
        assert_eq!(enforced().exit().code(), 4);
    }
}
