//! Runs the testbed server on loopback until it is killed.
//!
//! The binary binds `127.0.0.1` (or the loopback addresses given with `--bind`)
//! and refuses any other address. It prints one line per listener to stdout,
//! `plain http://ADDR` or `tls https://ADDR`, then runs until it is killed.

use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use teapot_testbed::endpoints::app;
use teapot_testbed::routes;
use teapot_testbed::server::{self, BindError, Options, Testbed};
use teapot_testbed::tls::KeyAlg;

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Run(Options, Option<PathBuf>),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
enum ArgError {
    #[error("unknown option {0}")]
    Unknown(String),
    #[error("{0} needs a value")]
    MissingValue(&'static str),
    #[error("bad value for {option}: {value}")]
    BadValue { option: &'static str, value: String },
    #[error(transparent)]
    Bind(#[from] BindError),
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Command, ArgError> {
    let mut options = Options {
        ips: Vec::new(),
        // The binary serves people and tools, not tests (bn-yi2fj).
        hold_v6: false,
        ..Options::default()
    };
    let mut ca_out = None;
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let mut value = |name: &'static str| it.next().ok_or(ArgError::MissingValue(name));
        let bad = |option: &'static str, value: String| ArgError::BadValue { option, value };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--bind" => {
                let v = value("--bind")?;
                let ip: IpAddr = v.parse().map_err(|_| bad("--bind", v))?;
                options.ips.push(server::check_bind(ip)?);
            }
            "--port" => {
                let v = value("--port")?;
                options.port = v.parse().map_err(|_| bad("--port", v))?;
            }
            "--tls-port" => {
                let v = value("--tls-port")?;
                options.tls_port = v.parse().map_err(|_| bad("--tls-port", v))?;
            }
            "--key-alg" => {
                let v = value("--key-alg")?;
                options.key_alg = KeyAlg::from_name(&v).ok_or_else(|| bad("--key-alg", v))?;
            }
            "--ca-out" => ca_out = Some(PathBuf::from(value("--ca-out")?)),
            other => return Err(ArgError::Unknown(other.to_owned())),
        }
    }
    if options.ips.is_empty() {
        options.ips.push(server::LOOPBACKS[0]);
    }
    Ok(Command::Run(options, ca_out))
}

fn help_text() -> String {
    format!(
        "teapot-testbed: a deliberately awkward web server for testing proxies.\n\
         \n\
         USAGE: teapot-testbed [OPTIONS]\n\
         \n\
         OPTIONS:\n  \
           --bind ADDR      loopback address to listen on, repeatable (default 127.0.0.1)\n  \
           --port N         plain HTTP port (default 0: pick a free one)\n  \
           --tls-port N     HTTPS port (default 0: pick a free one)\n  \
           --key-alg ALG    ecdsa-p256 (default) or ed25519, for the CA and leaf\n  \
           --ca-out PATH    write the CA certificate (PEM) here; clients must trust it\n  \
           -h, --help       this text\n\
         \n\
         Loopback only: any --bind that is not a loopback address is refused.\n\
         One line per listener is printed to stdout, `plain http://ADDR` or `tls https://ADDR`.\n\
         \n\
         PATHS (every path is served on both the plain and the TLS listener):\n{}\n\
         APP GROUP (/app/, with path parameters; state is per process, in memory):\n{}\n\
         APP USERS (fixed; the passwords are public on purpose):\n{}\n\
         The [test-only] routes read and reset the state: POST /app/_reset puts users, orders\n\
         and counters back, GET /app/_counters reads every counter.\n",
        routes::table_text(),
        app::router::table_text(),
        app::state::users_help()
    )
}

fn main() -> ExitCode {
    let (options, ca_out) = match parse_args(std::env::args().skip(1)) {
        Ok(Command::Help) => {
            print!("{}", help_text());
            return ExitCode::SUCCESS;
        }
        Ok(Command::Run(options, ca_out)) => (options, ca_out),
        Err(e) => {
            eprintln!("teapot-testbed: {e}\nrun with --help for usage");
            return ExitCode::from(2);
        }
    };
    let testbed = match Testbed::start_with(options) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("teapot-testbed: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(path) = &ca_out
        && let Err(e) = std::fs::write(path, testbed.ca_pem())
    {
        eprintln!("teapot-testbed: writing {}: {e}", path.display());
        return ExitCode::FAILURE;
    }
    for l in testbed.listeners() {
        if l.tls {
            println!("tls https://{}", l.addr);
        } else {
            println!("plain http://{}", l.addr);
        }
    }
    testbed.wait();
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, ArgError> {
        parse_args(args.iter().map(|s| (*s).to_owned()))
    }

    #[test]
    fn default_is_ipv4_loopback() {
        let Ok(Command::Run(o, None)) = parse(&[]) else {
            panic!("expected Run");
        };
        assert_eq!(o.ips, vec!["127.0.0.1".parse::<IpAddr>().expect("ip")]);
    }

    #[test]
    fn loopback_addresses_are_accepted() {
        let Ok(Command::Run(o, _)) = parse(&["--bind", "::1", "--bind", "127.0.0.1"]) else {
            panic!("expected Run");
        };
        assert_eq!(o.ips.len(), 2);
    }

    #[test]
    fn wildcard_and_lan_addresses_are_refused() {
        for addr in ["0.0.0.0", "::", "192.168.1.5", "10.0.0.1"] {
            let ip: IpAddr = addr.parse().expect("ip");
            assert_eq!(
                parse(&["--bind", addr]),
                Err(ArgError::Bind(BindError::NotLoopback(ip))),
                "{addr}"
            );
        }
        assert!(matches!(
            parse(&["--allow-non-loopback"]),
            Err(ArgError::Unknown(_))
        ));
    }

    #[test]
    fn bad_arguments() {
        assert!(matches!(parse(&["--nope"]), Err(ArgError::Unknown(_))));
        assert_eq!(parse(&["--port"]), Err(ArgError::MissingValue("--port")));
        assert!(matches!(
            parse(&["--port", "99999"]),
            Err(ArgError::BadValue { .. })
        ));
        assert!(matches!(
            parse(&["--key-alg", "rsa"]),
            Err(ArgError::BadValue { .. })
        ));
        assert!(matches!(
            parse(&["--bind", "localhost"]),
            Err(ArgError::BadValue { .. })
        ));
        assert_eq!(parse(&["--help"]), Ok(Command::Help));
    }

    #[test]
    fn help_lists_every_path() {
        let help = help_text();
        for r in routes::ROUTES {
            assert!(help.contains(r.path), "{}", r.path);
        }
    }

    #[test]
    fn help_lists_the_app_group_and_the_users() {
        let help = help_text();
        for r in app::router::groups().into_iter().flatten() {
            assert!(help.contains(r.pattern), "{}", r.pattern);
        }
        for u in app::state::USERS {
            assert!(
                help.contains(u.name) && help.contains(u.password),
                "{}",
                u.name
            );
        }
        assert!(help.contains("[test-only]"));
    }
}
