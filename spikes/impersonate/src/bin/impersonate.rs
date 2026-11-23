use std::{env, net::SocketAddr, process::ExitCode, time::Duration};

use teapot_impersonate_spike::{
    AuthorizationGate, ImpersonateClient, Request, RequestScope, available_profiles,
    profile_for_user_agent,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    match args.first().map(String::as_str) {
        Some("profiles") if args.len() == 1 => {
            for profile in available_profiles() {
                println!("{profile}");
            }
            Ok(())
        }
        Some("select") if args.len() == 2 => {
            println!("{:?}", profile_for_user_agent(&args[1])?);
            Ok(())
        }
        Some("fetch") if args.len() == 7 => fetch(&args[1..]),
        _ => Err(
            "usage: impersonate profiles | select UA | fetch SCHEME TLS_NAME ADDR HOST PATH UA"
                .to_owned(),
        ),
    }
}

fn fetch(args: &[String]) -> Result<(), String> {
    let address: SocketAddr = args[2]
        .parse()
        .map_err(|error| format!("invalid checked address: {error}"))?;
    let gate = AuthorizationGate::new();
    let client = ImpersonateClient::spawn(gate.clone())?;
    let permit = client.try_reserve()?;
    let scope = RequestScope {
        scheme: args[0].clone(),
        tls_server_name: args[1].clone(),
        checked_addr: address,
        host_header: args[3].clone(),
        path_and_query: args[4].clone(),
        user_agent: args[5].clone(),
        headers: vec![("X-Teapot-Spike".to_owned(), "loopback-only".to_owned())],
        accept_invalid_loopback_cert: address.ip().is_loopback(),
    };
    let authorization = gate.authorize_for(Duration::from_secs(10), &scope)?;
    let response = permit.send(Request {
        authorization,
        scope,
    })?;
    println!(
        "status={} resolver_calls={} worker={}",
        response.status, response.resolver_calls, response.worker_thread
    );
    print!("{}", String::from_utf8_lossy(&response.body));
    Ok(())
}
