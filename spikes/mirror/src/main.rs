//! `teapot-mirror-spike FILE COUNT`: from every hello in FILE (the format of
//! notes/browser-hellos/hellos.txt), learned from that hello alone, COUNT new
//! ones in the same format, each label followed by " (teapot)".
//!
//! The configuration is teapot's own: `UpstreamTls::for_connection`.

use std::error::Error;
use std::sync::Arc;

use mirror::{Hello, Template};
use rustls::ClientConnection;
use teapot_engine::clock::SystemClock;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};

fn bytes(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    (0..hex.len())
        .step_by(2)
        .map(|at| Ok(u8::from_str_radix(&hex[at..at + 2], 16)?))
        .collect()
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(file), Some(count)) = (args.next(), args.next()) else {
        return Err("usage: teapot-mirror-spike FILE COUNT".into());
    };
    let count: usize = count.parse()?;
    for line in std::fs::read_to_string(file)?.lines() {
        let parts: Vec<&str> = line.split('|').map(str::trim).collect();
        let [browser, trials, kind, hex] = parts[..] else {
            continue;
        };
        if line.starts_with('#') {
            continue;
        }
        let template = Template::learn(&[Hello::from_record(&bytes(hex)?)?])?;
        let provider = Arc::new(template.provider(&teapot_tls::provider())?);
        eprintln!(
            "{browser} | {trials} | {kind}: {:?}, not supported (groups, suites): {:04x?}, left out: {:?}",
            template.order(),
            template.unsupported(&provider),
            template.left_out,
        );
        let tls = UpstreamTls::with_provider(
            SystemClock::shared(),
            &TrustSettings::system(),
            Arc::clone(&provider),
        )?;
        for _ in 0..count {
            let (mut config, _) = tls.for_connection(false);
            template.configure(&mut config)?;
            let mut connection = ClientConnection::new(Arc::new(config), "sni.test".try_into()?)?;
            let mut out = Vec::new();
            while connection.wants_write() {
                connection.write_tls(&mut out)?;
            }
            let hex: String = out.iter().map(|byte| format!("{byte:02x}")).collect();
            println!("{browser} | {trials} (teapot) | {kind} | {hex}");
        }
    }
    Ok(())
}
