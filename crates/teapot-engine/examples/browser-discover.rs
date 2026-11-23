//! Print the executable selected by teapot's browser discovery.
//!
//! Used by `scripts/browser-tests.sh` so its preflight and the tests use the
//! same PATH and Playwright rules as the engine.

use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt as _;
use std::process::ExitCode;

use teapot_core::dirs::Env;
use teapot_engine::browser::discover::{NOT_FOUND_FIX, discover};

fn main() -> ExitCode {
    let env = std::env::vars_os().collect::<Env>();
    let Some(found) = discover(&env) else {
        eprintln!(
            "browser-discover: no browser found; install one with `npx playwright install chromium chromium-headless-shell`, put Chromium on PATH, or use `browser.path`. {NOT_FOUND_FIX}"
        );
        return ExitCode::FAILURE;
    };

    let mut stdout = io::stdout().lock();
    if stdout
        .write_all(found.executable.as_os_str().as_bytes())
        .and_then(|()| stdout.write_all(b"\n"))
        .is_ok()
    {
        ExitCode::SUCCESS
    } else {
        eprintln!("browser-discover: could not write the discovered browser path");
        ExitCode::FAILURE
    }
}
