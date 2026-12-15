//! bn-sby1: no test finds a free port and binds it again later.
//!
//! A helper that binds port 0, reads the port and drops the socket gives the
//! port to whatever binds next, and under parallel checks something does:
//! "address already in use" in a test that did nothing wrong. This guard
//! reads every Rust file under `crates/` and fails on the two spellings of
//! that pattern that were found:
//!
//! - a function named like a port finder (`free_port`, `unused_port`,
//!   `pick_port`, `reserve_port`, `available_port`, `free_dns_port`);
//! - a socket bound and asked its address in one expression
//!   (`TcpListener::bind(..).expect("..").local_addr()`), which drops the
//!   socket at the end of the statement.
//!
//! - an address built from `127.0.0.2` and a port number taken from a socket
//!   at another address (`([127, 0, 0, 2], port)`): the port was free at
//!   `127.0.0.1`, not at `127.0.0.2`, where a testbed callback's `TIME_WAIT`
//!   socket can hold it (bn-2a1jg). Bind the `127.0.0.2` side first with
//!   `pair::beside` and give the other side its number.
//!
//! The fix is in the crate docs of `teapot-test-support` (the section
//! "Ports"): keep the socket, or hold the port with `RefusedPort`.

use std::fs;
use std::path::{Path, PathBuf};

const FINDERS: [&str; 5] = ["free_", "unused_", "pick_", "reserve_", "available_"];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if path.is_dir() {
            if name != "target" && name != ".git" {
                sources(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The text after the `)` that closes the `(` at `open`.
fn after_call(text: &str, open: usize) -> Option<&str> {
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    for (i, c) in text[open..].char_indices() {
        if in_string {
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[open + i + 1..]);
                }
            }
            _ => {}
        }
    }
    None
}

/// True when `rest` is `.expect("..")`, `.unwrap()` or `?` (any, none) and
/// then `.local_addr(`.
fn asks_its_address(mut rest: &str) -> bool {
    loop {
        rest = rest.trim_start();
        if let Some(r) = rest.strip_prefix('?') {
            rest = r;
        } else if let Some(r) = rest.strip_prefix(".unwrap()") {
            rest = r;
        } else if rest.starts_with(".expect(") {
            let open = rest.find('(').unwrap_or(0);
            match after_call(rest, open) {
                Some(r) => rest = r,
                None => return false,
            }
        } else {
            return rest.starts_with(".local_addr(");
        }
    }
}

/// True when `code` builds a `127.0.0.2` address from a variable port: a
/// `127, 0, 0, 2` array or `Ipv4Addr::new(127, 0, 0, 2)` with a `port` after it
/// on the line.
fn builds_a_foreign_address_from_a_port(code: &str) -> bool {
    let Some(at) = code.find("127, 0, 0, 2") else {
        return false;
    };
    code[at..].contains("port")
}

fn line_of(text: &str, at: usize) -> usize {
    text[..at].matches('\n').count() + 1
}

#[test]
fn no_test_finds_a_port_and_binds_it_later() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    sources(&crates, &mut files);
    assert!(files.len() > 100, "the guard found no sources");
    let this = Path::new(file!()).file_name().expect("file name");
    let mut found = Vec::new();
    for file in files {
        if file.file_name() == Some(this) {
            continue;
        }
        let text = fs::read_to_string(&file).unwrap_or_default();
        let shown = file.strip_prefix(&crates).unwrap_or(&file).display();
        for (i, line) in text.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            if builds_a_foreign_address_from_a_port(code) {
                found.push(format!(
                    "{shown}:{}: a `127.0.0.2` address from a port taken at another address",
                    i + 1
                ));
            }
            if let Some(at) = code.find("fn ") {
                let name = code[at + 3..]
                    .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .next()
                    .unwrap_or("");
                let finder = FINDERS.iter().any(|p| name.starts_with(p))
                    && (name.ends_with("_port") || name.ends_with("_dns_port"));
                if finder {
                    found.push(format!("{shown}:{}: `{name}` finds a port", i + 1));
                }
            }
        }
        let mut from = 0;
        while let Some(at) = text[from..].find("::bind(") {
            let open = from + at + "::bind".len();
            from = open;
            let before = &text[..open];
            let name = before
                .rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'))
                .next()
                .unwrap_or("");
            if !(name.contains("TcpListener") || name.contains("UdpSocket")) {
                continue;
            }
            if after_call(&text, open).is_some_and(asks_its_address) {
                found.push(format!(
                    "{shown}:{}: a socket is bound and dropped after its address is read",
                    line_of(&text, open)
                ));
            }
        }
    }
    assert!(
        found.is_empty(),
        "a port found and bound again later (see the crate docs of teapot-test-support, \
         \"Ports\"):\n{}",
        found.join("\n")
    );
}

#[test]
fn the_guard_sees_what_it_looks_for() {
    let chained = r#"TcpListener::bind("127.0.0.1:0").expect("bind").local_addr()"#;
    let open = chained.find("::bind").expect("bind") + "::bind".len();
    assert!(after_call(chained, open).is_some_and(asks_its_address));
    let kept = r#"TcpListener::bind("127.0.0.1:0").expect("bind"); l.local_addr()"#;
    let open = kept.find("::bind").expect("bind") + "::bind".len();
    assert!(!after_call(kept, open).is_some_and(asks_its_address));
    let question = "UdpSocket::bind(addr)?\n    .local_addr()?";
    let open = question.find("::bind").expect("bind") + "::bind".len();
    assert!(after_call(question, open).is_some_and(asks_its_address));
}

#[test]
fn the_guard_sees_a_port_carried_to_another_address() {
    assert!(builds_a_foreign_address_from_a_port(
        "let l = TcpListener::bind(SocketAddr::from(([127, 0, 0, 2], port)))"
    ));
    assert!(builds_a_foreign_address_from_a_port(
        "SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), allowed_addr.port())"
    ));
    assert!(!builds_a_foreign_address_from_a_port(
        "let l = TcpListener::bind(SocketAddr::from(([127, 0, 0, 2], 0)))"
    ));
    assert!(!builds_a_foreign_address_from_a_port(
        "IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),"
    ));
}
