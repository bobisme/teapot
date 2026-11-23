//! Naming a port in snapshot text without touching anything else (bn-kr1b).
//!
//! Replacing the port's digits everywhere also hit them inside random hex
//! ids (a project id, an engine id, a digest), so a run whose id happened to
//! contain the port's digits printed text the stored snapshot did not have.
//! [`unport`] replaces the digits only where they stand alone: not touching
//! a letter, digit, `-` or `_` on either side (`:41234/tcp`, `port 41234`,
//! `127.0.0.1:41234`), never inside a longer token.

/// `text` with every standalone `port` replaced by `name`.
pub fn unport(text: &str, port: u16, name: &str) -> String {
    let digits = port.to_string();
    let joins = |c: char| c.is_alphanumeric() || c == '-' || c == '_';
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(&digits) {
        let (before, after) = (&rest[..at], &rest[at + digits.len()..]);
        let alone = !out
            .chars()
            .chain(before.chars())
            .next_back()
            .is_some_and(joins)
            && !after.chars().next().is_some_and(joins);
        out.push_str(before);
        out.push_str(if alone { name } else { &digits });
        rest = after;
    }
    out.push_str(rest);
    out
}

#[test]
fn a_port_is_named_where_it_stands_and_not_inside_an_id() {
    let port = 41234;
    assert_eq!(
        unport("target=127.0.0.1:41234/tcp, port 41234", port, "PORT"),
        "target=127.0.0.1:PORT/tcp, port PORT"
    );
    assert_eq!(unport("{\"port\":41234}", port, "PORT"), "{\"port\":PORT}");
    // Random ids that contain the port's digits are left whole.
    for id in [
        "ab41234cd",
        "41234abcdef0123",
        "0123456789ab41234",
        "teapot/p41234/probe-a",
        "x-41234-y",
        "412345",
        "1241234",
    ] {
        assert_eq!(unport(id, port, "PORT"), id, "{id}");
    }
    assert_eq!(
        unport("teapot/ab41234cd/probe-a at 127.0.0.1:41234", port, "PORT"),
        "teapot/ab41234cd/probe-a at 127.0.0.1:PORT"
    );
}
