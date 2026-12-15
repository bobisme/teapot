//! bn-2id7: `proxy qr` output. The engine reports the running setup
//! listener (`teapot_api::commands::proxy_qr`); this module encodes the URL
//! it gave and draws it.
//!
//! - The URL is checked first: `http://ADDR:PORT/<secret>/`, the address a
//!   socket address and the secret base64url. Anything else (an engine of
//!   another build, a remote host) is refused, nothing drawn.
//! - The encoder is `qrcodegen` (byte mode, error correction medium or
//!   better, the smallest version that holds the URL). Nothing else is
//!   encoded: the code holds the URL's bytes and no more.
//! - `--json` gets the modules in `code` ([`QrModules`]), one string of `1`
//!   (dark) and `0` (light) per row, without the quiet zone.
//! - Text draws two rows of modules per line with the half blocks `▀`, `▄`,
//!   `█` and the space, with the standard quiet zone of
//!   [`QUIET_ZONE`] modules on every side. In colour each line sets black on
//!   white itself (256-colour codes 16 and 231, which themes do not remap),
//!   so the code is dark on light on a dark and on a light terminal alike.
//!   Without colour there is no way to know the background: the light
//!   modules are drawn and the dark ones left blank, which is right on a
//!   dark terminal; `--invert` draws the dark ones, for a light terminal.
//!   Then the record (URL, proxy, fingerprint, expiry) as text. With
//!   `--fields` only the record is printed.
//!
//! Owner: bn-2id7 (M6.5, notes/m6-5-layout.md).

use std::io::{self, Write};
use std::net::SocketAddr;

use qrcodegen::{QrCode, QrCodeEcc};
use serde_json::Value;
use teapot_api::commands::proxy_qr::{QUIET_ZONE, QrModules};
use teapot_api::registry::{CommandError, Envelope};

use crate::format::{self, Format, Style};

/// The field of the result that holds the code.
const CODE: &str = "code";

/// Black on white, set at the start of every line.
const COLOR_ON: &str = "\u{1b}[38;5;16;48;5;231m";
/// Back to the terminal's own colours, at the end of every line.
const COLOR_OFF: &str = "\u{1b}[0m";

/// The shortest secret accepted in a setup URL
/// (`teapot_core::redact::literal::MIN_LEN`).
const MIN_SECRET: usize = 16;
/// The longest.
const MAX_SECRET: usize = 256;

fn bad_url(why: &str) -> CommandError {
    CommandError::system(
        "setup-url-invalid",
        format!("the engine's setup URL is not one teapot draws: {why}"),
    )
    .with_fix("teapot proxy status")
}

/// Checks that `url` is a setup URL, `http://ADDR:PORT/<secret>/`.
///
/// # Errors
///
/// `setup-url-invalid` (exit 2) naming what is wrong, never the URL.
pub fn check_url(url: &str) -> Result<(), CommandError> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| bad_url("it does not start with http://"))?;
    let slash = rest.find('/').ok_or_else(|| bad_url("it has no path"))?;
    let (authority, path) = rest.split_at(slash);
    let addr: SocketAddr = authority
        .parse()
        .map_err(|_| bad_url("its host is not an IP address with a port"))?;
    if addr.port() == 0 {
        return Err(bad_url("its port is 0"));
    }
    let secret = path
        .strip_prefix('/')
        .and_then(|p| p.strip_suffix('/'))
        .ok_or_else(|| bad_url("its path is not /<secret>/"))?;
    if !(MIN_SECRET..=MAX_SECRET).contains(&secret.len())
        || !secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(bad_url("its path is not one base64url secret"));
    }
    Ok(())
}

const fn ecc_name(ecc: QrCodeEcc) -> &'static str {
    match ecc {
        QrCodeEcc::Low => "low",
        QrCodeEcc::Medium => "medium",
        QrCodeEcc::Quartile => "quartile",
        QrCodeEcc::High => "high",
    }
}

/// The QR code of `url`, after [`check_url`].
///
/// # Errors
///
/// `setup-url-invalid` for a URL that is not a setup URL, or too long for a
/// QR code.
pub fn encode(url: &str) -> Result<QrModules, CommandError> {
    check_url(url)?;
    let code = QrCode::encode_binary(url.as_bytes(), QrCodeEcc::Medium)
        .map_err(|_| bad_url("it is too long for a QR code"))?;
    let size = code.size();
    let rows = (0..size)
        .map(|y| {
            (0..size)
                .map(|x| if code.get_module(x, y) { '1' } else { '0' })
                .collect()
        })
        .collect();
    Ok(QrModules {
        version: code.version().value(),
        size: u16::try_from(size).unwrap_or(u16::MAX),
        ecc: ecc_name(code.error_correction_level()).to_owned(),
        quiet_zone: QUIET_ZONE,
        rows,
    })
}

/// Whether the module at (`x`, `y`) of `modules` is dark; the quiet zone
/// and everything past the code are light. `x` and `y` count from the
/// outer corner of the quiet zone.
fn dark(modules: &QrModules, x: usize, y: usize) -> bool {
    let quiet = usize::from(modules.quiet_zone);
    let (Some(x), Some(y)) = (x.checked_sub(quiet), y.checked_sub(quiet)) else {
        return false;
    };
    modules
        .rows
        .get(y)
        .and_then(|row| row.as_bytes().get(x))
        .is_some_and(|m| *m == b'1')
}

/// `modules` drawn with half blocks, quiet zone included; one line per two
/// rows (module docs).
#[must_use]
pub fn draw(modules: &QrModules, color: bool, invert: bool) -> String {
    let side = usize::from(modules.size) + 2 * usize::from(modules.quiet_zone);
    // In colour, and inverted without it, a glyph's ink is a dark module;
    // otherwise it is a light one.
    let ink_is_dark = color || invert;
    let mut out = String::new();
    for y in (0..side).step_by(2) {
        if color {
            out.push_str(COLOR_ON);
        }
        for x in 0..side {
            let top = dark(modules, x, y) == ink_is_dark;
            let bottom = dark(modules, x, y + 1) == ink_is_dark;
            out.push(match (top, bottom) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        if color {
            out.push_str(COLOR_OFF);
        }
        out.push('\n');
    }
    out
}

/// Fills the code of `envelope` (a `proxy qr` result) from its URL.
///
/// # Errors
///
/// `setup-url-invalid` ([`encode`]), and for a result with no URL.
pub fn attach(envelope: &mut Envelope) -> Result<(), CommandError> {
    let url = envelope
        .value
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| bad_url("the result has no URL"))?;
    let code = encode(url)?;
    let code = serde_json::to_value(code).map_err(|e| bad_url(&e.to_string()))?;
    match &mut envelope.value {
        Value::Object(map) => {
            map.insert(CODE.to_owned(), code);
            Ok(())
        }
        _ => Err(bad_url("the result is not a record")),
    }
}

/// Prints a `proxy qr` result whose code [`attach`] filled (module docs).
///
/// # Errors
///
/// An I/O error from `out`.
pub fn write(out: &mut dyn Write, env: &Envelope, style: &Style, invert: bool) -> io::Result<()> {
    if style.format == Format::Json {
        return format::write_result(out, env, style, false);
    }
    let modules = env
        .value
        .get(CODE)
        .cloned()
        .and_then(|v| serde_json::from_value::<QrModules>(v).ok());
    let mut record = env.clone();
    if let Value::Object(map) = &mut record.value {
        map.remove(CODE);
    }
    if style.fields.is_empty()
        && let Some(modules) = modules
    {
        out.write_all(draw(&modules, style.color, invert).as_bytes())?;
        out.write_all(b"\n")?;
    }
    format::write_result(out, &record, style, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "http://192.168.1.20:41234/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/";

    #[test]
    fn only_a_setup_url_is_encoded() {
        check_url(URL).expect("a setup URL");
        check_url("http://[fd77::1]:8090/abcdefghijklmnop_-/").expect("IPv6");
        for bad in [
            "",
            "https://192.168.1.20:41234/AAAAAAAAAAAAAAAAAAAA/",
            "http://phone.example:41234/AAAAAAAAAAAAAAAAAAAA/",
            "http://192.168.1.20/AAAAAAAAAAAAAAAAAAAA/",
            "http://192.168.1.20:0/AAAAAAAAAAAAAAAAAAAA/",
            "http://192.168.1.20:41234",
            "http://192.168.1.20:41234/AAAAAAAAAAAAAAAAAAAA",
            "http://192.168.1.20:41234/short/",
            "http://192.168.1.20:41234/AAAAAAAAAA/AAAAAAAAAA/",
            "http://192.168.1.20:41234/AAAAAAAAAAAAAAAAAAAA/?x",
            "http://192.168.1.20:41234/AAAAAAAAAAAAAAAAAAA\u{1b}/",
            "http://192.168.1.20:41234/AAAAAAAAAAAAAAAAAAAA/\nmore",
        ] {
            let e = check_url(bad).expect_err(bad);
            assert_eq!(e.reason(), "setup-url-invalid", "{bad:?}");
            assert!(
                !e.message().contains("41234"),
                "never the URL: {}",
                e.message()
            );
        }
    }

    #[test]
    fn the_modules_are_the_code_of_the_url() {
        let modules = encode(URL).expect("encoded");
        assert_eq!(
            usize::from(modules.size),
            17 + 4 * usize::from(modules.version)
        );
        assert_eq!(modules.rows.len(), usize::from(modules.size));
        assert!(
            modules
                .rows
                .iter()
                .all(|r| r.len() == usize::from(modules.size))
        );
        assert!(matches!(
            modules.ecc.as_str(),
            "medium" | "quartile" | "high"
        ));
        assert_eq!(modules.quiet_zone, 4);
        // The finder pattern's corner.
        assert!(modules.rows[0].starts_with("1111111"));
    }

    /// Every glyph back to its two modules, as dark or light.
    fn undraw(text: &str, ink_is_dark: bool) -> Vec<Vec<bool>> {
        let mut rows = Vec::new();
        for line in text.lines() {
            let line = line
                .trim_start_matches(COLOR_ON)
                .trim_end_matches(COLOR_OFF);
            let (mut top, mut bottom) = (Vec::new(), Vec::new());
            for c in line.chars() {
                let (t, b) = match c {
                    '█' => (true, true),
                    '▀' => (true, false),
                    '▄' => (false, true),
                    ' ' => (false, false),
                    other => panic!("unexpected {other:?}"),
                };
                top.push(t == ink_is_dark);
                bottom.push(b == ink_is_dark);
            }
            rows.push(top);
            rows.push(bottom);
        }
        rows
    }

    #[test]
    fn every_form_draws_the_same_modules_inside_a_quiet_zone() {
        let modules = encode(URL).expect("encoded");
        let side = usize::from(modules.size) + 8;
        for (color, invert, ink_is_dark) in [
            (true, false, true),
            (true, true, true),
            (false, false, false),
            (false, true, true),
        ] {
            let text = draw(&modules, color, invert);
            assert_eq!(text.lines().count(), side.div_ceil(2));
            for line in text.lines() {
                assert_eq!(line.starts_with(COLOR_ON), color, "{line:?}");
                assert_eq!(line.ends_with(COLOR_OFF), color, "{line:?}");
            }
            let back = undraw(&text, ink_is_dark);
            for (y, row) in back.iter().enumerate() {
                assert_eq!(row.len(), side);
                for (x, is_dark) in row.iter().enumerate() {
                    assert_eq!(
                        *is_dark,
                        dark(&modules, x, y),
                        "({x}, {y}) {color} {invert}"
                    );
                    let quiet = x < 4 || y < 4 || x >= side - 4 || y >= side - 4;
                    if quiet {
                        assert!(!is_dark, "the quiet zone is light at ({x}, {y})");
                    }
                }
            }
        }
    }
}
