//! bn-207fy: a PEM private key whose lines markup splits into separate
//! nodes (`<br>`, `</p><p>`, wrappers, comments, CDATA, entity newlines),
//! in an HTML or XML body, leaves no piece of its body lines in any
//! redacted export: HAR, curl, `HTTPie`, raw, and the redacted message the
//! findings export embeds; whole, and cut at capture on any line.

use super::capture_cut::{Cut, exports, flow};
use std::fmt::Write as _;

/// Lines of the key: letters no markup, filler, host or export field name
/// holds four of together, so a 4-byte piece found is the key's.
const LINES: [&str; 3] = [
    "QXZJVKqxzjvkQXZJ+/qxzjvkVKQX",
    "zjvkQXZJVKqx/+ZJVKqxzjvkQXZJ",
    "VKqxzjvk+QXZJVKqxzjvkQXZJ/VK",
];

fn piece(bytes: &[u8]) -> Option<String> {
    LINES
        .iter()
        .flat_map(|l| l.as_bytes().windows(4))
        .find(|w| bytes.windows(4).any(|o| o == *w))
        .map(|w| String::from_utf8_lossy(w).into_owned())
}

#[test]
fn no_line_of_a_pem_key_split_by_markup_survives_any_export() {
    let html: &[(&str, &str)] = &[
        ("br", "<br>"),
        ("br/", "<br/>"),
        ("paragraphs", "</p>\n<p>"),
        ("divs", "</p><div>x</div><p>"),
        ("spans", "<span></span>"),
        ("comment", "<!-- next -->"),
        ("entity newline", "&#10;<wbr>"),
    ];
    let xml: &[(&str, &str)] = &[
        ("elements", "</l><l>"),
        ("empty element", "<br/>"),
        ("comment", "<!-- next -->"),
        ("cdata", "<![CDATA[\n]]>"),
        ("pi", "<?br?>"),
        ("entity newline", "&#10;<x/>"),
    ];
    let mut checked = 0;
    for (ct, forms, before, after) in [
        (
            "text/html; charset=utf-8",
            html,
            "<html><body><p>the key: ",
            "</p></body></html>",
        ),
        ("application/xml", xml, "<doc><l>", "</l></doc>"),
    ] {
        for &(name, sep) in forms {
            for end in [true, false] {
                let mut all = vec!["-----BEGIN RSA PRIVATE KEY-----"];
                all.extend_from_slice(&LINES);
                if end {
                    all.push("-----END RSA PRIVATE KEY-----");
                }
                let body = format!("{before}{}{after}", all.join(sep));
                let full = body.as_bytes();
                let (whole, bodies) = flow(full, full.len(), None, ct);
                for (export, bytes) in exports(&whole, &bodies) {
                    assert_eq!(
                        piece(&bytes),
                        None,
                        "{ct} {name} (closing line {end}), whole, {export}: {}",
                        String::from_utf8_lossy(&bytes)
                    );
                    checked += 1;
                }
                // Cut at capture after each line.
                let mut at = 0;
                for line in &LINES {
                    at = body[at..].find(line).map_or(at, |p| at + p + line.len());
                    let (cut, bodies) = flow(full, at, Some(Cut::Truncated), ct);
                    for (export, bytes) in exports(&cut, &bodies) {
                        assert_eq!(
                            piece(&bytes),
                            None,
                            "{ct} {name} (closing line {end}), cut at {at}, {export}: {}",
                            String::from_utf8_lossy(&bytes)
                        );
                    }
                }
            }
        }
    }
    assert!(checked > 100, "{checked}");
}

/// Review cr-1pv26f: the reviewer's reproducers, and their kin, through
/// every export, whole and cut at capture after each line: an opening line
/// in a comment, a PI or an attribute (th-1ok787), and a closing line that
/// is not whole or not of the key's label, with a line after it in a
/// comment, a PI, an attribute or text (th-2ebzv7).
#[test]
fn no_line_of_a_pem_key_opening_in_any_part_or_left_open_survives_any_export() {
    const BEGIN: &str = "-----BEGIN RSA PRIVATE KEY-----";
    const END: &str = "-----END RSA PRIVATE KEY-----";
    let [a, b, _] = LINES;
    let html = "text/html; charset=utf-8";
    let xml = "application/xml";
    let cases = [
        // Round 3 (th-1l3vyo): every opening line starts its own key. The
        // reviewer's reproducer, the same label nested, interleaved labels.
        (
            html,
            format!(
                "<html><body><p>{BEGIN}<br>-----BEGIN EC PRIVATE KEY-----<br>{a}<br>{END}<br>{b}</p></body></html>"
            ),
        ),
        (
            xml,
            format!(
                "<r><p>{BEGIN}<br/>-----BEGIN EC PRIVATE KEY-----<br/>{a}<br/>{END}<br/>{b}</p></r>"
            ),
        ),
        (
            html,
            format!(
                "<p>{BEGIN}<br>{a}<br>-----BEGIN EC PRIVATE KEY-----<br>{END}<br>{b}<br>{END}</p><!--{b}-->"
            ),
        ),
        (
            html,
            format!(
                "<p>-----BEGIN RSA PRIVATE KEY-----BEGIN EC PRIVATE KEY-----<br>{a}<br>{END}<br>{b}</p>"
            ),
        ),
        // Round 2 (th-2ebzv7): a closing marker with anything attached is
        // no closing line.
        (html, format!("<p>{BEGIN}<br>{a}<br>{END}x</p><!--{b}-->")),
        (html, format!("<p>{BEGIN}<br>{a}<br>x{END}</p><p>{b}</p>")),
        (
            xml,
            format!("<r><p>{BEGIN}</p><p>{a}</p><p>{END}-</p><?x {b}?></r>"),
        ),
        (
            xml,
            format!("<r><p>{BEGIN}</p><p>{a}</p><p>{END}+</p><p t=\"{b}\"/></r>"),
        ),
        (
            html,
            format!("<div><!-- {BEGIN} --><p>{a}<br>{b}<br>{END}</p></div>"),
        ),
        (
            xml,
            format!("<r><?x {BEGIN}?><p>{a}</p><p>{b}</p><p>{END}</p></r>"),
        ),
        (
            html,
            format!("<div data-note=\"{BEGIN}\"><p>{a}<br>{b}<br>{END}</p></div>"),
        ),
        (
            xml,
            format!("<r note=\"{BEGIN}\"><p>{a}</p><p>{b}</p><p>{END}</p></r>"),
        ),
        (
            html,
            format!("<p>{BEGIN}<br>{a}<br>-----END incomplete</p><!--{b}-->"),
        ),
        (
            xml,
            format!("<r><p>{BEGIN}</p><p>{a}</p><p>-----END incomplete</p><!--{b}--></r>"),
        ),
        (
            xml,
            format!("<r><p>{BEGIN}</p><p>{a}</p><p>-----END incomplete</p><?x {b}?></r>"),
        ),
        (
            html,
            format!("<p>{BEGIN}<br>{a}<br>-----END EC PRIVATE KEY-----</p><p title=\"{b}\">x</p>"),
        ),
    ];
    for (ct, body) in cases {
        let full = body.as_bytes();
        let (whole, bodies) = flow(full, full.len(), None, ct);
        for (export, bytes) in exports(&whole, &bodies) {
            assert_eq!(
                piece(&bytes),
                None,
                "{body}, whole, {export}: {}",
                String::from_utf8_lossy(&bytes)
            );
        }
        let mut at = 0;
        for line in [a, b] {
            at = body[at..].find(line).map_or(at, |p| at + p + line.len());
            let (cut, bodies) = flow(full, at, Some(Cut::Truncated), ct);
            for (export, bytes) in exports(&cut, &bodies) {
                assert_eq!(
                    piece(&bytes),
                    None,
                    "{body}, cut at {at}, {export}: {}",
                    String::from_utf8_lossy(&bytes)
                );
            }
        }
    }
}

/// bn-1lrko and bn-g2eoi: a PGP, SSH2 or `PuTTY` private key, and a PEM key
/// with no closing line and a quote after it, leave no line in any export,
/// in an HTML, XML, plain-text, JSON or form body, whole and cut at capture
/// after each line.
#[test]
#[allow(clippy::too_many_lines)] // One table of keys and body kinds.
fn no_line_of_a_pgp_ssh2_putty_or_open_pem_key_survives_any_export() {
    let [a, b, c] = LINES;
    let keys: Vec<(&str, Vec<String>, Option<&str>)> = vec![
        (
            "pgp",
            vec![
                "-----BEGIN PGP PRIVATE KEY BLOCK-----".into(),
                "Version: x".into(),
                a.into(),
                b.into(),
                c.into(),
            ],
            Some("-----END PGP PRIVATE KEY BLOCK-----"),
        ),
        (
            "ssh2",
            vec![
                "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----".into(),
                "Comment: \"k\"".into(),
                a.into(),
                b.into(),
                c.into(),
            ],
            Some("---- END SSH2 ENCRYPTED PRIVATE KEY ----"),
        ),
        (
            "putty",
            vec![
                "PuTTY-User-Key-File-3: ssh-ed25519".into(),
                "Comment: \"k\"".into(),
                a.into(),
                "Private-Lines: 2".into(),
                b.into(),
                c.into(),
            ],
            Some("Private-MAC: 0123abcd"),
        ),
        (
            "pem, no closing line, quote later",
            vec![
                "-----BEGIN RSA PRIVATE KEY-----".into(),
                a.into(),
                b.into(),
                "he said \"hi\"".into(),
                c.into(),
            ],
            None,
        ),
    ];
    let mut checked = 0;
    for (name, lines, close) in &keys {
        for ct in [
            "text/html; charset=utf-8",
            "application/xml",
            "text/plain",
            "application/json",
            "application/x-www-form-urlencoded",
        ] {
            for end in [true, false] {
                if end && close.is_none() {
                    continue;
                }
                let mut all = lines.clone();
                if let (true, Some(close)) = (end, close) {
                    all.push((*close).to_owned());
                }
                let key = match ct {
                    "text/html; charset=utf-8" => all.join("<br>"),
                    "application/xml" => all.join("<br/>"),
                    _ => all.join("\n"),
                };
                let body = match ct {
                    "text/html; charset=utf-8" => format!("<html><body><p>{key}</p></body></html>"),
                    "application/xml" => format!("<doc><l>{key}</l></doc>"),
                    "application/json" => serde_json::json!({ "note": key, "x": 1 }).to_string(),
                    "application/x-www-form-urlencoded" => {
                        let enc = key.bytes().fold(String::new(), |mut s, b| {
                            let _ = write!(s, "%{b:02X}");
                            s
                        });
                        format!("note={enc}&x=1")
                    }
                    _ => format!("log line\n{key}"),
                };
                let full = body.as_bytes();
                let (whole, bodies) = flow(full, full.len(), None, ct);
                for (export, bytes) in exports(&whole, &bodies) {
                    assert_eq!(
                        piece(&bytes),
                        None,
                        "{name} {ct} (closing line {end}), whole, {export}: {}",
                        String::from_utf8_lossy(&bytes)
                    );
                    checked += 1;
                }
                let mut at = 0;
                for line in &LINES {
                    at = body[at..].find(line).map_or(at, |p| at + p + line.len());
                    let (cut, bodies) = flow(full, at, Some(Cut::Truncated), ct);
                    for (export, bytes) in exports(&cut, &bodies) {
                        assert_eq!(
                            piece(&bytes),
                            None,
                            "{name} {ct} (closing line {end}), cut at {at}, {export}: {}",
                            String::from_utf8_lossy(&bytes)
                        );
                    }
                }
            }
        }
    }
    assert!(checked > 100, "{checked}");
}
