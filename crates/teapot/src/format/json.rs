//! JSON output: the envelope as is.
//!
//! Owner: bn-1qi.
//!
//! One compact JSON value per line: the envelope as the registry serialises
//! it, and for streaming commands each item on its own line before the final
//! envelope (JSON Lines).
//!
//! `serde_json` escapes C0 controls but writes DEL, C1 controls and invisible
//! Unicode characters as they are, and a JSON line is often read at a terminal.
//! So those characters are written as `\uXXXX` escapes instead. The parsed
//! value is the same; only the bytes on the terminal differ.

use std::fmt::Write as _;

use serde::Serialize;

use super::escape::{is_control, is_hidden};

/// Serialises `value` as one line of JSON, with no newline.
///
/// # Errors
///
/// A serialisation error (a value with a non-string map key; not produced by
/// the registry's types).
pub fn to_line<T: Serialize + ?Sized>(value: &T) -> serde_json::Result<String> {
    let text = serde_json::to_string(value)?;
    Ok(terminal_safe(text))
}

/// Replaces DEL, C1 and invisible characters with `\uXXXX`. In serialised JSON
/// any such character is inside a string, where the escape means the same
/// character.
fn terminal_safe(text: String) -> String {
    if !text.chars().any(unsafe_char) {
        return text;
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if unsafe_char(c) {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

const fn unsafe_char(c: char) -> bool {
    is_control(c) || is_hidden(c)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn controls_and_invisibles_are_escaped_and_value_is_unchanged() {
        let value = json!({"t": "\u{1b}[2J\u{7f}\u{9b}\u{202e}\u{e0041}ok"});
        let line = to_line(&value).expect("serialises");
        assert_eq!(
            line,
            format!(
                r#"{{"t":"{bs}u001b[2J{bs}u007f{bs}u009b{bs}u202e{bs}udb40{bs}udc41ok"}}"#,
                bs = '\\'
            )
        );
        let back: Value = serde_json::from_str(&line).expect("parses");
        assert_eq!(back, value);
    }
}
