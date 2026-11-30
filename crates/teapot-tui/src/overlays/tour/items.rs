//! bn-1mdq: Demo checklist contents and corresponding CLI and TUI actions.
//!
//! bn-2g1x: a step that needs traffic says how to make it without leaving
//! the TUI: the `:` line commands to type, with the practice app's address
//! filled in when the tour knows it (`ORIGIN` otherwise).

/// One checklist step: its name and how to do it, one instruction per line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// The short name shown in the checklist.
    pub title: &'static str,
    /// What to do, in order. `ORIGIN` stands for the practice app's address.
    pub how: &'static [&'static str],
}

/// The steps, in checklist order (the order of the progress bits).
pub const STEPS: [Step; 6] = [
    Step {
        title: "Intercept login",
        how: &[
            "i opens the queue; A adds the rule path:/app/login method:POST.",
            "In a browser that uses the proxy, log in to ORIGIN/app/login as bob / bob-pass-1.",
            "Enter on the held login opens it; change a field and Ctrl+S forwards it.",
        ],
    },
    Step {
        title: "Replay order",
        how: &[
            "Make an order: :requests send POST ORIGIN/v1/orders --header 'Content-Type: application/json' --body '{\"items\":[{\"qty\":1}]}'",
            "Select it in Flows; e opens the request editor; set qty to -1 and Ctrl+S sends it.",
        ],
    },
    Step {
        title: "Compare access",
        how: &[
            "Capture a request: :requests send GET 'ORIGIN/app/race/record-idor/alice?as=bob&step=2'",
            "Select your forwarded login and :sessions capture bob --from @sel stores bob.",
            "4 opens Sessions; a opens Compare; r makes bob the reference; Enter counts.",
        ],
    },
    Step {
        title: "Scan a form",
        how: &[
            "Select a flow with parameters (the record-idor request has two).",
            "a opens the Scan dialog on it; Enter starts the scan once the estimate shows.",
        ],
    },
    Step {
        title: "Race coupon",
        how: &[
            "Redeem a coupon: :requests send POST ORIGIN/app/race/coupon/tour/redeem",
            "Make it unused again: :requests send POST ORIGIN/app/_reset",
            "Select the redeem flow, then :flows race @sel --times 20 --once",
        ],
    },
    Step {
        title: "Read and export",
        how: &[
            "5 opens Findings; Enter reads the selected finding.",
            "x types findings export on the : line; add --as markdown --output /absolute/path/report.md and press Enter.",
        ],
    },
];

/// The practice app's origin (`http://127.0.0.1:PORT`) from its address,
/// or `ORIGIN` when the tour does not know it.
#[must_use]
pub fn origin(demo_url: Option<&str>) -> String {
    demo_url
        .and_then(|url| {
            let start = url.find("://")? + 3;
            let end = url[start..].find('/').map_or(url.len(), |i| start + i);
            Some(url[..end].to_owned())
        })
        .unwrap_or_else(|| "ORIGIN".to_owned())
}

/// `how` with `ORIGIN` replaced by `origin`.
#[must_use]
pub fn filled(how: &str, origin: &str) -> String {
    how.replace("ORIGIN", origin)
}

/// `text` cut into lines of at most `width` columns at spaces; a word longer
/// than a line is cut where the line ends.
#[must_use]
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split(' ') {
        let mut word = word.to_owned();
        loop {
            let used = line.chars().count();
            let need = word.chars().count() + usize::from(used > 0);
            if used + need <= width {
                if used > 0 {
                    line.push(' ');
                }
                line.push_str(&word);
                break;
            }
            if used > 0 {
                lines.push(std::mem::take(&mut line));
                continue;
            }
            let head: String = word.chars().take(width).collect();
            word = word.chars().skip(width).collect();
            lines.push(head);
            if word.is_empty() {
                break;
            }
        }
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::{origin, wrap};

    #[test]
    fn origin_is_the_scheme_host_and_port() {
        assert_eq!(
            origin(Some("http://127.0.0.1:43210/app/demo")),
            "http://127.0.0.1:43210"
        );
        assert_eq!(origin(Some("http://127.0.0.1:1")), "http://127.0.0.1:1");
        assert_eq!(origin(None), "ORIGIN");
    }

    #[test]
    fn wrap_breaks_at_spaces_and_cuts_long_words() {
        assert_eq!(wrap("aa bb cc", 5), ["aa bb", "cc"]);
        assert_eq!(wrap("abcdefgh", 3), ["abc", "def", "gh"]);
        assert_eq!(wrap("", 3), [""]);
    }
}
