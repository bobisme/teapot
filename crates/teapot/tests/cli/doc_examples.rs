//! bn-2kko: Run fenced teapot examples in the user documentation.

use std::fs;
use std::path::Path;

use teapot_api::commands::guide::split_command_line;

use crate::exit_codes::{code, stderr, stdout, teapot};

#[test]
fn fenced_examples_run() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut pages = vec![root.join("README.md")];
    pages.extend(
        fs::read_dir(root.join("docs"))
            .expect("docs directory")
            .map(|entry| entry.expect("docs entry").path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "md")),
    );
    pages.sort();

    let mut examples = 0;
    for page in pages {
        let text = fs::read_to_string(&page).expect("read Markdown");
        let mut fenced = false;
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.starts_with("```") {
                fenced = !fenced;
                continue;
            }
            if !fenced || !line.starts_with("teapot ") {
                continue;
            }
            let words = split_command_line(line);
            let args: Vec<_> = words[1..].iter().map(String::as_str).collect();
            let output = teapot(&args);
            assert_eq!(
                code(&output),
                0,
                "{}:{}: {line}\n{}",
                page.display(),
                index + 1,
                stderr(&output)
            );
            assert!(
                !stdout(&output).trim().is_empty(),
                "{}:{}: {line} printed nothing",
                page.display(),
                index + 1
            );
            examples += 1;
        }
    }
    assert!(examples > 0, "no documentation examples executed");
}
