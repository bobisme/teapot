//! [`super::yaml_text`]: the same budget as `api import`, but text only.

use serde_json::json;

use super::{DocError, Limits, yaml_text};

const SMALL: Limits = Limits {
    max_bytes: 200,
    max_depth: 4,
    max_nodes: 20,
    max_scalar: 40,
    ..Limits::DEFAULT
};

fn read(text: &str) -> Result<serde_json::Value, DocError> {
    yaml_text(text.as_bytes(), SMALL)
}

#[test]
fn every_scalar_is_the_text_that_was_written() {
    let text = "\u{feff}a: 1.10\nb: [true, ~, 0x1f, 'q', on]\nc:\n1: |\n  two\n  lines\n";
    assert_eq!(
        read(text),
        Ok(json!({
            "a": "1.10",
            "b": ["true", "~", "0x1f", "q", "on"],
            "c": "",
            "1": "two\nlines\n",
        }))
    );
}

#[test]
fn aliases_and_tags_are_refused_wherever_they_are() {
    for (text, what) in [
        ("a: &x [1]\nb: *x\n", "alias"),
        ("a: &x 1\n*x : 2\n", "alias"),
        ("a: !!int 1\n", "tag"),
        ("a: !!binary aGk=\n", "tag"),
        ("!x\na: 1\n", "tag"),
        ("a: !x [1]\n", "tag"),
    ] {
        let refused = read(text).expect_err(text).to_string();
        assert!(refused.contains(what), "{text:?}: {refused}");
    }
}

#[test]
fn the_limits_and_the_other_refusals_are_those_of_a_document() {
    let long = "x".repeat(41);
    assert_eq!(read(&long), Err(DocError::ScalarTooLarge { limit: 40 }));
    let large = "# ".repeat(101);
    assert_eq!(read(&large), Err(DocError::TooLarge { limit: 200 }));
    assert_eq!(read("[[[[[1]]]]]"), Err(DocError::TooDeep { limit: 4 }));
    let many = format!("[{}]", "1,".repeat(20));
    assert_eq!(read(&many), Err(DocError::TooManyNodes { limit: 20 }));
    assert_eq!(yaml_text(b"a: \xff", SMALL), Err(DocError::NotUtf8));
    for bad in ["a: 1\na: 2\n", "a: 1\n---\nb: 2\n", "[1]: 2\n", ""] {
        assert!(
            matches!(read(bad), Err(DocError::Malformed(_))),
            "{bad:?}: {:?}",
            read(bad)
        );
    }
    assert!(matches!(read("a: [1"), Err(DocError::Syntax { .. })));
}
