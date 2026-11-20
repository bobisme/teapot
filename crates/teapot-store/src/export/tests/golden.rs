//! Golden files: `golden/<case>.<format>`. Regenerate with
//! `TEAPOT_UPDATE_GOLDEN=1 cargo test -p teapot-store export::tests::golden`
//! and read the diff: it is the review.

use std::path::PathBuf;

use super::super::{Bodies, ExportItem, ExportOptions, Format, RawPart, render};
use super::fixtures::cases;

fn path(case: &str, ext: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src/export/golden")
        .join(format!("{case}.{ext}"))
}

fn check(case: &str, ext: &str, actual: &[u8]) {
    // The crate version is the one thing in a golden file that is not ours.
    let actual: Vec<u8> = std::str::from_utf8(actual).map_or_else(
        |_| actual.to_vec(),
        |t| t.replace(env!("CARGO_PKG_VERSION"), "VERSION").into_bytes(),
    );
    let file = path(case, ext);
    if std::env::var_os("TEAPOT_UPDATE_GOLDEN").is_some() {
        std::fs::write(&file, &actual).expect("write golden");
        return;
    }
    let expected = std::fs::read(&file).unwrap_or_else(|e| {
        panic!(
            "missing golden {}: {e} (run with TEAPOT_UPDATE_GOLDEN=1)",
            file.display()
        )
    });
    assert!(
        expected == actual,
        "golden {case}.{ext} differs:\n--- expected\n{}\n--- actual\n{}",
        String::from_utf8_lossy(&expected),
        String::from_utf8_lossy(&actual)
    );
}

#[test]
fn every_format_matches_its_golden_file() {
    for (name, flow) in cases() {
        let bodies = Bodies::default();
        let items = [ExportItem {
            flow: &flow,
            bodies: &bodies,
        }];
        for (format, ext) in [
            (Format::Har, "har"),
            (Format::Curl, "curl"),
            (Format::Httpie, "httpie"),
            (Format::Raw, "raw"),
        ] {
            let mut options = ExportOptions::for_format(format);
            options.raw_part = RawPart::Request;
            let out = render(format, &items, &options).expect(name);
            check(name, ext, &out.bytes);
        }
        // Complete HAR and redacted curl, for the flows that carry secrets.
        let full = render(
            Format::Har,
            &items,
            &ExportOptions::for_format(Format::Har).no_redact(),
        )
        .expect(name);
        check(name, "full.har", &full.bytes);
        let redacted = render(
            Format::Curl,
            &items,
            &ExportOptions::for_format(Format::Curl).redact(super::super::Redactor::standard()),
        )
        .expect(name);
        check(name, "redacted.curl", &redacted.bytes);
    }
}

#[test]
fn defaults_follow_the_plan() {
    assert!(Format::Har.redacts_by_default());
    for f in [Format::Curl, Format::Httpie, Format::Raw] {
        assert!(!f.redacts_by_default(), "{f} is complete by default");
        assert!(ExportOptions::for_format(f).redactor.is_none());
        assert!(
            f.completeness_notice(false)
                .is_some_and(|n| n.contains("0600"))
        );
        assert!(f.completeness_notice(true).is_none());
    }
    assert!(ExportOptions::for_format(Format::Har).redactor.is_some());
    assert!(
        ExportOptions::for_format(Format::Har)
            .no_redact()
            .redactor
            .is_none()
    );
    assert_eq!("har".parse::<Format>().ok(), Some(Format::Har));
    assert!("pdf".parse::<Format>().is_err());
}
