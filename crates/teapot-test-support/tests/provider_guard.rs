//! bn-3mmjy: every rustls configuration takes its crypto provider from
//! `teapot_tls::provider`.
//!
//! Two providers are linked (aws-lc-rs through `teapot-tls`, ring through
//! asupersync's `tls` feature), and only the first has the post-quantum key
//! exchange. A configuration that gets ring still works, so nothing else
//! would show the loss. This guard reads the tokens of every Rust file under
//! `crates/` (comments and strings do not count, line breaks do not matter)
//! and fails on what could bring another provider in:
//!
//! - a provider named directly: a `default_provider` of rustls, its
//!   `aws_lc_rs` module, or a `crypto::ring` path;
//! - the process default: `install_default`, `CryptoProvider::get_default`,
//!   and the rustls builders that read it (`ClientConfig::builder()` and its
//!   like, which rustls 0.23.49 deprecates too);
//! - asupersync choosing one: its TLS builders fall back to ring when they are
//!   given none (`linked_crypto_provider` in its `src/tls/mod.rs`), and its
//!   clients that open TLS connections of their own use those builders. Use
//!   `TlsConnector::new` and `TlsAcceptor::new` with a finished configuration.
//!
//! `crates/teapot-tls/src/lib.rs` is the one file that may name a provider;
//! the crate's own tests check that no process default is set.

use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};

/// The file that holds `provider`, under `crates/`.
const PROVIDER: &str = "teapot-tls/src/lib.rs";

/// Its tests, which read the process default to say that there is none.
const PROVIDER_TESTS: &str = "teapot-tls/src/tests.rs";

/// Names that are a finding wherever they stand.
const NAMES: [&str; 8] = [
    "default_provider",
    "aws_lc_rs",
    "install_default",
    "builder_with_protocol_versions",
    "TlsConnectorBuilder",
    "TlsAcceptorBuilder",
    "TlsCertificates",
    "HttpClient",
];

/// Paths that are a finding: these two names with `::` between them.
const PATHS: [(&str, &str); 14] = [
    ("crypto", "ring"),
    ("CryptoProvider", "get_default"),
    ("ClientConfig", "builder"),
    ("ServerConfig", "builder"),
    ("WebPkiServerVerifier", "builder"),
    ("WebPkiClientVerifier", "builder"),
    ("TlsConnector", "builder"),
    ("TlsAcceptor", "builder"),
    ("TlsAcceptor", "builder_from_pem"),
    ("asupersync", "database"),
    ("asupersync", "grpc"),
    ("asupersync", "messaging"),
    ("net", "atp"),
    ("net", "quic_native"),
];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).expect("a source directory");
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

/// The names and punctuation of `stream` in order, each with its line;
/// brackets are left out, so a path is seen the same inside a macro.
fn flatten(stream: TokenStream, out: &mut Vec<(String, usize)>) {
    for token in stream {
        let line = token.span().start().line;
        match token {
            TokenTree::Group(group) => {
                // A group is no part of the path before it.
                out.push((String::new(), line));
                flatten(group.stream(), out);
                out.push((String::new(), line));
            }
            TokenTree::Ident(name) => out.push((name.to_string(), line)),
            TokenTree::Punct(punct) => out.push((punct.as_char().to_string(), line)),
            TokenTree::Literal(_) => out.push((String::new(), line)),
        }
    }
}

/// What `text` does that this guard forbids: the line and the name.
fn findings(text: &str) -> Vec<(usize, String)> {
    // Most files name nothing of this; only the others are worth parsing.
    let names = NAMES.iter().chain(PATHS.iter().map(|(_, last)| last));
    if !names.into_iter().any(|name| text.contains(name)) {
        return Vec::new();
    }
    let stream: TokenStream = text.parse().expect("a Rust file");
    let mut tokens = Vec::new();
    flatten(stream, &mut tokens);
    let mut found = Vec::new();
    for (i, (name, line)) in tokens.iter().enumerate() {
        if NAMES.contains(&name.as_str()) {
            found.push((*line, name.clone()));
        }
        let [(a, _), (b, _), (next, _)] =
            [i + 1, i + 2, i + 3].map(|at| tokens.get(at).cloned().unwrap_or_default());
        if a == ":" && b == ":" && PATHS.contains(&(name.as_str(), next.as_str())) {
            found.push((*line, format!("{name}::{next}")));
        }
    }
    found
}

#[test]
fn every_tls_configuration_takes_the_provider_of_teapot_tls() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    sources(&crates, &mut files);
    assert!(files.len() > 100, "the guard found no sources");
    let mut found = Vec::new();
    let mut provider_seen = false;
    for file in files {
        let shown = file.strip_prefix(&crates).unwrap_or(&file);
        let text = fs::read_to_string(&file).expect("read a source file");
        let here = findings(&text);
        if shown == Path::new(PROVIDER) {
            provider_seen = !here.is_empty();
            continue;
        }
        if shown == Path::new(PROVIDER_TESTS) {
            continue;
        }
        for (line, what) in here {
            found.push(format!("{}:{line}: `{what}`", shown.display()));
        }
    }
    assert!(provider_seen, "{PROVIDER} names the provider");
    assert!(
        found.is_empty(),
        "a crypto provider that is not `teapot_tls::provider()` (see this guard's docs):\n{}",
        found.join("\n")
    );
}

#[test]
fn the_guard_sees_what_it_looks_for() {
    let whats =
        |text: &str| -> Vec<String> { findings(text).into_iter().map(|(_, what)| what).collect() };
    for (text, want) in [
        (
            "let p = rustls::crypto::ring::default_provider();",
            vec!["crypto::ring", "default_provider"],
        ),
        (
            "use rustls::crypto::{CryptoProvider, ring}; fn f() { ring::default_provider(); }",
            vec!["default_provider"],
        ),
        (
            "let c = rustls::ClientConfig\n    ::builder();",
            vec!["ClientConfig::builder"],
        ),
        (
            "assert!(CryptoProvider::get_default().is_some());",
            vec!["CryptoProvider::get_default"],
        ),
        (
            "TlsConnectorBuilder::new().build()",
            vec!["TlsConnectorBuilder"],
        ),
        ("TlsConnector::builder()", vec!["TlsConnector::builder"]),
        (
            "use asupersync::messaging::redis;",
            vec!["asupersync::messaging"],
        ),
    ] {
        assert_eq!(whats(text), want, "{text}");
    }
    for text in [
        "// rustls::crypto::ring::default_provider()\nlet p = teapot_tls::provider();",
        "let s = \"ClientConfig::builder()\";",
        "rustls::ClientConfig::builder_with_provider(teapot_tls::provider())",
        "tracing::dispatcher::get_default(Clone::clone)",
        "TlsConnector::new(config)",
        "ring::hmac::sign(&key, b\"x\")",
    ] {
        assert!(whats(text).is_empty(), "{text}: {:?}", whats(text));
    }
}
