//! Conservative predicates for a certified unfiltered snapshot.
//!
//! Method and destination-host expressions may be combined with top-level
//! `noise:` conjunctions. Any other term, or a row without the fields needed
//! to reconstruct those terms exactly, requests the server query instead.

use std::sync::Arc;

use teapot_api::commands::flows::FlowRow;
use teapot_core::filter::ast::{Expr, ExprKind, NoiseTerm, StrField, Term};
use teapot_core::filter::eval::{Matcher, Scratch};
use teapot_core::flow::{
    Destination, Headers, HttpVersion, Request, RequestLine, Scheme, Timing, WireBytes,
};
use time::macros::datetime;

#[derive(Default)]
struct Needs {
    method: bool,
    host: bool,
}

fn classify(expr: &Expr, needs: &mut Needs) -> bool {
    match &expr.kind {
        ExprKind::And(items) | ExprKind::Or(items) => {
            items.iter().all(|item| classify(item, needs))
        }
        ExprKind::Not(item) => classify(item, needs),
        ExprKind::Term(Term::Method(_)) => {
            needs.method = true;
            true
        }
        ExprKind::Term(Term::Str(term)) if term.field == StrField::Host => {
            needs.host = true;
            true
        }
        ExprKind::Term(_) => false,
    }
}

// The UI's default effective filter adds `noise:none` as a top-level AND.
// Only extract direct conjunctions; noise under OR/NOT is not approximated.
fn split_noise(root: &mut Option<Expr>) -> Vec<NoiseTerm> {
    let Some(expr) = root.take() else {
        return Vec::new();
    };
    match expr.kind {
        ExprKind::Term(Term::Noise(noise)) => vec![noise],
        ExprKind::And(items) => {
            let mut noise = Vec::new();
            let mut heads = Vec::new();
            for item in items {
                if let ExprKind::Term(Term::Noise(value)) = &item.kind {
                    noise.push(*value);
                } else {
                    heads.push(item);
                }
            }
            *root = match heads.len() {
                0 => None,
                1 => heads.pop(),
                _ => Some(Expr {
                    span: expr.span,
                    kind: ExprKind::And(heads),
                }),
            };
            noise
        }
        kind => {
            *root = Some(Expr {
                span: expr.span,
                kind,
            });
            Vec::new()
        }
    }
}

/// Evaluate a fully supported filter with the core head evaluator. `None`
/// means that the entire expression must be run by the server instead.
#[must_use]
pub fn narrow(source: &str, rows: &[Arc<FlowRow>]) -> Option<Vec<Arc<FlowRow>>> {
    let mut parsed = teapot_core::filter::parse(source).ok()?;
    let noise = split_noise(&mut parsed.root);
    let mut needs = Needs::default();
    if parsed
        .root
        .as_ref()
        .is_some_and(|root| !classify(root, &mut needs))
    {
        return None;
    }
    let matcher = Matcher::new(&parsed);
    let mut scratch = Scratch::new();
    let mut selected = Vec::new();
    for row in rows {
        if !noise.iter().all(|term| term.matches(row.noise)) {
            continue;
        }
        let method = if needs.method {
            let method = row.method.as_ref()?;
            if !method.is_ascii() {
                return None;
            }
            Some(method.as_bytes())
        } else {
            None
        };
        let destination = if needs.host {
            let host = row.host.as_ref()?;
            let scheme = match row.scheme.as_deref()? {
                "http" => Scheme::Http,
                "https" => Scheme::Https,
                _ => return None,
            };
            Some(Destination {
                scheme,
                host: host.clone(),
                port: row.port?,
            })
        } else {
            None
        };
        let request = Request {
            line: method.map(|method| RequestLine {
                method: WireBytes::from(method),
                target: WireBytes::from(&b"/"[..]),
                version: HttpVersion::Http11,
            }),
            headers: Headers::new(),
            body: None,
            trailers: None,
            raw_head: WireBytes::from(&b""[..]),
            anomalies: Vec::new(),
            timing: Timing::starting(datetime!(2020-01-01 00:00 UTC)),
        };
        if matcher.on_request_head(&mut scratch, &request, destination.as_ref())? {
            selected.push(Arc::clone(row));
        }
    }
    Some(selected)
}
