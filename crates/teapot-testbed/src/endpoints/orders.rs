//! Endpoints that make an edit visible (bn-266): a JSON echo of the request and a
//! small orders API that fails on a negative quantity, plus the second virtual
//! host.
//!
//! These serve the manual intercept, edit, replay and compare session of the M2
//! exit (plan 7.3): edit `items[0].qty` to `-1` and the same endpoint answers
//! `500` with a stack-trace-like body instead of `200`.

use std::io;

use serde_json::{Value, json};

use crate::endpoints::plain::sha256_hex;
use crate::server::{Conn, Next, Request, Stream};

const JSON: (&str, &str) = ("Content-Type", "application/json");
const TEXT: (&str, &str) = ("Content-Type", "text/plain");

/// The host name that stands in for an out-of-scope host. Requests whose `Host`
/// header names it (any port, any letter case) are answered by [`other_host`].
/// The TLS leaf covers it, so it also works over HTTPS.
pub const OTHER_HOST: &str = "other.testbed.test";

/// The body `/hello` sends on [`OTHER_HOST`].
pub const OTHER_HELLO: &[u8] = b"hello from the other host\n";

/// Whether `req` names [`OTHER_HOST`] in its `Host` header.
#[must_use]
pub fn is_other_host(req: &Request) -> bool {
    let Some(host) = req.header("host") else {
        return false;
    };
    let host = String::from_utf8_lossy(host);
    let host = host.trim();
    let name = match host.rsplit_once(':') {
        Some((n, p)) if p.bytes().all(|b| b.is_ascii_digit()) => n,
        _ => host,
    };
    name.eq_ignore_ascii_case(OTHER_HOST)
}

/// `/hello` on [`OTHER_HOST`]: a body that differs from the main host's, so a
/// test can tell which virtual host answered.
///
/// # Errors
/// Fails when the transport fails.
pub async fn other_host<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    conn.respond(req, 200, &[TEXT], OTHER_HELLO).await
}

/// The JSON `/echo/json` answers with for `req` and `body`: method, target,
/// version, headers as `[name, value]` pairs in received order and spelling, and
/// the body (lossy UTF-8) with its length and SHA-256.
#[must_use]
pub fn echo_json(req: &Request, body: &[u8]) -> Value {
    let headers: Vec<Value> = req
        .headers
        .iter()
        .map(|(n, v)| json!([n, String::from_utf8_lossy(v)]))
        .collect();
    json!({
        "method": req.method,
        "target": req.target,
        "version": format!("HTTP/1.{}", req.minor),
        "headers": headers,
        "body": String::from_utf8_lossy(body),
        "body_length": body.len(),
        "body_sha256": sha256_hex(body),
    })
}

/// `/echo/json`: what the origin received, as [`echo_json`]. The text form is
/// `/echo`.
///
/// # Errors
/// Fails when the transport fails or the request body is malformed.
pub async fn echo_json_endpoint<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let body = conn.read_body(req, true).await?;
    let out = echo_json(req, &body).to_string();
    conn.respond(req, 200, &[JSON], out.as_bytes()).await
}

/// How `/v1/orders` judged a request body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every quantity is zero or more: `items` lines and the total quantity.
    Accepted {
        /// Number of lines.
        items: usize,
        /// Sum of the quantities.
        total_qty: i64,
    },
    /// A line has a negative quantity: its index and value.
    Negative {
        /// Index into `items`.
        index: usize,
        /// The quantity.
        qty: i64,
    },
    /// The body is not an order; the reason.
    Invalid(String),
}

/// Judge an order body: `{"items":[{"qty":N,...},...]}` with whole-number `qty`.
#[must_use]
pub fn judge_order(body: &[u8]) -> Verdict {
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return Verdict::Invalid("body is not JSON".to_owned());
    };
    let Some(items) = value.get("items").and_then(Value::as_array) else {
        return Verdict::Invalid("missing items array".to_owned());
    };
    let mut total: i64 = 0;
    let mut negative = None;
    for (index, item) in items.iter().enumerate() {
        let Some(qty) = item.get("qty").and_then(Value::as_i64) else {
            return Verdict::Invalid(format!("items[{index}].qty is not a whole number"));
        };
        if qty < 0 && negative.is_none() {
            negative = Some((index, qty));
        }
        total = total.saturating_add(qty);
    }
    negative.map_or(
        Verdict::Accepted {
            items: items.len(),
            total_qty: total,
        },
        |(index, qty)| Verdict::Negative { index, qty },
    )
}

/// The stack-trace-like body of the `500` for a negative quantity.
#[must_use]
pub fn stack_trace(index: usize, qty: i64) -> String {
    format!(
        "java.lang.IllegalStateException: quantity {qty} below zero for items[{index}]\n\
         \tat com.example.orders.OrderValidator.checkQuantity(OrderValidator.java:88)\n\
         \tat com.example.orders.OrderValidator.validate(OrderValidator.java:51)\n\
         \tat com.example.orders.OrderService.create(OrderService.java:132)\n\
         \tat com.example.web.OrdersController.post(OrdersController.java:41)\n\
         \tat org.springframework.web.servlet.FrameworkServlet.service(FrameworkServlet.java:897)\n"
    )
}

/// `/v1/orders`: `POST` a JSON order. A negative `items[].qty` gives `500` with
/// [`stack_trace`]; a valid order gives `200` with a JSON summary; a body that is
/// not an order gives `400`; any method but `POST` gives `405`.
///
/// # Errors
/// Fails when the transport fails or the request body is malformed.
pub async fn orders<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    if req.method != "POST" {
        return conn
            .respond(req, 405, &[("Allow", "POST"), TEXT], b"POST only\n")
            .await;
    }
    let body = conn.read_body(req, true).await?;
    match judge_order(&body) {
        Verdict::Accepted { items, total_qty } => {
            let out = json!({"status": "ok", "items": items, "total_qty": total_qty}).to_string();
            conn.respond(req, 200, &[JSON], out.as_bytes()).await
        }
        Verdict::Negative { index, qty } => {
            let out = stack_trace(index, qty);
            conn.respond(req, 500, &[TEXT], out.as_bytes()).await
        }
        Verdict::Invalid(why) => {
            let out = json!({"status": "error", "error": why}).to_string();
            conn.respond(req, 400, &[JSON], out.as_bytes()).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(host: &str) -> Request {
        let raw = format!("GET /hello HTTP/1.1\r\nHost: {host}\r\n\r\n");
        Request::parse(raw.as_bytes())
            .expect("valid")
            .expect("complete")
            .0
    }

    #[test]
    fn the_other_host_is_recognised_with_or_without_port_and_case() {
        assert!(is_other_host(&req("other.testbed.test")));
        assert!(is_other_host(&req("Other.Testbed.TEST:8080")));
        assert!(!is_other_host(&req("testbed")));
        assert!(!is_other_host(&req("127.0.0.1:80")));
        assert!(!is_other_host(&req("xother.testbed.test")));
    }

    #[test]
    fn orders_are_judged() {
        assert_eq!(
            judge_order(br#"{"items":[{"sku":"a","qty":2},{"qty":0}]}"#),
            Verdict::Accepted {
                items: 2,
                total_qty: 2
            }
        );
        assert_eq!(
            judge_order(br#"{"items":[{"qty":1},{"qty":-3}]}"#),
            Verdict::Negative { index: 1, qty: -3 }
        );
        for bad in [
            &b"not json"[..],
            br#"{"items":3}"#,
            br#"{"items":[{"qty":"1"}]}"#,
            br#"{"items":[{"qty":1.5}]}"#,
            br#"{"items":[{}]}"#,
        ] {
            assert!(matches!(judge_order(bad), Verdict::Invalid(_)));
        }
    }
}
