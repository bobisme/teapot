//! Material request changes for tour evidence, in the representation an editor sees.
use teapot_core::flow::Request;

pub fn request_changed(
    before: &Request,
    before_body: Option<&[u8]>,
    after: &Request,
    after_body: Option<&[u8]>,
) -> bool {
    let mut headers = before.headers.clone();
    // EditList decodes only when a body edit needs it. A head-only edit
    // keeps the coding, so normalize only when the result removed it.
    let body = if !after.headers.contains(b"content-encoding")
        && let Some(bytes) = before_body
        && let Ok(decoded) = teapot_core::decode::decode_body(
            &before.headers,
            bytes,
            &teapot_core::decode::Limits::default(),
        )
        && decoded.is_complete()
        && !decoded.codings.is_empty()
    {
        headers.remove_all(b"content-encoding");
        Some(decoded.data)
    } else {
        before_body.map(<[u8]>::to_vec)
    };
    before.line != after.line
        || headers != after.headers
        || before.trailers != after.trailers
        || body_changed(
            body.as_deref().unwrap_or_default(),
            after_body.unwrap_or_default(),
        )
}

fn body_changed(before: &[u8], after: &[u8]) -> bool {
    if before == after {
        return false;
    }
    if let (Ok(a), Ok(b)) = (
        serde_json::from_slice::<serde_json::Value>(before),
        serde_json::from_slice::<serde_json::Value>(after),
    ) {
        return a != b;
    }
    true
}
