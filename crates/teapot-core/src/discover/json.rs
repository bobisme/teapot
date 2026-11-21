//! URL candidates in JSON bodies and source maps.
//!
//! The JSON walk is iterative with an explicit stack, so a document nested a
//! million deep cannot overflow the stack: values deeper than
//! [`MAX_JSON_DEPTH`] are skipped and the result is marked truncated. (Text
//! is parsed by `serde_json`, which refuses nesting past 128 with an error.)

use serde_json::Value;
use url::Url;

use super::classify::{Class, Ctx, classify};
use super::script::scan;
use super::{
    At, DiscoverError, Discovery, DocKind, MAX_FOUND, MAX_JSON_DEPTH, MAX_JSON_NODES,
    MAX_MAP_BYTES, MAX_TEXT_BYTES, Sink, Via, capped,
};

/// Keys whose string value is read as a URL even when it is a bare relative
/// path (`"href": "users/7"`).
const URL_KEYS: &[&str] = &[
    "url",
    "href",
    "link",
    "path",
    "endpoint",
    "uri",
    "src",
    "action",
    "next",
    "prev",
    "previous",
    "self",
    "location",
    "redirect",
    "redirect_url",
    "redirecturl",
    "callback",
    "next_page",
    "avatar_url",
    "html_url",
    "api_url",
];
/// Longest key shown in a key path.
const MAX_KEY_SHOWN: usize = 64;

enum Cursor<'a> {
    Arr(std::iter::Enumerate<std::slice::Iter<'a, Value>>),
    Obj(serde_json::map::Iter<'a>),
}

#[derive(Clone, Copy)]
enum Seg<'a> {
    Key(&'a str),
    Idx(usize),
}

fn key_path(segs: &[Seg<'_>], last: Option<Seg<'_>>) -> String {
    let mut s = String::from("$");
    for seg in segs.iter().copied().chain(last) {
        match seg {
            Seg::Key(k) => {
                s.push('.');
                s.push_str(&k[..k.floor_char_boundary(MAX_KEY_SHOWN)]);
            }
            Seg::Idx(i) => {
                s.push('[');
                s.push_str(&i.to_string());
                s.push(']');
            }
        }
    }
    s
}

fn leaf(
    sink: &mut Sink<'_>,
    s: &str,
    segs: &[Seg<'_>],
    last: Seg<'_>,
    relative: bool,
    prefix: &str,
) -> bool {
    let key_hint = match last {
        Seg::Key(k) => URL_KEYS.iter().any(|u| u.eq_ignore_ascii_case(k)),
        Seg::Idx(_) => segs.last().is_some_and(
            |p| matches!(p, Seg::Key(k) if URL_KEYS.iter().any(|u| u.eq_ignore_ascii_case(k))),
        ),
    };
    let ctx = if key_hint { Ctx::Call } else { Ctx::None };
    let Some(Class { templated }) = classify(s, ctx, relative) else {
        return true;
    };
    let path = key_path(segs, Some(last));
    let at = if prefix.is_empty() {
        path
    } else {
        format!("{prefix}{path}")
    };
    sink.push(s, Via::JsonLeaf, At::Key(at), templated)
}

fn walk(sink: &mut Sink<'_>, root: &Value, doc_prefix: &str) {
    let mut stack: Vec<Cursor<'_>> = Vec::new();
    let mut path: Vec<Seg<'_>> = Vec::new();
    let mut nodes = 0usize;

    // The root may itself be a string.
    match root {
        Value::String(s) => {
            leaf(sink, s, &[], Seg::Key(""), true, doc_prefix);
            return;
        }
        Value::Array(a) => stack.push(Cursor::Arr(a.iter().enumerate())),
        Value::Object(m) => stack.push(Cursor::Obj(m.iter())),
        _ => return,
    }
    while let Some(top) = stack.last_mut() {
        if sink.full() {
            sink.out.truncated = true;
            return;
        }
        let next = match top {
            Cursor::Arr(it) => it.next().map(|(i, v)| (Seg::Idx(i), v)),
            Cursor::Obj(it) => it.next().map(|(k, v)| (Seg::Key(k.as_str()), v)),
        };
        let Some((seg, value)) = next else {
            stack.pop();
            path.pop();
            continue;
        };
        nodes += 1;
        if nodes > MAX_JSON_NODES {
            sink.out.truncated = true;
            return;
        }
        match value {
            Value::String(s) => {
                if !leaf(sink, s, &path, seg, true, doc_prefix) {
                    return;
                }
            }
            Value::Array(_) | Value::Object(_) if stack.len() >= MAX_JSON_DEPTH => {
                sink.out.truncated = true;
            }
            Value::Array(a) => {
                path.push(seg);
                stack.push(Cursor::Arr(a.iter().enumerate()));
            }
            Value::Object(m) => {
                path.push(seg);
                stack.push(Cursor::Obj(m.iter()));
            }
            _ => {}
        }
    }
}

/// Candidate URLs among the string leaves of a parsed JSON value.
///
/// Absolute URLs and rooted paths anywhere, and bare relative paths under
/// keys such as `href`, `url` or `next`. `base` is the URL the JSON was
/// served from.
///
/// Walks at most [`MAX_JSON_DEPTH`] levels and [`MAX_JSON_NODES`] values and
/// returns at most [`MAX_FOUND`] URLs, whatever the value's size.
#[must_use]
pub fn from_json(base: &Url, value: &Value) -> Discovery {
    let mut sink = Sink::new(base, DocKind::Json, MAX_FOUND);
    walk(&mut sink, value, "");
    sink.finish()
}

/// Parse `text` (cut to [`MAX_TEXT_BYTES`]) and run [`from_json`].
///
/// # Errors
///
/// [`DiscoverError::Json`] when the text is not JSON, or nests deeper than
/// the parser's own limit (128); a cut text is usually that too.
pub fn from_json_str(base: &Url, text: &str) -> Result<Discovery, DiscoverError> {
    let (text, cut) = capped(text, MAX_TEXT_BYTES);
    let value: Value =
        serde_json::from_str(text).map_err(|e| DiscoverError::Json(e.to_string()))?;
    let mut d = from_json(base, &value);
    d.truncated |= cut;
    Ok(d)
}

/// Candidate URLs in a source map.
///
/// The `sources` names (relative names are joined against the map's URL;
/// `webpack:` and other non-http schemes and `node_modules` are skipped) and
/// every `sourcesContent` entry run through the script reader (`./x` module
/// specifiers are not taken from them). Index maps (`sections`) are read up
/// to depth 4.
///
/// The text is cut to [`MAX_MAP_BYTES`]; all `sourcesContent` together are
/// read up to [`MAX_TEXT_BYTES`].
///
/// # Errors
///
/// [`DiscoverError::Json`] when the text is not JSON, [`DiscoverError::NotAMap`]
/// when it is not an object.
pub fn from_source_map(base: &Url, json: &str) -> Result<Discovery, DiscoverError> {
    let (text, cut) = capped(json, MAX_MAP_BYTES);
    // Some servers prefix maps with `)]}'` against script inclusion.
    let text = text.strip_prefix(")]}'").unwrap_or(text);
    let value: Value =
        serde_json::from_str(text).map_err(|e| DiscoverError::Json(e.to_string()))?;
    if !value.is_object() {
        return Err(DiscoverError::NotAMap);
    }
    let mut sink = Sink::new(base, DocKind::SourceMap, MAX_FOUND);
    sink.out.truncated |= cut;
    let mut content_budget = MAX_TEXT_BYTES;
    let mut work: Vec<(&Value, usize, String)> = vec![(&value, 0, String::new())];
    let mut maps_seen = 0usize;
    while let Some((map, depth, prefix)) = work.pop() {
        maps_seen += 1;
        if maps_seen > 1000 || sink.full() {
            sink.out.truncated = true;
            break;
        }
        read_map(&mut sink, map, &prefix, &mut content_budget);
        if let Some(sections) = map.get("sections").and_then(Value::as_array) {
            if depth >= 4 {
                sink.out.truncated = true;
                continue;
            }
            for (i, s) in sections.iter().enumerate().rev() {
                if let Some(inner) = s.get("map") {
                    work.push((inner, depth + 1, format!("sections[{i}].")));
                }
            }
        }
    }
    Ok(sink.finish())
}

fn read_map(sink: &mut Sink<'_>, map: &Value, prefix: &str, budget: &mut usize) {
    let root = map.get("sourceRoot").and_then(Value::as_str).unwrap_or("");
    if let Some(sources) = map.get("sources").and_then(Value::as_array) {
        for (i, s) in sources.iter().enumerate() {
            let Some(name) = s.as_str() else { continue };
            if name.len() > super::MAX_LITERAL || name.contains("node_modules") {
                continue;
            }
            let full;
            let name = if root.is_empty() || name.contains("://") || name.starts_with('/') {
                name
            } else {
                full = format!("{}/{name}", root.trim_end_matches('/'));
                full.as_str()
            };
            // Only http(s) URLs and plain relative file names: `webpack:///`,
            // `file:`, `ng://` and the like name no served file.
            let plain = if name.contains(':') {
                let lower = name.to_ascii_lowercase();
                lower.starts_with("http://") || lower.starts_with("https://")
            } else {
                !name.starts_with("//")
            };
            let ctx = if plain { Ctx::Call } else { Ctx::None };
            if plain && classify(name, ctx, true).is_some() && name.contains(['.', '/']) {
                let templated = false;
                if !sink.push(
                    name,
                    Via::SourceMapSource,
                    At::Key(format!("{prefix}sources[{i}]")),
                    templated,
                ) {
                    return;
                }
            }
        }
    }
    if let Some(contents) = map.get("sourcesContent").and_then(Value::as_array) {
        for (i, c) in contents.iter().enumerate() {
            let Some(text) = c.as_str() else { continue };
            if *budget == 0 || sink.full() {
                sink.out.truncated = true;
                return;
            }
            let (text, cut) = capped(text, *budget);
            *budget -= text.len();
            sink.out.truncated |= cut;
            scan(sink, text, false, Some(i));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::assert_is_empty, reason = "tests")]
mod tests {
    use super::*;
    use serde_json::json;

    fn base() -> Url {
        Url::parse("https://api.test/v1/data.json").unwrap()
    }

    #[test]
    fn leaves_and_keys() {
        let v = json!({
            "name": "teapot",
            "links": [{"href": "/v1/items/1"}, {"href": "items/2"}],
            "next": "page2",
            "image": "https://cdn.test/a.png",
            "note": "some text with /slash and words",
            "css": ".a>.b",
            "svg": "M10 10L20 20Z"
        });
        let d = from_json(&base(), &v);
        let urls: Vec<_> = d.found.iter().map(|f| f.url.as_str()).collect();
        assert_eq!(
            urls,
            // serde_json objects iterate in key order.
            vec![
                "https://cdn.test/a.png",
                "https://api.test/v1/items/1",
                "https://api.test/v1/items/2",
                "https://api.test/v1/page2",
            ]
        );
        assert_eq!(d.found[1].at, At::Key("$.links[0].href".into()));
        assert_eq!(d.found[0].doc, DocKind::Json);
    }

    #[test]
    fn depth_bomb_is_bounded() {
        let mut v = json!("/deep/leaf");
        for _ in 0..100_000 {
            v = Value::Array(vec![v]);
        }
        let d = from_json(&base(), &v);
        assert!(d.truncated);
        assert!(d.found.is_empty());
        // dropping `v` recursively would overflow the stack; leak it.
        std::mem::forget(v);
    }

    #[test]
    fn text_depth_is_an_error_not_a_panic() {
        let s = "[".repeat(1_000_000);
        assert!(from_json_str(&base(), &s).is_err());
    }

    #[test]
    fn many_leaves_are_capped() {
        let v = Value::Array(
            (0..(MAX_FOUND + 10))
                .map(|i| json!(format!("/p/{i}")))
                .collect(),
        );
        let d = from_json(&base(), &v);
        assert_eq!(d.found.len(), MAX_FOUND);
        assert!(d.truncated);
    }

    #[test]
    fn source_map() {
        let map = json!({
            "version": 3,
            "sources": ["webpack:///./src/App.js", "../src/routes.js", "node_modules/x/y.js", "https://static.test/a.js"],
            "sourcesContent": [
                "import x from './x'; fetch('/api/me'); const r = [{path: '/billing'}];",
                null,
                "const u = `/api/search/${q}`;"
            ]
        });
        let d = from_source_map(&base(), &map.to_string()).unwrap();
        let urls: Vec<_> = d.found.iter().map(|f| f.url.as_str()).collect();
        assert!(urls.contains(&"https://api.test/src/routes.js"), "{urls:?}");
        assert!(urls.contains(&"https://static.test/a.js"));
        assert!(urls.contains(&"https://api.test/api/me"));
        assert!(urls.contains(&"https://api.test/billing"));
        assert!(urls.contains(&"https://api.test/api/search/"));
        assert!(
            !urls
                .iter()
                .any(|u| u.contains("webpack") || u.contains("node_modules") || u.ends_with("/x"))
        );
        let me = d.found.iter().find(|f| f.url.ends_with("/api/me")).unwrap();
        assert_eq!(me.doc, DocKind::SourceMap);
        assert!(matches!(&me.at, At::Key(k) if k.starts_with("sourcesContent[0]@")));
        assert_eq!(from_source_map(&base(), "[]"), Err(DiscoverError::NotAMap));
        assert!(from_source_map(&base(), "nope").is_err());
        assert!(from_source_map(&base(), ")]}'\n{\"sources\":[]}").is_ok());
    }

    #[test]
    fn sections_nest_boundedly() {
        let mut v = json!({"sources": ["a.js"]});
        for _ in 0..20 {
            v = json!({"sections": [{"offset": {}, "map": v}]});
        }
        let d = from_source_map(&base(), &v.to_string()).unwrap();
        assert!(d.truncated);
    }
}
