//! Pages a real browser loads through the proxy (bn-3mn, plan 14
//! "Interoperability").
//!
//! Each page does its work in an inline script and writes the outcome into
//! `document.title`, which `teapot browser --headless` reports. A headless run
//! reads the page at its load event, so every page holds the load event with a
//! hidden iframe on [`HOLD_PATH`] and removes it when its work is done (a
//! detached frame no longer delays the load event); the hold's own bound is the
//! upper limit if the work never finishes.
//!
//! The pages are rendered by [`render`], a pure function, so a plain `std`
//! server (the enforce lab's origin, which is not on loopback and cannot be the
//! testbed) serves exactly the same bytes.
//!
//! Every parameter that ends up in a page is checked to be a host and port
//! ([`is_host_port`]) or a number; anything else is a `400`.

use std::fmt::Write as _;
use std::io;
use std::time::Duration;

use crate::server::{Conn, Next, Request, Stream};

/// The path of the load-event hold.
pub const HOLD_PATH: &str = "/interop/hold";

/// The longest hold, and the default.
pub const MAX_HOLD: Duration = Duration::from_secs(30);

/// How long a page's hold lasts by default (its work normally ends long before).
pub const DEFAULT_HOLD_MS: u64 = 15_000;

/// The text the WebSocket page sends and expects back.
pub const WS_MESSAGE: &str = "teapot-interop-ws";

/// What [`render`] produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// Status code.
    pub status: u16,
    /// Header fields besides `Content-Length`.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
    /// Wait this long before answering ([`HOLD_PATH`]).
    pub delay: Duration,
}

impl Page {
    fn html(body: String) -> Self {
        Self {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "text/html; charset=utf-8".into()),
                ("Cache-Control".into(), "no-store".into()),
            ],
            body: body.into_bytes(),
            delay: Duration::ZERO,
        }
    }

    fn bad(why: &str) -> Self {
        Self {
            status: 400,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: format!("{why}\n").into_bytes(),
            delay: Duration::ZERO,
        }
    }

    fn with(mut self, name: &str, value: String) -> Self {
        self.headers.push((name.to_owned(), value));
        self
    }
}

/// A `host:port` (or `[v6]:port`) made of the characters such a thing uses,
/// so it can go into a script unescaped.
#[must_use]
pub fn is_host_port(text: &str) -> bool {
    let Some((host, port)) = text.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && port.parse::<u16>().is_ok_and(|p| p > 0)
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-[]:".contains(&b))
}

fn param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .map(|kv| kv.split_once('=').unwrap_or((kv, "")))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
}

fn number(query: &str, key: &str, default: u64) -> Option<u64> {
    param(query, key).map_or(Some(default), |v| v.parse().ok())
}

/// The start of every page: the hold, and `done(text)`, which sets the title
/// and releases the hold.
fn head(hold_ms: u64) -> String {
    format!(
        "<!doctype html><meta charset=utf-8><title>pending</title><body>\
         <iframe id=hold src=\"{HOLD_PATH}?ms={hold_ms}\" style=\"display:none\"></iframe>\
         <script>\
         function done(t){{document.title=t;const h=document.getElementById('hold');if(h)h.remove();}}\
         function fail(e){{done('error:'+(e&&e.message?e.message:e));}}\
         function proto(){{const n=performance.getEntriesByType('navigation')[0];return n?n.nextHopProtocol:'';}}\
         </script>"
    )
}

/// `/interop/page?decoy=H:P`: reports how the page was fetched and fetches
/// `/hello?from=page`. With `decoy`, the page also points at that origin in
/// every way a page can (preconnect, image, beacon, `no-cors` fetch), each of
/// which must reach it through the proxy and never directly.
fn page(query: &str) -> Page {
    let decoy = match param(query, "decoy") {
        None => None,
        Some(d) if is_host_port(d) => Some(d),
        Some(_) => return Page::bad("decoy must be host:port"),
    };
    let mut html = head(DEFAULT_HOLD_MS);
    if let Some(d) = decoy {
        let _ = write!(
            html,
            "<link rel=preconnect href=\"http://{d}\"><img src=\"http://{d}/hello?from=img\" style=\"display:none\">"
        );
    }
    html.push_str("<script>(async()=>{try{");
    if let Some(d) = decoy {
        let _ = write!(
            html,
            "navigator.sendBeacon('http://{d}/echo?from=beacon','b');\
             await fetch('http://{d}/hello?from=fetch',{{mode:'no-cors'}});"
        );
    }
    html.push_str(
        "const r=await fetch('/hello?from=page');const t=await r.text();\
         done('page:ok:proto='+proto()+':scheme='+location.protocol+':sub='+r.status+':'+t.trim().length);\
         }catch(e){fail(e);}})();</script>",
    );
    Page::html(html)
}

/// `/interop/ws`: a WebSocket to `/ws` on the same origin (`wss` under
/// HTTPS); sends [`WS_MESSAGE`] and reports the echo.
fn ws() -> Page {
    let mut html = head(DEFAULT_HOLD_MS);
    let _ = write!(
        html,
        "<script>try{{const s=new WebSocket((location.protocol==='https:'?'wss://':'ws://')+location.host+'/ws');\
         s.onopen=()=>s.send('{WS_MESSAGE}');\
         s.onmessage=(m)=>{{done('ws:ok:'+m.data);s.close(1000);}};\
         s.onerror=()=>fail('websocket error');}}catch(e){{fail(e);}}</script>"
    );
    Page::html(html)
}

/// `/interop/large?bytes=N`: streams `/large?bytes=N&framing=chunked` and
/// counts what arrived; then starts a download of `/large?bytes=N` through a
/// `download` link and waits `settle_ms` (default 2000) for it.
fn large(query: &str) -> Page {
    let (Some(bytes), Some(settle)) = (
        number(query, "bytes", 8 << 20),
        number(query, "settle_ms", 2000),
    ) else {
        return Page::bad("bytes and settle_ms are numbers");
    };
    let settle = settle.min(10_000);
    let mut html = head(DEFAULT_HOLD_MS + settle);
    let _ = write!(
        html,
        "<a id=dl href=\"/large?bytes={bytes}&amp;framing=length&amp;from=download\" download=\"teapot-interop.bin\">dl</a>\
         <script>(async()=>{{try{{const r=await fetch('/large?bytes={bytes}&framing=chunked&from=stream');\
         const rd=r.body.getReader();let n=0;for(;;){{const c=await rd.read();if(c.done)break;n+=c.value.length;}}\
         document.getElementById('dl').click();\
         setTimeout(()=>done('large:ok:streamed='+n),{settle});\
         }}catch(e){{fail(e);}}}})();</script>"
    );
    Page::html(html)
}

/// `/interop/sw`: registers [`SW_SCRIPT`] at `/interop/sw.js` and waits until
/// it is active; the worker fetches `/hello?from=sw-install` while it
/// installs.
fn sw() -> Page {
    let mut html = head(DEFAULT_HOLD_MS);
    html.push_str(
        "<script>(async()=>{try{if(!('serviceWorker' in navigator)){done('sw:unavailable');return;}\
         await navigator.serviceWorker.register('/interop/sw.js');\
         const reg=await navigator.serviceWorker.ready;\
         done('sw:ok:'+(reg.active?reg.active.state:'none'));\
         }catch(e){fail(e);}})();</script>",
    );
    Page::html(html)
}

/// The service worker: fetches through the network while installing, and
/// passes every fetch on.
pub const SW_SCRIPT: &str = "self.addEventListener('install',e=>{e.waitUntil(fetch('/hello?from=sw-install').then(()=>self.skipWaiting()));});\
self.addEventListener('activate',e=>{e.waitUntil(self.clients.claim());});\
self.addEventListener('fetch',e=>{e.respondWith(fetch(e.request));});\n";

/// `/interop/altsvc?port=P`: says HTTP/3 is on UDP port `P` of this host
/// (`Alt-Svc`), then fetches `/hello` three times, each after a pause, and
/// reports the protocol of each; a browser that used QUIC would say `h3`.
fn altsvc(query: &str) -> Page {
    let Some(port) = param(query, "port").and_then(|p| p.parse::<u16>().ok()) else {
        return Page::bad("port is a UDP port");
    };
    let mut html = head(DEFAULT_HOLD_MS);
    html.push_str(
        "<script>(async()=>{try{const seen=[proto()];for(let i=0;i<3;i++){\
         await new Promise(r=>setTimeout(r,300));\
         const u='/hello?from=altsvc-'+i;await (await fetch(u)).text();\
         const e=performance.getEntriesByName(location.origin+u)[0];seen.push(e?e.nextHopProtocol:'?');}\
         done('altsvc:ok:'+seen.join(','));}catch(e){fail(e);}})();</script>",
    );
    Page::html(html).with(
        "Alt-Svc",
        format!("h3=\":{port}\"; ma=600, h3-29=\":{port}\"; ma=600"),
    )
}

/// `/interop/webrtc?stun=H:P`: a peer connection with a STUN server at `H:P`
/// and a data channel; gathers candidates until gathering completes or
/// `wait_ms` (default 5000) pass, and reports how many it found. With the
/// browser's WebRTC policy set (`disable_non_proxied_udp`) no UDP may leave:
/// no STUN request, no mDNS.
fn webrtc(query: &str) -> Page {
    let Some(stun) = param(query, "stun").filter(|s| is_host_port(s)) else {
        return Page::bad("stun must be host:port");
    };
    let Some(wait) = number(query, "wait_ms", 5000) else {
        return Page::bad("wait_ms is a number");
    };
    let wait = wait.min(20_000);
    let mut html = head(DEFAULT_HOLD_MS + wait);
    let _ = write!(
        html,
        "<script>(async()=>{{try{{if(typeof RTCPeerConnection==='undefined'){{done('webrtc:unavailable');return;}}\
         const pc=new RTCPeerConnection({{iceServers:[{{urls:'stun:{stun}'}}]}});const types=[];\
         pc.onicecandidate=(e)=>{{if(e.candidate)types.push(e.candidate.type||'?');}};\
         const end=()=>{{const t='webrtc:done:candidates='+types.length+':types='+types.join(',');pc.close();done(t);}};\
         pc.onicegatheringstatechange=()=>{{if(pc.iceGatheringState==='complete')end();}};\
         pc.createDataChannel('teapot');await pc.setLocalDescription(await pc.createOffer());\
         setTimeout(end,{wait});}}catch(e){{fail(e);}}}})();</script>"
    );
    Page::html(html)
}

/// `/interop/poll?interval_ms=250`: fetches `/hello?tick=N` again and again
/// and never finishes on its own (its hold lasts [`MAX_HOLD`]): the page a
/// browser keeps open while the proxy goes away.
fn poll(query: &str) -> Page {
    let Some(interval) = number(query, "interval_ms", 250) else {
        return Page::bad("interval_ms is a number");
    };
    let interval = interval.clamp(50, 5000);
    let mut html = head(u64::try_from(MAX_HOLD.as_millis()).unwrap_or(u64::MAX));
    let _ = write!(
        html,
        "<script>let n=0;setInterval(()=>{{n++;fetch('/hello?tick='+n).then(()=>{{document.title='poll:'+n;}}).catch(()=>{{document.title='poll:failed:'+n;}});}},{interval});</script>"
    );
    Page::html(html)
}

/// The longest idle page, and the default.
pub const MAX_IDLE: Duration = Duration::from_secs(300);

/// How long an idle page lasts by default.
pub const DEFAULT_IDLE_MS: u64 = 60_000;

/// `/interop/idle?ms=N`: a page that does nothing for `N` ms (at most
/// [`MAX_IDLE`]) and then reports `idle:ok:N`. Its load event is held all that
/// time by a chain of overlapping holds (each at most [`MAX_HOLD`]; the next
/// one starts before the last ends, so the load event never fires between
/// them): the page a headless browser keeps open while it is left alone
/// (bn-2bfz measures the browser's own background requests with it).
fn idle(query: &str) -> Page {
    let Some(ms) = number(query, "ms", DEFAULT_IDLE_MS) else {
        return Page::bad("ms is a number");
    };
    let ms = ms.min(u64::try_from(MAX_IDLE.as_millis()).unwrap_or(u64::MAX));
    let hold = u64::try_from(MAX_HOLD.as_millis()).unwrap_or(u64::MAX);
    let step = hold * 2 / 3;
    let html = format!(
        "<!doctype html><meta charset=utf-8><title>pending</title><body><script>\
         const end={ms},began=Date.now();\
         function add(){{const t=Date.now()-began;const f=document.createElement('iframe');\
         f.style.display='none';f.src='{HOLD_PATH}?ms='+Math.max(0,Math.min({hold},end-t));\
         document.body.appendChild(f);if(t+{hold}<end)setTimeout(add,{step});}}\
         add();setTimeout(()=>{{document.title='idle:ok:'+end;}},Math.max(0,end-1000));\
         </script>"
    );
    Page::html(html)
}

/// `/interop/hold?ms=N`: answers after `N` ms (at most [`MAX_HOLD`]).
fn hold(query: &str) -> Page {
    let Some(ms) = number(query, "ms", DEFAULT_HOLD_MS) else {
        return Page::bad("ms is a number");
    };
    let mut page = Page::html("<!doctype html><title>hold</title>".to_owned());
    page.delay = Duration::from_millis(ms).min(MAX_HOLD);
    page
}

/// The page for `path` and `query`, or `None` when `path` is not one of these.
#[must_use]
pub fn render(path: &str, query: &str) -> Option<Page> {
    Some(match path {
        "/interop/page" => page(query),
        "/interop/ws" => ws(),
        "/interop/large" => large(query),
        "/interop/sw" => sw(),
        "/interop/sw.js" => Page {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "text/javascript".into()),
                ("Cache-Control".into(), "no-store".into()),
            ],
            body: SW_SCRIPT.as_bytes().to_vec(),
            delay: Duration::ZERO,
        },
        "/interop/altsvc" => altsvc(query),
        "/interop/webrtc" => webrtc(query),
        "/interop/poll" => poll(query),
        "/interop/idle" => idle(query),
        HOLD_PATH => hold(query),
        _ => return None,
    })
}

/// Serves the interop page for `req` ([`render`]).
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let Some(page) = render(&req.path, &req.query) else {
        return conn
            .respond(req, 404, &[("Content-Type", "text/plain")], b"not found\n")
            .await;
    };
    if !page.delay.is_zero() {
        conn.pause(page.delay).await;
    }
    let headers: Vec<(&str, &str)> = page
        .headers
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();
    conn.respond(req, page.status, &headers, &page.body).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(page: &Page) -> String {
        String::from_utf8_lossy(&page.body).into_owned()
    }

    #[test]
    fn every_page_holds_its_load_event_and_releases_it() {
        for path in [
            "/interop/page",
            "/interop/ws",
            "/interop/large",
            "/interop/sw",
            "/interop/altsvc?port=1",
            "/interop/webrtc?stun=127.0.0.1:3478",
            "/interop/poll",
        ] {
            let (p, q) = path.split_once('?').unwrap_or((path, ""));
            let page = render(p, q).expect(path);
            assert_eq!(page.status, 200, "{path}");
            let body = text(&page);
            assert!(body.contains(HOLD_PATH), "{path}");
            assert!(body.contains("function done"), "{path}");
        }
        let hold = render(HOLD_PATH, "ms=999999").expect("hold");
        assert_eq!(hold.delay, MAX_HOLD);
        assert_eq!(render("/interop/nothing", ""), None);
        let idle = text(&render("/interop/idle", "ms=90000").expect("idle"));
        assert!(
            idle.contains(HOLD_PATH) && idle.contains("const end=90000"),
            "{idle}"
        );
        let capped = text(&render("/interop/idle", "ms=999999999").expect("idle"));
        assert!(capped.contains("const end=300000"), "{capped}");
        assert_eq!(render("/interop/idle", "ms=x").map(|p| p.status), Some(400));
    }

    #[test]
    fn parameters_that_reach_a_script_are_checked() {
        assert!(is_host_port("10.99.1.2:3478"));
        assert!(is_host_port("[::1]:9"));
        assert!(is_host_port("interop.teapot.test:80"));
        for bad in ["", "x", "a:0", "a:99999", "a'b:1", "a</script>:1", ":1"] {
            assert!(!is_host_port(bad), "{bad}");
        }
        assert_eq!(
            render("/interop/webrtc", "stun=x');alert(1)//:1").map(|p| p.status),
            Some(400)
        );
        assert_eq!(render("/interop/webrtc", "").map(|p| p.status), Some(400));
        assert_eq!(
            render("/interop/page", "decoy=<b>:1").map(|p| p.status),
            Some(400)
        );
        assert_eq!(
            render("/interop/altsvc", "port=x").map(|p| p.status),
            Some(400)
        );
        let alt = render("/interop/altsvc", "port=4433").expect("altsvc");
        assert!(
            alt.headers
                .iter()
                .any(|(n, v)| n == "Alt-Svc" && v.contains("h3=\":4433\""))
        );
        let rtc = text(&render("/interop/webrtc", "stun=192.0.2.7:3478").expect("rtc"));
        assert!(rtc.contains("stun:192.0.2.7:3478"));
    }
}
