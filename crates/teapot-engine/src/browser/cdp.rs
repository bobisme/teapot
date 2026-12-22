//! CDP over `--remote-debugging-pipe` (NUL-separated JSON on fds 3 and 4).
//!
//! Chromium reads commands on its fd 3 and writes replies and events on its
//! fd 4, each message one JSON object followed by a NUL byte (plan 9.1;
//! `spikes/s5/cdp.py` is the reference). No WebSocket client and no
//! automation crate. Everything here blocks, and runs on a plain thread: a
//! reader thread splits the incoming stream into messages, and [`Cdp`]
//! sends commands and waits for their replies with a deadline read from the
//! engine's clock.
//!
//! The child's fds 3 and 4 are set by the launcher (see `launch.rs`): the
//! pipe ends arrive as its standard input and output and a `/bin/sh`
//! trampoline moves them, so no `unsafe` `pre_exec` is needed.
//!
//! Bounds: one message is at most [`MAX_MESSAGE`] bytes; at most
//! [`MAX_EVENTS`] unrequested events are kept (the oldest go first).
//!
//! Owner: bn-1a5.

use std::collections::VecDeque;
use std::io::{self, PipeReader, PipeWriter, Read as _, Write as _};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::browser::PageLoad;

use crate::clock::SharedClock;

/// The largest message read from the browser.
pub const MAX_MESSAGE: usize = 32 * 1024 * 1024;

/// Events kept while waiting for a reply.
pub const MAX_EVENTS: usize = 1024;

/// A CDP exchange failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CdpError {
    /// The browser closed its end (it exited).
    #[error("the browser closed the DevTools pipe")]
    Closed,
    /// No reply in time.
    #[error("the browser did not answer {0} in time")]
    Timeout(String),
    /// A message was too large or not JSON.
    #[error("the browser sent a bad DevTools message: {0}")]
    BadMessage(String),
    /// The command failed in the browser.
    #[error("{method} failed: {message}")]
    Failed {
        /// The command.
        method: String,
        /// The browser's error.
        message: String,
    },
    /// Writing to the pipe failed.
    #[error("writing to the DevTools pipe failed: {0}")]
    Write(String),
}

/// Splits NUL-separated messages off `reader` and sends each, parsed, to
/// `tx`, until the pipe ends or a message breaks the bound.
fn read_loop(mut reader: PipeReader, tx: &mpsc::Sender<Result<Value, CdpError>>) {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = vec![0_u8; 64 * 1024];
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) | Err(_) => {
                let _ = tx.send(Err(CdpError::Closed));
                return;
            }
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        while let Some(end) = buf.iter().position(|b| *b == 0) {
            let message: Vec<u8> = buf.drain(..=end).collect();
            let parsed = serde_json::from_slice::<Value>(&message[..end])
                .map_err(|e| CdpError::BadMessage(e.to_string()));
            if tx.send(parsed).is_err() {
                return;
            }
        }
        if buf.len() > MAX_MESSAGE {
            let _ = tx.send(Err(CdpError::BadMessage(format!(
                "a message is larger than {MAX_MESSAGE} bytes"
            ))));
            return;
        }
    }
}

/// A `DevTools` session over the pipe.
pub struct Cdp {
    writer: Option<PipeWriter>,
    rx: Receiver<Result<Value, CdpError>>,
    events: VecDeque<Value>,
    capture_capability: Option<(String, Duration)>,
    next_id: u64,
    clock: SharedClock,
    reader: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Cdp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cdp")
            .field("next_id", &self.next_id)
            .finish_non_exhaustive()
    }
}

impl Cdp {
    /// A session writing commands to `writer` (the browser's fd 3) and
    /// reading from `reader` (its fd 4).
    #[must_use]
    pub fn new(writer: PipeWriter, reader: PipeReader, clock: SharedClock) -> Self {
        let (tx, rx) = mpsc::channel();
        let reader = std::thread::Builder::new()
            .name("teapot-cdp-reader".to_owned())
            .spawn(move || read_loop(reader, &tx))
            .ok();
        Self {
            writer: Some(writer),
            rx,
            events: VecDeque::new(),
            capture_capability: None,
            next_id: 0,
            clock,
            reader,
        }
    }

    /// Sends one command; returns its ID.
    ///
    /// # Errors
    ///
    /// [`CdpError::Write`] when the pipe is gone.
    pub fn send(
        &mut self,
        method: &str,
        params: &Value,
        session: Option<&str>,
    ) -> Result<u64, CdpError> {
        self.next_id += 1;
        let mut message = json!({"id": self.next_id, "method": method, "params": params});
        if let (Some(session), Value::Object(map)) = (session, &mut message) {
            map.insert("sessionId".to_owned(), Value::String(session.to_owned()));
        }
        let mut bytes = message.to_string().into_bytes();
        bytes.push(0);
        let writer = self.writer.as_mut().ok_or(CdpError::Closed)?;
        writer
            .write_all(&bytes)
            .map_err(|e| CdpError::Write(e.to_string()))?;
        Ok(self.next_id)
    }

    fn remaining(&self, deadline: Duration) -> Option<Duration> {
        deadline
            .checked_sub(self.clock.monotonic())
            .filter(|d| !d.is_zero())
    }

    fn recv(&self, deadline: Duration, what: &str) -> Result<Value, CdpError> {
        let left = self
            .remaining(deadline)
            .ok_or_else(|| CdpError::Timeout(what.to_owned()))?;
        match self.rx.recv_timeout(left) {
            Ok(message) => message,
            Err(RecvTimeoutError::Timeout) => Err(CdpError::Timeout(what.to_owned())),
            Err(RecvTimeoutError::Disconnected) => Err(CdpError::Closed),
        }
    }

    fn keep_event(&mut self, event: Value) {
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    fn is_attached_target(message: &Value) -> bool {
        message.get("method").and_then(Value::as_str) == Some("Target.attachedToTarget")
    }

    fn prepare_attached_target(&mut self, message: &Value) -> Result<bool, CdpError> {
        if !Self::is_attached_target(message) {
            return Ok(false);
        }
        let Some((value, timeout)) = self.capture_capability.clone() else {
            return Ok(false);
        };
        let session = message
            .pointer("/params/sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                CdpError::BadMessage("Target.attachedToTarget gave no sessionId".to_owned())
            })?;
        set_capture_capability(self, session, &value, timeout)?;
        self.call(
            "Runtime.runIfWaitingForDebugger",
            &json!({}),
            Some(session),
            timeout,
        )?;
        Ok(true)
    }

    fn prepare_kept_targets(&mut self) -> Result<(), CdpError> {
        while let Some(at) = self.events.iter().position(Self::is_attached_target) {
            let message = self.events.remove(at).unwrap_or(Value::Null);
            self.prepare_attached_target(&message)?;
        }
        Ok(())
    }

    /// Sends a command and waits up to `timeout` for its result.
    ///
    /// # Errors
    ///
    /// [`CdpError`]: the pipe closed, the time ran out, or the browser
    /// answered with an error.
    pub fn call(
        &mut self,
        method: &str,
        params: &Value,
        session: Option<&str>,
        timeout: Duration,
    ) -> Result<Value, CdpError> {
        let deadline = self.clock.monotonic() + timeout;
        let id = self.send(method, params, session)?;
        loop {
            let message = self.recv(deadline, method)?;
            if message.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(error) = message.get("error") {
                    return Err(CdpError::Failed {
                        method: method.to_owned(),
                        message: error
                            .get("message")
                            .and_then(Value::as_str)
                            .map_or_else(|| error.to_string(), str::to_owned),
                    });
                }
                return Ok(message.get("result").cloned().unwrap_or(Value::Null));
            }
            if message.get("method").is_some() {
                self.keep_event(message);
            }
        }
    }

    /// Waits up to `timeout` for the event `method` of `session`.
    ///
    /// # Errors
    ///
    /// [`CdpError::Timeout`] or [`CdpError::Closed`].
    pub fn wait_event(
        &mut self,
        method: &str,
        session: Option<&str>,
        timeout: Duration,
    ) -> Result<Value, CdpError> {
        let matches = |m: &Value| {
            m.get("method").and_then(Value::as_str) == Some(method)
                && (session.is_none() || m.get("sessionId").and_then(Value::as_str) == session)
        };
        let deadline = self.clock.monotonic() + timeout;
        loop {
            self.prepare_kept_targets()?;
            if let Some(at) = self.events.iter().position(matches) {
                return Ok(self.events.remove(at).unwrap_or(Value::Null));
            }
            let message = self.recv(deadline, method)?;
            if matches(&message) {
                return Ok(message);
            }
            if self.prepare_attached_target(&message)? {
                continue;
            }
            if message.get("method").is_some() {
                self.keep_event(message);
            }
        }
    }

    /// The next message from the browser, a reply or an event, waiting at
    /// most `wait` for one; `None` when none came in that time.
    ///
    /// Events that [`Cdp::call`] or [`Cdp::wait_event`] kept aside come
    /// first. For a caller that runs its own loop and measures its deadlines
    /// on the engine's clock (the crawl driver, bn-2x2x): `wait` is only how
    /// long one look blocks.
    ///
    /// # Errors
    ///
    /// [`CdpError::Closed`] once the browser's end is gone;
    /// [`CdpError::BadMessage`] for one message that was not JSON (the next
    /// call reads on) or one over [`MAX_MESSAGE`] (the pipe is then closed).
    pub fn next_message(&mut self, wait: Duration) -> Result<Option<Value>, CdpError> {
        loop {
            self.prepare_kept_targets()?;
            if let Some(event) = self.events.pop_front() {
                return Ok(Some(event));
            }
            match self.rx.recv_timeout(wait) {
                Ok(Ok(message)) if self.prepare_attached_target(&message)? => {}
                Ok(message) => return message.map(Some),
                Err(RecvTimeoutError::Timeout) => return Ok(None),
                Err(RecvTimeoutError::Disconnected) => return Err(CdpError::Closed),
            }
        }
    }

    /// Pauses every future page target until the private capture capability
    /// has been installed on it. This covers user-opened tabs and popups, not
    /// only the initial tab teapot created.
    ///
    /// # Errors
    ///
    /// [`CdpError`] when Chromium cannot enable target auto-attachment.
    pub fn enable_capture_for_new_targets(
        &mut self,
        value: &str,
        timeout: Duration,
    ) -> Result<(), CdpError> {
        self.call(
            "Target.setAutoAttach",
            &json!({
                "autoAttach": true,
                "waitForDebuggerOnStart": true,
                "flatten": true,
                "filter": [
                    {"type": "page", "exclude": false},
                    {"exclude": true}
                ]
            }),
            None,
            timeout,
        )?;
        self.capture_capability = Some((value.to_owned(), timeout));
        self.prepare_kept_targets()
    }

    /// Asks the browser to close (`Browser.close`), without waiting.
    pub fn close_browser(&mut self) {
        let _ = self.send("Browser.close", &json!({}), None);
    }
}

impl Drop for Cdp {
    fn drop(&mut self) {
        // Closing our write end is what a browser sees as the end of the
        // session; the reader thread ends when the browser's end closes.
        self.writer = None;
        if let Some(reader) = self.reader.take()
            && reader.is_finished()
        {
            let _ = reader.join();
        }
    }
}

/// The script that reads the loaded page.
const PAGE_SCRIPT: &str = "JSON.stringify({href: location.href, title: document.title})";

/// Opens `url` in a new tab and reads its final address and title.
///
/// The spike sequence (plan 9.1): create target, attach with `flatten`,
/// navigate, wait for the load event, evaluate. A navigation the browser
/// refused (a certificate error, an unreachable host) is a [`PageLoad`]
/// with `error` set, not an `Err`.
///
/// # Errors
///
/// [`CdpError`] when the session itself fails.
pub fn load_page(cdp: &mut Cdp, url: &str, timeout: Duration) -> Result<PageLoad, CdpError> {
    let session = open_page(cdp, timeout)?;
    navigate_page(cdp, &session, url, timeout)
}

/// Opens a blank tab (`about:blank`) and attaches to it, without navigating.
///
/// The browser's renderer for it can then be checked before the page is
/// asked for (bn-1nz3). Returns the `DevTools` session id for
/// [`navigate_page`].
///
/// # Errors
///
/// [`CdpError`] when the session itself fails.
pub fn open_page(cdp: &mut Cdp, timeout: Duration) -> Result<String, CdpError> {
    let target = cdp.call(
        "Target.createTarget",
        &json!({"url": "about:blank"}),
        None,
        timeout,
    )?;
    let target_id = target
        .get("targetId")
        .and_then(Value::as_str)
        .ok_or_else(|| CdpError::BadMessage("Target.createTarget gave no targetId".to_owned()))?
        .to_owned();
    attach_page(cdp, &target_id, timeout)
}

fn attach_page(cdp: &mut Cdp, target_id: &str, timeout: Duration) -> Result<String, CdpError> {
    let attached = cdp.call(
        "Target.attachToTarget",
        &json!({"targetId": target_id, "flatten": true}),
        None,
        timeout,
    )?;
    let session = attached
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or_else(|| CdpError::BadMessage("Target.attachToTarget gave no sessionId".to_owned()))?
        .to_owned();
    cdp.call("Page.enable", &json!({}), Some(&session), timeout)?;
    Ok(session)
}

/// Attaches to the initial page Chromium opened from the fixed
/// `about:blank` launch argument. A headed browser without an initial URL
/// uses this target for the person's first navigation.
///
/// # Errors
///
/// [`CdpError`] when Chromium supplies no page target or attachment fails.
pub fn attach_initial_page(cdp: &mut Cdp, timeout: Duration) -> Result<String, CdpError> {
    // A headed window's tab may not exist yet when the pipe first answers:
    // ask again, briefly, until it does.
    let mut tries = 0_u32;
    loop {
        let targets = cdp.call("Target.getTargets", &json!({}), None, timeout)?;
        let target = targets
            .get("targetInfos")
            .and_then(Value::as_array)
            .and_then(|targets| {
                targets.iter().find(|target| {
                    target.get("type").and_then(Value::as_str) == Some("page")
                        && target.get("url").and_then(Value::as_str) == Some("about:blank")
                })
            })
            .and_then(|target| target.get("targetId"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        if let Some(target) = target {
            return attach_page(cdp, &target, timeout);
        }
        tries += 1;
        if tries >= INITIAL_PAGE_TRIES {
            return Err(CdpError::BadMessage(format!(
                "Target.getTargets gave no blank page: {targets}"
            )));
        }
        std::thread::sleep(INITIAL_PAGE_RETRY);
    }
}

/// How often, and how many times, [`attach_initial_page`] looks for the
/// initial tab (10 s in all).
const INITIAL_PAGE_RETRY: Duration = Duration::from_millis(100);
const INITIAL_PAGE_TRIES: u32 = 100;

/// Installs the private proxy capability on one page before it navigates.
/// The relay consumes `X-Teapot-Capture` before constructing the flow or
/// serializing anything to the origin.
///
/// # Errors
///
/// [`CdpError`] when the browser refuses either Network command.
pub fn set_capture_capability(
    cdp: &mut Cdp,
    session: &str,
    value: &str,
    timeout: Duration,
) -> Result<(), CdpError> {
    cdp.call("Network.enable", &json!({}), Some(session), timeout)?;
    cdp.call(
        "Network.setExtraHTTPHeaders",
        &json!({"headers": {"X-Teapot-Capture": value}}),
        Some(session),
        timeout,
    )?;
    Ok(())
}

/// Navigates the tab of `session` to `url`, waits for the load event and
/// reads the final address and title. A navigation the browser refused is a
/// [`PageLoad`] with `error` set, not an `Err`.
///
/// # Errors
///
/// [`CdpError`] when the session itself fails.
pub fn navigate_page(
    cdp: &mut Cdp,
    session: &str,
    url: &str,
    timeout: Duration,
) -> Result<PageLoad, CdpError> {
    let step = timeout;
    let navigated = cdp.call("Page.navigate", &json!({"url": url}), Some(session), step)?;
    let mut page = PageLoad {
        url: url.to_owned(),
        href: None,
        title: None,
        error: navigated
            .get("errorText")
            .and_then(Value::as_str)
            .filter(|e| !e.is_empty())
            .map(str::to_owned),
    };
    if page.error.is_some() {
        return Ok(page);
    }
    cdp.wait_event("Page.loadEventFired", Some(session), timeout)?;
    let evaluated = cdp.call(
        "Runtime.evaluate",
        &json!({"expression": PAGE_SCRIPT, "returnByValue": true}),
        Some(session),
        step,
    )?;
    let facts = evaluated
        .pointer("/result/value")
        .and_then(Value::as_str)
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
        .unwrap_or(Value::Null);
    page.href = facts.get("href").and_then(Value::as_str).map(str::to_owned);
    page.title = facts
        .get("title")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(page)
}

/// A connected pair of pipes for one browser.
#[derive(Debug)]
pub struct Pipes {
    /// The browser's fd 3 (it reads commands): its standard input at spawn.
    pub child_commands: PipeReader,
    /// The browser's fd 4 (it writes messages): its standard output at
    /// spawn.
    pub child_messages: PipeWriter,
    /// Our end for commands.
    pub commands: PipeWriter,
    /// Our end for messages.
    pub messages: PipeReader,
}

/// Two fresh pipes.
///
/// # Errors
///
/// The system's error.
pub fn pipes() -> io::Result<Pipes> {
    let (child_commands, commands) = io::pipe()?;
    let (messages, child_messages) = io::pipe()?;
    Ok(Pipes {
        child_commands,
        child_messages,
        commands,
        messages,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader};

    use super::*;
    use crate::clock::SystemClock;

    /// A scripted browser on the other ends of the pipes: answers each
    /// command by method, and fires the load event after `Page.navigate`.
    /// Once it has seen the popup (session S2) resumed, it says so with a
    /// `Test.popupResumed` event.
    fn fake_browser(pipes: Pipes, nav_error: Option<&'static str>) -> JoinHandle<Vec<Value>> {
        let Pipes {
            child_commands,
            mut child_messages,
            ..
        } = pipes;
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            let mut reader = BufReader::new(child_commands);
            loop {
                let mut raw = Vec::new();
                if reader.read_until(0, &mut raw).unwrap_or(0) == 0 {
                    return seen;
                }
                raw.pop();
                let msg: Value = serde_json::from_slice(&raw).expect("json");
                let method = msg["method"].as_str().expect("method").to_owned();
                seen.push(msg.clone());
                let id = msg["id"].clone();
                let session = msg.get("sessionId").cloned();
                let popup_resumed = method == "Runtime.runIfWaitingForDebugger"
                    && session.as_ref().is_some_and(|s| s == "S2");
                let mut out = Vec::new();
                let result = match method.as_str() {
                    "Target.getTargets" => json!({"targetInfos": [{
                        "targetId": "T0", "type": "page", "url": "about:blank"
                    }]}),
                    "Target.createTarget" => json!({"targetId": "T1"}),
                    "Target.attachToTarget" => json!({"sessionId": "S1"}),
                    "Page.navigate" => {
                        // An unrelated event first, to be kept aside.
                        out.push(json!({"method": "Page.frameStartedLoading", "sessionId": "S1"}));
                        nav_error.map_or_else(
                            || json!({"frameId": "F"}),
                            |e| json!({"frameId": "F", "errorText": e}),
                        )
                    }
                    "Runtime.evaluate" => json!({"result": {"type": "string",
                        "value": "{\"href\":\"https://t.test/\",\"title\":\"Hi\"}"}}),
                    "Browser.close" => return seen,
                    _ => json!({}),
                };
                let mut reply = json!({"id": id, "result": result});
                if let Some(s) = session {
                    reply["sessionId"] = s;
                }
                out.push(reply);
                if popup_resumed {
                    out.push(json!({"method": "Test.popupResumed"}));
                }
                if method == "Target.setAutoAttach" {
                    out.push(json!({
                        "method": "Target.attachedToTarget",
                        "params": {
                            "sessionId": "S2",
                            "targetInfo": {"type": "page"},
                            "waitingForDebugger": true
                        }
                    }));
                }
                if method == "Page.navigate" && nav_error.is_none() {
                    out.push(
                        json!({"method": "Page.loadEventFired", "sessionId": "S1", "params": {}}),
                    );
                }
                for m in out {
                    let mut bytes = m.to_string().into_bytes();
                    bytes.push(0);
                    child_messages.write_all(&bytes).expect("write");
                }
            }
        })
    }

    #[test]
    fn a_page_load_follows_the_spike_sequence() {
        let pipes = pipes().expect("pipes");
        let mut cdp = Cdp::new(
            pipes.commands.try_clone().expect("w"),
            pipes.messages.try_clone().expect("r"),
            SystemClock::shared(),
        );
        let browser = fake_browser(pipes, None);
        let page = load_page(&mut cdp, "https://t.test/", Duration::from_secs(30)).expect("load");
        assert_eq!(page.title.as_deref(), Some("Hi"));
        assert_eq!(page.href.as_deref(), Some("https://t.test/"));
        assert_eq!(page.error, None);
        cdp.close_browser();
        drop(cdp);
        let seen = browser.join().expect("join");
        let seen: Vec<&str> = seen
            .iter()
            .filter_map(|message| message["method"].as_str())
            .collect();
        assert_eq!(
            seen,
            [
                "Target.createTarget",
                "Target.attachToTarget",
                "Page.enable",
                "Page.navigate",
                "Runtime.evaluate",
                "Browser.close"
            ]
        );
    }

    #[test]
    fn a_refused_navigation_is_reported_not_failed() {
        let pipes = pipes().expect("pipes");
        let mut cdp = Cdp::new(
            pipes.commands.try_clone().expect("w"),
            pipes.messages.try_clone().expect("r"),
            SystemClock::shared(),
        );
        let browser = fake_browser(pipes, Some("net::ERR_CERT_AUTHORITY_INVALID"));
        let page = load_page(&mut cdp, "https://t.test/", Duration::from_secs(30)).expect("load");
        assert_eq!(
            page.error.as_deref(),
            Some("net::ERR_CERT_AUTHORITY_INVALID")
        );
        assert_eq!(page.title, None);
        cdp.close_browser();
        drop(cdp);
        browser.join().expect("join");
    }

    #[test]
    fn the_capture_capability_is_an_exact_private_header_before_navigation() {
        let pipes = pipes().expect("pipes");
        let mut cdp = Cdp::new(
            pipes.commands.try_clone().expect("w"),
            pipes.messages.try_clone().expect("r"),
            SystemClock::shared(),
        );
        let browser = fake_browser(pipes, None);
        let session = open_page(&mut cdp, Duration::from_secs(30)).expect("open");
        set_capture_capability(
            &mut cdp,
            &session,
            "private-capability-marker",
            Duration::from_secs(30),
        )
        .expect("install capability");
        cdp.enable_capture_for_new_targets("private-capability-marker", Duration::from_secs(30))
            .expect("auto attach");
        // The popup's event may not be here yet, so wait for the browser to
        // say it saw the resume; the time limit only stops a hang.
        let first = cdp
            .next_message(Duration::from_secs(30))
            .expect("prepare popup")
            .expect("the popup was not resumed within 30 s");
        assert_eq!(
            first["method"], "Test.popupResumed",
            "the private attached-target event is consumed"
        );
        cdp.close_browser();
        drop(cdp);
        let seen = browser.join().expect("join");
        let header = seen
            .iter()
            .find(|message| message["method"] == "Network.setExtraHTTPHeaders")
            .expect("header command");
        assert_eq!(header["sessionId"], "S1");
        assert_eq!(
            header["params"],
            json!({"headers": {"X-Teapot-Capture": "private-capability-marker"}})
        );
        let auto_attach = seen
            .iter()
            .find(|message| message["method"] == "Target.setAutoAttach")
            .expect("auto attach command");
        assert_eq!(
            auto_attach["params"],
            json!({
                "autoAttach": true,
                "waitForDebuggerOnStart": true,
                "flatten": true,
                "filter": [
                    {"type": "page", "exclude": false},
                    {"exclude": true}
                ]
            })
        );
        let popup_header = seen
            .iter()
            .find(|message| {
                message["method"] == "Network.setExtraHTTPHeaders" && message["sessionId"] == "S2"
            })
            .expect("popup header command");
        assert_eq!(popup_header["params"], header["params"]);
        let methods: Vec<&str> = seen
            .iter()
            .filter_map(|message| message["method"].as_str())
            .collect();
        assert_eq!(
            methods,
            [
                "Target.createTarget",
                "Target.attachToTarget",
                "Page.enable",
                "Network.enable",
                "Network.setExtraHTTPHeaders",
                "Target.setAutoAttach",
                "Network.enable",
                "Network.setExtraHTTPHeaders",
                "Runtime.runIfWaitingForDebugger",
                "Browser.close"
            ]
        );
    }

    #[test]
    fn a_headed_browser_without_a_url_arms_its_initial_page_before_user_navigation() {
        let pipes = pipes().expect("pipes");
        let mut cdp = Cdp::new(
            pipes.commands.try_clone().expect("w"),
            pipes.messages.try_clone().expect("r"),
            SystemClock::shared(),
        );
        let browser = fake_browser(pipes, None);
        let session = attach_initial_page(&mut cdp, Duration::from_secs(30)).expect("initial page");
        set_capture_capability(
            &mut cdp,
            &session,
            "no-url-capability-marker",
            Duration::from_secs(30),
        )
        .expect("install capability");
        cdp.enable_capture_for_new_targets("no-url-capability-marker", Duration::from_secs(30))
            .expect("auto attach");
        cdp.close_browser();
        drop(cdp);
        let seen = browser.join().expect("join");
        let methods: Vec<&str> = seen
            .iter()
            .filter_map(|message| message["method"].as_str())
            .collect();
        assert_eq!(
            &methods[..6],
            [
                "Target.getTargets",
                "Target.attachToTarget",
                "Page.enable",
                "Network.enable",
                "Network.setExtraHTTPHeaders",
                "Target.setAutoAttach"
            ]
        );
        assert!(
            !methods.contains(&"Page.navigate"),
            "no URL means no navigation before the user chooses one"
        );
    }

    #[test]
    fn a_closed_pipe_and_a_silent_browser_are_errors() {
        let pipes = pipes().expect("pipes");
        let Pipes {
            child_commands,
            child_messages,
            commands,
            messages,
        } = pipes;
        let mut cdp = Cdp::new(commands, messages, SystemClock::shared());
        // Silent: nobody answers.
        let err = cdp
            .call(
                "Browser.getVersion",
                &json!({}),
                None,
                Duration::from_millis(50),
            )
            .expect_err("timeout");
        assert!(matches!(err, CdpError::Timeout(_)), "{err:?}");
        // The browser goes away.
        drop((child_commands, child_messages));
        let err = cdp
            .call(
                "Browser.getVersion",
                &json!({}),
                None,
                Duration::from_secs(30),
            )
            .expect_err("closed");
        assert!(
            matches!(err, CdpError::Closed | CdpError::Write(_)),
            "{err:?}"
        );
    }
}
