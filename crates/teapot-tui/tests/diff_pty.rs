//! A real terminal key reaches the diff overlay and switches its request form.
use serde_json::json;
use std::borrow::Cow;
use std::io::Write;
use std::process::Stdio;
use std::time::{Duration, Instant};
use teapot_api::registry::{CommandError, Envelope, Exit, ItemSink};
use teapot_test_support::pipe::{Chunk, ChunkReader, DRAIN_BOUND};
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::app::{App, Msg};
use teapot_tui::overlays::diff;
use teapot_tui::render_backend::{Cmd, Event, LogBuffer, Model, Surface, run};

const CHILD: &str = "TEAPOT_DIFF_PTY_CHILD";

struct Engine;
impl CommandClient for Engine {
    fn invoke(
        &mut self,
        call: &Call,
        _: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        let note = if call.args["original"] == true {
            "client-original-witness"
        } else {
            "sent-upstream-witness"
        };
        Ok(Envelope {
            key: Cow::Borrowed("diff"),
            value: json!({"a": 1, "b": 2, "summary": {}, "request": {}, "request_note": note}),
            advice: vec![],
            exit: Exit::Success,
        })
    }
}
struct Probe(App);
impl Model for Probe {
    type Msg = Msg;
    fn init(&mut self) -> Cmd<Msg> {
        Cmd::Batch(vec![self.0.init(), diff::open_pair(&mut self.0, 1, 2)])
    }
    fn update(&mut self, msg: Msg) -> Cmd<Msg> {
        if matches!(&msg, Msg::Event(Event::Key(k)) if k.typed() == Some('x')) {
            Cmd::Quit
        } else {
            self.0.update(msg)
        }
    }
    fn view(&self, surface: &mut Surface<'_, '_>) {
        self.0.view(surface);
    }
}
#[test]
fn diff_pty_child() {
    if std::env::var_os(CHILD).is_none() {
        return; // skip-guard: a role: runs only when its test sets its variable
    }
    teapot_test_support::exit_with_parent();
    let app = App::new(LogBuffer::default()).with_client(SharedClient::new(Engine));
    run(Probe(app)).expect("run on pty");
}
#[test]
fn u_switches_request_form_on_a_real_pty() {
    let exe = std::env::current_exe().expect("test executable");
    let inner = format!(
        "stty cols 80 rows 24; {} --exact diff_pty_child --nocapture --test-threads=1",
        exe.display()
    );
    let mut child = teapot_test_support::command("script", "diff_pty_child")
        .args(["-qec", &inner, "/dev/null"])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("script");
    let mut input = child.stdin.take().expect("stdin");
    let output = ChunkReader::spawn(child.stdout.take().expect("stdout"));
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut seen = String::new();
    let mut sent = false;
    // `Eof` (the child is gone), `TimedOut` and `Overflow` all end the loop.
    while let Chunk::Data(bytes) = output.recv_until(deadline) {
        seen.push_str(&String::from_utf8_lossy(&bytes));
        if !sent && seen.contains("sent-upstream-witness") {
            input.write_all(b"u").expect("key");
            input.flush().expect("flush");
            sent = true;
        }
        if sent && seen.contains("client-original-witness") {
            break;
        }
    }
    input.write_all(b"x").ok();
    input.flush().ok();
    drop(input);
    let _ = child.kill();
    let _ = child.wait();
    let _ = output.drain(DRAIN_BOUND);
    assert!(
        sent && seen.contains("client-original-witness"),
        "PTY did not switch forms: {seen:?}"
    );
}
