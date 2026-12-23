//! bn-do73m: a listener that ends while the engine runs (a `teapot browser`
//! session's) cuts all its connections. In the impersonate transport the
//! first to end frees its host's turn: the next in line must not be sent by
//! it when it is a request of the same listener, and is sent as ever when it
//! is another listener's.
//!
//! As in `m7_impersonate_cut_together`: one request holds the host's one
//! turn, and the seam `before_unsent_cut` holds one that waits at its cut.

#![cfg(feature = "impersonate")]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use asupersync::Cx;
use asupersync::runtime::TaskHandle;
use asupersync::signal::ShutdownController;
use teapot_core::flow::FlowState;
use teapot_engine::browser::listener::{BrowserListeners, SessionListener};
use teapot_engine::listener::{RegionMode, ServeConfig};
use teapot_engine::stop::StopController;
use teapot_lab::clock::LabClock;
use teapot_lab::vnet::VirtualNet;
use teapot_test_support::sock::{Bounded, bounded_within};

use super::m6_impersonate::{HOST, unbound};
use super::m7_impersonate_concurrency::{HANG_GUARD, h1_lab, lock, open};
use super::m7_impersonate_cut_together::{
    final_states, on_workers, one_turn, relay_context, seen_once_the_turn_is_free, wait_blocking,
};

/// How a session's listener ends.
#[derive(Clone, Copy, Debug)]
enum End {
    /// The browser is gone: `SessionListener::close`.
    Closed,
    /// The command's client is gone: its future is dropped.
    Dropped,
}

/// Serves `listener` as `teapot browser` does, until `ended` asks for `how`.
fn serve(
    cx: &Cx,
    mut listener: SessionListener,
    how: End,
) -> (Arc<ShutdownController>, TaskHandle<()>) {
    listener.sandbox_gate().open();
    let ended = Arc::new(ShutdownController::new());
    let mut wait = ended.subscribe();
    let task = cx
        .spawn(move |_| async move {
            listener.serve_while(wait.wait()).await;
            match how {
                End::Closed => listener.close().await,
                End::Dropped => drop(listener),
            }
        })
        .expect("listener task");
    (ended, task)
}

/// A session ends with one request in flight and one in line, and with
/// `other`, one of another session's in line behind them.
fn a_session_ends(how: End, other: bool) {
    let (address, lab) = h1_lab(usize::MAX);
    let (backend, unsent_cut) = one_turn();
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let net = Arc::new(VirtualNet::new());
    let main = "127.0.0.1:18201".parse().expect("main address");
    let mut ctx = relay_context(&clock, &gate, &net, main, address, &backend);
    ctx.stop = Some(StopController::new((*gate).clone(), clock));
    let events = ctx.bus.subscribe_thread(None);
    let sessions = Arc::new(BrowserListeners::new());
    let config = ServeConfig {
        max_connections: 16,
        shutdown_grace: HANG_GUARD,
        regions: RegionMode::Shared,
    };
    sessions.install(Arc::new(ctx), main, 16, config);

    on_workers(async |cx| {
        let ending = sessions.open(false).expect("session listener");
        let staying = sessions.open(false).expect("another session's");
        let (ending_at, staying_at) = (ending.addr(), staying.addr());
        let (end, mut ended) = serve(&cx, ending, how);
        let (stop, mut stopped) = serve(&cx, staying, End::Closed);
        let ask = |listener, path: &str| -> Bounded<TcpStream> {
            let client = TcpStream::connect(listener).expect("browser connection");
            let mut client = bounded_within(client, HANG_GUARD);
            let port = address.port();
            let head =
                format!("GET http://{HOST}:{port}{path} HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
            client.write_all(head.as_bytes()).expect("request");
            client
        };
        let holder = ask(ending_at, "/holder");
        wait_blocking(&cx, || lock(&lab).seen == 1).await;
        let waiter = ask(ending_at, "/waiter");
        assert!(backend.wait_until_waiting_for_turn(1, HANG_GUARD));
        if other {
            let mut client = ask(staying_at, "/other");
            assert!(backend.wait_until_waiting_for_turn(2, HANG_GUARD));
            end.shutdown();
            wait_blocking(&cx, || lock(&lab).seen >= 2).await;
            unsent_cut.release();
            open(&lab);
            ended.join(&cx).await.expect("the session ended");
            let mut answer = [0; 12];
            client.read_exact(&mut answer).expect("an answer");
            assert_eq!(&answer, b"HTTP/1.1 200", "{how:?}");
            assert_eq!(lock(&lab).seen, 2, "{how:?}: the holder and the other's");
        } else {
            end.shutdown();
            let seen = seen_once_the_turn_is_free(&cx, &backend, &lab, &unsent_cut).await;
            ended.join(&cx).await.expect("the session ended");
            assert_eq!(seen, 1, "{how:?}: the end sent the request in line");
            wait_blocking(&cx, || final_states(&events).contains(&FlowState::Error)).await;
        }
        drop((holder, waiter));
        stop.shutdown();
        stopped.join(&cx).await.expect("the other session ended");
    });
}

#[test]
fn a_closed_browser_session_never_sends_its_request_waiting_for_a_turn() {
    a_session_ends(End::Closed, false);
}

#[test]
fn a_dropped_browser_session_never_sends_its_request_waiting_for_a_turn() {
    a_session_ends(End::Dropped, false);
}

#[test]
fn a_closed_browser_session_gives_its_turn_to_another_sessions_request() {
    a_session_ends(End::Closed, true);
}

#[test]
fn a_dropped_browser_session_gives_its_turn_to_another_sessions_request() {
    a_session_ends(End::Dropped, true);
}
