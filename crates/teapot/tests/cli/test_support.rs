//! Small test helpers for paths with constraints from Unix control sockets.

use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use teapot_api::socket::dir::{ProjectKey, SocketPaths};
use teapot_api::socket::protocol::{
    ClientFrame, FrameDecoder, MAX_CLIENT_FRAME, MAX_SERVER_FRAME, ServerFrame, Welcome, decode,
    encode,
};
use teapot_store::project::{Acquired, ProjectDir};
use teapot_test_support::sock::bounded;

/// A temp directory under a short, stable parent, independent of the caller's
/// `TMPDIR`. Canonicalizing the path avoids logical-versus-physical path
/// differences on systems where `/tmp` is a symlink.
pub fn short_tempdir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::Builder::new()
        .prefix("teapot-")
        .tempdir_in("/tmp")
        .expect("short tempdir");
    let path = dir.path().canonicalize().expect("canonical tempdir");
    (dir, path)
}

/// Replaces both the spelling supplied by the fixture and the canonical
/// spelling used by project discovery. A TMPDIR symlink can make those two
/// paths different even though they name the same directory.
pub fn normalize_temp_path(text: &str, root: &Path, replacement: &str) -> String {
    let canonical = canonical_path(root);
    let text = text.replace(canonical.to_string_lossy().as_ref(), replacement);
    text.replace(root.to_string_lossy().as_ref(), replacement)
}

/// Gives fixtures the same project spelling that the CLI prints after it
/// canonicalizes a project directory.
pub fn canonical_path(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

/// A real held project lock whose socket immediately proves that the process
/// answering is not the lock holder.
///
/// Mutating-command tests use this instead of leaving the socket absent and
/// paying discovery's real two-second engine-start grace. The lock remains
/// held for the whole command, so the important assertion is unchanged: the
/// CLI must not fall back to an in-process database write. Production
/// discovery configuration is not shortened for the test.
pub struct LockedWrongEngine {
    stop: Arc<AtomicBool>,
    socket: PathBuf,
    thread: Option<std::thread::JoinHandle<()>>,
    _acquired: Acquired,
}

impl LockedWrongEngine {
    /// Holds `project` and serves a deliberately mismatched welcome below
    /// `xdg_runtime_dir` until dropped.
    pub fn start(project: &Path, xdg_runtime_dir: &Path) -> Self {
        const HOLDER: &str = "held-by-test";
        const ANSWERER: &str = "wrong-test-engine";

        let acquired = ProjectDir::new(project)
            .acquire(HOLDER)
            .expect("hold project lock");
        let key = ProjectKey::parse(&acquired.id.to_string()).expect("project key");
        let paths = SocketPaths::new(&xdg_runtime_dir.join("teapot"), &key).expect("socket paths");
        paths.prepare().expect("prepare socket directory");
        let listener = UnixListener::bind(paths.socket()).expect("bind wrong-engine socket");
        let socket = paths.socket().to_owned();

        let welcome = Welcome {
            protocol: teapot_api::socket::protocol::PROTOCOL_VERSION,
            build: "test".into(),
            project: key.as_str().to_owned(),
            instance: ANSWERER.into(),
            pid: std::process::id(),
            directory: None,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                loop {
                    let (mut stream, _) = listener.accept().expect("accept wrong-engine client");
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let mut decoder = FrameDecoder::new(MAX_CLIENT_FRAME);
                    let mut buf = [0_u8; 4096];
                    let n = bounded(stream.try_clone().expect("clone"))
                        .read(&mut buf)
                        .expect("read client hello");
                    decoder.push(&buf[..n]).expect("decode client bytes");
                    let frame = decoder
                        .next_frame()
                        .expect("valid client frame")
                        .expect("client hello frame");
                    let frame = decode::<ClientFrame>(&frame, MAX_CLIENT_FRAME)
                        .expect("decode client hello");
                    assert!(matches!(frame, ClientFrame::Hello(_)), "{frame:?}");
                    let bytes = encode(&ServerFrame::Welcome(welcome.clone()), MAX_SERVER_FRAME)
                        .expect("encode welcome");
                    stream.write_all(&bytes).expect("answer client hello");
                }
            })
        };

        Self {
            stop,
            socket,
            thread: Some(thread),
            _acquired: acquired,
        }
    }
}

impl Drop for LockedWrongEngine {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the blocking accept. The stop flag makes this connection an
        // event only; it is never parsed as a protocol client.
        let _ = UnixStream::connect(&self.socket);
        if let Some(thread) = self.thread.take() {
            thread.join().expect("wrong-engine server exits");
        }
    }
}
