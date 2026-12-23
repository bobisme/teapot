//! A total deadline on every read of a socket in a test (bn-wy4s4).
//!
//! A test that reads a peer's socket (a stand-in server reading a request
//! head, a client reading a reply) blocks for as long as the peer is silent. A
//! peer that never writes then hangs the test, and the check with it. A
//! timeout on the socket is not enough: it restarts on every byte that
//! arrives, so a peer that sends one byte before each timeout keeps a
//! `read_line` or a `read_exact` alive for ever.
//!
//! The rule: a test wraps each socket here, and the wrapper holds one
//! deadline for all the reads and writes made through it.
//!
//! - [`bounded`]: the stream in a [`Bounded`] whose deadline is
//!   [`SOCKET_BOUND`] from now.
//! - [`bounded_within`]: the same with a bound of the caller's choice, for a
//!   test that expects a long wait (a peer that is slow on purpose).
//!
//! [`Bounded`] implements `Read` and `Write`. Before each call it sets the
//! socket's timeout to the time left, and once the deadline has passed a call
//! fails with `TimedOut` whatever the peer sends. So `BufReader::new(bounded(s))`
//! with `read_line`, `read_exact`, `read_to_end` and a loop of them all end by
//! the deadline. [`Bounded::try_clone`] shares the deadline with the original.
//!
//! The deadline is for the life of the wrapper. A connection that serves many
//! requests, or a test that talks to it for a long time, calls
//! [`Bounded::restart`] before each operation (one request, one frame) to give
//! the next one the whole bound again; the bound is then on that operation,
//! not on the connection.
//!
//! What it does not bound is memory: a peer that sends bytes without a newline
//! grows a `read_line` buffer until the deadline.
//!
//! A test that reads a child's pipe, not a socket, uses [`crate::pipe`].

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::ops::Deref;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The bound [`bounded`] gives: a hang guard sized for a machine under a
/// parallel check, not a duration under test. Reads and writes through one
/// wrapper must be done by then.
pub const SOCKET_BOUND: Duration = Duration::from_secs(30);

/// A stream that takes a read and a write timeout and can be cloned (a
/// `TcpStream` or a `UnixStream`).
pub trait Stream: Sized {
    /// Sets the read timeout; `None` clears it.
    ///
    /// # Errors
    ///
    /// When the socket refuses the option, or the timeout is zero.
    fn set_read_limit(&self, limit: Option<Duration>) -> io::Result<()>;

    /// Sets the write timeout; `None` clears it.
    ///
    /// # Errors
    ///
    /// When the socket refuses the option, or the timeout is zero.
    fn set_write_limit(&self, limit: Option<Duration>) -> io::Result<()>;

    /// A second handle on the same socket.
    ///
    /// # Errors
    ///
    /// When the descriptor cannot be duplicated.
    fn duplicate(&self) -> io::Result<Self>;
}

impl Stream for TcpStream {
    fn set_read_limit(&self, limit: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(limit)
    }

    fn set_write_limit(&self, limit: Option<Duration>) -> io::Result<()> {
        self.set_write_timeout(limit)
    }

    fn duplicate(&self) -> io::Result<Self> {
        self.try_clone()
    }
}

impl Stream for UnixStream {
    fn set_read_limit(&self, limit: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(limit)
    }

    fn set_write_limit(&self, limit: Option<Duration>) -> io::Result<()> {
        self.set_write_timeout(limit)
    }

    fn duplicate(&self) -> io::Result<Self> {
        self.try_clone()
    }
}

/// A stream whose reads and writes share one deadline.
///
/// It derefs to the stream, for what is not a read or a write (`shutdown`,
/// `peer_addr`); do not call `set_read_timeout` on that, it is overwritten at
/// the next read.
#[derive(Debug)]
pub struct Bounded<S> {
    inner: S,
    bound: Duration,
    deadline: Arc<Mutex<Instant>>,
}

impl<S> Deref for Bounded<S> {
    type Target = S;

    fn deref(&self) -> &S {
        &self.inner
    }
}

impl<S: Stream> Bounded<S> {
    fn new(inner: S, bound: Duration) -> Self {
        Self {
            inner,
            bound,
            deadline: Arc::new(Mutex::new(Instant::now() + bound)),
        }
    }

    /// Starts the deadline again: the next operation has the whole bound. A
    /// clone shares it.
    pub fn restart(&self) {
        *self.deadline.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now() + self.bound;
    }

    /// A second handle on the same socket and the same deadline.
    ///
    /// # Errors
    ///
    /// When the descriptor cannot be duplicated.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            inner: self.inner.duplicate()?,
            bound: self.bound,
            deadline: Arc::clone(&self.deadline),
        })
    }

    /// The stream, with whatever timeout was last set on it.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// The time left, or `TimedOut` when none is.
    fn left(&self) -> io::Result<Duration> {
        let deadline = *self.deadline.lock().unwrap_or_else(PoisonError::into_inner);
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("the socket's deadline ({:?}) passed", self.bound),
                )
            })
    }
}

impl<S: Stream> Bounded<S>
where
    for<'a> &'a S: Read + Write,
{
    fn read_by_deadline(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.set_read_limit(Some(self.left()?))?;
        (&self.inner).read(buf)
    }

    fn write_by_deadline(&self, buf: &[u8]) -> io::Result<usize> {
        self.inner.set_write_limit(Some(self.left()?))?;
        (&self.inner).write(buf)
    }

    fn flush_by_deadline(&self) -> io::Result<()> {
        (&self.inner).flush()
    }
}

impl<S: Stream> Read for Bounded<S>
where
    for<'a> &'a S: Read + Write,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_by_deadline(buf)
    }
}

impl<S: Stream> Read for &Bounded<S>
where
    for<'a> &'a S: Read + Write,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_by_deadline(buf)
    }
}

impl<S: Stream> Write for Bounded<S>
where
    for<'a> &'a S: Read + Write,
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_by_deadline(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_by_deadline()
    }
}

impl<S: Stream> Write for &Bounded<S>
where
    for<'a> &'a S: Read + Write,
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_by_deadline(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_by_deadline()
    }
}

/// `stream` with a deadline of [`SOCKET_BOUND`] from now on all its reads and
/// writes.
#[must_use]
pub fn bounded<S: Stream>(stream: S) -> Bounded<S> {
    bounded_within(stream, SOCKET_BOUND)
}

/// [`bounded`] with a bound of the caller's choice.
///
/// # Panics
///
/// When `bound` is zero.
#[must_use]
pub fn bounded_within<S: Stream>(stream: S, bound: Duration) -> Bounded<S> {
    assert!(!bound.is_zero(), "a socket's bound is not zero");
    Bounded::new(stream, bound)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    use super::*;

    /// A listener, a connected client and the accepted end.
    fn connected() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let client = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let (peer, _) = listener.accept().expect("accept");
        (client, peer)
    }

    /// A peer that never writes fails the read at the deadline, instead of
    /// hanging: a `TcpStream` and a `UnixStream`, and a clone.
    #[test]
    fn a_silent_peer_fails_the_read_at_the_deadline() {
        let (client, _peer) = connected();
        let client = bounded_within(client, Duration::from_millis(100));
        let mut clone = client.try_clone().expect("clone");
        let began = Instant::now();
        let err = clone.read(&mut [0_u8; 8]).expect_err("nothing was sent");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "{err:?}");
        assert!(began.elapsed() < Duration::from_secs(10), "bounded");
        // The clone shares the deadline: it has passed for the original too.
        let mut client = client;
        let err = client.read(&mut [0_u8; 8]).expect_err("past the deadline");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err:?}");

        let (mine, _theirs) = UnixStream::pair().expect("pair");
        let mut mine = bounded_within(mine, Duration::from_millis(100));
        let err = mine.read(&mut [0_u8; 8]).expect_err("nothing was sent");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "{err:?}");
    }

    /// The bypass: a peer that sends one byte (never a newline) before each
    /// timeout would keep a per-read timeout alive for ever. `read_line` and
    /// `read_exact` through the wrapper end at the deadline. The read runs on
    /// a thread, so that a bound that does not hold fails this test at 10 s
    /// instead of hanging it.
    #[test]
    fn a_peer_that_trickles_bytes_hits_the_total_deadline() {
        for exact in [false, true] {
            let (client, mut peer) = connected();
            let stop = Arc::new(AtomicBool::new(false));
            let trickle = {
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        if peer.write_all(b"x").is_err() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(30));
                    }
                })
            };
            let (done, result) = mpsc::channel();
            let began = Instant::now();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(bounded_within(client, Duration::from_millis(300)));
                let outcome = if exact {
                    reader.read_exact(&mut vec![0_u8; 1 << 20])
                } else {
                    reader.read_line(&mut String::new()).map(|_| ())
                };
                let _ = done.send(outcome);
            });
            let outcome = result.recv_timeout(Duration::from_secs(10));
            stop.store(true, Ordering::SeqCst);
            trickle.join().expect("trickle");
            let err = outcome
                .expect("the read ended at its deadline, not with the peer")
                .expect_err("the peer never finished the line");
            assert!(
                matches!(
                    err.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ),
                "{err:?}"
            );
            assert!(began.elapsed() < Duration::from_secs(5), "bounded");
        }
    }

    /// `restart` gives the next operation the whole bound again, on the clone
    /// too; a peer that writes is read as before.
    #[test]
    fn restart_gives_the_next_operation_the_whole_bound() {
        let (mine, mut theirs) = UnixStream::pair().expect("pair");
        let mut mine = bounded_within(mine, Duration::from_secs(30));
        // The deadline is moved into the past instead of waited for.
        let expire = |s: &Bounded<UnixStream>| {
            *s.deadline.lock().expect("deadline") = Instant::now();
        };
        for round in 0..3 {
            expire(&mine);
            let err = mine.read(&mut [0_u8; 1]).expect_err("past the deadline");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err:?}");
            mine.restart();
            theirs.write_all(b"hello").expect("write");
            let mut got = [0_u8; 5];
            mine.read_exact(&mut got).expect("read");
            assert_eq!(&got, b"hello", "round {round}");
        }
        // A clone shares the deadline.
        let clone = mine.try_clone().expect("clone");
        expire(&clone);
        let err = mine.read(&mut [0_u8; 1]).expect_err("past the deadline");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err:?}");
    }

    /// A write to a peer that does not read ends at the deadline too.
    #[test]
    fn a_write_to_a_peer_that_does_not_read_fails_at_the_deadline() {
        let (mine, _theirs) = UnixStream::pair().expect("pair");
        let mut mine = bounded_within(mine, Duration::from_millis(200));
        let chunk = vec![0_u8; 1 << 16];
        let began = Instant::now();
        let err = loop {
            if let Err(e) = mine.write_all(&chunk) {
                break e;
            }
            assert!(began.elapsed() < Duration::from_secs(10), "bounded");
        };
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "{err:?}"
        );
    }
}
