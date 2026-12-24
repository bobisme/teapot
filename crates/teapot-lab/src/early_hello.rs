//! A client that sends the CONNECT head and the first TLS record in the same
//! write.
//!
//! A browser or a fast client may write `CONNECT host:port HTTP/1.1 ...` and
//! the TLS `ClientHello` back to back, without waiting for the proxy's
//! `200 Connection established`. The proxy's head reader then pulls bytes
//! past the end of the head, and the engine must replay them into the TLS
//! handshake. asupersync's `TlsConnector` cannot produce that traffic, so
//! [`EarlyHello`] builds the two byte strings itself: the head by hand, the
//! hello with rustls's own client (real bytes, not a hand-written
//! imitation), and plays them as [`ClientStep`]s in the variants a test
//! needs: one write, head then hello, a split inside the head, a split inside
//! the hello, or a split at any absolute offset.
//!
//! The hello holds a fresh random from rustls, so its *content* differs from
//! run to run while its length does not; compare against [`EarlyHello::bytes`],
//! not against constants.
//!
//! A pause between writes is virtual time. Together with
//! [`crate::fault::DirPlan::cut_at`] on the receiving end it fixes exactly
//! where the proxy's reads end.
//!
//! Owner: bn-23b.

use std::fmt::Write as _;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncWrite, AsyncWriteExt};
use asupersync::time::sleep;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};

use crate::clock::LabClock;

/// Why an [`EarlyHello`] could not be built.
#[derive(Debug, thiserror::Error)]
pub enum EarlyHelloError {
    /// The authority is not `host:port`.
    #[error("not a host:port authority: {0:?}")]
    Authority(String),
    /// The host is not a valid TLS server name.
    #[error("not a valid TLS server name: {0:?}")]
    ServerName(String),
    /// rustls refused to start the client handshake.
    #[error("rustls: {0}")]
    Tls(#[from] rustls::Error),
    /// Writing the hello out failed (cannot happen into a `Vec`).
    #[error("writing the hello: {0}")]
    Io(#[from] io::Error),
}

/// One step of a scripted client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientStep {
    /// One `write_all` of these bytes (a single write call if the stream
    /// takes it whole), then a flush.
    Write(Vec<u8>),
    /// Wait this long in virtual time.
    Pause(Duration),
}

/// The CONNECT head and the first TLS record of a client that does not wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlyHello {
    /// `CONNECT host:port HTTP/1.1` and its headers, ending in a blank line.
    pub head: Vec<u8>,
    /// The `ClientHello` TLS record, as rustls wrote it.
    pub hello: Vec<u8>,
}

impl EarlyHello {
    /// The head for `authority` (`host:port`) and a real `ClientHello` for
    /// its host from `config` (for example with ALPN set). `headers` are
    /// extra `(name, value)` head lines after `Host`.
    ///
    /// # Errors
    ///
    /// [`EarlyHelloError`] for a malformed authority or a refused handshake.
    pub fn new(
        authority: &str,
        headers: &[(&str, &str)],
        config: Arc<ClientConfig>,
    ) -> Result<Self, EarlyHelloError> {
        let (host, _port) = authority
            .rsplit_once(':')
            .filter(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok())
            .ok_or_else(|| EarlyHelloError::Authority(authority.to_owned()))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| EarlyHelloError::ServerName(host.to_owned()))?;
        let mut head = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        for (n, v) in headers {
            let _ = write!(head, "{n}: {v}\r\n");
        }
        head.push_str("\r\n");
        let mut tls = ClientConnection::new(config, name)?;
        let mut hello = Vec::new();
        while tls.wants_write() {
            tls.write_tls(&mut hello)?;
        }
        Ok(Self {
            head: head.into_bytes(),
            hello,
        })
    }

    /// [`Self::new`] with a default client config: teapot's crypto provider, no
    /// roots (a hello is written before any certificate is checked), the lab
    /// clock.
    ///
    /// # Errors
    ///
    /// See [`Self::new`].
    pub fn with_default_config(authority: &str) -> Result<Self, EarlyHelloError> {
        Self::new(authority, &[], Arc::new(default_client_config()?))
    }

    /// The head and the hello, back to back: what an early client's first
    /// bytes are.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut all = self.head.clone();
        all.extend_from_slice(&self.hello);
        all
    }

    /// Where the head ends in [`Self::bytes`].
    #[must_use]
    pub const fn head_len(&self) -> usize {
        self.head.len()
    }

    /// Both in one write.
    #[must_use]
    pub fn one_write(&self) -> Vec<ClientStep> {
        vec![ClientStep::Write(self.bytes())]
    }

    /// The head in one write, `pause`, then the hello in another.
    #[must_use]
    pub fn head_then_hello(&self, pause: Duration) -> Vec<ClientStep> {
        self.split_at(self.head.len(), pause)
    }

    /// A split `n` bytes into the head (clamped to inside it).
    #[must_use]
    pub fn split_in_head(&self, n: usize, pause: Duration) -> Vec<ClientStep> {
        self.split_at(n.clamp(1, self.head.len().saturating_sub(1).max(1)), pause)
    }

    /// A split `n` bytes into the hello (clamped to inside it): the head and
    /// the start of the hello in one write, the rest after `pause`.
    #[must_use]
    pub fn split_in_hello(&self, n: usize, pause: Duration) -> Vec<ClientStep> {
        let n = n.clamp(1, self.hello.len().saturating_sub(1).max(1));
        self.split_at(self.head.len() + n, pause)
    }

    /// A split at an absolute `offset` of [`Self::bytes`]: bytes before it in
    /// one write, `pause`, the rest in another. An offset at either end gives
    /// a single write.
    #[must_use]
    pub fn split_at(&self, offset: usize, pause: Duration) -> Vec<ClientStep> {
        let all = self.bytes();
        if offset == 0 || offset >= all.len() {
            return vec![ClientStep::Write(all)];
        }
        let (a, b) = all.split_at(offset);
        let mut steps = vec![ClientStep::Write(a.to_vec())];
        if !pause.is_zero() {
            steps.push(ClientStep::Pause(pause));
        }
        steps.push(ClientStep::Write(b.to_vec()));
        steps
    }
}

/// A client config good for producing a hello: teapot's crypto provider, empty
/// roots, the lab clock (rustls configs take their time from a clock, never the system).
///
/// # Errors
///
/// [`rustls::Error`] if the provider has no usable protocol version.
pub fn default_client_config() -> Result<ClientConfig, rustls::Error> {
    let provider = teapot_tls::provider();
    let time =
        teapot_engine::clock::ClockTimeProvider::new(LabClock::default().shared()).into_provider();
    Ok(ClientConfig::builder_with_details(provider, time)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth())
}

/// Plays `steps` on `stream` in order. Each write is one `write_all` and a
/// flush; pauses are virtual time.
///
/// # Errors
///
/// The first write error (a reset the proxy or a fault injected, for example).
pub async fn play_client<S: AsyncWrite + Unpin>(
    cx: &Cx,
    stream: &mut S,
    steps: &[ClientStep],
) -> io::Result<()> {
    for step in steps {
        match step {
            ClientStep::Write(bytes) => {
                stream.write_all(bytes).await?;
                stream.flush().await?;
            }
            ClientStep::Pause(d) => sleep(cx.now(), *d).await,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
