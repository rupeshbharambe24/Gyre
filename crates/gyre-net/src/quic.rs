//! **Milestone S5 — QUIC transport.**
//!
//! Replaces "one TCP connection carrying everything" with QUIC's independent streams. The
//! win is concrete and narrow: a lost packet on one circuit no longer stalls every other
//! circuit sharing the connection (cross-circuit head-of-line blocking), because each
//! circuit gets its own stream.
//!
//! **This changes performance, not anonymity.** Onion routing, mixing, and the crowd are
//! what provide anonymity; the byte transport underneath them provides none. Nothing in
//! this module moves a number in `docs/SIMULATION.md`.
//!
//! # How relays are authenticated
//!
//! Each relay generates a self-signed certificate and publishes its **SHA-256 fingerprint** in
//! the threshold-signed consensus (`gyre-directory::NetworkParams`). A client pins that
//! fingerprint and rejects anything else. The check itself, and why it takes this form, is in
//! [`crate::tls`], which the client-to-origin tunnel shares.
//!
//! # What is *not* implemented
//!
//! **MASQUE (RFC 9298 CONNECT-UDP) is not here.** MASQUE tunnels this traffic inside real
//! HTTP/3 so it looks like ordinary web traffic — a *censorship-resistance* feature that
//! belongs with `gyre-obfs`, not a performance one. QUIC delivers the head-of-line win on
//! its own; MASQUE is tracked separately and should not be assumed present.

use std::net::SocketAddr;
use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, ServerConfig};

use crate::tls::{client_config, server_config, PLACEHOLDER_NAME};
use crate::{Error, Result, MAX_FRAME};

/// A relay's QUIC identity. Its fingerprint goes into the consensus for clients to pin.
pub use crate::tls::Identity as RelayIdentity;

/// The application protocol both ends must speak.
const ALPN: &[u8] = b"gyre/1";

/// Bind a QUIC listener for a relay.
pub fn server_endpoint(addr: SocketAddr, identity: &RelayIdentity) -> Result<Endpoint> {
    let mut tls = server_config(identity)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];

    let quic = QuicServerConfig::try_from(tls)
        .map_err(|e| Error::Tls(format!("server QUIC config: {e}")))?;
    Endpoint::server(ServerConfig::with_crypto(Arc::new(quic)), addr).map_err(Error::Io)
}

/// Build a client endpoint that will only talk to a relay presenting `pinned_fingerprint`.
pub fn client_endpoint(pinned_fingerprint: [u8; 32]) -> Result<Endpoint> {
    let mut tls = client_config(pinned_fingerprint)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];

    let quic =
        QuicClientConfig::try_from(tls).map_err(|e| Error::Tls(format!("client QUIC: {e}")))?;
    // Bind an ephemeral local port on the unspecified address.
    let mut endpoint =
        Endpoint::client("0.0.0.0:0".parse().expect("valid addr")).map_err(Error::Io)?;
    endpoint.set_default_client_config(ClientConfig::new(Arc::new(quic)));
    Ok(endpoint)
}

/// Send one framed message to a relay over its own QUIC stream, and wait for the peer to
/// acknowledge the stream close.
///
/// Each call uses a fresh unidirectional stream: that is the whole point of the swap, since
/// a loss on one stream cannot stall another.
pub async fn send_framed(endpoint: &Endpoint, addr: SocketAddr, bytes: &[u8]) -> Result<()> {
    let conn = endpoint
        .connect(addr, PLACEHOLDER_NAME)
        .map_err(|e| Error::Tls(format!("connect: {e}")))?
        .await
        .map_err(|e| Error::Tls(format!("handshake: {e}")))?;
    let mut stream = conn
        .open_uni()
        .await
        .map_err(|e| Error::Tls(format!("open stream: {e}")))?;

    let len = u32::try_from(bytes.len()).map_err(|_| Error::FrameTooLarge(bytes.len()))?;
    stream
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| Error::Tls(format!("write length: {e}")))?;
    stream
        .write_all(bytes)
        .await
        .map_err(|e| Error::Tls(format!("write body: {e}")))?;
    stream
        .finish()
        .map_err(|e| Error::Tls(format!("finish stream: {e}")))?;
    // Let the peer drain before the connection is dropped.
    conn.closed().await;
    Ok(())
}

/// Accept one incoming connection and read one framed message from its first stream.
///
/// The same `MAX_FRAME` guard as the TCP transport applies: an attacker-supplied length
/// prefix can never make us allocate more than a bounded buffer.
pub async fn accept_framed(endpoint: &Endpoint) -> Result<Option<Vec<u8>>> {
    let Some(incoming) = endpoint.accept().await else {
        return Ok(None);
    };
    let conn = incoming
        .await
        .map_err(|e| Error::Tls(format!("accept handshake: {e}")))?;
    let mut stream = match conn.accept_uni().await {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };

    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).await.is_err() {
        return Ok(None);
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        return Err(Error::FrameTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| Error::Tls(format!("read body: {e}")))?;
    conn.close(0u32.into(), b"done");
    Ok(Some(buf))
}
