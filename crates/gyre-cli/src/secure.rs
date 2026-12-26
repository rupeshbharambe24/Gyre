//! The encrypted meeting between `gyre-reach` and `gyre-origin`.
//!
//! The relay that joins them only copies bytes, but it could read them. So the two ends run
//! TLS 1.3 through it ([`gyre_net::tls`]), and each proves itself to the other:
//!
//! - the **origin** by its private key, which the client checks against a fingerprint it was
//!   given beforehand. The relay does not have that key, so it cannot pose as the origin.
//! - the **client** by a value computed from the cookie and from this one connection. It
//!   shows the client knows the cookie without sending it, and is useless anywhere else.
//!
//! What the relay still learns is listed in `docs/DOS.md`.

use std::time::Duration;

use gyre_net::tls::{self, Acceptor, TlsStream};
use gyre_net::{read_frame, write_frame};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// How long a peer has, from its first byte, to finish the handshake and prove itself. The
/// origin serves one client at a time on each relay, so a stalled peer must not hold it.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long an origin waits on a parked connection for a client's first byte. It cannot tell
/// "no client yet" from "joined to someone who says nothing", so this limits how long such a
/// peer can keep others out. Relays drop parked connections sooner than this by default, so
/// ending the wait costs nothing in normal use.
pub const PARK_LIMIT: Duration = Duration::from_secs(120);

/// How long one request and its reply may take, once the client has proved itself.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(60);

/// Why a peer was not accepted.
#[derive(Debug)]
pub enum Error {
    /// The connection or the TLS handshake failed.
    Net(gyre_net::Error),
    /// The client does not know the cookie.
    BadProof,
    /// The client left before proving itself.
    Closed,
    /// The client did not finish within [`HANDSHAKE_TIMEOUT`] or [`EXCHANGE_TIMEOUT`].
    TimedOut,
    /// Nothing arrived within [`PARK_LIMIT`].
    Silent,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Net(e) => write!(f, "{e}"),
            Error::BadProof => write!(f, "the client could not prove that it knows the cookie"),
            Error::Closed => write!(f, "the client left before proving itself"),
            Error::TimedOut => write!(f, "the client took too long"),
            Error::Silent => write!(f, "nothing arrived for {} s", PARK_LIMIT.as_secs()),
        }
    }
}

impl std::error::Error for Error {}

impl From<gyre_net::Error> for Error {
    fn from(e: gyre_net::Error) -> Self {
        Error::Net(e)
    }
}

/// The client's proof for the connection with this channel binding.
fn client_proof(cookie: &[u8], channel_binding: &[u8; 32]) -> [u8; 32] {
    crate::mac(cookie, &[b"gyre/client-proof/v1", channel_binding])
}

/// Meet the origin as a client: accept only the pinned certificate, then prove knowledge of
/// `cookie`. The caller limits the time.
pub async fn connect<S>(
    stream: S,
    cookie: &[u8],
    pinned_fingerprint: [u8; 32],
) -> Result<TlsStream<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = tls::connect(stream, pinned_fingerprint).await?;
    let proof = client_proof(cookie, &tls::channel_binding(&stream)?);
    write_frame(&mut stream, &proof).await?;
    Ok(stream)
}

/// Meet a client as the origin, on a connection parked at a relay.
///
/// Waits up to [`PARK_LIMIT`] for a client; `Ok(None)` means the relay closed the connection
/// before one came. Once the first byte arrives, [`HANDSHAKE_TIMEOUT`] applies.
pub async fn accept(
    stream: TcpStream,
    acceptor: &Acceptor,
    cookie: &[u8],
) -> Result<Option<TlsStream<TcpStream>>, Error> {
    let mut first_byte = [0u8; 1];
    let arrived = tokio::time::timeout(PARK_LIMIT, stream.peek(&mut first_byte))
        .await
        .map_err(|_| Error::Silent)?;
    if arrived.map_err(gyre_net::Error::from)? == 0 {
        return Ok(None);
    }

    let meeting = async {
        let mut stream = acceptor.accept(stream).await?;
        let expected = client_proof(cookie, &tls::channel_binding(&stream)?);
        let proof = read_frame(&mut stream).await?.ok_or(Error::Closed)?;
        if !bool::from(expected.as_slice().ct_eq(&proof)) {
            return Err(Error::BadProof);
        }
        Ok(Some(stream))
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, meeting)
        .await
        .unwrap_or(Err(Error::TimedOut))
}

/// Meet a client as the origin and answer its one request with `reply`. Returns the size of
/// the request, or `None` if the connection ended before there was one.
pub async fn answer(
    stream: TcpStream,
    acceptor: &Acceptor,
    cookie: &[u8],
    reply: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Result<Option<usize>, Error> {
    let Some(mut stream) = accept(stream, acceptor, cookie).await? else {
        return Ok(None);
    };
    let exchange = async {
        let Some(request) = read_frame(&mut stream).await? else {
            return Ok(None);
        };
        write_frame(&mut stream, &reply(&request)).await?;
        // Close in order rather than just dropping the connection.
        let _ = stream.shutdown().await;
        Ok(Some(request.len()))
    };
    tokio::time::timeout(EXCHANGE_TIMEOUT, exchange)
        .await
        .unwrap_or(Err(Error::TimedOut))
}
