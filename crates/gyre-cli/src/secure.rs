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
use gyre_shield::rendezvous;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// How long a peer has, from when the relay joins it to the origin, to finish the handshake and
/// prove itself. The origin serves a limited number of clients at once, so a stranger who says
/// nothing must not hold a place for long.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long an origin waits for the relay to say that a client is there. Relays end a wait
/// sooner than this by default, so one that says nothing for so long has probably disappeared.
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
    /// The relay said nothing within [`PARK_LIMIT`].
    Silent,
    /// The connection to the relay failed before a client came.
    Relay(rendezvous::Error),
    /// The origin could not connect to the service behind it.
    Service(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Net(e) => write!(f, "{e}"),
            Error::BadProof => write!(f, "the client could not prove that it knows the cookie"),
            Error::Closed => write!(f, "the client left before proving itself"),
            Error::TimedOut => write!(f, "the client took too long"),
            Error::Silent => write!(f, "the relay said nothing for {} s", PARK_LIMIT.as_secs()),
            Error::Relay(e) => write!(f, "the connection to the relay failed: {e}"),
            Error::Service(why) => write!(f, "could not connect to the service at {why}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Net(e.into())
    }
}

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

/// As the origin, wait up to [`PARK_LIMIT`] for the relay to say that a client is there.
/// `false` means that the relay closed the connection instead.
pub async fn wait_for_client(stream: &mut TcpStream) -> Result<bool, Error> {
    match tokio::time::timeout(PARK_LIMIT, rendezvous::joined(stream)).await {
        Ok(result) => result.map_err(Error::Relay),
        Err(_) => Err(Error::Silent),
    }
}

/// Meet a client as the origin, once the relay says that one is there. Takes at most
/// [`HANDSHAKE_TIMEOUT`].
pub async fn accept<S>(stream: S, acceptor: &Acceptor, cookie: &[u8]) -> Result<TlsStream<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let meeting = async {
        let mut stream = acceptor.accept(stream).await?;
        let expected = client_proof(cookie, &tls::channel_binding(&stream)?);
        let proof = read_frame(&mut stream).await?.ok_or(Error::Closed)?;
        if !bool::from(expected.as_slice().ct_eq(&proof)) {
            return Err(Error::BadProof);
        }
        Ok(stream)
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, meeting)
        .await
        .unwrap_or(Err(Error::TimedOut))
}

/// Meet a client as the origin and answer its one request with `reply`. Returns the size of
/// the request, or `None` if the connection ended before there was one.
pub async fn answer<S>(
    stream: S,
    acceptor: &Acceptor,
    cookie: &[u8],
    reply: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Result<Option<usize>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = accept(stream, acceptor, cookie).await?;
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
