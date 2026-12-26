//! Carrying a real TCP connection between `gyre-reach --listen` and `gyre-origin --forward`.
//!
//! By the time this module is used, the two programs have met through the relay and proved
//! themselves to each other ([`crate::secure`]). The client then asks for a connection, the
//! origin connects to its service and says whether that worked, and from there on both copy
//! bytes.

use std::net::SocketAddr;
use std::time::Duration;

use gyre_net::tls::TlsStream;
use gyre_net::{read_frame, write_frame};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{copy_bidirectional, AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::secure::{Error, HANDSHAKE_TIMEOUT};

/// The client's first message when it wants a connection rather than an answer.
pub const OPEN: &[u8] = b"gyre/open-connection/v1";

/// The origin's answers to [`OPEN`].
const READY: &[u8] = &[0];
const SERVICE_UNREACHABLE: &[u8] = &[1];

/// What an origin with `--forward` answers to an ordinary message.
const NOT_A_MESSAGE_SERVICE: &[u8] =
    b"this origin carries connections, not messages: use gyre-reach --listen";

/// How long the origin tries to connect to its service.
pub const SERVICE_TIMEOUT: Duration = Duration::from_secs(5);

/// Bytes carried by one connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Carried {
    /// From the client to the service.
    pub up: u64,
    /// From the service to the client.
    pub down: u64,
}

/// Prepare a connection to a relay for carrying a tunnel.
///
/// Small pieces are sent at once, because this may be someone typing. And the system checks an
/// idle connection every so often: if the other machine has vanished without closing it, the
/// connection ends with an error instead of holding its place forever.
pub fn prepare(stream: &TcpStream) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    let checks = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    SockRef::from(stream).set_tcp_keepalive(&checks)
}

/// Check that a service is written `host:port`. The name is looked up for each connection, so
/// the service does not have to be running yet.
pub fn check_service(service: &str) -> Result<(), String> {
    match service.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && matches!(port.parse::<u16>(), Ok(1..)) => Ok(()),
        _ => Err(format!("{service:?} is not host:port")),
    }
}

/// What to tell someone who lets other machines use their end of the tunnel.
pub fn exposure_warning(listening_on: &SocketAddr) -> Option<String> {
    (!listening_on.ip().is_loopback()).then(|| {
        format!(
            "{listening_on} may be reachable from other machines. Whoever connects to it \
             reaches the service without knowing the cookie"
        )
    })
}

/// As the client, ask the origin for a connection to its service. The caller limits the time.
pub async fn open<S>(stream: &mut TlsStream<S>) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_frame(stream, OPEN)
        .await
        .map_err(|e| format!("asking for a connection failed: {e}"))?;
    let answer = read_frame(stream)
        .await
        .map_err(|e| format!("the origin did not answer: {e}"))?
        .ok_or("the origin closed the connection. Do both use the same cookie?")?;
    match answer.as_slice() {
        READY => Ok(()),
        SERVICE_UNREACHABLE => Err("the origin could not connect to its service".to_string()),
        _ => Err("the origin only answers messages. It needs --forward".to_string()),
    }
}

/// As the origin, serve a client that has proved itself: connect it to `service`. `Ok(None)`
/// means it did not ask for a connection.
pub async fn serve<S>(mut stream: TlsStream<S>, service: &str) -> Result<Option<Carried>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = timeout(HANDSHAKE_TIMEOUT, read_frame(&mut stream))
        .await
        .map_err(|_| Error::TimedOut)??;
    match request {
        Some(request) if request == OPEN => {}
        Some(_) => {
            write_frame(&mut stream, NOT_A_MESSAGE_SERVICE).await?;
            let _ = stream.shutdown().await;
            return Ok(None);
        }
        None => return Ok(None),
    }

    let connected = match timeout(SERVICE_TIMEOUT, TcpStream::connect(service)).await {
        Ok(result) => result.map_err(|e| e.to_string()),
        Err(_) => Err(format!("no answer in {} s", SERVICE_TIMEOUT.as_secs())),
    };
    let local = match connected {
        Ok(local) => local,
        Err(e) => {
            write_frame(&mut stream, SERVICE_UNREACHABLE).await?;
            let _ = stream.shutdown().await;
            return Err(Error::Service(format!("{service}: {e}")));
        }
    };
    write_frame(&mut stream, READY).await?;
    let (down, up) = join(local, stream).await?;
    Ok(Some(Carried { up, down }))
}

/// Copy bytes between a local connection and the tunnel until both directions have ended.
/// Returns the bytes sent from `local`, then to it.
///
/// TLS marks the proper end of each direction. If the tunnel breaks off without that mark,
/// `local` is **reset**, so that the program using it sees an error. Closing it normally would
/// let a relay cut a reply short and make it look complete.
pub async fn join<S>(mut local: TcpStream, mut tunnel: TlsStream<S>) -> std::io::Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _ = local.set_nodelay(true); // as in `prepare`
    let result = copy_bidirectional(&mut local, &mut tunnel).await;
    if result.is_err() {
        let _ = local.set_zero_linger();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_prepared_connection_is_prompt_and_notices_a_vanished_peer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = TcpStream::connect(addr).await.unwrap();
        assert!(!stream.nodelay().unwrap() && !SockRef::from(&stream).keepalive().unwrap());
        prepare(&stream).unwrap();
        assert!(stream.nodelay().unwrap() && SockRef::from(&stream).keepalive().unwrap());
    }

    #[test]
    fn listening_for_other_machines_is_pointed_out() {
        for private in ["127.0.0.1:1", "[::1]:1"] {
            assert_eq!(exposure_warning(&private.parse().unwrap()), None);
        }
        for exposed in ["0.0.0.0:1", "[::]:1", "192.168.1.5:1"] {
            assert!(exposure_warning(&exposed.parse().unwrap()).is_some());
        }
    }

    #[test]
    fn a_service_is_a_host_and_a_port() {
        for good in ["127.0.0.1:80", "localhost:8080", "[::1]:22", "web:65535"] {
            assert!(check_service(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "8080",
            ":8080",
            "localhost",
            "localhost:",
            "web:0",
            "web:70000",
            "web:x",
        ] {
            assert!(check_service(bad).is_err(), "{bad}");
        }
    }
}
