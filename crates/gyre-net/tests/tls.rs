//! The client-to-origin TLS tunnel, without a relay in the way.
//!
//! The round trip is the least interesting test here. The ones that matter are the refusals:
//! an origin with the wrong key, an origin that copied the right certificate but does not
//! hold its key, and a byte changed in transit.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gyre_net::tls::{channel_binding, connect, Acceptor, Identity, TlsStream};
use gyre_net::{read_frame, write_frame};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};

/// One direction of a [`Link`]: what passed through it, and which byte to flip, if any.
#[derive(Clone, Default)]
struct Wire {
    seen: Arc<Mutex<Vec<u8>>>,
    /// Bytes to let through before flipping one. Negative means "flip nothing".
    countdown: Arc<AtomicI64>,
}

impl Wire {
    fn new() -> Self {
        let wire = Self::default();
        wire.countdown.store(-1, Ordering::SeqCst);
        wire
    }

    /// Flip one bit of the byte `offset` places from now.
    fn flip_after(&self, offset: usize) {
        self.countdown.store(offset as i64, Ordering::SeqCst);
    }

    fn len(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn contains(&self, needle: &[u8]) -> bool {
        let seen = self.seen.lock().unwrap();
        seen.windows(needle.len()).any(|w| w == needle)
    }

    fn spawn(&self, mut from: ReadHalf<DuplexStream>, mut to: WriteHalf<DuplexStream>) {
        let wire = self.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = from.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                for byte in &mut buf[..n] {
                    if wire.countdown.load(Ordering::SeqCst) >= 0
                        && wire.countdown.fetch_sub(1, Ordering::SeqCst) == 0
                    {
                        *byte ^= 0x01;
                    }
                }
                wire.seen.lock().unwrap().extend_from_slice(&buf[..n]);
                if to.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            let _ = to.shutdown().await;
        });
    }
}

/// A connection with something in the middle, which is where a relay sits.
struct Link {
    client: DuplexStream,
    origin: DuplexStream,
    /// Client to origin.
    up: Wire,
    /// Origin to client.
    down: Wire,
}

fn link() -> Link {
    let (client, middle_c) = tokio::io::duplex(1 << 16);
    let (origin, middle_o) = tokio::io::duplex(1 << 16);
    let (from_client, to_client) = tokio::io::split(middle_c);
    let (from_origin, to_origin) = tokio::io::split(middle_o);
    let (up, down) = (Wire::new(), Wire::new());
    up.spawn(from_client, to_origin);
    down.spawn(from_origin, to_client);
    Link {
        client,
        origin,
        up,
        down,
    }
}

type Pair = (TlsStream<DuplexStream>, TlsStream<DuplexStream>);

/// Complete a handshake between an honest client and an honest origin.
async fn handshake(link: Link, identity: &Identity) -> gyre_net::Result<Pair> {
    let acceptor = Acceptor::new(identity)?;
    let (client, origin) = tokio::join!(
        connect(link.client, identity.fingerprint()),
        acceptor.accept(link.origin)
    );
    Ok((client?, origin?))
}

#[tokio::test]
async fn a_frame_round_trips_and_both_ends_agree_on_the_channel_binding() {
    let identity = Identity::generate().unwrap();
    let (mut client, mut origin) = handshake(link(), &identity).await.unwrap();

    write_frame(&mut client, b"question").await.unwrap();
    assert_eq!(read_frame(&mut origin).await.unwrap().unwrap(), b"question");
    write_frame(&mut origin, b"answer").await.unwrap();
    assert_eq!(read_frame(&mut client).await.unwrap().unwrap(), b"answer");

    let first = channel_binding(&client).unwrap();
    assert_eq!(first, channel_binding(&origin).unwrap());

    // A second connection to the same origin must not share the value, or a proof made for
    // one connection would work on another.
    let (client, _origin) = handshake(link(), &identity).await.unwrap();
    assert_ne!(first, channel_binding(&client).unwrap());
}

#[tokio::test]
async fn the_key_exchange_is_post_quantum() {
    let identity = Identity::generate().unwrap();
    let (client, _origin) = handshake(link(), &identity).await.unwrap();
    let group = client.get_ref().1.negotiated_key_exchange_group().unwrap();
    assert_eq!(group.name(), rustls::NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn an_origin_with_the_wrong_key_is_refused() {
    let real = Identity::generate().unwrap();
    let impostor = Identity::generate().unwrap();
    let link = link();
    let acceptor = Acceptor::new(&impostor).unwrap();
    let (client, _) = tokio::join!(
        connect(link.client, real.fingerprint()),
        acceptor.accept(link.origin)
    );
    let error = client
        .err()
        .expect("the impostor must be refused")
        .to_string();
    assert!(
        error.contains("fingerprint"),
        "it must be refused because of the pin, got: {error}"
    );
}

/// Certificates are public, so anyone who has connected to an origin holds a copy of its
/// certificate. Presenting that copy must not be enough.
#[tokio::test]
async fn a_copied_certificate_without_its_key_is_refused() {
    #[derive(Debug)]
    struct Thief(Arc<rustls::sign::CertifiedKey>);
    impl rustls::server::ResolvesServerCert for Thief {
        fn resolve(
            &self,
            _hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    let real = Identity::generate().unwrap();
    let thief = Identity::generate().unwrap();
    let copied = CertificateDer::from_pem_slice(real.to_pem().as_bytes()).unwrap();
    let own_key = PrivateKeyDer::from_pem_slice(thief.to_pem().as_bytes()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let signer = provider.key_provider.load_private_key(own_key).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Thief(Arc::new(rustls::sign::CertifiedKey::new(
            vec![copied],
            signer,
        )))));

    let link = link();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let (client, _) = tokio::join!(
        connect(link.client, real.fingerprint()),
        acceptor.accept(link.origin)
    );
    let error = client
        .err()
        .expect("a certificate without its key must be refused")
        .to_string();
    assert!(
        error.contains("signature") || error.contains("BadSignature"),
        "it must be refused because of the signature, got: {error}"
    );
}

/// A ticket would let a relay recognise a returning client, and resuming from one would
/// skip the certificate check.
#[tokio::test]
async fn no_ticket_is_issued_and_no_server_name_is_sent() {
    let identity = Identity::generate().unwrap();
    let acceptor = Acceptor::new(&identity).unwrap();
    let link = link();
    let (up, down) = (link.up.clone(), link.down.clone());

    // The origin's part of the handshake ends with one flight, which the client has read in
    // full once `connect` returns. Anything the origin sends after that is a ticket.
    let origin = tokio::spawn(async move { acceptor.accept(link.origin).await });
    let mut client = connect(link.client, identity.fingerprint()).await.unwrap();
    let handshake_len = down.len();
    let _origin = origin.await.unwrap().unwrap();
    let quiet = tokio::time::timeout(Duration::from_millis(100), client.read_u8()).await;
    assert!(quiet.is_err(), "the origin has sent no message");
    assert_eq!(
        down.len(),
        handshake_len,
        "the origin sent something after the handshake"
    );

    assert!(!up.contains(b"gyre") && !up.contains(b"invalid"));
}

#[test]
fn an_identity_survives_a_pem_round_trip() {
    let identity = Identity::generate().unwrap();
    let restored = Identity::from_pem(identity.to_pem()).unwrap();
    assert_eq!(identity.fingerprint(), restored.fingerprint());
    assert_ne!(
        identity.fingerprint(),
        Identity::generate().unwrap().fingerprint()
    );
}

#[test]
fn damaged_pem_is_an_error() {
    let (identity, other) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let (pem, other) = (identity.to_pem(), other.to_pem());
    let key_start = pem.rfind("-----BEGIN").unwrap();
    let other_key = &other[other.rfind("-----BEGIN").unwrap()..];

    for (what, damaged) in [
        ("empty", String::new()),
        ("not PEM", "hello".to_string()),
        ("truncated", pem[..pem.len() / 2].to_string()),
        ("certificate only", pem[..key_start].to_string()),
        ("key only", pem[key_start..].to_string()),
        (
            "another identity's key",
            format!("{}{other_key}", &pem[..key_start]),
        ),
    ] {
        assert!(Identity::from_pem(&damaged).is_err(), "accepted: {what}");
    }
}

const MESSAGE: &[u8] = b"twelve bytes";

/// Send [`MESSAGE`] in one direction and return what the other end reads. `None` covers every
/// way of not getting a message: an error, an early end, or silence.
async fn deliver(pair: Pair, up: bool) -> Option<Vec<u8>> {
    let (client, origin) = pair;
    let (mut sender, mut receiver) = if up {
        (client, origin)
    } else {
        (origin, client)
    };
    write_frame(&mut sender, MESSAGE).await.ok()?;
    sender.shutdown().await.ok()?;
    tokio::time::timeout(Duration::from_secs(5), read_frame(&mut receiver))
        .await
        .ok()?
        .ok()?
}

#[tokio::test]
async fn a_byte_flipped_in_a_message_breaks_the_connection() {
    let identity = Identity::generate().unwrap();
    // `write_frame` writes the length and the body separately, so there are two TLS records:
    // a 5-byte header, the data, one content-type byte and a 16-byte tag for each.
    const HEADER: usize = 5;
    const FIRST: usize = HEADER + 4 + 1 + 16;
    const TOTAL: usize = FIRST + HEADER + MESSAGE.len() + 1 + 16;

    for up in [true, false] {
        for offset in 0..TOTAL {
            let link = link();
            let wire = if up {
                link.up.clone()
            } else {
                link.down.clone()
            };
            let pair = handshake(link, &identity).await.unwrap();
            wire.flip_after(offset);
            let got = deliver(pair, up).await;

            let in_header = offset < HEADER || (FIRST..FIRST + HEADER).contains(&offset);
            if in_header {
                // TLS ignores one header byte (a version number kept for old equipment), so
                // the message may still arrive. It must arrive unchanged.
                assert!(
                    got.is_none() || got.as_deref() == Some(MESSAGE),
                    "up={up} offset={offset}: got {got:?}"
                );
            } else {
                assert_eq!(got, None, "up={up} offset={offset}");
            }
        }
    }
}

#[tokio::test]
async fn a_byte_flipped_in_the_handshake_never_yields_a_wrong_message() {
    let identity = Identity::generate().unwrap();
    let clean = link();
    let (up_wire, down_wire) = (clean.up.clone(), clean.down.clone());
    handshake(clean, &identity).await.unwrap();
    let lengths = [up_wire.len(), down_wire.len()];
    assert!(lengths.iter().all(|&n| n > 500), "{lengths:?}");

    let mut refused = 0;
    for (direction, length) in lengths.into_iter().enumerate() {
        for offset in (0..length).step_by(61) {
            let link = link();
            let wire = if direction == 0 { &link.up } else { &link.down };
            wire.flip_after(offset);
            let attempt = tokio::time::timeout(Duration::from_secs(5), handshake(link, &identity));
            let got = match attempt.await {
                Ok(Ok(pair)) => deliver(pair, true).await,
                _ => None,
            };
            match got {
                None => refused += 1,
                Some(message) => assert_eq!(message, MESSAGE, "{direction} {offset}"),
            }
        }
    }
    assert!(refused > 20, "only {refused} changes were refused");
}
