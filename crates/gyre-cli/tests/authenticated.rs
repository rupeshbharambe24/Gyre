//! The encrypted meeting between a client and an origin, without the relay in the way.
//!
//! TLS proves the origin to the client. These tests cover the other direction, the client's
//! proof that it knows the cookie, and what happens when a peer is broken or hostile.

use std::time::Duration;

use gyre_cli::rendezvous_id_for;
use gyre_cli::secure::{
    accept, answer, connect, Error, EXCHANGE_TIMEOUT, HANDSHAKE_TIMEOUT, PARK_LIMIT,
};
use gyre_net::tls::{self, Acceptor, Identity};
use gyre_net::{read_frame, write_frame};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const COOKIE: &[u8] = b"a shared rendezvous cookie";

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (client, server)
}

fn origin() -> (Acceptor, [u8; 32]) {
    let identity = Identity::generate().unwrap();
    (Acceptor::new(&identity).unwrap(), identity.fingerprint())
}

#[test]
fn the_relay_facing_id_does_not_contain_the_cookie() {
    let relay = "127.0.0.1:9500".parse().unwrap();
    let id = rendezvous_id_for(COOKIE, &relay);
    assert_eq!(id, rendezvous_id_for(COOKIE, &relay));
    assert_eq!(id.len(), 32);
    assert_ne!(id, rendezvous_id_for(b"another cookie", &relay));
    assert!(!id.windows(4).any(|w| COOKIE.windows(4).any(|c| c == w)));
}

#[tokio::test]
async fn a_client_that_knows_the_cookie_is_accepted_and_messages_flow() {
    let (c, s) = pair().await;
    let (acceptor, pinned) = origin();
    let served = tokio::spawn(async move {
        let mut stream = accept(s, &acceptor, COOKIE).await.unwrap().unwrap();
        let request = read_frame(&mut stream).await.unwrap().unwrap();
        write_frame(&mut stream, b"the answer").await.unwrap();
        request
    });

    let mut stream = connect(c, COOKIE, pinned).await.unwrap();
    write_frame(&mut stream, b"the question").await.unwrap();
    let reply = read_frame(&mut stream).await.unwrap().unwrap();
    assert_eq!(reply, b"the answer");
    assert_eq!(served.await.unwrap(), b"the question");
}

#[tokio::test]
async fn the_origin_refuses_a_client_with_the_wrong_cookie() {
    let (c, s) = pair().await;
    let (acceptor, pinned) = origin();
    let served = tokio::spawn(async move { accept(s, &acceptor, COOKIE).await.map(|_| ()) });
    // The attacker has everything a relay could learn: the address and the certificate.
    let _client = connect(c, b"a guess", pinned).await.unwrap();
    let result = served.await.unwrap();
    assert!(matches!(result, Err(Error::BadProof)), "got {result:?}");
}

#[tokio::test]
async fn a_proof_copied_from_another_connection_is_refused() {
    let (acceptor, pinned) = origin();

    // Take a real proof from a real client, by playing the origin with the real key.
    let (c, s) = pair().await;
    let first = acceptor.clone();
    let captured = tokio::spawn(async move {
        let mut stream = first.accept(s).await.unwrap();
        read_frame(&mut stream).await.unwrap().unwrap()
    });
    let _client = connect(c, COOKIE, pinned).await.unwrap();
    let proof = captured.await.unwrap();

    // Present it on a new connection to the same origin.
    let (c, s) = pair().await;
    let served = tokio::spawn(async move { accept(s, &acceptor, COOKIE).await.map(|_| ()) });
    let mut thief = tls::connect(c, pinned).await.unwrap();
    write_frame(&mut thief, &proof).await.unwrap();
    let result = served.await.unwrap();
    assert!(matches!(result, Err(Error::BadProof)), "got {result:?}");
}

#[tokio::test]
async fn the_client_sends_nothing_after_refusing_an_origin_with_the_wrong_key() {
    let (_, real) = origin();
    let (impostor, _) = origin();
    let (c, middle) = tokio::io::duplex(1 << 16);
    let (to_impostor, s) = tokio::io::duplex(1 << 16);

    // Record what the client sends on its way to the impostor.
    let recorded = tokio::spawn(async move {
        let (mut from_client, mut to_client) = tokio::io::split(middle);
        let (mut from_impostor, mut to_impostor) = tokio::io::split(to_impostor);
        let mut sent = Vec::new();
        let up = async {
            let mut buf = [0u8; 4096];
            while let Ok(n) = from_client.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                sent.extend_from_slice(&buf[..n]);
                let _ = to_impostor.write_all(&buf[..n]).await;
            }
            let _ = to_impostor.shutdown().await;
        };
        let down = tokio::io::copy(&mut from_impostor, &mut to_client);
        let _ = tokio::join!(up, down);
        sent
    });
    let served = tokio::spawn(async move { impostor.accept(s).await.map(|_| ()) });

    let result = connect(c, COOKIE, real).await.map(|_| ());
    assert!(matches!(result, Err(Error::Net(_))), "got {result:?}");
    assert!(served.await.unwrap().is_err());

    // Split the recording into TLS records: type, version (2), length (2), contents.
    let sent = recorded.await.unwrap();
    let mut encrypted = Vec::new();
    let mut rest = sent.as_slice();
    while let [kind, _, _, hi, lo, tail @ ..] = rest {
        let length = usize::from(u16::from_be_bytes([*hi, *lo]));
        if *kind == 0x17 {
            encrypted.push(length);
        }
        rest = &tail[length..];
    }
    // One encrypted alert (2 bytes, plus a type byte and a 16-byte tag) and nothing else. The
    // proof alone would be longer.
    assert_eq!(encrypted, [2 + 1 + 16]);
}

#[tokio::test]
async fn an_unencrypted_client_is_refused_at_once() {
    let (mut c, s) = pair().await;
    let (acceptor, _) = origin();
    write_frame(&mut c, b"a message from an old client")
        .await
        .unwrap();
    // The old client keeps its connection open, waiting for an answer.
    let result = tokio::time::timeout(Duration::from_secs(3), accept(s, &acceptor, COOKIE))
        .await
        .expect("it must not wait for the full handshake limit")
        .map(|_| ());
    assert!(matches!(result, Err(Error::Net(_))), "got {result:?}");
}

// With the clock paused, tokio jumps straight to the next timer when nothing else can run.
#[tokio::test(start_paused = true)]
async fn a_peer_that_stalls_is_dropped_after_ten_seconds() {
    assert_eq!(HANDSHAKE_TIMEOUT, Duration::from_secs(10));
    let (mut c, s) = pair().await;
    let (acceptor, _) = origin();
    c.write_all(&[0x16]).await.unwrap(); // the first byte of a TLS handshake, and no more
    let started = tokio::time::Instant::now();
    let result = accept(s, &acceptor, COOKIE).await.map(|_| ());
    assert!(matches!(result, Err(Error::TimedOut)), "got {result:?}");
    assert_eq!(started.elapsed().as_secs(), 10);
}

// A parked connection and one joined to a peer that says nothing look the same from here, so
// the origin has to give up on both in the end.
#[tokio::test(start_paused = true)]
async fn a_silent_connection_is_given_up_after_two_minutes() {
    let (_c, s) = pair().await;
    let (acceptor, _) = origin();
    let started = tokio::time::Instant::now();
    let result = accept(s, &acceptor, COOKIE).await.map(|_| ());
    assert!(matches!(result, Err(Error::Silent)), "got {result:?}");
    assert_eq!(started.elapsed(), PARK_LIMIT);
    assert_eq!(PARK_LIMIT, Duration::from_secs(120));
}

#[tokio::test]
async fn an_origin_answers_one_request() {
    let (c, s) = pair().await;
    let (acceptor, pinned) = origin();
    let served = tokio::spawn(async move {
        answer(s, &acceptor, COOKIE, |request| {
            [b"re: ".as_slice(), request].concat()
        })
        .await
    });
    let mut stream = connect(c, COOKIE, pinned).await.unwrap();
    write_frame(&mut stream, b"question").await.unwrap();
    let reply = read_frame(&mut stream).await.unwrap().unwrap();
    assert_eq!(reply, b"re: question");
    assert_eq!(served.await.unwrap().unwrap(), Some(8));
}

#[tokio::test]
async fn a_client_that_stalls_after_its_proof_is_dropped() {
    let (c, s) = pair().await;
    let (acceptor, pinned) = origin();
    let served = tokio::spawn(async move { answer(s, &acceptor, COOKIE, |r| r.to_vec()).await });
    let _client = connect(c, COOKIE, pinned).await.unwrap();
    // Let the origin check the proof and start waiting for the request, then move the clock.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!served.is_finished());
    tokio::time::pause();
    tokio::time::advance(EXCHANGE_TIMEOUT + Duration::from_secs(1)).await;
    let result = served.await.unwrap();
    assert!(matches!(result, Err(Error::TimedOut)), "got {result:?}");
}

#[tokio::test]
async fn a_relay_that_closes_first_is_not_an_error() {
    let (c, s) = pair().await;
    let (acceptor, _) = origin();
    drop(c);
    assert!(accept(s, &acceptor, COOKIE).await.unwrap().is_none());
}

#[tokio::test]
async fn a_client_that_leaves_before_its_proof_is_reported() {
    let (c, s) = pair().await;
    let (acceptor, pinned) = origin();
    let served = tokio::spawn(async move { accept(s, &acceptor, COOKIE).await.map(|_| ()) });
    let mut client = tls::connect(c, pinned).await.unwrap();
    client.shutdown().await.unwrap();
    let mut rest = Vec::new();
    let _ = client.read_to_end(&mut rest).await;
    let result = served.await.unwrap();
    assert!(matches!(result, Err(Error::Closed)), "got {result:?}");
}
