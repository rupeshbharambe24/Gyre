//! Who the relay joins to whom. A client must only ever meet an origin, however many of
//! either arrive at once.

use std::net::SocketAddr;
use std::time::Duration;

use gyre_net::{read_frame, write_frame};
use gyre_shield::rendezvous::{
    dial_admitted, dial_admitted_as, joined, RelayConfig, RendezvousRelay, Side,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const ID: &[u8] = b"one shared id";

async fn relay(config: RelayConfig) -> (RendezvousRelay, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay = RendezvousRelay::guarded(config);
    tokio::spawn(relay.clone().serve(listener));
    (relay, addr)
}

/// Dial, and wait until the relay has parked the connection.
async fn park(relay: &RendezvousRelay, addr: SocketAddr, side: Side) -> TcpStream {
    let before = relay.parked();
    let stream = dial_admitted_as(addr, ID, side).await.unwrap();
    wait_for_parked(relay, before + 1).await;
    stream
}

async fn wait_for_parked(relay: &RendezvousRelay, expected: usize) {
    for _ in 0..200 {
        if relay.parked() == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("expected {expected} parked, found {}", relay.parked());
}

/// The relay says that somebody is there.
async fn assert_told(stream: &mut TcpStream) {
    let told = timeout(Duration::from_secs(5), joined(stream)).await;
    assert!(told.expect("the relay said nothing").unwrap());
}

/// Both have been told that they are joined, and what one sends reaches the other.
async fn assert_joined(from: &mut TcpStream, to: &mut TcpStream, words: &[u8]) {
    assert_told(from).await;
    assert_told(to).await;
    assert_passes(from, to, words).await;
}

/// Send `words` on one connection and expect them on the other.
async fn assert_passes(from: &mut TcpStream, to: &mut TcpStream, words: &[u8]) {
    write_frame(from, words).await.unwrap();
    let got = timeout(Duration::from_secs(5), read_frame(to))
        .await
        .expect("nothing arrived, so these two are not joined")
        .unwrap();
    assert_eq!(got.as_deref(), Some(words));
}

#[tokio::test]
async fn clients_wait_in_line_and_never_meet_each_other() {
    let (relay, addr) = relay(RelayConfig::default()).await;
    let mut first = park(&relay, addr, Side::Client).await;
    let mut second = park(&relay, addr, Side::Client).await;

    let mut origin_a = dial_admitted_as(addr, ID, Side::Origin).await.unwrap();
    assert_joined(&mut origin_a, &mut first, b"for the first").await;
    let mut origin_b = dial_admitted_as(addr, ID, Side::Origin).await.unwrap();
    assert_joined(&mut origin_b, &mut second, b"for the second").await;
    assert_eq!(relay.parked(), 0);
}

#[tokio::test]
async fn an_origin_can_keep_several_connections_waiting() {
    let (relay, addr) = relay(RelayConfig::default()).await;
    let mut origin_a = park(&relay, addr, Side::Origin).await;
    let mut origin_b = park(&relay, addr, Side::Origin).await;

    let mut first = dial_admitted_as(addr, ID, Side::Client).await.unwrap();
    assert_joined(&mut first, &mut origin_a, b"from the first").await;
    let mut second = dial_admitted_as(addr, ID, Side::Client).await.unwrap();
    assert_joined(&mut second, &mut origin_b, b"from the second").await;
}

/// Anyone may give up waiting: a client after its time limit, an origin when it restarts.
#[tokio::test]
async fn a_peer_that_hung_up_while_waiting_is_skipped() {
    for (waits, arrives) in [(Side::Origin, Side::Client), (Side::Client, Side::Origin)] {
        let (relay, addr) = relay(RelayConfig::default()).await;
        for _ in 0..3 {
            drop(park(&relay, addr, waits).await);
        }
        let mut alive = park(&relay, addr, waits).await;

        let mut arrived = dial_admitted_as(addr, ID, arrives).await.unwrap();
        assert_joined(&mut arrived, &mut alive, b"hello").await;
        assert_eq!(relay.parked(), 0, "the dead ones must be gone too");
    }
}

/// A peer that is told too early would start talking, and then the relay could no longer
/// notice that it left.
#[tokio::test]
async fn a_waiting_peer_is_told_nothing_until_it_is_joined() {
    let (relay, addr) = relay(RelayConfig::default()).await;
    let mut client = park(&relay, addr, Side::Client).await;
    let early = timeout(Duration::from_millis(300), joined(&mut client)).await;
    assert!(early.is_err(), "told {early:?} with nobody there");
    let mut origin = dial_admitted_as(addr, ID, Side::Origin).await.unwrap();
    assert_joined(&mut client, &mut origin, b"now").await;
}

#[tokio::test]
async fn peers_that_hung_up_do_not_fill_the_relay() {
    let (relay, addr) = relay(RelayConfig {
        capacity: 2,
        // Puzzles are hard on a nearly full relay, and slow in a debug build.
        handshake_timeout: Duration::from_secs(120),
        ..RelayConfig::default()
    })
    .await;
    for id in [b"one", b"two"] {
        let before = relay.parked();
        let gone = dial_admitted_as(addr, id, Side::Client).await.unwrap();
        wait_for_parked(&relay, before + 1).await;
        drop(gone);
    }
    let mut origin = dial_admitted_as(addr, ID, Side::Origin).await.unwrap();
    wait_for_parked(&relay, 1).await;
    let mut client = dial_admitted_as(addr, ID, Side::Client).await.unwrap();
    assert_joined(&mut client, &mut origin, b"there is room").await;
}

/// Some systems report a connection that was reset before it was accepted as an error of the
/// listener. Anyone can cause that, so it must not stop the relay.
#[tokio::test]
async fn connections_reset_at_once_do_not_stop_the_relay() {
    let (relay, addr) = relay(RelayConfig::default()).await;
    let resets: Vec<_> = (0..200)
        .map(|_| {
            std::thread::spawn(move || {
                if let Ok(stream) = std::net::TcpStream::connect(addr) {
                    socket2::SockRef::from(&stream)
                        .set_linger(Some(Duration::ZERO))
                        .unwrap();
                }
            })
        })
        .collect();
    for reset in resets {
        reset.join().unwrap();
    }
    let mut origin = park(&relay, addr, Side::Origin).await;
    let mut client = dial_admitted_as(addr, ID, Side::Client).await.unwrap();
    assert_joined(&mut client, &mut origin, b"still here").await;
}

/// Tunnels can be idle for a long time. The system must notice when the other machine is gone.
#[tokio::test]
async fn a_dialled_connection_is_prompt_and_checks_that_the_peer_exists() {
    let (_relay, addr) = relay(RelayConfig::default()).await;
    let stream = dial_admitted_as(addr, ID, Side::Origin).await.unwrap();
    assert!(stream.nodelay().unwrap());
    assert!(socket2::SockRef::from(&stream).keepalive().unwrap());
}

/// A peer that does not state its side is told nothing, so it may start talking before it is
/// met. That must not make it look closed, and what it said must still arrive.
#[tokio::test]
async fn a_client_that_speaks_while_waiting_is_still_met() {
    let (relay, addr) = relay(RelayConfig::default()).await;
    let mut client = park(&relay, addr, Side::Unstated).await;
    write_frame(&mut client, b"early").await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut origin = dial_admitted_as(addr, ID, Side::Origin).await.unwrap();
    assert_told(&mut origin).await;
    let got = timeout(Duration::from_secs(5), read_frame(&mut origin)).await;
    assert_eq!(got.unwrap().unwrap().as_deref(), Some(b"early".as_slice()));
}

#[tokio::test]
async fn connections_under_one_id_all_count_towards_capacity() {
    let (relay, addr) = relay(RelayConfig {
        capacity: 2,
        // Puzzles are hard on a nearly full relay, and slow in a debug build.
        handshake_timeout: Duration::from_secs(120),
        ..RelayConfig::default()
    })
    .await;
    let _a = park(&relay, addr, Side::Origin).await;
    let _b = park(&relay, addr, Side::Origin).await;
    let mut refused = dial_admitted_as(addr, ID, Side::Origin).await.unwrap();
    let end = timeout(Duration::from_secs(5), read_frame(&mut refused))
        .await
        .expect("a third must be turned away, not kept");
    assert!(!matches!(end, Ok(Some(_))));
    assert_eq!(relay.parked(), 2);
}

#[tokio::test]
async fn connections_under_one_id_are_all_removed_after_their_time_limit() {
    let (relay, addr) = relay(RelayConfig {
        parked_ttl: Duration::from_millis(400),
        ..RelayConfig::default()
    })
    .await;
    let _a = dial_admitted_as(addr, ID, Side::Origin).await.unwrap();
    let _b = dial_admitted_as(addr, ID, Side::Origin).await.unwrap();
    wait_for_parked(&relay, 2).await;
    wait_for_parked(&relay, 0).await;
}

/// Programs that do not say which side they are still meet anyone, as before.
#[tokio::test]
async fn a_peer_that_does_not_state_its_side_meets_either() {
    let (relay, addr) = relay(RelayConfig::default()).await;
    for side in [Side::Origin, Side::Client] {
        let mut waiting = park(&relay, addr, side).await;
        let mut unstated = dial_admitted(addr, ID).await.unwrap();
        assert_told(&mut waiting).await;
        // It is not told, because a program that knows nothing of sides would misread it.
        assert_passes(&mut waiting, &mut unstated, b"hello").await;
    }
}

/// Real sessions often end with a reset. The operator's count of refusals must not include them.
#[tokio::test]
async fn a_session_that_ends_abruptly_is_not_counted_as_refused() {
    let (relay, addr) = relay(RelayConfig::default()).await;
    let mut origin = park(&relay, addr, Side::Origin).await;
    let mut client = dial_admitted_as(addr, ID, Side::Client).await.unwrap();
    assert_joined(&mut client, &mut origin, b"hello").await;
    client.set_zero_linger().unwrap();
    drop(client);

    let _ = timeout(Duration::from_secs(5), read_frame(&mut origin))
        .await
        .expect("the relay must pass on that the session ended");
    drop(origin);
    for _ in 0..200 {
        if relay.stats().admitted == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!((relay.stats().admitted, relay.stats().refused), (2, 0));
}
