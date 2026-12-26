//! Who the relay joins to whom. A client must only ever meet an origin, however many of
//! either arrive at once.

use std::net::SocketAddr;
use std::time::Duration;

use gyre_net::{read_frame, write_frame};
use gyre_shield::rendezvous::{
    dial_admitted, dial_admitted_as, RelayConfig, RendezvousRelay, Side,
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

/// Send `words` on one connection and expect them on the other.
async fn assert_joined(from: &mut TcpStream, to: &mut TcpStream, words: &[u8]) {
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

#[tokio::test]
async fn a_peer_that_hung_up_while_waiting_is_skipped() {
    let (relay, addr) = relay(RelayConfig::default()).await;
    drop(park(&relay, addr, Side::Origin).await);
    let mut alive = park(&relay, addr, Side::Origin).await;

    let mut client = dial_admitted_as(addr, ID, Side::Client).await.unwrap();
    assert_joined(&mut client, &mut alive, b"hello").await;
    assert_eq!(relay.parked(), 0, "the dead one must be gone too");
}

/// A client may start talking before it is met. That must not make it look closed, and what
/// it said must still arrive.
#[tokio::test]
async fn a_client_that_speaks_while_waiting_is_still_met() {
    let (relay, addr) = relay(RelayConfig::default()).await;
    let mut client = park(&relay, addr, Side::Client).await;
    write_frame(&mut client, b"early").await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut origin = dial_admitted_as(addr, ID, Side::Origin).await.unwrap();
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
        assert_joined(&mut unstated, &mut waiting, b"hello").await;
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
