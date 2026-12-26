//! The real `gyre-origin` and `gyre-reach` programs, talking through a real guarded relay
//! with a recorder in front of it ([`common::Relay`]).

mod common;

use std::time::Duration;

use common::{empty_dir, run, Finished, Origin, Relay, COOKIE, REPLY};
use gyre_cli::rendezvous_id_for;
use gyre_net::{read_frame, write_frame};
use gyre_shield::rendezvous::dial_admitted;

const REQUEST: &str = "request-b83c55e016";

fn reach(address: &str, extra: &[&str]) -> Finished {
    let mut args = vec!["--rendezvous", address, "--cookie", COOKIE];
    args.extend(["--message", REQUEST]);
    args.extend(extra);
    run(env!("CARGO_BIN_EXE_gyre-reach"), &args)
}

/// The client got the origin's reply to its own request.
fn assert_answered(client: &Finished) {
    assert!(
        client.success && client.stdout.contains(&format!("{REPLY}: {REQUEST}")),
        "stdout: {}\nstderr: {}",
        client.stdout,
        client.stderr
    );
}

#[test]
fn the_relay_never_sees_the_request_the_reply_or_the_cookie() {
    let relay = Relay::start();
    let origin = Origin::start(&relay, &empty_dir("never-sees"), &[]);
    assert_answered(&reach(&origin.address, &[]));

    assert!(relay.bytes() > 1000, "the recorder must be in the path");
    for secret in [REQUEST, REPLY, COOKIE] {
        assert!(!relay.saw(secret), "the relay saw {secret}");
    }
}

/// The control for the test above: the same recorder does find the messages when TLS is off,
/// so finding nothing means something.
#[test]
fn the_recorder_does_see_messages_without_tls() {
    let relay = Relay::start();
    let insecure = ["--insecure-no-tls"];
    let origin = Origin::start(&relay, &empty_dir("does-see"), &insecure);
    assert_answered(&reach(&origin.address, &insecure));

    assert!(relay.saw(REQUEST) && relay.saw(REPLY));
    assert!(!relay.saw(COOKIE), "the cookie is not sent in any mode");
}

#[test]
fn the_demo_modes_still_work_with_insecure_no_tls() {
    for mode in [
        vec!["--obfs", "tls"],
        vec!["--obfs", "polymorphic"],
        vec!["--forward-secret", "--context", "work"],
    ] {
        let relay = Relay::start();
        let mut args = vec!["--insecure-no-tls"];
        args.extend(&mode);
        let origin = Origin::start(&relay, &empty_dir("demo-modes"), &args);
        assert_answered(&reach(&origin.address, &args));
        assert!(!relay.saw(COOKIE), "{mode:?} sent the cookie");
    }
}

#[test]
fn the_client_refuses_to_start_without_a_fingerprint() {
    let relay = Relay::start();
    let client = reach(&relay.addr.to_string(), &[]);
    assert!(!client.success);
    assert!(client.stderr.contains("fingerprint"), "{}", client.stderr);
    assert_eq!(relay.connections(), 0, "it must refuse before connecting");
}

#[test]
fn the_client_refuses_an_origin_with_another_fingerprint() {
    let relay = Relay::start();
    let origin = Origin::start(&relay, &empty_dir("wrong-key"), &[]);
    let wrong = format!("{}/{}", relay.addr, "ab".repeat(32));
    let client = reach(&wrong, &[]);
    assert!(!client.success);
    assert!(client.stderr.contains("fingerprint"), "{}", client.stderr);

    // The origin is still there for a client with the right one.
    assert_answered(&reach(&origin.address, &[]));
}

#[test]
fn demo_flags_need_insecure_no_tls() {
    let relay = Relay::start();
    let relay_addr = relay.addr.to_string();
    let pinned = format!("{relay_addr}/{}", "ab".repeat(32));
    for demo in [
        vec!["--obfs", "tls"],
        vec!["--forward-secret"],
        vec!["--context", "work"],
    ] {
        for (program, address) in [
            (env!("CARGO_BIN_EXE_gyre-reach"), &pinned),
            (env!("CARGO_BIN_EXE_gyre-origin"), &relay_addr),
        ] {
            let mut args = vec!["--rendezvous", address.as_str()];
            args.extend(&demo);
            let finished = run(program, &args);
            assert!(!finished.success, "{program} accepted {demo:?}");
            assert!(
                finished.stderr.contains(demo[0]) && finished.stderr.contains("--insecure-no-tls"),
                "{}",
                finished.stderr
            );
        }
    }
    assert_eq!(relay.connections(), 0);
}

#[test]
fn the_old_auth_flag_is_accepted_with_a_note() {
    let relay = Relay::start();
    let origin = Origin::start(&relay, &empty_dir("auth-flag"), &["--auth"]);
    let client = reach(&origin.address, &["--auth"]);
    assert_answered(&client);
    assert!(client.stderr.contains("--auth"), "{}", client.stderr);
}

#[test]
fn the_fingerprint_survives_a_restart() {
    let relay = Relay::start();
    let keys = empty_dir("restart");
    let before = Origin::start(&relay, &keys, &[]).address.clone();
    let after = Origin::start(&relay, &keys, &[]);
    assert_eq!(before, after.address);
    assert_answered(&reach(&before, &[]));

    let other = Origin::start(&relay, &empty_dir("restart-other"), &[]);
    assert_ne!(before, other.address);
}

#[test]
fn an_old_client_does_not_stop_the_origin_serving_the_next_one() {
    let relay = Relay::start();
    let origin = Origin::start(&relay, &empty_dir("old-client"), &[]);

    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let id = rendezvous_id_for(COOKIE.as_bytes(), &relay.addr);
        let mut old = dial_admitted(relay.addr, &id).await.unwrap();
        write_frame(&mut old, b"a plain, unencrypted request")
            .await
            .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut old))
            .await
            .expect("the origin must hang up rather than wait");
        assert!(!matches!(&answer, Ok(Some(reply)) if reply.starts_with(REPLY.as_bytes())));
    });

    assert_answered(&reach(&origin.address, &[]));
}

/// Each relay has its own key, so each address works only with its own fingerprint.
#[test]
fn a_pool_uses_the_right_key_for_each_relay() {
    let (a, b) = (Relay::start(), Relay::start());
    let origin = Origin::start_on(&[&a, &b], &empty_dir("pool"), &[]);
    let [on_a, on_b] = origin.addresses.as_slice() else {
        panic!("{:?}", origin.addresses);
    };
    let (addr_a, key_a) = on_a.split_once('/').unwrap();
    let (addr_b, key_b) = on_b.split_once('/').unwrap();
    assert_eq!(
        (addr_a, addr_b),
        (&*a.addr.to_string(), &*b.addr.to_string())
    );
    assert_ne!(key_a, key_b, "relays could match the origin by its key");

    assert_answered(&reach(on_a, &[]));
    assert_answered(&reach(on_b, &[]));
    assert_answered(&reach(on_a, &["--rendezvous", on_b]));

    let swapped = reach(&format!("{addr_a}/{key_b}"), &[]);
    assert!(!swapped.success);
    assert!(swapped.stderr.contains("fingerprint"), "{}", swapped.stderr);
}

/// The cookie is what keeps strangers out, so a mistake must not turn it into a known value.
#[test]
fn a_missing_or_mistyped_cookie_is_refused() {
    let relay = Relay::start();
    let relay_addr = relay.addr.to_string();
    let pinned = format!("{relay_addr}/{}", "ab".repeat(32));
    for (mistake, named) in [
        (vec![], "--cookie"),
        (vec!["--cookie"], "--cookie"),
        (vec!["--cookie", ""], "--cookie"),
        (vec!["--cookie=secret"], "--cookie"),
        // What `--cookie $UNSET --reply x` becomes in a shell.
        (vec!["--cookie", "--reply", "x"], "--cookie"),
        (vec!["--cookie", "secret", "--key-dir=keys"], "--key-dir"),
    ] {
        for (program, address) in [
            (env!("CARGO_BIN_EXE_gyre-reach"), &pinned),
            (env!("CARGO_BIN_EXE_gyre-origin"), &relay_addr),
        ] {
            let mut args = vec!["--rendezvous", address.as_str()];
            args.extend(&mistake);
            let finished = run(program, &args);
            assert!(!finished.success, "{program} accepted {mistake:?}");
            assert!(finished.stderr.contains(named), "{}", finished.stderr);
        }
    }
    assert_eq!(relay.connections(), 0);
}

#[test]
fn a_flood_needs_no_fingerprint() {
    let relay = Relay::start();
    let address = relay.addr.to_string();
    let flood = run(
        env!("CARGO_BIN_EXE_gyre-reach"),
        &["--rendezvous", &address, "--flood", "3"],
    );
    assert!(flood.success, "{}", flood.stderr);
    assert!(flood.stdout.contains("3 refused"), "{}", flood.stdout);
}
