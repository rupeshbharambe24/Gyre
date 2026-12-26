//! The real `gyre-origin` and `gyre-reach` programs, talking through a real guarded relay
//! with a recorder in front of it.
//!
//! Both programs connect to the recorder's address, so it holds every byte the relay
//! receives and sends, on both sides. That is what a hostile relay would have.

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gyre_cli::rendezvous_id_for;
use gyre_net::{read_frame, write_frame};
use gyre_shield::rendezvous::{dial_admitted, RelayConfig, RendezvousRelay};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const COOKIE: &str = "cookie-4f1d2a7790";
const REQUEST: &str = "request-b83c55e016";
const REPLY: &str = "reply-0d9e61a4c2";

/// Everything that crossed the relay: one buffer per connection and direction, so a value
/// split over two reads is still found.
type Recording = Arc<Mutex<Vec<Vec<u8>>>>;

/// A guarded relay with a recorder in front of it, on its own thread and runtime.
struct Relay {
    addr: SocketAddr,
    recording: Recording,
}

impl Relay {
    fn start() -> Self {
        let recording = Recording::default();
        let log = recording.clone();
        let (ready, addr) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let relay_addr = relay.local_addr().unwrap();
                tokio::spawn(RendezvousRelay::guarded(RelayConfig::default()).serve(relay));

                let recorder = TcpListener::bind("127.0.0.1:0").await.unwrap();
                ready.send(recorder.local_addr().unwrap()).unwrap();
                while let Ok((peer, _)) = recorder.accept().await {
                    let upstream = TcpStream::connect(relay_addr).await.unwrap();
                    let (peer_read, peer_write) = peer.into_split();
                    let (relay_read, relay_write) = upstream.into_split();
                    record(peer_read, relay_write, &log);
                    record(relay_read, peer_write, &log);
                }
            });
        });
        Self {
            addr: addr.recv().unwrap(),
            recording,
        }
    }

    fn saw(&self, needle: &str) -> bool {
        let needle = needle.as_bytes();
        let recording = self.recording.lock().unwrap();
        recording
            .iter()
            .any(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
    }

    fn bytes(&self) -> usize {
        self.recording.lock().unwrap().iter().map(Vec::len).sum()
    }

    fn connections(&self) -> usize {
        self.recording.lock().unwrap().len() / 2
    }
}

fn record(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    recording: &Recording,
) {
    let recording = recording.clone();
    let slot = {
        let mut all = recording.lock().unwrap();
        all.push(Vec::new());
        all.len() - 1
    };
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(n) = from.read(&mut buf).await {
            if n == 0 {
                break;
            }
            recording.lock().unwrap()[slot].extend_from_slice(&buf[..n]);
            if to.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = to.shutdown().await;
    });
}

/// A fresh, empty directory for one test.
fn empty_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// A running `gyre-origin`, stopped when dropped.
struct Origin {
    child: Child,
    /// What the origin tells its operator to give to clients.
    address: String,
    /// The same, for every relay it parks on.
    addresses: Vec<String>,
}

impl Origin {
    fn start(relay: &Relay, key_dir: &std::path::Path, extra: &[&str]) -> Self {
        Self::start_on(&[relay], key_dir, extra)
    }

    fn start_on(relays: &[&Relay], key_dir: &std::path::Path, extra: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_gyre-origin"))
            .args(
                relays
                    .iter()
                    .flat_map(|relay| ["--rendezvous".to_string(), relay.addr.to_string()]),
            )
            .args(["--cookie", COOKIE, "--reply", REPLY])
            .arg("--key-dir")
            .arg(key_dir)
            .args(extra)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        // From here on a panic stops the program too.
        let mut origin = Self {
            child,
            address: String::new(),
            addresses: Vec::new(),
        };
        // Read on a thread, to the end: the origin must never block on a full pipe, and an
        // origin that prints no address must fail the test rather than hang it.
        let (found, address) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                if let Some((_, address)) = line.split_once("--rendezvous ") {
                    let _ = found.send(address.trim().to_string());
                }
            }
        });
        for _ in relays {
            let printed = address
                .recv_timeout(Duration::from_secs(20))
                .expect("the origin prints the address to give to clients");
            origin.addresses.push(printed);
        }
        origin.address = origin.addresses[0].clone();
        origin
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Finished {
    success: bool,
    stdout: String,
    stderr: String,
}

/// Run a program that is expected to finish by itself.
fn run(program: &str, args: &[&str]) -> Finished {
    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("{program} {args:?} did not finish");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    Finished {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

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
