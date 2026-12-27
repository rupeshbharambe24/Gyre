//! A real TCP service, reached with the real programs through a real guarded relay.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use common::{collect, empty_dir, run, Origin, Relay, COOKIE};
use gyre_cli::address::RelayAddress;
use gyre_cli::{rendezvous_id_for, tunnel};
use gyre_net::{read_frame, tls, write_frame};
use gyre_shield::rendezvous::{dial_admitted_as, joined, RelayConfig, Side};

/// Long enough for a busy machine, short enough that a hang fails the test.
const PATIENCE: Duration = Duration::from_secs(60);

/// A TCP service in this process. Each connection runs `handle` on its own thread.
struct Service {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
}

impl Service {
    fn start(handle: impl Fn(TcpStream) + Send + Sync + 'static) -> Self {
        Self::on("127.0.0.1:0".parse().unwrap(), handle)
    }

    fn on(addr: SocketAddr, handle: impl Fn(TcpStream) + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind(addr).unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let (count, handle) = (connections.clone(), Arc::new(handle));
        thread::spawn(move || {
            for connection in listener.incoming().flatten() {
                count.fetch_add(1, Ordering::SeqCst);
                connection.set_read_timeout(Some(PATIENCE)).unwrap();
                let handle = handle.clone();
                let end = connection.try_clone().unwrap();
                thread::spawn(move || {
                    handle(connection);
                    // Dropping it is not enough on Windows: a program that another test starts
                    // meanwhile inherits the socket and keeps it open, and resets it when killed.
                    let _ = end.shutdown(Shutdown::Write);
                });
            }
        });
        Self { addr, connections }
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// An origin that forwards to this service.
    fn origin(&self, relay: &Relay, name: &str, extra: &[&str]) -> Origin {
        let to = self.addr.to_string();
        let mut args = vec!["--forward", to.as_str()];
        args.extend(extra);
        Origin::start(relay, &empty_dir(name), &args)
    }
}

/// Send back whatever arrives, until the client has finished sending.
fn echo(mut connection: TcpStream) {
    let mut from = connection.try_clone().unwrap();
    let _ = std::io::copy(&mut from, &mut connection);
}

/// A running `gyre-reach --listen`, stopped when dropped.
struct Listening {
    child: Child,
    addr: SocketAddr,
    stderr: Arc<Mutex<String>>,
}

impl Listening {
    fn start(origin: &Origin) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_gyre-reach"))
            .args(origin.addresses.iter().flat_map(|a| ["--rendezvous", a]))
            .args(["--cookie", COOKIE])
            .args(["--listen", "127.0.0.1:0", "--attempt-timeout-secs", "40"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = collect(child.stderr.take().unwrap());
        let (found, addr) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Some((_, rest)) = line.split_once("listening on ") {
                    let addr = rest.split([',', ' ']).next().unwrap();
                    let _ = found.send(addr.parse().unwrap());
                }
            }
        });
        let addr = addr.recv_timeout(PATIENCE);
        let mut listening = Self {
            child,
            addr: "127.0.0.1:0".parse().unwrap(),
            stderr,
        };
        listening.addr = addr.expect("gyre-reach prints where it listens");
        listening
    }

    fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(self.addr).unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream
    }

    fn assert_complained_about(&self, words: &str) {
        let deadline = Instant::now() + PATIENCE;
        while !self.stderr.lock().unwrap().contains(words) {
            assert!(Instant::now() < deadline, "no complaint about {words:?}");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Send `words` and expect them back from [`echo`].
fn assert_echoes(stream: &mut TcpStream, words: &[u8]) {
    stream.write_all(words).unwrap();
    let mut back = vec![0; words.len()];
    stream.read_exact(&mut back).unwrap();
    assert_eq!(back, words);
}

/// The connection ends with an error, not as if everything had been sent.
fn assert_reset(stream: &mut TcpStream) {
    let end = stream.read(&mut [0; 1]);
    let error = end.expect_err("it must not look like a normal end");
    assert!(
        !matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
        "nothing happened at all"
    );
}

#[test]
fn large_transfers_arrive_intact_and_the_relay_cannot_read_them() {
    const MARK: &[u8] = b"contents-c81f7be2";
    let relay = Relay::start();
    let service = Service::start(echo);
    let origin = service.origin(&relay, "large", &[]);
    let client = Listening::start(&origin);

    // About 2 MB that never repeats, with a recognisable mark throughout.
    let sent: Vec<u8> = (0..80_000u32)
        .flat_map(|i| {
            [
                MARK,
                &i.to_be_bytes(),
                &i.wrapping_mul(2_654_435_761).to_be_bytes(),
            ]
            .concat()
        })
        .collect();
    let mut stream = client.connect();
    let mut sending = stream.try_clone().unwrap();
    let copy = sent.clone();
    let sender = thread::spawn(move || {
        sending.write_all(&copy).unwrap();
        sending.shutdown(Shutdown::Write).unwrap();
    });
    let mut received = Vec::new();
    stream.read_to_end(&mut received).unwrap();
    sender.join().unwrap();

    assert!(
        received == sent,
        "{} of {} bytes",
        received.len(),
        sent.len()
    );
    assert!(
        relay.bytes() > 4 * sent.len(),
        "the recorder must be in the path"
    );
    assert!(!relay.saw(std::str::from_utf8(MARK).unwrap()));
    assert!(!relay.saw(COOKIE));
}

#[test]
fn twenty_connections_at_once_all_get_their_own_answer() {
    let relay = Relay::start();
    let service = Service::start(echo);
    let origin = service.origin(&relay, "twenty", &[]);
    let client = Listening::start(&origin);
    thread::scope(|scope| {
        for i in 0..20 {
            let mut stream = client.connect();
            scope.spawn(move || assert_echoes(&mut stream, format!("I am number {i}").as_bytes()));
        }
    });
    assert_eq!(service.connections(), 20);
}

#[test]
fn a_service_may_speak_first() {
    let relay = Relay::start();
    let service = Service::start(|mut connection| {
        connection.write_all(b"220 ready").unwrap();
    });
    let origin = service.origin(&relay, "banner", &[]);
    let client = Listening::start(&origin);
    let mut greeting = String::new();
    client.connect().read_to_string(&mut greeting).unwrap();
    assert_eq!(greeting, "220 ready");
}

#[test]
fn a_client_can_finish_sending_and_still_get_the_answer() {
    let relay = Relay::start();
    let service = Service::start(|mut connection| {
        // Answers only once the request has ended.
        let mut request = String::new();
        connection.read_to_string(&mut request).unwrap();
        write!(connection, "you sent {request:?}").unwrap();
    });
    let origin = service.origin(&relay, "half-closed", &[]);
    let client = Listening::start(&origin);
    let mut stream = client.connect();
    stream.write_all(b"all of it").unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    assert_eq!(answer, "you sent \"all of it\"");
}

/// A relay can always cut a connection. It must not be able to make half an answer, or half a
/// request, look complete.
#[test]
fn a_cut_tunnel_is_an_error_on_both_ends() {
    let relay = Relay::start();
    let (report, service_saw) = mpsc::channel();
    let service = Service::start(move |mut connection| {
        connection.write_all(b"half of the ans").unwrap();
        let mut request = Vec::new();
        report.send(connection.read_to_end(&mut request)).unwrap();
    });
    let origin = service.origin(&relay, "cut", &[]);
    let client = Listening::start(&origin);
    let mut stream = client.connect();
    let mut half = [0; 15];
    stream.read_exact(&mut half).unwrap();
    assert_eq!(&half, b"half of the ans");

    relay.cut();
    assert_reset(&mut stream);
    let service_saw = service_saw.recv_timeout(PATIENCE).unwrap();
    assert!(service_saw.is_err(), "the service saw {service_saw:?}");
}

#[test]
fn open_connections_do_not_block_others_until_the_limit() {
    let relay = Relay::start();
    let service = Service::start(echo);
    let origin = service.origin(&relay, "limit", &["--max-connections", "2"]);
    let client = Listening::start(&origin);
    let mut first = client.connect();
    let mut second = client.connect();
    assert_echoes(&mut first, b"first");
    assert_echoes(&mut second, b"second");
    assert_echoes(&mut first, b"first again");

    let mut third = client.connect();
    third.write_all(b"third").unwrap();
    third
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    assert!(third.read(&mut [0; 1]).is_err(), "the limit is 2");
    assert_eq!(service.connections(), 2);

    drop(first);
    third.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut back = [0; 5];
    third.read_exact(&mut back).unwrap();
    assert_eq!(&back, b"third");
}

/// The relay knows the ID and can learn the fingerprint, so it can get this far.
#[test]
fn a_client_that_does_not_know_the_cookie_never_reaches_the_service() {
    let relay = Relay::start();
    let service = Service::start(echo);
    let origin = service.origin(&relay, "no-cookie", &[]);
    let address: RelayAddress = origin.address.parse().unwrap();

    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let id = rendezvous_id_for(COOKIE.as_bytes(), &relay.addr);
        let mut stream = dial_admitted_as(relay.addr, &id, Side::Client)
            .await
            .unwrap();
        assert!(joined(&mut stream).await.unwrap());
        let mut stream = tls::connect(stream, address.fingerprint.unwrap())
            .await
            .unwrap();
        write_frame(&mut stream, &[0; 32]).await.unwrap();
        let _ = write_frame(&mut stream, tunnel::OPEN).await;
        let answer = tokio::time::timeout(PATIENCE, read_frame(&mut stream)).await;
        assert!(!matches!(answer.unwrap(), Ok(Some(_))), "it got an answer");
    });
    assert_eq!(service.connections(), 0);

    // With the cookie, the same origin does connect.
    assert_echoes(&mut Listening::start(&origin).connect(), b"hello");
    assert_eq!(service.connections(), 1);
}

/// While an origin is away, clients come and give up. It must not have to work through them
/// when it returns.
#[test]
fn clients_that_gave_up_do_not_hold_up_the_next() {
    let relay = Relay::start();
    let service = Service::start(echo);
    let keys = empty_dir("gave-up");
    let forward = ["--forward", &service.addr.to_string()].map(str::to_string);
    let forward = [forward[0].as_str(), forward[1].as_str()];
    let address = Origin::start(&relay, &keys, &forward).address.clone();
    for _ in 0..3 {
        let client = run(
            env!("CARGO_BIN_EXE_gyre-reach"),
            &[
                "--rendezvous",
                &address,
                "--cookie",
                COOKIE,
                "--attempt-timeout-secs",
                "2",
            ],
        );
        assert!(!client.success);
    }
    let origin = Origin::start(&relay, &keys, &forward);
    let client = Listening::start(&origin);
    let mut stream = client.connect();
    assert_echoes(&mut stream, b"my turn");
    assert_eq!(*origin.stderr.lock().unwrap(), "", "it met someone else");
}

/// Strangers who learn the relay-visible ID can be joined to the origin and say nothing.
#[test]
fn silent_strangers_do_not_keep_clients_out() {
    let relay = Relay::start();
    let service = Service::start(echo);
    let origin = service.origin(&relay, "silent", &[]);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _strangers: Vec<_> = (0..8)
        .map(|_| {
            runtime.block_on(async {
                let id = rendezvous_id_for(COOKIE.as_bytes(), &relay.addr);
                let dial = dial_admitted_as(relay.addr, &id, Side::Client);
                let mut stream = dial.await.unwrap();
                assert!(joined(&mut stream).await.unwrap());
                stream
            })
        })
        .collect();
    // They are dropped after 10 seconds. A client must not have to wait for that.
    let client = Listening::start(&origin);
    let started = Instant::now();
    assert_echoes(&mut client.connect(), b"let me in");
    assert!(started.elapsed() < Duration::from_secs(8));
}

#[test]
fn an_origin_that_is_always_refused_says_so_and_slows_down() {
    let full = Relay::with(RelayConfig {
        capacity: 0,
        ..RelayConfig::default()
    });
    let origin = Origin::start(&full, &empty_dir("refused"), &[]);
    thread::sleep(Duration::from_secs(6));
    let attempts = full.connections();
    let complaints = origin.stderr.lock().unwrap().clone();
    assert!(
        complaints.contains("closed the connection at once"),
        "{complaints}"
    );
    // Four at a time, after 0, 0.5, 1.5, 3.5 and 7.5 seconds.
    assert!((4..=20).contains(&attempts), "{attempts} attempts");
}

/// Each relay has room for one session, so the second connection has to use the other relay.
#[test]
fn a_client_passes_over_a_relay_that_is_full() {
    let one_session = RelayConfig {
        max_splices: 1,
        // Puzzles are hard on a full relay, and slow in a debug build.
        handshake_timeout: Duration::from_secs(120),
        ..RelayConfig::default()
    };
    let relays = [Relay::with(one_session), Relay::with(one_session)];
    let service = Service::start(echo);
    let origin = Origin::start_on(
        &[&relays[0], &relays[1]],
        &empty_dir("full-relay"),
        &["--forward", &service.addr.to_string()],
    );
    let client = Listening::start(&origin);
    let mut first = client.connect();
    assert_echoes(&mut first, b"one relay");
    let mut second = client.connect();
    assert_echoes(&mut second, b"the other");
    assert_echoes(&mut first, b"still there");

    assert_reset(&mut client.connect());
    client.assert_complained_about("Is it full");
}

#[test]
fn a_stopped_service_is_reported_and_works_once_it_is_back() {
    let relay = Relay::start();
    let addr = {
        let unused = TcpListener::bind("127.0.0.1:0").unwrap();
        unused.local_addr().unwrap()
    };
    let to = addr.to_string();
    let origin = Origin::start(&relay, &empty_dir("stopped"), &["--forward", &to]);
    let client = Listening::start(&origin);
    assert_reset(&mut client.connect());
    client.assert_complained_about("could not connect to its service");

    let _service = Service::on(addr, echo);
    assert_echoes(&mut client.connect(), b"back again");
}

#[test]
fn each_program_explains_when_the_other_does_not_carry_connections() {
    let relay = Relay::start();
    let messages_only = Origin::start(&relay, &empty_dir("mismatch-reply"), &[]);
    let client = Listening::start(&messages_only);
    assert_reset(&mut client.connect());
    client.assert_complained_about("--forward");

    let relay = Relay::start();
    let service = Service::start(echo);
    let origin = service.origin(&relay, "mismatch-forward", &[]);
    let message = run(
        env!("CARGO_BIN_EXE_gyre-reach"),
        &[
            "--rendezvous",
            &origin.address,
            "--cookie",
            COOKIE,
            "--message",
            "hi",
        ],
    );
    assert!(message.stdout.contains("--listen"), "{}", message.stdout);
    assert_eq!(service.connections(), 0);
}

#[test]
fn contradictory_or_incomplete_options_are_refused() {
    let relay = Relay::start();
    let addr = relay.addr.to_string();
    let pinned = format!("{addr}/{}", "ab".repeat(32));
    let origin = env!("CARGO_BIN_EXE_gyre-origin");
    let reach = env!("CARGO_BIN_EXE_gyre-reach");
    for (program, options, named) in [
        (
            origin,
            &["--forward", "127.0.0.1:1", "--reply", "x"][..],
            "--reply",
        ),
        (
            origin,
            &["--forward", "127.0.0.1:1", "--insecure-no-tls"],
            "--insecure-no-tls",
        ),
        (origin, &["--forward", "8080"], "host:port"),
        (origin, &["--forward"], "--forward"),
        (origin, &["--forward", "http://127.0.0.1:80"], "host:port"),
        (
            origin,
            &["--forward", "127.0.0.1:1", "--forward", "127.0.0.1:2"],
            "once",
        ),
        (origin, &["--max-connections"], "--max-connections"),
        (origin, &["--forward=127.0.0.1:1"], "--forward"),
        (origin, &["--max-connections", "0"], "--max-connections"),
        (
            reach,
            &["--listen", "127.0.0.1:0", "--message", "x"],
            "--message",
        ),
        (
            reach,
            &["--listen", "127.0.0.1:0", "--flood", "3"],
            "--flood",
        ),
        (
            reach,
            &["--listen", "127.0.0.1:0", "--insecure-no-tls"],
            "--insecure-no-tls",
        ),
        (reach, &["--listen"], "--listen"),
        (reach, &["--listen", "nonsense"], "nonsense"),
    ] {
        let address = if program == reach { &pinned } else { &addr };
        let mut args = vec!["--rendezvous", address, "--cookie", COOKIE];
        args.extend(options);
        let finished = run(program, &args);
        assert!(!finished.success, "{program} accepted {options:?}");
        assert!(finished.stderr.contains(named), "{}", finished.stderr);
    }
    assert_eq!(relay.connections(), 0);
}
