//! A guarded relay with a recorder in front of it, and the real programs around it.
//!
//! Both programs connect to the recorder's address, so it holds every byte the relay
//! receives and sends, on both sides. That is what a hostile relay would have.

#![allow(dead_code)] // each test file uses only part of this

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gyre_shield::rendezvous::{RelayConfig, RendezvousRelay};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::AbortHandle;

pub const COOKIE: &str = "cookie-4f1d2a7790";
pub const REPLY: &str = "reply-0d9e61a4c2";

/// Everything that crossed the relay: one buffer per connection and direction, so a value
/// split over two reads is still found.
type Recording = Arc<Mutex<Vec<Vec<u8>>>>;

/// A guarded relay with a recorder in front of it, on its own thread and runtime.
pub struct Relay {
    pub addr: SocketAddr,
    recording: Recording,
    copying: Copying,
}

/// The tasks that carry bytes, so that a test can stop them.
type Copying = Arc<Mutex<Vec<AbortHandle>>>;

impl Relay {
    pub fn start() -> Self {
        Self::with(RelayConfig::default())
    }

    pub fn with(config: RelayConfig) -> Self {
        let recording = Recording::default();
        let copying = Copying::default();
        let (log, tasks) = (recording.clone(), copying.clone());
        let (ready, addr) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let relay_addr = relay.local_addr().unwrap();
                tokio::spawn(RendezvousRelay::guarded(config).serve(relay));

                let recorder = TcpListener::bind("127.0.0.1:0").await.unwrap();
                ready.send(recorder.local_addr().unwrap()).unwrap();
                while let Ok((peer, _)) = recorder.accept().await {
                    let upstream = TcpStream::connect(relay_addr).await.unwrap();
                    let (peer_read, peer_write) = peer.into_split();
                    let (relay_read, relay_write) = upstream.into_split();
                    let up = record(peer_read, relay_write, &log);
                    let down = record(relay_read, peer_write, &log);
                    tasks.lock().unwrap().extend([up, down]);
                }
            });
        });
        Self {
            addr: addr.recv().unwrap(),
            recording,
            copying,
        }
    }

    /// Close every connection the polite way, as a relay would if it wanted a cut to look like
    /// a normal end.
    pub fn cut(&self) {
        for task in self.copying.lock().unwrap().drain(..) {
            task.abort();
        }
    }

    pub fn saw(&self, needle: &str) -> bool {
        let needle = needle.as_bytes();
        let recording = self.recording.lock().unwrap();
        recording
            .iter()
            .any(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
    }

    pub fn bytes(&self) -> usize {
        self.recording.lock().unwrap().iter().map(Vec::len).sum()
    }

    pub fn connections(&self) -> usize {
        self.recording.lock().unwrap().len() / 2
    }
}

fn record(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    recording: &Recording,
) -> AbortHandle {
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
    })
    .abort_handle()
}

/// A fresh, empty directory for one test.
pub fn empty_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// A running `gyre-origin`, stopped when dropped.
pub struct Origin {
    child: Child,
    /// What the origin tells its operator to give to clients.
    pub address: String,
    /// The same, for every relay it parks on.
    pub addresses: Vec<String>,
    /// What it has complained about so far.
    pub stderr: Arc<Mutex<String>>,
}

/// Collect what a program writes to its standard error, and pass it on.
pub fn collect(errors: std::process::ChildStderr) -> Arc<Mutex<String>> {
    let collected = Arc::new(Mutex::new(String::new()));
    let log = collected.clone();
    std::thread::spawn(move || {
        for line in BufReader::new(errors).lines().map_while(Result::ok) {
            eprintln!("{line}");
            *log.lock().unwrap() += &(line + "\n");
        }
    });
    collected
}

impl Origin {
    pub fn start(relay: &Relay, key_dir: &std::path::Path, extra: &[&str]) -> Self {
        Self::start_on(&[relay], key_dir, extra)
    }

    pub fn start_on(relays: &[&Relay], key_dir: &std::path::Path, extra: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_gyre-origin"))
            .args(
                relays
                    .iter()
                    .flat_map(|relay| ["--rendezvous".to_string(), relay.addr.to_string()]),
            )
            .args(["--cookie", COOKIE])
            .args(if extra.contains(&"--forward") {
                &[][..]
            } else {
                &["--reply", REPLY]
            })
            .arg("--key-dir")
            .arg(key_dir)
            .args(extra)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = collect(child.stderr.take().unwrap());
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        // From here on a panic stops the program too.
        let mut origin = Self {
            child,
            address: String::new(),
            addresses: Vec::new(),
            stderr,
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

pub struct Finished {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Run a program that is expected to finish by itself.
pub fn run(program: &str, args: &[&str]) -> Finished {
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
