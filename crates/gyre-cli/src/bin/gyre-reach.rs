//! **`gyre-reach`** — reach the service behind a `gyre-origin` through the guarded relay(s), or
//! flood the gate.
//!
//! Listen: accept TCP connections on this machine and carry each one to the service behind the
//! origin, which needs `--forward`. Point any program at the local address.
//! ```text
//! gyre-reach --rendezvous 203.0.113.7:9500/<fingerprint> --cookie my-service --listen 127.0.0.1:8000
//! ```
//!
//! Message (default): exchange one message with the origin, to check that it can be reached.
//! ```text
//! gyre-reach --rendezvous 203.0.113.7:9500/<fingerprint> --cookie my-service --message "hello"
//! ```
//!
//! Both solve the admission puzzle and then meet the origin. Its address comes from the origin, which prints it when it starts. The part after `/` is the
//! fingerprint of the origin's key: messages are encrypted so that only the holder of that
//! key can read them, not the relay. Give several `--rendezvous` for a **pool** — the client
//! fails over across them, so a flooded or dead relay is skipped for a survivor.
//!
//! Flood: open N connections that DO NOT solve the puzzle, and report how many the gate refused.
//! ```text
//! gyre-reach --rendezvous 203.0.113.7:9500 --flood 50
//! ```

use std::future::Future;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use gyre_cli::address::RelayAddress;
use gyre_cli::mode::{cookie_from_args, mode_from_args, Mode};
use gyre_cli::{
    flag, flag_or, flag_with_value, flags, obfuscator, rendezvous_id_for, secure, tunnel,
    visiting_order, Session,
};
use gyre_net::tls::TlsStream;
use gyre_net::{read_frame, read_frame_obfuscated, write_frame, write_frame_obfuscated};
use gyre_shield::rendezvous::{dial_admitted_as, joined, Side};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

struct ReachConfig {
    relays: Vec<RelayAddress>,
    cookie: Vec<u8>,
    mode: Mode,
    attempt_timeout: Duration,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match run(&args).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("gyre-reach: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: &[String]) -> Result<ExitCode, String> {
    let mode = mode_from_args(args)?;
    let given = flags(args, "--rendezvous");
    if given.is_empty() {
        return Err(
            "--rendezvous host:port/<fingerprint> is required (repeat it for a pool)".to_string(),
        );
    }
    let relays = given
        .iter()
        .map(|s| {
            s.parse::<RelayAddress>()
                .map_err(|e| format!("bad --rendezvous {s:?}: {e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let listen = flag_with_value(args, "--listen")?;
    if listen.is_some() {
        for other in ["--message", "--flood"] {
            if args.iter().any(|a| a == other) {
                return Err(format!("--listen and {other} contradict each other"));
            }
        }
        if mode != Mode::Tls {
            return Err("--listen needs encryption; remove --insecure-no-tls".to_string());
        }
    }

    let flood = flag_or::<usize>(args, "--flood", 0)?;
    if flood > 0 {
        return Ok(flood_the_gate(relays[0].addr, flood).await);
    }

    let cookie = cookie_from_args(args, &mode)?;
    if mode == Mode::Tls {
        // Checked for every relay before dialing any, so that a pool never quietly shrinks.
        if let Some(relay) = relays.iter().find(|r| r.fingerprint.is_none()) {
            return Err(format!(
                "--rendezvous {relay} has no fingerprint, so the relay could pose as the \
                 origin. Use the full address that gyre-origin prints: {relay}/<fingerprint>"
            ));
        }
    } else {
        eprintln!(
            "gyre-reach: WARNING: TLS is off (--insecure-no-tls). For demonstrations only: \
             the relay may be able to read and change messages"
        );
    }
    if args.iter().any(|a| a == "--auth") {
        eprintln!("gyre-reach: note: --auth is no longer needed, it is always on");
    }

    let cfg = ReachConfig {
        relays,
        cookie: cookie.into_bytes(),
        mode,
        attempt_timeout: Duration::from_secs(flag_or::<u64>(args, "--attempt-timeout-secs", 8)?),
    };
    if let Some(listen) = listen {
        return serve_locally(&listen, cfg).await;
    }

    let message = flag(args, "--message").unwrap_or_else(|| "ping".to_string());
    let send = |relay| exchange(relay, &cfg, message.as_bytes());
    let (addr, reply) = through_any_relay(&cfg, send).await?;
    println!(
        "gyre-reach: ADMITTED via {addr} -> reply {:?}",
        String::from_utf8_lossy(&reply)
    );
    Ok(ExitCode::SUCCESS)
}

/// Accept connections on this machine, and carry each to the origin's service. Runs until
/// killed.
async fn serve_locally(listen: &str, cfg: ReachConfig) -> Result<ExitCode, String> {
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    if let Some(warning) = tunnel::exposure_warning(&local) {
        eprintln!("gyre-reach: WARNING: {warning}");
    }
    println!("gyre-reach: listening on {local}, carrying connections to the origin");

    let cfg = Arc::new(cfg);
    loop {
        match listener.accept().await {
            Ok((connection, _)) => {
                tokio::spawn(carry(connection, cfg.clone()));
            }
            Err(e) => {
                // Usually too many open files; waiting lets some close.
                eprintln!("gyre-reach: could not accept a connection: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

/// Carry one local connection. If that is impossible it is reset, so that the program using it
/// sees an error and not an empty answer.
async fn carry(connection: TcpStream, cfg: Arc<ReachConfig>) {
    match through_any_relay(&cfg, |relay| open_tunnel(relay, &cfg)).await {
        Ok((addr, stream)) => {
            if let Err(e) = tunnel::join(connection, stream).await {
                eprintln!("gyre-reach: a connection via {addr} was cut short: {e}");
            }
        }
        Err(e) => {
            eprintln!("gyre-reach: could not carry a connection: {e}");
            let _ = connection.set_zero_linger();
        }
    }
}

/// Try the relays in a randomized order until one attempt succeeds. Flooding or killing one
/// relay just costs a per-attempt timeout before a survivor is used.
async fn through_any_relay<'a, T, F>(
    cfg: &'a ReachConfig,
    attempt: impl Fn(&'a RelayAddress) -> F,
) -> Result<(SocketAddr, T), String>
where
    F: Future<Output = Result<T, String>>,
{
    for idx in visiting_order(cfg.relays.len()) {
        let relay = &cfg.relays[idx];
        let addr = relay.addr;
        match tokio::time::timeout(cfg.attempt_timeout, attempt(relay)).await {
            Ok(Ok(done)) => return Ok((addr, done)),
            Ok(Err(e)) => eprintln!("gyre-reach: relay {addr} failed: {e}; trying next"),
            Err(_) => eprintln!(
                "gyre-reach: no answer through relay {addr} in {} s. Is the origin running, with \
                 the same cookie? Trying next",
                cfg.attempt_timeout.as_secs()
            ),
        }
    }
    Err(format!("all {} relay(s) failed", cfg.relays.len()))
}

/// Dial one relay as a client, and wait there until it joins us to an origin.
async fn dial(relay: &RelayAddress, cfg: &ReachConfig) -> Result<TcpStream, String> {
    // The relay matches on this ID. It never gets the cookie the ID is made from.
    let id = rendezvous_id_for(&cfg.cookie, &relay.addr);
    let mut stream = dial_admitted_as(relay.addr, &id, Side::Client)
        .await
        .map_err(|e| format!("admission failed: {e}"))?;
    match joined(&mut stream).await {
        Ok(true) => Ok(stream),
        Ok(false) => {
            Err("the relay closed the connection. Is it full, or an older version?".to_string())
        }
        Err(e) => Err(format!("the relay ended the connection: {e}")),
    }
}

/// Meet the origin at one relay, encrypted, with both sides having proved themselves.
async fn meet(relay: &RelayAddress, cfg: &ReachConfig) -> Result<TlsStream<TcpStream>, String> {
    let pinned = relay.fingerprint.ok_or("no fingerprint for this relay")?;
    let stream = dial(relay, cfg).await?;
    secure::connect(stream, &cfg.cookie, pinned)
        .await
        .map_err(|e| format!("could not verify the origin: {e}"))
}

/// Meet the origin at one relay, and get a connection to its service.
async fn open_tunnel(
    relay: &RelayAddress,
    cfg: &ReachConfig,
) -> Result<TlsStream<TcpStream>, String> {
    let mut stream = meet(relay, cfg).await?;
    tunnel::open(&mut stream).await?;
    Ok(stream)
}

/// Send one message through one relay, and return the origin's reply.
async fn exchange(
    relay: &RelayAddress,
    cfg: &ReachConfig,
    message: &[u8],
) -> Result<Vec<u8>, String> {
    let reply = match &cfg.mode {
        Mode::Tls => {
            let mut stream = meet(relay, cfg).await?;
            write_frame(&mut stream, message)
                .await
                .map_err(|e| format!("send failed: {e}"))?;
            let reply = read_frame(&mut stream).await;
            let _ = stream.shutdown().await;
            reply
        }
        Mode::Insecure {
            forward_secret: true,
            context,
            ..
        } => {
            let mut stream = dial(relay, cfg).await?;
            let mut session = Session::new(&cfg.cookie, context, true);
            session
                .send(&mut stream, message)
                .await
                .map_err(|e| format!("send failed: {e}"))?;
            session.recv(&mut stream).await
        }
        Mode::Insecure { obfs, .. } => {
            let mut stream = dial(relay, cfg).await?;
            let obfs = obfuscator(obfs, &cfg.cookie)?;
            write_frame_obfuscated(&mut stream, obfs.as_ref(), message)
                .await
                .map_err(|e| format!("send failed: {e}"))?;
            read_frame_obfuscated(&mut stream, obfs.as_ref()).await
        }
    };
    reply
        .map_err(|e| format!("read failed: {e}"))?
        .ok_or_else(|| "origin closed without replying".to_string())
}

/// Open `n` connections that skip the proof-of-work, and count how many the gate refuses.
async fn flood_the_gate(rzv: SocketAddr, n: usize) -> ExitCode {
    let mut refused = 0usize;
    let mut served = 0usize;
    for _ in 0..n {
        let Ok(mut attacker) = TcpStream::connect(rzv).await else {
            continue;
        };
        let _ = write_frame(&mut attacker, b"no-proof-of-work").await;
        let _ = read_frame(&mut attacker).await; // the server's challenge, ignored
        match tokio::time::timeout(Duration::from_secs(2), read_frame(&mut attacker)).await {
            Ok(Ok(None)) | Ok(Err(_)) => refused += 1,
            _ => served += 1,
        }
    }
    println!("gyre-reach flood: {n} connections with no proof-of-work -> {refused} refused, {served} served");
    if served == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
