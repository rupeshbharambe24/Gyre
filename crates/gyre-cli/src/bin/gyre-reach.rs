//! **`gyre-reach`** — reach a `gyre-origin` through the guarded relay(s), or flood the gate.
//!
//! Reach (default): solve the admission puzzle, meet the origin, exchange a message. The
//! address comes from the origin, which prints it when it starts. The part after `/` is the
//! fingerprint of the origin's key: messages are encrypted so that only the holder of that
//! key can read them, not the relay. Give several `--rendezvous` for a **pool** — the client
//! fails over across them, so a flooded or dead relay is skipped for a survivor.
//! ```text
//! gyre-reach --rendezvous 203.0.113.7:9500/<fingerprint> --cookie my-service --message "hello"
//! ```
//!
//! Flood: open N connections that DO NOT solve the puzzle, and report how many the gate refused.
//! ```text
//! gyre-reach --rendezvous 203.0.113.7:9500 --flood 50
//! ```

use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use gyre_cli::address::RelayAddress;
use gyre_cli::mode::{mode_from_args, Mode};
use gyre_cli::{
    flag, flag_or, flags, obfuscator, rendezvous_id_for, secure, visiting_order, Session,
};
use gyre_net::{read_frame, read_frame_obfuscated, write_frame, write_frame_obfuscated};
use gyre_shield::rendezvous::dial_admitted;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

struct ReachConfig {
    cookie: Vec<u8>,
    message: Vec<u8>,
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

    let flood = flag_or::<usize>(args, "--flood", 0)?;
    if flood > 0 {
        return Ok(flood_the_gate(relays[0].addr, flood).await);
    }

    let cookie = flag(args, "--cookie").unwrap_or_else(|| "gyre-service".to_string());
    let mode = mode_from_args(args, cookie.as_bytes())?;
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
        cookie: cookie.into_bytes(),
        message: flag(args, "--message")
            .unwrap_or_else(|| "ping".to_string())
            .into_bytes(),
        mode,
        attempt_timeout: Duration::from_secs(flag_or::<u64>(args, "--attempt-timeout-secs", 8)?),
    };

    // Try relays in a randomized order, taking the first that answers. Flooding or killing one
    // relay just costs a per-attempt timeout before a survivor is used.
    for idx in visiting_order(relays.len()) {
        let relay = &relays[idx];
        let addr = relay.addr;
        match tokio::time::timeout(cfg.attempt_timeout, try_reach_once(relay, &cfg)).await {
            Ok(Ok(reply)) => {
                println!(
                    "gyre-reach: ADMITTED via {addr} -> reply {:?}",
                    String::from_utf8_lossy(&reply)
                );
                return Ok(ExitCode::SUCCESS);
            }
            Ok(Err(e)) => eprintln!("gyre-reach: relay {addr} failed: {e}; trying next"),
            Err(_) => eprintln!("gyre-reach: relay {addr} timed out; trying next"),
        }
    }
    Err(format!("all {} relay(s) failed", relays.len()))
}

/// One attempt against one relay: dial, run the selected mode, return the origin's reply.
async fn try_reach_once(relay: &RelayAddress, cfg: &ReachConfig) -> Result<Vec<u8>, String> {
    // The relay matches on this ID. It never gets the cookie the ID is made from.
    let id = rendezvous_id_for(&cfg.cookie, &relay.addr);
    let mut stream = dial_admitted(relay.addr, &id)
        .await
        .map_err(|e| format!("admission failed: {e}"))?;

    let reply = match &cfg.mode {
        Mode::Tls => {
            let pinned = relay.fingerprint.ok_or("no fingerprint for this relay")?;
            let mut stream = secure::connect(stream, &cfg.cookie, pinned)
                .await
                .map_err(|e| format!("could not verify the origin: {e}"))?;
            write_frame(&mut stream, &cfg.message)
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
            let mut session = Session::new(&cfg.cookie, context, true);
            session
                .send(&mut stream, &cfg.message)
                .await
                .map_err(|e| format!("send failed: {e}"))?;
            session.recv(&mut stream).await
        }
        Mode::Insecure { obfs, .. } => {
            let obfs = obfuscator(obfs, &cfg.cookie)?;
            write_frame_obfuscated(&mut stream, obfs.as_ref(), &cfg.message)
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
