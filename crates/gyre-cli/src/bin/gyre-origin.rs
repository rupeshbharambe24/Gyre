//! **`gyre-origin`** — a protected origin that reaches clients through the guarded relay(s)
//! *without publishing any inbound address*.
//!
//! It dials *out* to one or more `gyre-rendezvous` relays, solves the admission puzzle, parks
//! under an ID made from a shared cookie, and answers requests. It never binds a listener, so
//! there is no origin IP anywhere for a volumetric attacker to target — the onion-service
//! model.
//!
//! ```text
//! gyre-origin --rendezvous 203.0.113.7:9500 --cookie my-service --reply "origin says"
//! # a POOL: park on several relays so flooding one does not take the service down
//! gyre-origin --rendezvous 203.0.113.7:9500 --rendezvous 198.51.100.4:9500 --cookie svc
//! ```
//!
//! Messages are encrypted end to end with TLS 1.3, so the relays cannot read them. On first
//! run the origin makes a private key for each relay in `--key-dir`, and prints the address
//! to give to clients: `--rendezvous 203.0.113.7:9500/<fingerprint>`. Send it by a channel
//! the relay does not control, like the cookie.
//!
//! Honest ceiling on the pool: it **dilutes** a relay-targeted flood ~linearly — to deny the
//! service an attacker must flood *all* k relays, dividing their per-target volume by k — but
//! each relay still must survive its 1/k share (still capacity, D22). Distinct per-relay
//! rendezvous IDs and certificates keep a colluding subset of relays from recognising the
//! shared service by either one. They can still compare the IP address it dials from.

use std::net::SocketAddr;
use std::path::{absolute, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use gyre_cli::address::RelayAddress;
use gyre_cli::keys::load_or_create;
use gyre_cli::mode::{mode_from_args, Mode};
use gyre_cli::{flag, flags, obfuscator, rendezvous_id_for, secure, Session};
use gyre_net::tls::Acceptor;
use gyre_net::{read_frame, read_frame_obfuscated, write_frame, write_frame_obfuscated};
use gyre_shield::rendezvous::dial_admitted;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

struct OriginConfig {
    cookie: Vec<u8>,
    reply_prefix: String,
    mode: Mode,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match start(&args) {
        Ok(park_loops) => {
            // Run until killed. (Each loop is endless; this keeps the process alive.)
            for park_loop in park_loops {
                let _ = park_loop.await;
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("gyre-origin: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Check the whole command line and every key before dialing anything, then start one
/// supervised park-loop per relay, so the origin stays reachable via the others when any one
/// relay is flooded or down.
fn start(args: &[String]) -> Result<Vec<tokio::task::JoinHandle<()>>, String> {
    let relays = relays_from_args(args)?;
    let cookie = flag(args, "--cookie").unwrap_or_else(|| "gyre-service".to_string());
    let mode = mode_from_args(args, cookie.as_bytes())?;
    let key_dir = PathBuf::from(flag(args, "--key-dir").unwrap_or("gyre-origin-keys".into()));
    if args.iter().any(|a| a == "--auth") {
        eprintln!("gyre-origin: note: --auth is no longer needed, it is always on");
    }

    println!(
        "gyre-origin: no inbound address; parking on {} relay(s)",
        relays.len()
    );
    let mut doors = Vec::new();
    for relay in relays {
        let mut address = RelayAddress {
            addr: relay,
            fingerprint: None,
        };
        let acceptor = match &mode {
            Mode::Tls => {
                let key = load_or_create(&key_dir, cookie.as_bytes(), &relay)?;
                println!(
                    "  {} key {}",
                    if key.created { "made" } else { "using" },
                    absolute(&key.path).unwrap_or(key.path).display()
                );
                address.fingerprint = Some(key.identity.fingerprint());
                Some(Acceptor::new(&key.identity).map_err(|e| e.to_string())?)
            }
            Mode::Insecure { .. } => None,
        };
        println!("  clients use: --rendezvous {address}");
        doors.push((relay, acceptor));
    }
    match &mode {
        Mode::Tls => println!("  messages are encrypted end to end (TLS 1.3)"),
        Mode::Insecure { .. } => eprintln!(
            "gyre-origin: WARNING: TLS is off (--insecure-no-tls). For demonstrations only: \
             the relay may be able to read and change messages"
        ),
    }

    let cfg = Arc::new(OriginConfig {
        cookie: cookie.into_bytes(),
        reply_prefix: flag(args, "--reply").unwrap_or_else(|| "origin answers".to_string()),
        mode,
    });
    Ok(doors
        .into_iter()
        .map(|(relay, acceptor)| tokio::spawn(serve_relay(relay, acceptor, cfg.clone())))
        .collect())
}

fn relays_from_args(args: &[String]) -> Result<Vec<SocketAddr>, String> {
    let given = flags(args, "--rendezvous");
    if given.is_empty() {
        return Err("--rendezvous host:port is required (repeat it for a pool)".to_string());
    }
    given
        .iter()
        .map(|s| {
            let relay: RelayAddress = s
                .parse()
                .map_err(|e| format!("bad --rendezvous {s:?}: {e}"))?;
            match relay.fingerprint {
                None => Ok(relay.addr),
                Some(_) => Err(format!(
                    "bad --rendezvous {s:?}: the fingerprint is for clients. The origin takes \
                     host:port and has its own key"
                )),
            }
        })
        .collect()
}

/// Park on one relay forever: park, serve one request, re-park. Transient relay failures back
/// off and retry so the origin re-appears when the relay recovers.
async fn serve_relay(relay: SocketAddr, acceptor: Option<Acceptor>, cfg: Arc<OriginConfig>) {
    // The relay matches on this ID. It never gets the cookie the ID is made from.
    let id = rendezvous_id_for(&cfg.cookie, &relay);

    loop {
        // Bound the park attempt: a relay that accepts the connection but stalls (or is
        // malicious) must not hang this task forever — the difficulty cap in `dial_admitted`
        // stops an infinite solve, and this timeout stops a stalled handshake.
        let dial = tokio::time::timeout(Duration::from_secs(20), dial_admitted(relay, &id));
        let stream = match dial.await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                eprintln!("gyre-origin [{relay}]: park failed: {e}; retrying");
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
            Err(_) => {
                eprintln!("gyre-origin [{relay}]: park timed out; retrying");
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };

        let served = match &acceptor {
            Some(acceptor) => serve_encrypted(stream, acceptor, &cfg).await,
            None => serve_insecure(stream, &cfg).await,
        };
        match served {
            Ok(Some(bytes)) => {
                println!("  [{relay}] served a request ({bytes} bytes) and re-parking")
            }
            Ok(None) => { /* peer went away before sending; re-park */ }
            Err(e) => eprintln!("gyre-origin [{relay}]: {e}"),
        }
    }
}

/// Serve one request over TLS. Returns the size of the request, or `None` if there was none.
async fn serve_encrypted(
    stream: TcpStream,
    acceptor: &Acceptor,
    cfg: &OriginConfig,
) -> Result<Option<usize>, String> {
    let Some(mut stream) = secure::accept(stream, acceptor, &cfg.cookie)
        .await
        .map_err(|e| format!("rejected a peer: {e}"))?
    else {
        return Ok(None);
    };
    let Some(request) = read_frame(&mut stream)
        .await
        .map_err(|e| format!("read error: {e}"))?
    else {
        return Ok(None);
    };
    write_frame(&mut stream, &reply_to(&request, cfg))
        .await
        .map_err(|e| format!("reply failed: {e}"))?;
    // Say goodbye properly, so the client can tell the end from a cut connection.
    let _ = stream.shutdown().await;
    Ok(Some(request.len()))
}

/// Serve one request in one of the older demonstration modes.
async fn serve_insecure(
    mut stream: TcpStream,
    cfg: &OriginConfig,
) -> Result<Option<usize>, String> {
    let Mode::Insecure {
        obfs,
        forward_secret,
        context,
    } = &cfg.mode
    else {
        return Err("no key for this relay".to_string());
    };
    let obfs = obfuscator(obfs, &cfg.cookie)?;
    let mut session = forward_secret.then(|| Session::new(&cfg.cookie, context, false));

    let request = match session.as_mut() {
        Some(s) => s.recv(&mut stream).await,
        None => read_frame_obfuscated(&mut stream, obfs.as_ref()).await,
    };
    let Some(request) = request.map_err(|e| format!("read error: {e}"))? else {
        return Ok(None);
    };
    let reply = reply_to(&request, cfg);
    match session.as_mut() {
        Some(s) => s.send(&mut stream, &reply).await,
        None => write_frame_obfuscated(&mut stream, obfs.as_ref(), &reply).await,
    }
    .map_err(|e| format!("reply failed: {e}"))?;
    Ok(Some(request.len()))
}

fn reply_to(request: &[u8], cfg: &OriginConfig) -> Vec<u8> {
    [cfg.reply_prefix.as_bytes(), b": ", request].concat()
}
