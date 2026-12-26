//! **`gyre-origin`** — a protected origin that reaches clients through the guarded relay(s)
//! *without publishing any inbound address*.
//!
//! It dials *out* to one or more `gyre-rendezvous` relays, solves the admission puzzle, parks
//! under an ID made from a shared cookie, and connects clients to a service. It never binds a
//! listener, so there is no origin IP anywhere for a volumetric attacker to target — the
//! onion-service model.
//!
//! ```text
//! gyre-origin --rendezvous 203.0.113.7:9500 --cookie my-service --forward 127.0.0.1:8080
//! # a POOL: park on several relays so flooding one does not take the service down
//! gyre-origin --rendezvous 203.0.113.7:9500 --rendezvous 198.51.100.4:9500 --cookie svc ...
//! ```
//!
//! With `--forward`, clients that know the cookie reach that TCP service through the relay. The
//! service sees all of them as coming from this machine, so anything that trusts local
//! connections will trust them. Without it, the origin only answers messages with `--reply`,
//! which is enough to try the relay out.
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
use gyre_cli::mode::{cookie_from_args, mode_from_args, Mode};
use gyre_cli::{
    flag, flag_with_value, flags, obfuscator, rendezvous_id_for, secure, tunnel, Session,
};
use gyre_net::tls::Acceptor;
use gyre_net::{read_frame_obfuscated, write_frame_obfuscated};
use gyre_shield::rendezvous::{dial_admitted_as, Side};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout, Instant};

/// Connections kept waiting on each relay, so that clients who arrive together are met at once.
/// Each is replaced as soon as it is used; clients who find none wait in line for the next.
const WAITING: usize = 4;

/// The pause after a relay cannot be reached or refuses a connection. It doubles each time, up
/// to [`LONGEST_PAUSE`].
const FIRST_PAUSE: Duration = Duration::from_millis(500);
const LONGEST_PAUSE: Duration = Duration::from_secs(8);

/// What clients get.
enum Service {
    /// An answer to one message, starting with this text.
    Reply(String),
    /// A connection to the TCP service at this address.
    Forward(String),
}

struct OriginConfig {
    cookie: Vec<u8>,
    service: Service,
    /// Clients served at once on each relay.
    max_connections: usize,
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
    let mode = mode_from_args(args)?;
    let relays = relays_from_args(args)?;
    let cookie = cookie_from_args(args, &mode)?;
    let service = service_from_args(args, &mode)?;
    let max_connections = match flag_with_value(args, "--max-connections")? {
        None => 64,
        Some(n) => n
            .parse()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| format!("--max-connections {n:?} is not a number above 0"))?,
    };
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

    match &service {
        Service::Forward(to) => println!(
            "  connecting clients to {to}, at most {max_connections} at once on each relay"
        ),
        Service::Reply(_) => println!("  only answering messages; --forward carries a service"),
    }

    let cfg = Arc::new(OriginConfig {
        cookie: cookie.into_bytes(),
        service,
        max_connections,
        mode,
    });
    Ok(doors
        .into_iter()
        .map(|(relay, acceptor)| tokio::spawn(serve_relay(relay, acceptor, cfg.clone())))
        .collect())
}

fn service_from_args(args: &[String], mode: &Mode) -> Result<Service, String> {
    let reply = flag(args, "--reply");
    let Some(forward) = flag_with_value(args, "--forward")? else {
        let reply = reply.unwrap_or_else(|| "origin answers".to_string());
        return Ok(Service::Reply(reply));
    };
    if reply.is_some() {
        return Err("--forward and --reply contradict each other".to_string());
    }
    if *mode != Mode::Tls {
        return Err("--forward needs encryption; remove --insecure-no-tls".to_string());
    }
    tunnel::check_service(&forward).map_err(|e| format!("bad --forward: {e}"))?;
    Ok(Service::Forward(forward))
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

/// Keep connections waiting on one relay forever, and serve each client that arrives in its own
/// task.
async fn serve_relay(relay: SocketAddr, acceptor: Option<Acceptor>, cfg: Arc<OriginConfig>) {
    // The relay matches on this ID. It never gets the cookie the ID is made from.
    let id = rendezvous_id_for(&cfg.cookie, &relay);
    let places = Arc::new(Semaphore::new(cfg.max_connections));

    let mut waiting = Vec::new();
    for n in 0..WAITING {
        let (id, places) = (id.clone(), places.clone());
        let (acceptor, cfg) = (acceptor.clone(), cfg.clone());
        waiting.push(tokio::spawn(async move {
            loop {
                let place = places.clone().acquire_owned().await.expect("never closed");
                // They all meet the same problems, so only the first one mentions them.
                let client = next_client(relay, &id, n == 0).await;
                let (acceptor, cfg) = (acceptor.clone(), cfg.clone());
                tokio::spawn(async move {
                    match serve_client(client, acceptor, &cfg).await {
                        Ok(Some(what)) => println!("  [{relay}] {what}"),
                        Ok(None) => {}
                        Err(e) => eprintln!("gyre-origin [{relay}]: {e}"),
                    }
                    drop(place);
                });
            }
        }));
    }
    for task in waiting {
        let _ = task.await;
    }
}

/// Wait at the relay until a client is there. Whatever goes wrong, it tries again, so that the
/// origin re-appears when the relay recovers.
async fn next_client(relay: SocketAddr, id: &[u8], mention_problems: bool) -> TcpStream {
    let mut pause = FIRST_PAUSE;
    loop {
        // Bound the attempt: a relay that accepts the connection but stalls (or is malicious)
        // must not hang this task forever — the difficulty cap in `dial_admitted_as` stops an
        // infinite solve, and this timeout stops a stalled handshake.
        let dial = dial_admitted_as(relay, id, Side::Origin);
        let problem = match timeout(Duration::from_secs(20), dial).await {
            Ok(Ok(mut stream)) => {
                let since = Instant::now();
                let result = secure::wait_for_client(&mut stream).await;
                let waited = since.elapsed() > FIRST_PAUSE;
                if waited {
                    pause = FIRST_PAUSE; // the relay did take us
                }
                match result {
                    Ok(true) => return stream,
                    Ok(false) if waited => continue, // relays end every wait after a while
                    Ok(false) => "the relay closed the connection at once. Is it full, or an \
                                  older version?"
                        .to_string(),
                    Err(e) => e.to_string(),
                }
            }
            Ok(Err(e)) => format!("could not wait at the relay: {e}"),
            Err(_) => "the relay did not finish admitting us in 20 s".to_string(),
        };
        if mention_problems {
            eprintln!(
                "gyre-origin [{relay}]: {problem}; trying again in {} s",
                pause.as_secs_f32()
            );
        }
        sleep(pause).await;
        pause = (pause * 2).min(LONGEST_PAUSE);
    }
}

/// Serve one client that has arrived. Returns what was done, for the log.
async fn serve_client(
    stream: TcpStream,
    acceptor: Option<Acceptor>,
    cfg: &OriginConfig,
) -> Result<Option<String>, String> {
    let Some(acceptor) = acceptor else {
        let served = timeout(secure::EXCHANGE_TIMEOUT, serve_insecure(stream, cfg))
            .await
            .map_err(|_| "a peer took too long".to_string())??;
        return Ok(served.map(|bytes| format!("answered a message ({bytes} bytes)")));
    };
    let rejected = |e| format!("rejected a peer: {e}");
    match &cfg.service {
        Service::Reply(prefix) => {
            let reply = |request: &[u8]| reply_to(request, prefix);
            let served = secure::answer(stream, &acceptor, &cfg.cookie, reply).await;
            let bytes = served.map_err(rejected)?;
            Ok(bytes.map(|bytes| format!("answered a message ({bytes} bytes)")))
        }
        Service::Forward(service) => {
            let client = secure::accept(stream, &acceptor, &cfg.cookie).await;
            match tunnel::serve(client.map_err(rejected)?, service).await {
                Ok(Some(tunnel::Carried { up, down })) => Ok(Some(format!(
                    "carried a connection ({up} bytes in, {down} bytes out)"
                ))),
                Ok(None) => Ok(None),
                Err(e @ secure::Error::Service(_)) => Err(e.to_string()),
                Err(e) => Err(format!("a connection was cut short: {e}")),
            }
        }
    }
}

/// Serve one request in one of the older demonstration modes.
async fn serve_insecure(
    mut stream: TcpStream,
    cfg: &OriginConfig,
) -> Result<Option<usize>, String> {
    let (
        Mode::Insecure {
            obfs,
            forward_secret,
            context,
        },
        Service::Reply(prefix),
    ) = (&cfg.mode, &cfg.service)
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
    let reply = reply_to(&request, prefix);
    match session.as_mut() {
        Some(s) => s.send(&mut stream, &reply).await,
        None => write_frame_obfuscated(&mut stream, obfs.as_ref(), &reply).await,
    }
    .map_err(|e| format!("reply failed: {e}"))?;
    Ok(Some(request.len()))
}

fn reply_to(request: &[u8], prefix: &str) -> Vec<u8> {
    [prefix.as_bytes(), b": ", request].concat()
}
