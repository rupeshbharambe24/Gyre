//! **`gyre-rendezvous`** — the guarded rendezvous relay, as a real deployable daemon.
//!
//! This is the productionised inbound shield: a long-running process that runs
//! [`RendezvousRelay::guarded`] on a real socket, so the DoS admission gate runs in the
//! field rather than only inside the `gyre-shield` demo. Origins dial *out* to it and park
//! under an ID made from a cookie; clients dial in with the same ID; the two then talk through
//! TLS that this relay cannot read. Every connection must first solve a
//! server-issued, expiring, single-use, load-scaled proof-of-work before it can park or
//! splice, and the relay bounds parked count, session count and duration, in-flight handshake
//! count, handshake duration, and cookie length.
//!
//! ```text
//! gyre-rendezvous --listen 0.0.0.0:9500 \
//!                 --capacity 1024 --max-splices 1024 --max-inflight 256 \
//!                 --ttl-secs 30 --handshake-timeout-secs 10 --max-cookie-len 128 \
//!                 --stats-secs 5
//! ```
//!
//! **Honest ceilings (see `docs/DOS.md`):** this is L7 admission pricing plus origin-hiding.
//! It does nothing against a volumetric L3/L4 flood (put a scrubber in front — decision D22),
//! and the default puzzle is SHA-256 (`--pow equix` is memory-hard, in builds that enable it). What it *does* do is refuse an application-layer connection
//! flood while admitting clients that pay the work — deployable today.

use std::process::ExitCode;
use std::time::Duration;

use gyre_cli::{flag, flag_or, limit_from_args};
use gyre_shield::rendezvous::{RelayConfig, RendezvousRelay};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let listen = flag(&args, "--listen").unwrap_or_else(|| "0.0.0.0:9500".to_string());

    // Every numeric flag fails loudly if present-but-unparseable, rather than silently
    // serving at a default the operator did not choose.
    let config = match build_config(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("gyre-rendezvous: {e}");
            return ExitCode::FAILURE;
        }
    };
    let stats_secs = match flag_or::<u64>(&args, "--stats-secs", 0) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("gyre-rendezvous: {e}");
            return ExitCode::FAILURE;
        }
    };
    let (algorithm, algo_name) = match resolve_algorithm(&args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("gyre-rendezvous: {e}");
            return ExitCode::FAILURE;
        }
    };

    let listener = match TcpListener::bind(&listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("gyre-rendezvous: cannot bind {listen}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let bound = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(listen);
    println!("gyre-rendezvous guarded relay listening on {bound}");
    println!(
        "  admission gate: {algo_name} PoW per connection · capacity {} · max-splices {} · max-inflight {} · \
         handshake-timeout {:?} · challenge-ttl {:?} · max-cookie {} B",
        config.capacity,
        config.max_splices,
        config.max_inflight,
        config.handshake_timeout,
        config.ttl,
        config.max_cookie_len
    );
    println!("  ceilings: no volumetric L3/L4 defence (put a scrubber in front, D22); cookie is a bearer secret");

    let relay = RendezvousRelay::guarded_with_algorithm(config, algorithm);

    // Optional live web dashboard. `--dashboard` with no value defaults to 127.0.0.1:9600
    // (loopback — it is observability, not a public endpoint, unless you point it elsewhere).
    if args.iter().any(|a| a == "--dashboard") {
        let dash_str = flag(&args, "--dashboard")
            .filter(|v| !v.starts_with("--"))
            .unwrap_or_else(|| "127.0.0.1:9600".to_string());
        match dash_str.parse() {
            Ok(dash_addr) => {
                println!("  dashboard: live stats at http://{dash_str}/");
                let dash_relay = relay.clone();
                let name = algo_name.to_string();
                tokio::spawn(async move {
                    if let Err(e) =
                        gyre_cli::dashboard::serve_dashboard(dash_relay, dash_addr, name).await
                    {
                        eprintln!("gyre-rendezvous: dashboard error: {e}");
                    }
                });
            }
            Err(e) => {
                eprintln!("gyre-rendezvous: bad --dashboard address '{dash_str}': {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    // Optional operator heartbeat: report how many connections are parked and how many sessions
    // are open, so a deployment can watch the bounds hold under load without attaching a debugger.
    if stats_secs > 0 {
        let observer = relay.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(stats_secs));
            loop {
                ticker.tick().await;
                println!(
                    "[stats] parked {} / {} · sessions {} / {} · effort load {:.2}",
                    observer.parked(),
                    config.capacity,
                    observer.spliced(),
                    config.max_splices,
                    observer.effort_load()
                );
            }
        });
    }

    // Serves until killed; a supervisor (systemd, the demo script, Shadow) decides when.
    if let Err(e) = relay.serve(listener).await {
        eprintln!("gyre-rendezvous: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Resolve the admission puzzle algorithm from `--pow` (default `sha256`).
///
/// Selecting `equix` (the memory-hard puzzle) requires this binary to have been built with
/// `--features equix`. Otherwise the gate would issue Equi-X challenges that nothing in this
/// build can solve or verify — every admission would fail closed, refusing honest clients too —
/// so we refuse loudly at startup instead of serving a gate that admits no one.
fn resolve_algorithm(args: &[String]) -> Result<(u8, &'static str), String> {
    match flag(args, "--pow").as_deref().unwrap_or("sha256") {
        "sha256" => Ok((gyre_shield::pow::TAG_SHA256, "SHA-256")),
        "equix" => {
            #[cfg(feature = "equix")]
            let resolved = Ok((gyre_shield::pow::TAG_EQUIX, "Equi-X (memory-hard)"));
            #[cfg(not(feature = "equix"))]
            let resolved = Err(
                "--pow equix requires building with `--features equix` (memory-hard puzzle; \
                 pulls in the LGPL-3.0 equix/hashx crates)"
                    .to_string(),
            );
            resolved
        }
        other => Err(format!(
            "unknown --pow value '{other}' (expected 'sha256' or 'equix')"
        )),
    }
}

/// Assemble the relay config from flags, defaulting to [`RelayConfig::default`]'s bounds.
fn build_config(args: &[String]) -> Result<RelayConfig, String> {
    let d = RelayConfig::default();
    Ok(RelayConfig {
        capacity: flag_or(args, "--capacity", d.capacity)?,
        max_inflight: flag_or(args, "--max-inflight", d.max_inflight)?,
        max_cookie_len: flag_or(args, "--max-cookie-len", d.max_cookie_len)?,
        ttl: Duration::from_secs(flag_or(args, "--ttl-secs", d.ttl.as_secs())?),
        handshake_timeout: Duration::from_secs(flag_or(
            args,
            "--handshake-timeout-secs",
            d.handshake_timeout.as_secs(),
        )?),
        parked_ttl: Duration::from_secs(flag_or(
            args,
            "--parked-ttl-secs",
            d.parked_ttl.as_secs(),
        )?),
        effort_window: d.effort_window,
        effort_target_per_window: flag_or(args, "--effort-target", d.effort_target_per_window)?,
        splice_timeout: std::time::Duration::from_secs(flag_or(
            args,
            "--splice-timeout-secs",
            d.splice_timeout.as_secs(),
        )?),
        max_splices: limit_from_args(args, "--max-splices", d.max_splices)?,
    })
}
