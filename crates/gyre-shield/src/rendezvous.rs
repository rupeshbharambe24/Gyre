//! **Rendezvous origin-hiding**, optionally behind an **admission gate**.
//!
//! The origin of a protected service publishes *no* inbound address. Instead it dials
//! *out* to a rendezvous relay and waits there behind a shared cookie. A client dials
//! the same relay with the same cookie, and the relay **splices** the two connections,
//! copying opaque bytes between them until they close.
//!
//! A peer may say which [`Side`] it is. Then the relay joins it only to the other side, so any
//! number of clients and origins can use one cookie at once: each kind waits in line for the
//! other. The relay tells both when they are joined ([`joined`]), and until then they say
//! nothing. That lets it notice when someone gives up waiting.
//!
//! The relay is a meeting point, not a middlebox. The origin only ever makes an *outbound*
//! connection, so clients and the public never learn where it is. The relay does see the
//! address each side dials from. This module does not encrypt: it copies what it is given, so
//! the two ends must encrypt for themselves, as `gyre-cli`'s programs do.
//!
//! ## The admission gate — what makes the relay a real L7 defence
//!
//! A bare rendezvous relay accepts any connection and parks it, so a flood of connections
//! exhausts its memory and slots for free. [`RendezvousRelay::guarded`] puts the
//! [`Admission`](crate::admission::Admission) protocol in front of **every** connection:
//! before a peer may park or splice, the relay makes it solve a **server-issued, expiring,
//! single-use** proof-of-work whose difficulty rises with how full the relay is. The relay
//! verifies each admission in one HMAC plus one hash; the attacker pays the whole cost.
//!
//! The parking map is also **bounded** to a capacity, and so is the number of spliced sessions.
//! How full the fuller of the two is sets the load. So a flood that fills the relay makes the
//! puzzle about 500 times harder and then is refused outright — while a legitimate client at
//! low load pays the ~256-hash floor, which is microseconds.
//!
//! ## Honest ceilings
//!
//! - This prices **application-layer** admission. It does **nothing** against a volumetric
//!   L3/L4 flood that saturates the link before this code runs — that is capacity (anycast
//!   scrubbing), which Gyre neither has nor claims (**D22**).
//! - The relay matches parties by whatever bytes they present, and takes no view on who they
//!   are. The **hijack race is closed at the client/origin layer** (`gyre-cli`'s
//!   `rendezvous_id_for` and `secure`): the relay sees only a one-way HMAC of the real cookie,
//!   and the parties prove themselves to each other inside TLS 1.3, so learning the
//!   relay-visible value does not let an attacker take the session. A leaked cookie does let
//!   a thief in as a client, but not as the origin.
//! - Parked streams are bounded both by count (`capacity`) and by age: a background reaper
//!   evicts any stream that has waited longer than `parked_ttl` without a peer, so a patient
//!   attacker cannot hold the map full with admitted-but-idle parks.
//! - Sessions are bounded by count (`max_splices`) and by age (`splice_timeout`). That protects
//!   the relay and the sessions it already carries, not its availability: whoever pays for
//!   every place keeps new clients out until those sessions end.

use std::future::Future;
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gyre_net::{prepare_session, read_frame, write_frame};
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::admission::{Admission, Challenge, Denied, CHALLENGE_LEN};
use crate::effort::EffortController;
use crate::meeting::Waiting;
use crate::pow::TAG_SHA256;
use crate::token::{Issuer, Token, OUTPUT_LEN, SEED_LEN};
use crate::Solution;

/// A rendezvous cookie: the shared identifier two parties use to find each other.
pub type Cookie = Vec<u8>;

pub use crate::meeting::Side;

/// Admission-response modes: the first byte of a client's response selects how it authorizes,
/// and which [`Side`] it is.
const MODE_POW: u8 = 0x01;
const MODE_TOKEN: u8 = 0x02;

/// What the relay sends to a peer that stated its side, once it has been joined to another.
const JOINED: u8 = 0x01;

/// The largest puzzle difficulty a *client* will accept from a relay before refusing to solve.
///
/// An honest relay never asks for more than `difficulty_for_load`'s 20-bit ceiling; this leaves
/// a little headroom. The cap is the client's protection against a **malicious relay** (now
/// reachable in a pool) that hands out an absurd or unsolvable difficulty: SHA-256 tops out at
/// 256 leading zero bits, so any value above that loops forever, and even ~40 bits is
/// effectively forever. Without this a bad relay could pin a client CPU core with one frame.
const MAX_ACCEPTED_DIFFICULTY: u32 = 24;

/// The largest proof a client may present on the wire. A SHA-256 proof is 8 bytes and an
/// Equi-X proof is 24; this leaves generous room for a future algorithm while bounding the
/// allocation the server makes before verifying — a large declared length is either malformed
/// or a memory-amplification probe, so it is refused rather than allocated.
const MAX_PROOF_LEN: usize = 64;

/// Errors from the rendezvous relay or dialing.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("transport: {0}")]
    Net(#[from] gyre_net::Error),
    #[error("peer connected without sending a cookie")]
    NoCookie,
    /// The peer failed the admission gate.
    #[error("admission denied: {0}")]
    Admission(#[from] Denied),
    /// The peer's admission response was too short to contain a challenge and a nonce.
    #[error("malformed admission response")]
    MalformedAdmission,
    /// The peer did not complete the admission handshake within the deadline (slowloris).
    #[error("admission handshake timed out")]
    HandshakeTimeout,
    /// The peer presented a cookie longer than the configured maximum.
    #[error("cookie exceeds the maximum length")]
    CookieTooLong,
    /// The relay is already holding `capacity` parked connections.
    #[error("relay at capacity")]
    AtCapacity,
    /// Somebody was there to meet, but the relay is already carrying `max_splices` sessions.
    #[error("relay is carrying as many sessions as it can")]
    TooManySplices,
    /// The relay is already processing `max_inflight` admission handshakes.
    #[error("too many in-flight handshakes")]
    TooManyInflight,
    /// The peer's admission response began with an unrecognised mode byte.
    #[error("unknown admission mode")]
    UnknownAdmissionMode,
    /// The peer presented a capability token but this relay was not given a verifier.
    #[error("this relay does not accept capability tokens")]
    TokensNotAccepted,
    /// The capability token was invalid or already spent.
    #[error("capability token rejected (invalid or already spent)")]
    TokenRejected,
}

/// Convenience alias for results from this module.
pub type Result<T> = std::result::Result<T, Error>;

/// Configuration for an admission-gated relay.
#[derive(Clone, Copy, Debug)]
pub struct RelayConfig {
    /// Maximum number of simultaneously parked connections. Bounds memory. The fuller this or
    /// `max_splices` is, the harder the puzzle.
    pub capacity: usize,
    /// How long an issued admission challenge stays valid.
    pub ttl: Duration,
    /// How long the relay will wait for a connection to complete the admission handshake
    /// before dropping it. This is the **slowloris** bound: without it, a peer that opens a
    /// connection and then never sends its solution pins a task and a socket indefinitely.
    /// It must comfortably exceed a legitimate client's worst-case solve-plus-round-trip.
    pub handshake_timeout: Duration,
    /// The largest cookie the relay will accept. The cookie is otherwise bounded only by the
    /// 1 MiB frame limit, which would let a full parking map cost `capacity × 1 MiB`. A tight
    /// cap (cookies are short identifiers) removes that memory-amplification vector.
    pub max_cookie_len: usize,
    /// The maximum number of admission handshakes in progress at once. `handshake_timeout`
    /// bounds each handshake's *duration*; this bounds their *count*, so a flood of
    /// connections that each stall for the full timeout cannot pin an unbounded number of
    /// tasks and sockets. Excess connections are dropped immediately at accept.
    pub max_inflight: usize,
    /// How long a parked (admitted, waiting-for-peer) stream may sit unmet before the relay
    /// evicts it. `capacity` bounds how *many* slots exist; this bounds how *long* one is
    /// held, so a patient attacker who solves the puzzle and parks on every cookie cannot
    /// hold the map — and the load signal it drives — full indefinitely. Must exceed a
    /// legitimate peer's realistic arrival latency.
    pub parked_ttl: Duration,
    /// The window over which the effort controller measures the admission-attempt *rate*.
    pub effort_window: Duration,
    /// Admission attempts per `effort_window` at or below which the relay is calm. Above it,
    /// the effort controller raises difficulty even for a flood that never parks.
    pub effort_target_per_window: u32,
    /// The maximum lifetime of a spliced session. Once two peers are glued together the copy
    /// is bounded by *neither* `capacity` nor `parked_ttl` (the map entry is gone), so without
    /// this an attacker could pay the floor PoW twice, splice a pair to itself, send nothing,
    /// and hold both sockets forever. This is a **total** cap, not an idle timer, so set it
    /// above a legitimate session's expected duration.
    pub splice_timeout: Duration,
    /// The maximum number of spliced sessions at once. Each holds two sockets and some memory.
    /// `splice_timeout` bounds how *long* a session lasts; this bounds how *many* there are.
    /// When it is reached, a peer that could be joined is refused, and the one it would have met
    /// goes on waiting.
    pub max_splices: usize,
}

/// A rendezvous relay: splices two connections that present the same cookie.
///
/// Created with [`RendezvousRelay::new`] it is **unguarded** — the plain origin-hiding
/// meeting point. Created with [`RendezvousRelay::guarded`] every connection must pass the
/// admission gate first.
#[derive(Clone)]
pub struct RendezvousRelay {
    waiting: Arc<Mutex<Waiting<TcpStream>>>,
    gate: Option<Arc<Mutex<Admission>>>,
    /// Bounds the number of admission handshakes in progress. `None` on an unguarded relay.
    inflight: Option<Arc<Semaphore>>,
    /// One permit for each session that may still be joined.
    splices: Arc<Semaphore>,
    /// Verifies capability tokens for the skip-PoW fast path. `None` means tokens are not
    /// accepted and every client must solve the puzzle.
    verifier: Option<Arc<Mutex<Issuer>>>,
    /// Rate-aware effort controller: raises difficulty for a flood that never parks. `None` on
    /// an unguarded relay.
    effort: Option<Arc<Mutex<EffortController>>>,
    /// Cumulative connections the relay handled successfully (origin parked or pair spliced).
    /// Observability only — never a control signal.
    admitted: Arc<AtomicU64>,
    /// Cumulative connections refused or failed (unsolved PoW, slowloris, over-capacity, …).
    refused: Arc<AtomicU64>,
    config: RelayConfig,
    start: Instant,
}

/// A point-in-time snapshot of a relay's observable state — what a status dashboard reads.
/// Pure observability; reading it never changes the relay's behaviour.
#[derive(Debug, Clone, Copy)]
pub struct RelayStats {
    /// Whether the admission gate is active (`false` for a plain origin-hiding relay).
    pub guarded: bool,
    /// Maximum simultaneously parked connections (the load-signal denominator).
    pub capacity: usize,
    /// Maximum concurrent admission handshakes.
    pub max_inflight: usize,
    /// Connections currently parked, waiting for a peer.
    pub parked: usize,
    /// Cumulative successful admissions (origin parks + spliced pairs).
    pub admitted: u64,
    /// Cumulative refusals/failures.
    pub refused: u64,
    /// Maximum simultaneous spliced sessions.
    pub max_splices: usize,
    /// Sessions being carried now.
    pub spliced: usize,
    /// Current rate-aware effort load in `[0, 1]`.
    pub effort_load: f64,
    /// Seconds since the relay started.
    pub uptime_secs: u64,
}

impl Default for RendezvousRelay {
    fn default() -> Self {
        Self {
            waiting: Arc::default(),
            gate: None,
            inflight: None,
            splices: Arc::new(Semaphore::new(permits(usize::MAX))),
            verifier: None,
            effort: None,
            admitted: Arc::new(AtomicU64::new(0)),
            refused: Arc::new(AtomicU64::new(0)),
            config: RelayConfig::unbounded(),
            start: Instant::now(),
        }
    }
}

impl RendezvousRelay {
    /// An **unguarded** relay: any connection may park or splice. Origin-hiding only, with
    /// no admission gate and no bounds — the plain meeting point.
    pub fn new() -> Self {
        Self::default()
    }

    /// An **admission-gated** relay. Every connection must solve a load-scaled, single-use,
    /// server-issued puzzle before it can park or splice; the parking map is bounded to
    /// `config.capacity`; handshakes are bounded in both duration (`handshake_timeout`) and
    /// count (`max_inflight`); and cookies are length-capped. This is the configuration that
    /// makes the relay a real L7 gate.
    pub fn guarded(config: RelayConfig) -> Self {
        Self::guarded_inner(config, TAG_SHA256, None)
    }

    /// A guarded relay that prices admission with a **chosen puzzle algorithm** — e.g.
    /// [`pow::TAG_EQUIX`](crate::pow::TAG_EQUIX) for the memory-hard puzzle. The algorithm is
    /// bound into every challenge, and clients solve whatever the challenge names. If the build
    /// cannot verify that algorithm (an Equi-X relay without the crate's `equix` feature), every
    /// admission fails closed — so an operator selecting Equi-X must build with the feature.
    pub fn guarded_with_algorithm(config: RelayConfig, algorithm: u8) -> Self {
        Self::guarded_inner(config, algorithm, None)
    }

    /// Shared construction for the guarded variants, so a new bound cannot be added to one
    /// and forgotten on the others.
    fn guarded_inner(
        config: RelayConfig,
        algorithm: u8,
        verifier: Option<Arc<Mutex<Issuer>>>,
    ) -> Self {
        Self {
            waiting: Arc::default(),
            gate: Some(Arc::new(Mutex::new(Admission::with_algorithm(
                config.ttl, algorithm,
            )))),
            inflight: Some(Arc::new(Semaphore::new(config.max_inflight))),
            splices: Arc::new(Semaphore::new(permits(config.max_splices))),
            verifier,
            effort: Some(Arc::new(Mutex::new(EffortController::new(
                config.effort_window,
                config.effort_target_per_window,
            )))),
            admitted: Arc::new(AtomicU64::new(0)),
            refused: Arc::new(AtomicU64::new(0)),
            config,
            start: Instant::now(),
        }
    }

    /// A guarded relay that **also accepts capability tokens** as a skip-PoW fast path. A
    /// pre-authorized client that holds a valid, unspent token (earned from `issuer`) redeems
    /// it in place of solving the puzzle — the Privacy-Pass model. Everyone else still pays
    /// the PoW. This is what makes the *Authorization* dimension do real work: the token now
    /// gates admission rather than being minted and discarded.
    ///
    /// The `issuer` is shared (redemption mutates its single-use spent set), so one operator
    /// runs both the token issuer and this relay.
    pub fn guarded_with_tokens(config: RelayConfig, issuer: Arc<Mutex<Issuer>>) -> Self {
        Self::guarded_inner(config, TAG_SHA256, Some(issuer))
    }

    /// The effort controller's current suggested load in `[0, 1]`, or `0.0` on an unguarded
    /// relay. Diagnostic — lets an operator watch the rate-driven pressure rise and fall.
    pub fn effort_load(&self) -> f64 {
        match &self.effort {
            Some(e) => e
                .lock()
                .expect("effort controller not poisoned")
                .load(self.start.elapsed()),
            None => 0.0,
        }
    }

    /// How many connections are currently parked. Diagnostic — lets a caller watch the
    /// bound hold under load.
    pub fn parked(&self) -> usize {
        self.waiting
            .lock()
            .expect("rendezvous map not poisoned")
            .len()
    }

    /// How many sessions are being carried right now. Diagnostic, like [`parked`](Self::parked).
    pub fn spliced(&self) -> usize {
        permits(self.config.max_splices) - self.splices.available_permits()
    }

    /// A snapshot of the relay's observable state, for a status dashboard or heartbeat.
    /// Observability only — reading it never affects admission.
    pub fn stats(&self) -> RelayStats {
        RelayStats {
            guarded: self.gate.is_some(),
            capacity: self.config.capacity,
            max_inflight: self.config.max_inflight,
            parked: self.parked(),
            admitted: self.admitted.load(Ordering::Relaxed),
            refused: self.refused.load(Ordering::Relaxed),
            max_splices: self.config.max_splices,
            spliced: self.spliced(),
            effort_load: self.effort_load(),
            uptime_secs: self.start.elapsed().as_secs(),
        }
    }

    /// Serve forever on `listener`, splicing matched pairs.
    pub async fn serve(self, listener: TcpListener) -> Result<()> {
        // On a guarded relay, sweep stale parks in the background. The sweep runs at half the
        // TTL, so a parked stream lives at most ~1.5×`parked_ttl` before eviction.
        if self.gate.is_some() {
            let waiting = self.waiting.clone();
            let parked_ttl = self.config.parked_ttl;
            let period = (parked_ttl / 2).max(Duration::from_millis(10));
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(period);
                loop {
                    ticker.tick().await;
                    let reaped = waiting
                        .lock()
                        .expect("rendezvous map not poisoned")
                        .sweep(parked_ttl, is_open);
                    if reaped > 0 {
                        eprintln!("[rendezvous] reaped {reaped} stale or closed stream(s)");
                    }
                }
            });
        }

        loop {
            let stream = next_connection(|| listener.accept()).await;

            // Bound concurrent handshakes: take a permit before spawning, and drop the
            // connection immediately if the gate is already saturated. The permit is held
            // only for the handshake window (dropped in `handle` before park/splice), so
            // long-lived spliced sessions do not consume handshake slots.
            let permit = match &self.inflight {
                Some(sem) => match sem.clone().try_acquire_owned() {
                    Ok(p) => Some(p),
                    Err(_) => {
                        self.refused.fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "[rendezvous] connection refused: {}",
                            Error::TooManyInflight
                        );
                        continue;
                    }
                },
                None => None,
            };

            let relay = self.clone();
            let admitted = relay.admitted.clone();
            let refused = relay.refused.clone();
            tokio::spawn(async move {
                match handle(relay, permit, stream).await {
                    Ok(()) => {
                        admitted.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        refused.fetch_add(1, Ordering::Relaxed);
                        eprintln!("[rendezvous] connection refused: {e}");
                    }
                }
            });
        }
    }
}

impl RelayConfig {
    /// The unguarded configuration: no admission bounds at all. Used by the plain relay.
    fn unbounded() -> Self {
        Self {
            capacity: usize::MAX,
            ttl: Duration::from_secs(30),
            handshake_timeout: Duration::from_secs(10),
            max_cookie_len: usize::MAX,
            max_inflight: usize::MAX,
            parked_ttl: Duration::from_secs(3600),
            effort_window: Duration::from_secs(1),
            effort_target_per_window: u32::MAX,
            splice_timeout: Duration::from_secs(86_400),
            max_splices: usize::MAX,
        }
    }
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            capacity: 1024,
            ttl: Duration::from_secs(30),
            handshake_timeout: Duration::from_secs(10),
            max_cookie_len: 128,
            max_inflight: 256,
            parked_ttl: Duration::from_secs(60),
            effort_window: Duration::from_secs(1),
            effort_target_per_window: 200,
            splice_timeout: Duration::from_secs(300),
            max_splices: 1024,
        }
    }
}

/// Accept the next connection. An error is never a reason to stop, because that would cut every
/// session the relay is carrying.
async fn next_connection<F>(accept: impl Fn() -> F) -> TcpStream
where
    F: Future<Output = std::io::Result<(TcpStream, SocketAddr)>>,
{
    use std::io::ErrorKind::{ConnectionAborted, ConnectionReset};
    loop {
        match accept().await {
            Ok((stream, _peer)) => return stream,
            // A peer that hung up before it was accepted. Anyone can cause this, so it must not
            // slow the relay down either.
            Err(e) if matches!(e.kind(), ConnectionAborted | ConnectionReset) => {}
            // Usually too many open files, which needs some to close.
            Err(e) => {
                eprintln!("[rendezvous] could not accept a connection: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// How full something is, in `[0, 1]`: parked connections or sessions, over their limit.
fn load_of(count: usize, limit: usize) -> f64 {
    if limit == 0 || limit == usize::MAX {
        return 0.0;
    }
    (count as f64 / limit as f64).min(1.0)
}

/// The number of permits for `limit`. A semaphore panics if it is given more than it can hold.
fn permits(limit: usize) -> usize {
    limit.min(Semaphore::MAX_PERMITS)
}

/// Run the admission handshake as the server. Returns the cookie carried in the peer's
/// authenticated response, or an error that denies the connection.
///
/// The relay always offers a PoW challenge first; the peer's response begins with a mode byte
/// choosing how it authorizes — [`MODE_POW`] (solve the puzzle) or [`MODE_TOKEN`] (redeem a
/// capability token, if this relay accepts them).
async fn admit(
    relay: &RendezvousRelay,
    gate: &Mutex<Admission>,
    stream: &mut TcpStream,
) -> Result<(Cookie, Side)> {
    // Price the challenge by the *strongest* of three load signals, so any can raise it:
    //  - parking occupancy, which reacts to a flood that fills the map,
    //  - session occupancy, which reacts to a flood that joins itself to itself, and
    //  - the admission-attempt rate, which reacts to a flood that does neither.
    // Issuing is still stateless (the effort controller is O(1) state, not per-challenge).
    let config = relay.config;
    let now = relay.start.elapsed();

    // NOTE: capacity is enforced only at *park* time (in `handle`), never here. `admit` runs
    // before the cookie is known, so it cannot yet tell a *parker* (needs a slot) from a
    // *splicer* (frees one). An earlier version refused here at `parked >= capacity`, which
    // deadlocked the relay at the capacity boundary: every waiting client that had come to
    // *pick up* a parked origin was turned away, so the map never drained. So do not gate here.
    //
    // Occupancy's contribution to difficulty is capped below the ceiling so that even a full
    // relay stays quick to splice through; the AIMD rate controller supplies the top of the
    // range for an actual flood, and the hard bound is the park-time capacity refusal.
    let occupancy_load = load_of(relay.parked(), config.capacity)
        .max(load_of(relay.spliced(), config.max_splices))
        .min(0.75);
    let rate_load = match &relay.effort {
        Some(e) => {
            let mut e = e.lock().expect("effort controller not poisoned");
            e.record_attempt(now);
            e.load(now)
        }
        None => 0.0,
    };
    let load = occupancy_load.max(rate_load);
    let challenge = gate.lock().expect("gate not poisoned").issue(now, load);
    write_frame(stream, &challenge.to_bytes()).await?;

    let resp = read_frame(stream).await?.ok_or(Error::NoCookie)?;
    let (&first, body) = resp.split_first().ok_or(Error::MalformedAdmission)?;
    let (side, mode) = Side::split_from(first).ok_or(Error::UnknownAdmissionMode)?;
    match mode {
        MODE_POW => {
            // body = challenge ‖ proof_len(u16 BE) ‖ proof ‖ cookie.
            if body.len() < CHALLENGE_LEN + 2 {
                return Err(Error::MalformedAdmission);
            }
            let proof_len =
                u16::from_be_bytes([body[CHALLENGE_LEN], body[CHALLENGE_LEN + 1]]) as usize;
            // Bound the proof before slicing or allocating it.
            if proof_len > MAX_PROOF_LEN {
                return Err(Error::MalformedAdmission);
            }
            let cookie_start = CHALLENGE_LEN + 2 + proof_len;
            if body.len() < cookie_start {
                return Err(Error::MalformedAdmission);
            }
            // Cap the cookie before allocating it: otherwise the parked map costs up to
            // `capacity × MAX_FRAME`, a memory-amplification vector a valid solver can hit.
            if body.len() - cookie_start > config.max_cookie_len {
                return Err(Error::CookieTooLong);
            }
            let mut challenge_bytes = [0u8; CHALLENGE_LEN];
            challenge_bytes.copy_from_slice(&body[..CHALLENGE_LEN]);
            let returned = Challenge::from_bytes(&challenge_bytes);
            let solution = Solution::new(body[CHALLENGE_LEN + 2..cookie_start].to_vec());
            let cookie = body[cookie_start..].to_vec();

            // Redeem against the *server's own* challenge — a forged, downgraded, expired,
            // unsolved, or replayed admission is refused here.
            gate.lock().expect("gate not poisoned").redeem(
                &returned,
                &solution,
                relay.start.elapsed(),
            )?;
            Ok((cookie, side))
        }
        MODE_TOKEN => {
            // body = token seed ‖ token output ‖ cookie. The fast path for a pre-authorized
            // client: redeem a valid, unspent capability token in place of solving the puzzle.
            let verifier = relay.verifier.as_ref().ok_or(Error::TokensNotAccepted)?;
            const TOKEN_LEN: usize = SEED_LEN + OUTPUT_LEN;
            if body.len() < TOKEN_LEN {
                return Err(Error::MalformedAdmission);
            }
            if body.len() - TOKEN_LEN > config.max_cookie_len {
                return Err(Error::CookieTooLong);
            }
            let mut seed = [0u8; SEED_LEN];
            seed.copy_from_slice(&body[..SEED_LEN]);
            let mut output = [0u8; OUTPUT_LEN];
            output.copy_from_slice(&body[SEED_LEN..TOKEN_LEN]);
            let token = Token { seed, output };
            let cookie = body[TOKEN_LEN..].to_vec();

            // `redeem` is valid-**and**-unspent-once, so a token authorizes exactly one
            // admission — a stolen or replayed token is refused.
            if !verifier.lock().expect("issuer not poisoned").redeem(&token) {
                return Err(Error::TokenRejected);
            }
            Ok((cookie, side))
        }
        _ => Err(Error::UnknownAdmissionMode),
    }
}

/// Handle one accepted connection. Takes the whole relay (its fields are all `Arc`/`Copy`, so
/// a clone is cheap) rather than a long argument list.
async fn handle(
    relay: RendezvousRelay,
    permit: Option<OwnedSemaphorePermit>,
    mut stream: TcpStream,
) -> Result<()> {
    prepare_session(&stream);

    // Gate first (if configured), then the cookie logic is identical for both relays.
    //
    // The whole gated handshake is bounded by `handshake_timeout`. Without this deadline a
    // peer that connects, receives the challenge, and then stalls would hold this task and
    // socket forever — the classic slowloris. The bound covers the challenge write and the
    // response read, so a stalled peer is dropped rather than accumulated.
    let arrival = match &relay.gate {
        Some(gate) => {
            let handshake = admit(&relay, gate, &mut stream);
            match tokio::time::timeout(relay.config.handshake_timeout, handshake).await {
                Ok(result) => result,
                Err(_elapsed) => Err(Error::HandshakeTimeout),
            }
        }
        None => match read_frame(&mut stream).await {
            Ok(Some(cookie)) => Ok((cookie, Side::Unstated)),
            Ok(None) => Err(Error::NoCookie),
            Err(e) => Err(e.into()),
        },
    };
    // The handshake is over: release the in-flight permit now, before the (unbounded-in-time)
    // park/splice phase, so an established session never holds a handshake slot.
    drop(permit);
    let (cookie, side) = arrival?;

    // Meet whoever is waiting, or wait. One lock covers both, so that two peers arriving at
    // the same moment cannot miss each other.
    let ((mut peer, peer_side), slot) = {
        let mut waiting = relay.waiting.lock().expect("rendezvous map not poisoned");
        // A session needs a slot. Without one, refuse only a peer that could be joined now, and
        // leave the one it would meet in its place. Waiting takes no slot.
        let met = match relay.splices.clone().try_acquire_owned() {
            Ok(slot) => waiting
                .take(&cookie, side, is_open)
                .map(|peer| (peer, slot)),
            Err(_) if waiting.has_someone_for(&cookie, side, is_open) => {
                return Err(Error::TooManySplices)
            }
            Err(_) => None,
        };
        match met {
            Some(met) => met,
            None => {
                // Nobody to meet: wait, but never past capacity, so a flood cannot grow the
                // map without bound even if it solves every puzzle. Peers that have left do not
                // count.
                if waiting.len() >= relay.config.capacity {
                    waiting.sweep(relay.config.parked_ttl, is_open);
                }
                if waiting.len() >= relay.config.capacity {
                    return Err(Error::AtCapacity);
                }
                waiting.park(cookie, side, stream);
                return Ok(());
            }
        }
    };

    // Tell both that somebody is there, then glue the two together and copy opaque bytes both
    // ways, but bound the splice's lifetime so an idle-but-open pair cannot keep its slot
    // forever. However it ends, both were admitted, so it is not a refusal.
    let splice = async {
        for (stream, side) in [(&mut stream, side), (&mut peer, peer_side)] {
            if side != Side::Unstated {
                stream.write_all(&[JOINED]).await?;
            }
        }
        copy_bidirectional(&mut stream, &mut peer).await
    };
    let _ = tokio::time::timeout(relay.config.splice_timeout, splice).await;
    // Before the connections close, so that whoever sees the end finds the slot free.
    drop(slot);
    Ok(())
}

/// Whether a waiting peer is still there. One that has closed its sending side counts as gone.
///
/// One that has sent something counts as there, even if it has left since, because what it sent
/// hides the end. Peers that state their side send nothing while they wait.
fn is_open(stream: &TcpStream) -> bool {
    match socket2::SockRef::from(stream).peek(&mut [MaybeUninit::uninit()]) {
        Ok(received) => received > 0,
        Err(e) => e.kind() == std::io::ErrorKind::WouldBlock,
    }
}

/// Dial an **unguarded** rendezvous relay at `rp` and present `cookie`.
///
/// Both the origin (dialing *out*, so it never publishes an inbound address) and the
/// client use this; whoever arrives second is spliced to the first.
pub async fn dial(rp: SocketAddr, cookie: &[u8]) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(rp).await?;
    write_frame(&mut stream, cookie).await?;
    Ok(stream)
}

/// [`dial_admitted_as`] without stating a side.
pub async fn dial_admitted(rp: SocketAddr, cookie: &[u8]) -> Result<TcpStream> {
    dial_admitted_as(rp, cookie, Side::Unstated).await
}

/// Dial an **admission-gated** relay: read its challenge, solve the puzzle, and present the
/// solution together with the cookie and the `side` to be met as. Returns the connected stream
/// once the response is sent. If a side was stated, wait for [`joined`] before using it.
///
/// The proof-of-work solve is CPU-bound, so it runs on a blocking thread rather than
/// stalling the async runtime.
pub async fn dial_admitted_as(rp: SocketAddr, cookie: &[u8], side: Side) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(rp).await?;

    // Receive the server's challenge.
    let challenge_bytes = read_frame(&mut stream).await?.ok_or(Error::NoCookie)?;
    let arr: [u8; CHALLENGE_LEN] = challenge_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::MalformedAdmission)?;
    let challenge = Challenge::from_bytes(&arr);

    // Refuse an absurd difficulty before committing CPU to it. A malicious relay could
    // otherwise send an unsolvable difficulty (SHA-256 caps at 256 leading zero bits) and make
    // `solve()` loop forever — pinning a client thread that outlives the caller's timeout.
    if challenge.difficulty_bits() > MAX_ACCEPTED_DIFFICULTY {
        return Err(Error::MalformedAdmission);
    }

    // Solve it off the runtime, using the challenge's own (authenticated) algorithm. `None`
    // means this build cannot solve that algorithm (e.g. an Equi-X challenge without the
    // `equix` feature) — fail cleanly rather than send a proof the server will reject.
    let solution = tokio::task::spawn_blocking(move || challenge.solve())
        .await
        .expect("solve task panicked")
        .ok_or(Error::MalformedAdmission)?;

    // Respond: MODE_POW and side ‖ challenge ‖ proof_len(u16 BE) ‖ proof ‖ cookie.
    let proof_len = u16::try_from(solution.proof.len()).map_err(|_| Error::MalformedAdmission)?;
    let mut resp = Vec::with_capacity(1 + CHALLENGE_LEN + 2 + solution.proof.len() + cookie.len());
    resp.push(side.add_to(MODE_POW));
    resp.extend_from_slice(&arr);
    resp.extend_from_slice(&proof_len.to_be_bytes());
    resp.extend_from_slice(&solution.proof);
    resp.extend_from_slice(cookie);
    write_frame(&mut stream, &resp).await?;
    prepare_session(&stream);
    Ok(stream)
}

/// Wait for the relay to say that this connection has been joined to a peer of the other side.
/// `false` means that the relay closed it instead: it was refused, or waited too long.
///
/// This is only the relay's word. Who the peer is has to be checked by other means.
pub async fn joined(stream: &mut TcpStream) -> Result<bool> {
    let mut said = [0u8; 1];
    match stream.read(&mut said).await? {
        0 => Ok(false),
        _ if said == [JOINED] => Ok(true),
        _ => Err(Error::MalformedAdmission),
    }
}

/// Dial a **token-accepting** guarded relay and present a capability `token` in place of
/// solving the puzzle — the skip-PoW fast path for a pre-authorized client. The relay still
/// sends a challenge first (which is ignored) and redeems the token; a valid, unspent token
/// authorizes exactly one admission.
pub async fn dial_with_token(rp: SocketAddr, cookie: &[u8], token: &Token) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(rp).await?;

    // Drain the server's challenge frame; a token client does not solve it.
    let _challenge = read_frame(&mut stream).await?.ok_or(Error::NoCookie)?;

    // Respond: MODE_TOKEN ‖ seed ‖ output ‖ cookie.
    let mut resp = Vec::with_capacity(1 + SEED_LEN + OUTPUT_LEN + cookie.len());
    resp.push(MODE_TOKEN);
    resp.extend_from_slice(&token.seed);
    resp.extend_from_slice(&token.output);
    resp.extend_from_slice(cookie);
    write_frame(&mut stream, &resp).await?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn origin_dials_out_and_a_client_reaches_it_via_the_meeting_point() {
        // The unguarded relay: pure origin-hiding.
        let rp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rp_addr = rp_listener.local_addr().unwrap();
        tokio::spawn(RendezvousRelay::new().serve(rp_listener));

        let cookie = b"a shared rendezvous cookie".to_vec();

        let origin_cookie = cookie.clone();
        let origin = tokio::spawn(async move {
            let mut stream = dial(rp_addr, &origin_cookie).await.unwrap();
            let request = read_frame(&mut stream).await.unwrap().unwrap();
            let mut response = b"origin answers: ".to_vec();
            response.extend_from_slice(&request);
            write_frame(&mut stream, &response).await.unwrap();
        });

        let mut client = dial(rp_addr, &cookie).await.unwrap();
        write_frame(&mut client, b"hello origin").await.unwrap();
        let response = read_frame(&mut client).await.unwrap().unwrap();

        assert_eq!(response, b"origin answers: hello origin");
        origin.await.unwrap();
    }

    #[tokio::test]
    async fn errors_while_accepting_do_not_stop_the_relay() {
        use std::io::{Error, ErrorKind};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();

        let errors = Mutex::new(vec![
            Error::other("too many open files"),
            Error::from(ErrorKind::ConnectionReset),
            Error::from(ErrorKind::ConnectionAborted),
        ]);
        let accept = || async {
            let next = errors.lock().unwrap().pop();
            match next {
                Some(error) => Err(error),
                None => listener.accept().await,
            }
        };
        let accepted = tokio::time::timeout(Duration::from_secs(5), next_connection(accept))
            .await
            .expect("it must get past the errors");
        assert_eq!(accepted.peer_addr().unwrap(), client.local_addr().unwrap());
        assert!(errors.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_guarded_relay_admits_a_client_that_solves_the_puzzle() {
        let rp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rp_addr = rp_listener.local_addr().unwrap();
        tokio::spawn(RendezvousRelay::guarded(RelayConfig::default()).serve(rp_listener));

        let cookie = b"guarded cookie".to_vec();

        let origin_cookie = cookie.clone();
        let origin = tokio::spawn(async move {
            let mut stream = dial_admitted(rp_addr, &origin_cookie).await.unwrap();
            let request = read_frame(&mut stream).await.unwrap().unwrap();
            let mut response = b"pong: ".to_vec();
            response.extend_from_slice(&request);
            write_frame(&mut stream, &response).await.unwrap();
        });

        // Give the origin a moment to park.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut client = dial_admitted(rp_addr, &cookie).await.unwrap();
        write_frame(&mut client, b"ping").await.unwrap();
        let response = read_frame(&mut client).await.unwrap().unwrap();

        assert_eq!(
            response, b"pong: ping",
            "an admitted client reaches the origin"
        );
        origin.await.unwrap();
    }

    #[cfg(feature = "equix")]
    #[tokio::test]
    async fn a_memory_hard_relay_admits_a_client_over_real_sockets() {
        // The full live path with the memory-hard puzzle: a relay built for Equi-X issues
        // Equi-X challenges, and the parking origin and the client both solve them over real
        // sockets via `dial_admitted` — which dispatches on the challenge's own algorithm, so
        // the same client code handles either puzzle with no special-casing.
        let rp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rp_addr = rp_listener.local_addr().unwrap();
        tokio::spawn(
            RendezvousRelay::guarded_with_algorithm(RelayConfig::default(), crate::pow::TAG_EQUIX)
                .serve(rp_listener),
        );

        let cookie = b"equix cookie".to_vec();
        let origin_cookie = cookie.clone();
        let origin = tokio::spawn(async move {
            let mut stream = dial_admitted(rp_addr, &origin_cookie).await.unwrap();
            let request = read_frame(&mut stream).await.unwrap().unwrap();
            let mut response = b"pong: ".to_vec();
            response.extend_from_slice(&request);
            write_frame(&mut stream, &response).await.unwrap();
        });

        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut client = dial_admitted(rp_addr, &cookie).await.unwrap();
        write_frame(&mut client, b"ping").await.unwrap();
        let response = read_frame(&mut client).await.unwrap().unwrap();
        assert_eq!(
            response, b"pong: ping",
            "an Equi-X-admitted client reaches the origin over real sockets"
        );
        origin.await.unwrap();
    }

    #[tokio::test]
    async fn a_guarded_relay_refuses_a_connection_that_skips_the_puzzle() {
        let rp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rp_addr = rp_listener.local_addr().unwrap();
        tokio::spawn(RendezvousRelay::guarded(RelayConfig::default()).serve(rp_listener));

        // An attacker that ignores the admission protocol: connect and immediately send a
        // cookie, as the *unguarded* dial would. The server issues a challenge (ignored),
        // then reads this frame, cannot parse a challenge+nonce out of it, and drops the
        // connection. The attacker sees EOF, never a splice.
        let mut attacker = TcpStream::connect(rp_addr).await.unwrap();
        write_frame(&mut attacker, b"no proof of work here")
            .await
            .unwrap();
        // Drain the server's challenge frame (if it arrived) then confirm the connection is
        // closed rather than serving us.
        let _ = read_frame(&mut attacker).await; // the challenge, or EOF
                                                 // Bounded: a refused connection is closed (read resolves to None) quickly; a wrongly
                                                 // admitted one would park and this read would block, so a timeout is a test failure.
        let after = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut attacker)).await;
        assert!(
            matches!(after, Ok(Ok(None)) | Ok(Err(_))),
            "the relay must drop a peer that does not solve the puzzle, not serve or park it"
        );
    }

    #[tokio::test]
    async fn a_guarded_relay_refuses_a_well_formed_admission_that_fails_redeem() {
        // The attacker speaks the protocol correctly — challenge ‖ nonce ‖ cookie, right
        // lengths — but corrupts the challenge id so its authentication tag no longer
        // verifies. This drives `redeem` specifically (a `Denied::Forged`), not the length
        // guard, so the test fails if the gate is wired without actually calling `redeem`.
        let rp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rp_addr = rp_listener.local_addr().unwrap();
        tokio::spawn(RendezvousRelay::guarded(RelayConfig::default()).serve(rp_listener));

        let mut attacker = TcpStream::connect(rp_addr).await.unwrap();
        let mut challenge_bytes = read_frame(&mut attacker).await.unwrap().unwrap();
        challenge_bytes[0] ^= 0xFF; // corrupt the id → the server's tag will not match

        let mut resp = vec![super::MODE_POW];
        resp.extend_from_slice(&challenge_bytes);
        resp.extend_from_slice(&0u64.to_be_bytes());
        resp.extend_from_slice(b"cookie");
        write_frame(&mut attacker, &resp).await.unwrap();

        // Bounded read: refusal closes the connection promptly; a bypassed `redeem` would
        // park this forged admission and the read would block until the timeout — which the
        // assertion treats as failure, so the test catches a gate wired without redeem.
        let after = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut attacker)).await;
        assert!(
            matches!(after, Ok(Ok(None)) | Ok(Err(_))),
            "a forged (tampered) challenge must be refused by redeem, not admitted or parked"
        );
    }

    #[tokio::test]
    async fn a_guarded_relay_drops_a_slowloris_that_never_finishes_the_handshake() {
        // A slowloris: connect, take the challenge, then never send the solution. Without a
        // handshake deadline this pins a task and socket forever. With one, the relay drops
        // it and the connection closes shortly after the deadline.
        let config = RelayConfig {
            capacity: 8,
            handshake_timeout: Duration::from_millis(300),
            ..RelayConfig::default()
        };
        let rp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rp_addr = rp_listener.local_addr().unwrap();
        tokio::spawn(RendezvousRelay::guarded(config).serve(rp_listener));

        let mut slowloris = TcpStream::connect(rp_addr).await.unwrap();
        let _challenge = read_frame(&mut slowloris).await.unwrap().unwrap();
        // Deliberately send nothing further. The server must drop us after the deadline.
        let after = tokio::time::timeout(Duration::from_secs(3), read_frame(&mut slowloris)).await;
        assert!(
            matches!(after, Ok(Ok(None)) | Ok(Err(_))),
            "a peer that stalls the handshake must be dropped after the deadline, not held"
        );
    }

    #[tokio::test]
    async fn a_guarded_relay_refuses_an_oversized_proof() {
        // A client that declares a huge proof length would force the server to slice/allocate
        // it before verifying. The MAX_PROOF_LEN cap refuses the frame outright.
        let rp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rp_addr = rp_listener.local_addr().unwrap();
        tokio::spawn(RendezvousRelay::guarded(RelayConfig::default()).serve(rp_listener));

        let mut peer = TcpStream::connect(rp_addr).await.unwrap();
        let arr: [u8; CHALLENGE_LEN] = read_frame(&mut peer)
            .await
            .unwrap()
            .unwrap()
            .try_into()
            .unwrap();
        // Well-formed challenge, but a declared proof length past the cap. The server must
        // reject on the declared length *alone*, before it slices or allocates any proof —
        // so this frame need not even carry those bytes.
        let mut resp = vec![super::MODE_POW];
        resp.extend_from_slice(&arr);
        resp.extend_from_slice(&(super::MAX_PROOF_LEN as u16 + 1).to_be_bytes());
        write_frame(&mut peer, &resp).await.unwrap();

        let after = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut peer)).await;
        assert!(
            matches!(after, Ok(Ok(None)) | Ok(Err(_))),
            "a proof longer than the cap must be refused, not allocated and parked"
        );
    }

    #[tokio::test]
    async fn a_guarded_relay_refuses_an_oversized_cookie() {
        // A solver that presents a huge cookie would otherwise cost up to capacity × 1 MiB of
        // parked memory. The cap refuses it even though the proof-of-work is valid.
        let config = RelayConfig {
            max_cookie_len: 32,
            ..RelayConfig::default()
        };
        let rp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rp_addr = rp_listener.local_addr().unwrap();
        tokio::spawn(RendezvousRelay::guarded(config).serve(rp_listener));

        // Solve the challenge honestly, then attach an over-long cookie.
        let mut peer = TcpStream::connect(rp_addr).await.unwrap();
        let arr: [u8; CHALLENGE_LEN] = read_frame(&mut peer)
            .await
            .unwrap()
            .unwrap()
            .try_into()
            .unwrap();
        let challenge = Challenge::from_bytes(&arr);
        let solution = challenge
            .solve()
            .expect("SHA-256 algorithm is always supported");
        let mut resp = vec![super::MODE_POW];
        resp.extend_from_slice(&arr);
        resp.extend_from_slice(&(solution.proof.len() as u16).to_be_bytes());
        resp.extend_from_slice(&solution.proof);
        resp.extend_from_slice(&vec![b'x'; 4096]); // way over the 32-byte cap
        write_frame(&mut peer, &resp).await.unwrap();

        let after = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut peer)).await;
        assert!(
            matches!(after, Ok(Ok(None)) | Ok(Err(_))),
            "an over-long cookie must be refused even with a valid solution"
        );
    }

    #[tokio::test]
    async fn a_guarded_relay_bounds_concurrent_handshakes() {
        // max_inflight = 1: one slow handshake holds the only permit, so a second connection
        // is dropped at accept before it ever receives a challenge — bounding the COUNT of
        // in-flight handshakes, not just each one's duration.
        let config = RelayConfig {
            max_inflight: 1,
            handshake_timeout: Duration::from_secs(5),
            ..RelayConfig::default()
        };
        let rp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rp_addr = rp_listener.local_addr().unwrap();
        let relay = RendezvousRelay::guarded(config);
        tokio::spawn(relay.clone().serve(rp_listener));

        // First connection takes the permit and stalls (never answers the challenge).
        let mut hog = TcpStream::connect(rp_addr).await.unwrap();
        let _challenge = read_frame(&mut hog).await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Second connection: the permit is gone, so it is dropped at accept. It must NOT
        // receive a challenge, and must close quickly — well within the 5s handshake window.
        let mut blocked = TcpStream::connect(rp_addr).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut blocked)).await;
        assert!(
            matches!(got, Ok(Ok(None)) | Ok(Err(_))),
            "with the in-flight permit held, a second handshake must be dropped at accept, \
             not served a challenge"
        );
        // The dashboard must see this refusal too: a flood wide enough to saturate the
        // handshake cap is exactly the one an operator needs the counter to show.
        assert_eq!(
            relay.stats().refused,
            1,
            "a connection dropped at the in-flight cap must count as refused"
        );
    }

    #[tokio::test]
    async fn a_token_relay_admits_a_valid_token_and_refuses_a_replay() {
        use crate::token::{blind, unblind, Issuer};

        // The operator runs the issuer and a token-accepting relay off the same issuer.
        let issuer = Arc::new(Mutex::new(Issuer::new()));

        // A client earns a token: solve an issuance puzzle, mint, unblind. (F14.)
        let token = {
            let mut iss = issuer.lock().unwrap();
            let published = iss.public_key();
            let now = Duration::from_secs(0);
            let (state, blinded) = blind();
            let challenge = iss.issuance_challenge(now);
            let solution = challenge
                .solve()
                .expect("SHA-256 algorithm is always supported");
            let issued = iss.issue(&challenge, &solution, blinded, now).unwrap();
            unblind(state, issued, published).unwrap()
        };

        let relay = RendezvousRelay::guarded_with_tokens(RelayConfig::default(), issuer);
        let rp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rp_addr = rp_listener.local_addr().unwrap();
        tokio::spawn(relay.serve(rp_listener));

        // An origin parks (via the ordinary PoW path); the token-bearing client reaches it.
        let cookie = b"token-cookie".to_vec();
        let origin_cookie = cookie.clone();
        let origin = tokio::spawn(async move {
            let mut s = dial_admitted(rp_addr, &origin_cookie).await.unwrap();
            let req = read_frame(&mut s).await.unwrap().unwrap();
            let mut r = b"pong: ".to_vec();
            r.extend_from_slice(&req);
            write_frame(&mut s, &r).await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut client = dial_with_token(rp_addr, &cookie, &token).await.unwrap();
        write_frame(&mut client, b"ping").await.unwrap();
        let reply = read_frame(&mut client).await.unwrap().unwrap();
        assert_eq!(
            reply, b"pong: ping",
            "a valid token admits without solving the puzzle"
        );
        origin.await.unwrap();

        // The SAME token is single-use: a replay is refused (the relay never splices it).
        let replay = tokio::time::timeout(
            Duration::from_secs(2),
            dial_with_token(rp_addr, &cookie, &token),
        )
        .await;
        if let Ok(Ok(mut s)) = replay {
            // The connection may open, but the relay must not admit it — no reply comes back.
            let _ = write_frame(&mut s, b"ping-again").await;
            let got = tokio::time::timeout(Duration::from_secs(1), read_frame(&mut s)).await;
            assert!(
                matches!(got, Ok(Ok(None)) | Ok(Err(_))),
                "a replayed (already-spent) token must be refused, not admitted"
            );
        }
    }

    #[tokio::test]
    async fn a_guarded_relay_reaps_a_parked_stream_that_is_never_met() {
        // A patient attacker solves the puzzle and parks, but no peer ever arrives. capacity
        // caps how many such squatters fit; parked_ttl caps how long each holds its slot.
        let config = RelayConfig {
            parked_ttl: Duration::from_millis(200),
            ..RelayConfig::default()
        };
        let relay = RendezvousRelay::guarded(config);
        let rp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rp_addr = rp_listener.local_addr().unwrap();
        tokio::spawn(relay.clone().serve(rp_listener));

        // Park an origin and never send it a client.
        let _squatter = dial_admitted(rp_addr, b"unmet-cookie").await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            relay.parked(),
            1,
            "the solved-and-parked stream should occupy a slot"
        );

        // After the TTL (plus the reaper's half-TTL sweep period and margin), the slot is freed.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            relay.parked(),
            0,
            "a parked stream unmet past parked_ttl must be reaped, freeing the slot"
        );
    }

    #[tokio::test]
    async fn a_flood_of_attempts_that_never_park_raises_the_difficulty() {
        // Every probe connects, reads the challenge, and drops — so it makes an admission
        // *attempt* but never parks and never occupies a slot. With an occupancy-only signal
        // the difficulty would stay at the floor; the rate-aware effort controller raises it.
        let config = RelayConfig {
            effort_window: Duration::from_millis(50),
            effort_target_per_window: 2,
            ..RelayConfig::default()
        };
        let rp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rp_addr = rp_listener.local_addr().unwrap();
        let relay = RendezvousRelay::guarded(config);
        tokio::spawn(relay.clone().serve(rp_listener));

        // Read the difficulty the relay offers a fresh connection (which then drops).
        async fn probe_difficulty(addr: std::net::SocketAddr) -> u32 {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let bytes = read_frame(&mut s).await.unwrap().unwrap();
            let arr: [u8; CHALLENGE_LEN] = bytes.as_slice().try_into().unwrap();
            Challenge::from_bytes(&arr).difficulty_bits()
            // drop `s` -> never responds, never parks
        }

        let baseline = probe_difficulty(rp_addr).await;

        // Flood across several windows, each far above the target of 2 attempts/window.
        for _ in 0..6 {
            for _ in 0..10 {
                let _ = probe_difficulty(rp_addr).await;
            }
            tokio::time::sleep(Duration::from_millis(60)).await; // cross a window boundary
        }

        let under_flood = probe_difficulty(rp_addr).await;
        assert!(
            under_flood > baseline,
            "a flood of attempts that never park must raise the difficulty via the rate signal \
             (under flood {under_flood} bits vs baseline {baseline}); effort load = {:.2}",
            relay.effort_load()
        );
    }

    #[tokio::test]
    async fn a_client_refuses_an_absurd_difficulty_from_a_malicious_relay() {
        // A malicious relay (reachable in a pool) sends a challenge with an unsolvable
        // difficulty. The client must refuse it quickly, not loop forever in solve().
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut bytes = [0u8; CHALLENGE_LEN];
            bytes[40..44].copy_from_slice(&200u32.to_be_bytes()); // difficulty far above the cap
            let _ = write_frame(&mut s, &bytes).await;
            tokio::time::sleep(Duration::from_secs(5)).await; // hold the connection open
        });

        let res =
            tokio::time::timeout(Duration::from_secs(2), dial_admitted(addr, b"cookie")).await;
        assert!(
            matches!(res, Ok(Err(Error::MalformedAdmission))),
            "the client must refuse an absurd difficulty rather than solve forever, got {res:?}"
        );
    }

    #[tokio::test]
    async fn a_splicer_is_admitted_even_when_the_relay_is_at_capacity() {
        // Regression for the early-capacity deadlock: at full occupancy a *second arrival* that
        // picks up a parked origin (draining the map) must still be admitted, not refused.
        let config = RelayConfig {
            capacity: 1,
            // A full relay asks for a hard puzzle, which a debug build on a busy machine can
            // take longer than the default limit to solve. This test is not about that limit.
            handshake_timeout: Duration::from_secs(120),
            ..RelayConfig::default()
        };
        let rp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rp_addr = rp_listener.local_addr().unwrap();
        tokio::spawn(RendezvousRelay::guarded(config).serve(rp_listener));

        let cookie = b"same-cookie".to_vec();
        let origin_cookie = cookie.clone();
        let origin = tokio::spawn(async move {
            let mut s = dial_admitted(rp_addr, &origin_cookie).await.unwrap();
            let req = read_frame(&mut s).await.unwrap().unwrap();
            let mut r = b"pong: ".to_vec();
            r.extend_from_slice(&req);
            write_frame(&mut s, &r).await.unwrap();
        });
        // Let the origin park — now parked == 1 == capacity.
        tokio::time::sleep(Duration::from_millis(80)).await;

        // The client shares the cookie, so it should SPLICE (drain), not be refused at capacity.
        let mut client = dial_admitted(rp_addr, &cookie).await.unwrap();
        write_frame(&mut client, b"ping").await.unwrap();
        let reply = read_frame(&mut client).await.unwrap().unwrap();
        assert_eq!(
            reply, b"pong: ping",
            "a splicer must be admitted even at full capacity"
        );
        origin.await.unwrap();
    }

    #[tokio::test]
    async fn a_guarded_relay_never_parks_beyond_capacity() {
        // Capacity 2: the first two distinct-cookie origins park; a third is refused a slot,
        // so a flood cannot grow the map without bound. The over-capacity dial is refused
        // *before* solving (the early check), which is what keeps this fast and non-flaky.
        let config = RelayConfig {
            capacity: 2,
            ..RelayConfig::default()
        };
        let relay = RendezvousRelay::guarded(config);
        let rp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rp_addr = rp_listener.local_addr().unwrap();
        tokio::spawn(relay.clone().serve(rp_listener));

        // Keep the origin streams alive so they stay parked (dropping the client end would let
        // the reaper/close free the slot). The third dial is expected to be refused, so its
        // result is tolerated rather than unwrapped.
        let mut parked_streams = Vec::new();
        for i in 0..3u8 {
            let cookie = vec![b'c', i];
            if let Ok(stream) = dial_admitted(rp_addr, &cookie).await {
                parked_streams.push(stream);
            }
            // small gap so the server processes the park before the next dial
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;

        assert!(
            relay.parked() <= 2,
            "parked = {} must never exceed the capacity of 2",
            relay.parked()
        );
        assert!(
            relay.parked() >= 1,
            "at least the first origin must have parked"
        );
    }
}
