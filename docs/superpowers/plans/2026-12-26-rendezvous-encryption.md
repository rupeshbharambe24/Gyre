# Rendezvous Encryption Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `gyre-reach` and `gyre-origin` talk through TLS 1.3 that ends only at those two programs, on by default, so a rendezvous relay cannot read what it forwards.

**Architecture:** `gyre-net` gets a `tls` module (identity, pinning, connect, accept) shared with QUIC. `gyre-cli` adds the client's proof that it knows the cookie, a key directory for the origin, relay addresses that carry a fingerprint, and one shared rule for the command-line modes. `gyre-shield` relay code does not change.

**Tech Stack:** Rust 2021, `rustls` 0.23 with `aws-lc-rs`, `tokio-rustls` 0.26, `rcgen` 0.14, `quinn` 0.11.

**Spec:** [docs/superpowers/specs/2026-12-24-rendezvous-encryption-design.md](../specs/2026-12-24-rendezvous-encryption-design.md)

## Global Constraints

- Minimum Rust version 1.88. No hand-built cryptography (D11).
- TLS 1.3 only. Resumption, tickets, early data and the server name field are off.
- The handshake and proof must finish within 10 seconds of the first byte.
- The cookie itself is never sent, in any mode. The relay gets `rendezvous_id_for(cookie, relay)`.
- Client proof: `HMAC(cookie, label ‖ TLS exporter value)`.
- Every security test must fail when its protection is removed.
- `cargo fmt --all` before each commit. On the Windows PC build with `-j 2` and `CARGO_INCREMENTAL=0`; `-j 4` runs it out of memory.

## Decisions the spec left open

- **Key file name:** `<relay address>-<first 8 bytes of the per-relay ID, hex>.pem`, with characters other than letters, digits and `.` replaced by `_`. The ID depends on the cookie, so two services on one relay never share a certificate.
- **Default `--key-dir`:** `gyre-origin-keys` in the current directory, ignored by git.
- **A damaged key file stops the origin.** Making a new key silently would lock out every client.
- **`--auth` with `--insecure-no-tls`** is refused as contradictory.

## Review Focus

1. An old, unencrypted client reaches a new origin: it is rejected at once and the origin serves the next client. (Task 3, Task 5)
2. A truncated or damaged key file: the origin refuses to start, names the file and leaves it alone. (Task 4)
3. A peer connects and then stalls: the origin gives up after 10 seconds, but waiting in the parked state has no such limit. (Task 3)
4. A mistyped fingerprint (short, long, not hex): a clear error before any connection. Capital letters are accepted. (Task 4)
5. Two services using one key directory and one relay get different certificates. (Task 4)

---

### Task 1: Move TLS to `aws-lc-rs`

**Files:** Modify `Cargo.toml`, `crates/gyre-net/src/quic.rs`, `Cargo.lock`. Test: `crates/gyre-net/tests/quic.rs` (existing).

**Interfaces:** Produces `gyre_net::tls::provider() -> Arc<rustls::crypto::CryptoProvider>` (`pub(crate)`, moved in Task 2; it lives in `quic.rs` until then).

- [ ] **Step 1:** In `Cargo.toml` set `quinn` features to `runtime-tokio`, `rustls-aws-lc-rs`; `rustls` to `aws-lc-rs`, `prefer-post-quantum`, `std`; `rcgen` to no defaults plus `aws_lc_rs`, `pem`. Add `tokio-rustls = { version = "0.26", default-features = false }`.
- [ ] **Step 2:** Replace `ring_provider()` in `quic.rs` with `provider()`, returning `rustls::crypto::aws_lc_rs::default_provider()`, without `#[allow(deprecated)]`.
- [ ] **Step 3:** Run `cargo test -p gyre-net --test quic`. Expected: 6 passed. If `aws-lc-rs` does not build on Windows, revert to `ring` and record the post-quantum limit in the docs, as the spec says.
- [ ] **Step 4:** Run `cargo tree -i ring`. Expected: no `ring` in the build. Commit.

### Task 2: `gyre_net::tls`

**Files:** Create `crates/gyre-net/src/tls.rs`, `crates/gyre-net/tests/tls.rs`. Modify `lib.rs`, `quic.rs`, `Cargo.toml` of `gyre-net`.

**Interfaces:** Produces
```rust
pub struct Identity;                       // quic re-exports it as RelayIdentity
impl Identity {
    pub fn generate() -> Result<Self>;
    pub fn fingerprint(&self) -> [u8; 32]; // SHA-256 of the certificate
    pub fn to_pem(&self) -> String;        // certificate, then private key
    pub fn from_pem(pem: &str) -> Result<Self>;
}
pub type TlsStream<S> = tokio_rustls::TlsStream<S>;
pub async fn connect<S>(stream: S, pinned: [u8; 32]) -> Result<TlsStream<S>>;
pub struct Acceptor;                       // Clone
impl Acceptor {
    pub fn new(identity: &Identity) -> Result<Self>;
    pub async fn accept<S>(&self, stream: S) -> Result<TlsStream<S>>;
}
pub fn channel_binding<S>(stream: &TlsStream<S>) -> Result<[u8; 32]>;
```
with `S: AsyncRead + AsyncWrite + Unpin`.

- [ ] **Step 1: Write the failing tests** over `tokio::io::duplex`:
  - `a_frame_round_trips_and_both_ends_agree_on_the_channel_binding`; a second connection has a different binding.
  - `the_key_exchange_is_post_quantum`: `negotiated_key_exchange_group()` is `X25519MLKEM768`.
  - `an_origin_with_the_wrong_key_is_refused`: `connect` fails with an error naming the fingerprint.
  - `a_copied_certificate_without_its_key_is_refused`: `from_pem` of A's certificate with B's key, or `Acceptor::new` on it, fails.
  - `no_session_ticket_is_issued_and_no_server_name_is_sent`: the recorded ClientHello contains neither `gyre` nor `invalid`, and after a full exchange a second `connect` reports `HandshakeKind::Full`.
  - `an_identity_survives_a_pem_round_trip`; `damaged_pem_is_an_error` (empty, truncated, certificate only).
  - `a_flipped_byte_never_yields_a_wrong_message`: flip one byte at sampled offsets in each direction. The receiver gets an error or the exact message, and always an error when the byte is in the message's own record.
- [ ] **Step 2:** Run `cargo test -p gyre-net --test tls`. Expected: does not compile, `tls` missing.
- [ ] **Step 3:** Implement. Move `PinnedFingerprint` and `constant_time_eq` here as `pub(crate)`. Exporter label `EXPERIMENTAL-gyre-channel-binding-v1`, no context, 32 bytes.
- [ ] **Step 4:** Run `cargo test -p gyre-net`. Expected: all pass. Commit.

### Task 3: Client proof

**Files:** Create `crates/gyre-cli/src/secure.rs`. Test: rewrite `crates/gyre-cli/tests/authenticated.rs`.

**Interfaces:** Consumes Task 2. Produces
```rust
pub const HANDSHAKE_TIMEOUT: Duration;     // 10 s
pub enum Error { Net(gyre_net::Error), BadProof, Closed, TimedOut }
pub async fn connect<S>(stream: S, cookie: &[u8], pinned: [u8; 32]) -> Result<TlsStream<S>, Error>;
/// Waits, without limit, for the first byte. `Ok(None)` if the relay closed before one came.
pub async fn accept(stream: TcpStream, acceptor: &Acceptor, cookie: &[u8])
    -> Result<Option<TlsStream<TcpStream>>, Error>;
```

- [ ] **Step 1: Write the failing tests:** `a_client_that_knows_the_cookie_is_accepted_and_messages_flow`; `the_origin_refuses_a_client_with_the_wrong_cookie` (`BadProof`); `a_proof_copied_from_another_connection_is_refused` (`BadProof`); `the_client_sends_nothing_after_refusing_an_origin_with_the_wrong_key` (the impostor knows the cookie, and never receives a frame); `an_unencrypted_client_is_refused_at_once`; `a_peer_that_stalls_is_dropped_after_ten_seconds` (paused clock); `waiting_for_the_first_byte_is_not_limited`; `a_relay_that_closes_first_is_not_an_error`.
- [ ] **Step 2:** Run `cargo test -p gyre-cli --test authenticated`. Expected: does not compile, `secure` missing.
- [ ] **Step 3:** Implement. Label `gyre/client-proof/v1`, compared with `subtle`. Use `TcpStream::peek` for the first byte.
- [ ] **Step 4:** Tests pass. Commit.

### Task 4: Addresses, key directory, modes

**Files:** Create `crates/gyre-cli/src/address.rs`, `keys.rs`, `mode.rs`, with unit tests in each.

**Interfaces:** Produces
```rust
pub struct RelayAddress { pub addr: SocketAddr, pub fingerprint: Option<[u8; 32]> } // FromStr, Display
pub struct OriginKey { pub identity: Identity, pub path: PathBuf, pub created: bool }
pub fn load_or_create(dir: &Path, cookie: &[u8], relay: &SocketAddr) -> Result<OriginKey, String>;
pub enum Mode { Tls, Insecure { obfs: String, forward_secret: bool, context: String } }
pub fn mode_from_args(args: &[String], cookie: &[u8]) -> Result<Mode, String>;
```

- [ ] **Step 1: Write the failing tests.** Address: IPv4 and IPv6, with and without a fingerprint, capitals, `Display` round trip, and errors for 63, 65 and non-hex digits and an empty fingerprint. Keys: same fingerprint on the second call with `created` false; different per relay; different per cookie; damaged file is an error and its bytes are unchanged; mode `0600` on Unix. Modes: default is `Tls`; `--auth` is still `Tls`; each of `--obfs`, `--forward-secret`, `--context` without `--insecure-no-tls` is an error naming that flag; `--auth` with `--insecure-no-tls` is an error; an unknown `--obfs` is an error.
- [ ] **Step 2:** Run `cargo test -p gyre-cli --lib`. Expected: does not compile.
- [ ] **Step 3:** Implement. Write the key to a temporary file in the same directory, then rename it.
- [ ] **Step 4:** Tests pass. Commit.

### Task 5: The two programs

**Files:** Modify `gyre-origin.rs`, `gyre-reach.rs`, `lib.rs` (delete `authenticate`, `AuthError`, `rendezvous_id`), `tests/pool.rs`. Create `crates/gyre-cli/tests/end_to_end.rs`.

**Interfaces:** Consumes Tasks 3 and 4. The origin prints one line per relay containing `--rendezvous <addr>/<fingerprint>`.

- [ ] **Step 1: Write the failing tests**, running the real binaries (`CARGO_BIN_EXE_*`) through a recording proxy in front of an in-process guarded relay:
  - `the_relay_never_sees_the_request_the_reply_or_the_cookie`.
  - `the_recorder_does_see_them_without_tls`: the same recorder finds the request and reply with `--insecure-no-tls`. The cookie is absent here too.
  - `the_client_refuses_to_start_without_a_fingerprint`, and `demo_flags_need_insecure_no_tls`; neither opens a connection.
  - `the_fingerprint_survives_a_restart`.
  - `an_old_client_does_not_stop_the_origin_serving_the_next_one`.
  - Rewrite `pool.rs` on `secure`.
- [ ] **Step 2:** Run them. Expected: FAIL (the recorder sees the request; the client starts without a fingerprint).
- [ ] **Step 3:** Rewrite the programs. `--flood` needs no fingerprint. `--insecure-no-tls` prints a warning in both. After replying, the origin shuts the TLS stream down before parking again.
- [ ] **Step 4:** Run `cargo test -p gyre-cli`. Expected: all pass. Commit.

### Task 6: Scripts and documents

**Files:** `scripts/rendezvous.sh`, `scripts/demo.sh`, `run-gyre.sh`, `run-gyre.command`, `run-gyre.bat`, `.gitignore`, `README.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md`, `docs/DEPLOY.md`, `docs/DOS.md`, the header comment of `crates/gyre-shield/src/rendezvous.rs`, and the spec's status line.

- [ ] **Step 1:** Scripts read the address with its fingerprint from the origin's output and pass it to `gyre-reach`.
- [ ] **Step 2:** Run `./scripts/rendezvous.sh 20`. Expected: a reply, and 20 of 20 flood connections refused.
- [ ] **Step 3:** Documents state what the relay still learns, the breaking change, that TLS 1.3's key exchange (not a test) is what protects old recordings, and that a stolen origin key allows impersonation but not decryption of old traffic.
- [ ] **Step 4:** Commit.

### Task 7: Prove the tests, then review

- [ ] **Step 1:** Remove each protection in turn and confirm the matching test fails: the fingerprint check, the signature check, the proof comparison, the exporter in the proof, the relay ID (send the cookie), TLS in the client and origin. Restore after each.
- [ ] **Step 2:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, `cargo +1.88.0 check --workspace --all-targets --locked`.
- [ ] **Step 3:** Scan `Cargo.lock` for advisories. Expected: the same 4 as before.
- [ ] **Step 4:** Independent review of the whole branch, fix what it finds, push, open the pull request.
