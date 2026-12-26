# Encrypting traffic through the rendezvous relay

Status: **built 2026-12-26** (approved the same day). Tracks issue #23.

## Why

A Shield relay joins a client to a hidden origin. It should not be able to read what they
say. Today that depends on the flags used:

| Mode | What the relay gets |
|---|---|
| default, `--obfs …`, `--forward-secret` | The cookie itself, so it can read or decrypt everything |
| `--auth` | A one-way ID made from the cookie, and encrypted messages |

`--auth` is better but has two faults. Its cipher is assembled by hand from HMAC, which
D11 forbids. And its session key is computed from the cookie plus two values sent in the
clear, so anyone who records traffic and later learns the cookie can decrypt it.

## Goal

`gyre-reach` and `gyre-origin` talk through TLS 1.3 that ends only at those two programs. It
is on by default. A test shows the relay forwarding bytes that do not contain the message.

## How it works

1. **Meeting.** Both sides send the relay the per-relay ID that `--auth` uses today. The
   cookie itself is never sent, in any mode.
2. **TLS.** Once the relay joins them, the client starts a TLS 1.3 handshake with the
   origin. The client accepts exactly one certificate: the one whose SHA-256 fingerprint it
   was given. The relay cannot pose as the origin without the origin's private key.
3. **Client proof.** Inside TLS, the client sends
   `HMAC(cookie, label ‖ TLS exporter value)`. The exporter value is unique to that
   connection, so a proof cannot be replayed on another. The origin drops anyone who fails.
4. **Messages.** The request and reply use the existing length-prefixed frames inside TLS.

### Keys

- The origin creates one key and self-signed certificate **per relay** on first run, saves
  them in `--key-dir`, and reuses them after a restart. Files are owner-only on Unix.
- **Why per relay:** any relay can connect to a parked origin and see its certificate. With
  one shared certificate, colluding relays could tell they serve the same origin, which the
  per-relay IDs exist to prevent.
- On startup the origin prints one address per relay to give to clients:
  `--rendezvous 203.0.113.7:9500/<fingerprint>`.
- The fingerprint is not secret, but it must reach the client by a channel the relay does
  not control. The cookie is already shared that way.

### Settings

- TLS 1.3 only, with session resumption and early data off. Every connection gets a fresh key
  exchange, and no ticket lets a relay recognise a returning client.
- The server name field is not sent.
- The handshake and proof must finish within 10 seconds of the first byte.

### Crypto backend

Use `aws-lc-rs` for `rustls` instead of `ring`. `rustls` deprecated `ring` in 0.23.48 because
it has no post-quantum key exchange. That matters here because a relay can record traffic
now and wait. The cost is a larger C library in the build. QUIC in `gyre-net` moves too, so
the project has one TLS backend.

Not yet checked: that `aws-lc-rs` builds on the Windows PC. That is the first step. If it does
not, stay on `ring` and state the post-quantum limit in the docs.

## What the relay still learns

Both IP addresses, when they connect, how much they send, the per-relay ID, and that they use
TLS. It can also drop or delay connections. A relay that guesses a weak cookie can connect
as a client, but cannot read other clients' traffic or pose as the origin.

Colluding relays can still link an origin that dials them all from the same IP address.
Per-relay keys only avoid giving them a second, permanent way to do it.

## Changes to the command line

| Flag | After |
|---|---|
| *(none)* | Encrypted. The client refuses to start if an address has no fingerprint |
| `--auth` | Accepted, with a note that it is now always on |
| `--insecure-no-tls` | New. Required for the older demo modes below |
| `--obfs`, `--forward-secret`, `--context` | Work only with `--insecure-no-tls` |

This breaks compatibility: client and origin must be updated together.

## Approaches considered

- **TLS 1.3 with a pinned certificate (chosen).** `rustls` is already in the project and was
  audited in 2020. A leaked cookie does not let a thief pose as the origin. Costs one
  fingerprint per relay for clients to copy.
- **Noise with the cookie as shared key (`snow`).** Nothing extra to copy, but a leaked cookie
  lets a thief pose as the origin. New library, audited in 2024.
- **Repairing `--auth`.** Rejected: it would still be our own cryptography (D11).

## Code

- `gyre-net`: new `tls` module (origin identity, connect, accept). The certificate-pinning
  check moves out of `quic.rs` so both transports share it. New dependency: `tokio-rustls`.
- `gyre-cli`: client proof, key directory, address parsing, both programs. The hand-built
  `authenticate` handshake is deleted.
- `scripts/rendezvous.sh`, README, ARCHITECTURE, DEPLOY and DOS updated to match.
- `gyre-shield` relay code does not change.

## Tests

Each must fail when its protection is removed.

1. A recorder on both sides of a real guarded relay never sees the request, reply or cookie.
   The same recorder **does** see them with `--insecure-no-tls`, which proves it works.
2. The client refuses an origin that knows the cookie but has the wrong key, and sends it
   nothing after the handshake fails.
3. The origin refuses a client that does not know the cookie.
4. A proof copied from one connection is refused on another.
5. Changing one byte in transit breaks the connection and never yields a wrong message.
6. Fingerprints survive a restart and differ between relays.
7. Pool failover still works.

No test can show that old recordings stay safe after a cookie leak. That rests on TLS 1.3's
key exchange, and the docs will say so.

## Added after review

- The origin stops waiting on a silent connection after 2 minutes, because it cannot tell an
  empty relay from a peer that says nothing. A request and its reply get 1 minute.
- Both programs refuse to start without a usable `--cookie`. It used to default to a value in
  the source.
- A key file starts with its fingerprint, so a changed but readable certificate is noticed.
- Key files are separate per service as well as per relay.

## Not included

Carrying a real service's traffic (the origin still only answers with its test reply), hiding
traffic size or timing, disguising TLS from censors, key rotation, and stable relay names for
IDs (#22). The Mixer is untouched.
