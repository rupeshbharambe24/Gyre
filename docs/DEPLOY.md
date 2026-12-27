# Deploying the Gyre Shield (live)

How to run Gyre's **inbound rotor** — the guarded rendezvous relay + origin-hiding — as a real service
on the public internet. This is the half of Gyre that **works with zero crowd**, so it's the part you
can put live and get value from today.

> [!IMPORTANT]
> **What you can deploy, and what you can't — read this first.**
>
> - ✅ **The Shield (this doc).** Origin-hiding + L7 DoS admission gate. TCP-based, useful to **one**
>   user, honest to run today.
> - ❌ **The Mixer for real anonymity.** The outbound person-anonymity rotor is **only as strong as a
>   real crowd**, which is ~0 at launch. **Do not tell anyone to rely on Gyre for anonymity yet.** The
>   data plane runs, but with no crowd it protects no one — and the crypto is **unaudited** (see
>   [`docs/REVIEW-ASK.md`](REVIEW-ASK.md)). Deploy the Shield; grow toward the Mixer.
>
> **Honest ceilings that still apply** (decision **D22**): the Shield does **nothing** against a
> volumetric L3/L4 flood that saturates your link — that's a scrubber's job. It removes your origin as a
> target and prices L7 requests. Put a scrubber in front if you need volumetric absorption; Gyre
> complements one, it doesn't replace it.

---

## 1 · What "the Shield" gives you

- Your **origin dials out** and parks behind a relay — it binds **no inbound address**, so there's
  nothing for an attacker to find or flood directly.
- Every connection to the relay must solve a **server-issued, expiring, single-use, load-scaled
  proof-of-work** before it can park or splice. A flood of connections that skip it is refused; a client
  that pays the work gets through.
- Bounds that hold under load: capacity cap, in-flight-handshake cap, slowloris timeout, cookie-length
  cap, parked-TTL reaper, splice-lifetime timeout, AIMD rate-adaptive pricing.

---

## 2 · Prerequisites

1. **A reachable host.** The relay is **TCP** (not the library-only QUIC), so it just needs one open TCP
   port the public internet can reach. Options, zero-budget first:
   - **Your own machine with native IPv6** (most home ISPs now give this). Check:
     ```bash
     curl -6 -s https://ifconfig.co    # prints your public IPv6 → you're reachable
     ```
     If that returns an address, you can run the relay on it (open the port in your firewall).
   - **A free TCP tunnel for a demo** (e.g. an `ngrok tcp` endpoint) — fine for showing it off, not for
     a durable service.
   - A small VPS if you ever have one. (There is **no free UDP host** anywhere — but the Shield is TCP,
     so that constraint doesn't bite here; it only blocks the QUIC mixer.)
2. **Rust** (stable, MSRV 1.88) to build, or copy a release binary to the host.

---

## 3 · Build

```bash
git clone https://github.com/rupeshbharambe24/Gyre && cd Gyre

# Default build — pure MIT, SHA-256 admission puzzle:
cargo build --release -p gyre-cli
#   → target/release/gyre-rendezvous, gyre-origin, gyre-reach

# OR, for the memory-hard Equi-X puzzle (narrows a GPU/ASIC attacker's edge).
# NOTE: this pulls in the LGPL-3.0 equix/hashx crates — a licence choice for your build.
cargo build --release -p gyre-cli --features equix
```

## 4 · Run the relay (on the reachable host)

```bash
./target/release/gyre-rendezvous \
  --listen 0.0.0.0:9500 \
  --capacity 1024 \
  --max-splices 1024 \
  --max-inflight 256 \
  --handshake-timeout-secs 10 \
  --ttl-secs 30 \
  --parked-ttl-secs 60 \
  --max-cookie-len 128 \
  --stats-secs 5
# Add --pow equix for the memory-hard gate (requires the --features equix build above).
```

| Flag | What it bounds |
|---|---|
| `--listen` | Address to serve on; use `[::]:9500` for IPv6 |
| `--capacity` | Maximum parked connections. The puzzle gets harder as this fills |
| `--max-splices` | Maximum client connections carried at once (default 1024). The puzzle gets harder as this fills too |
| `--max-inflight` | Concurrent admission handshakes |
| `--handshake-timeout-secs` | Duration of one handshake (the slowloris bound) |
| `--ttl-secs` | Challenge lifetime |
| `--parked-ttl-secs` | How long a park may wait without meeting a peer |
| `--max-cookie-len` | Cookie size, in bytes |
| `--splice-timeout-secs` | Total time one client connection may last, busy or not (default 300) |
| `--stats-secs` | Heartbeat interval: parked count, open sessions and effort load |

**Raise `--splice-timeout-secs` if your service needs long connections.** At the default, a
download or an SSH session is cut after 5 minutes. A higher value lets each stranger who solves
the puzzles hold two of the relay's sockets for longer. An idle connection to a machine that has
disappeared is ended after about 4 minutes, whatever the limit is.

**Set `--max-splices` to what the machine can carry.** At the limit, further clients are refused
until a session ends. Each session uses two sockets and, while idle, about 20 KiB of the relay's
memory. The operating system's buffers come on top, and grow when a session is busy. The process
must be allowed to open at least 2 × `--max-splices` + `--capacity` + `--max-inflight` files, which
is 3,328 with the defaults. Many Linux systems allow 1,024 unless told otherwise, as section 5 does.

The banner states the algorithm and the ceilings. `--pow equix` **refuses to start** unless the binary
was built with `--features equix` (otherwise the gate would reject everyone — fail-closed by design).

## 5 · Run as a service (systemd)

`/etc/systemd/system/gyre-rendezvous.service`:
```ini
[Unit]
Description=Gyre guarded rendezvous relay (inbound shield)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/opt/gyre/gyre-rendezvous --listen [::]:9500 --capacity 1024 --max-splices 1024 --max-inflight 256 --stats-secs 30
Restart=on-failure
RestartSec=2
# Hardening — the relay needs no special privileges and touches no disk.
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
MemoryMax=512M
# At least 2 x --max-splices + --capacity + --max-inflight, or the relay runs out first.
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```
```bash
sudo systemctl daemon-reload && sudo systemctl enable --now gyre-rendezvous
journalctl -u gyre-rendezvous -f
```

## 6 · Connect your service through it

On the machine that runs your actual service (the **origin** — it never exposes an inbound port),
start `gyre-origin` next to it. `--forward` is the service's own address, here a web server that
listens only on this machine:
```bash
./target/release/gyre-origin \
  --rendezvous <relay-host>:9500 \
  --cookie "a-long-random-shared-secret" \
  --forward 127.0.0.1:8080 \
  --key-dir /var/lib/gyre-origin
# Park across several relays for flood-dilution: repeat --rendezvous host:port.
# It prints one address per relay to give to clients:
#   clients use: --rendezvous <relay-host>:9500/<fingerprint>
```

`<relay-host>` is an IP address. The client and the origin must write it the same way.

Give clients that address and the **same cookie**, by a channel the relay does not control. On
the client's machine:
```bash
./target/release/gyre-reach \
  --rendezvous <relay-host>:9500/<fingerprint> \
  --cookie "a-long-random-shared-secret" \
  --listen 127.0.0.1:8000
```

Now `http://127.0.0.1:8000` on the client's machine is the web server on the origin's machine.
Any TCP service works the same way, such as SSH or a database. To check only that the origin can
be reached, use `--message ping` instead of `--listen`.

Three things to know first:

- **Your service sees every client as coming from the origin's own machine.** If it trusts local
  connections, for example with an admin page that needs no password from `127.0.0.1`, it will
  trust everyone who has the cookie. Turn that off, or do not forward to it.
- **Any program on the client's machine can use the `--listen` address**, without knowing the
  cookie. Keep it on `127.0.0.1`. On any other address, other machines may be able to use it too,
  and the client prints a warning.
- **Long connections are cut** at the relay's `--splice-timeout-secs` (section 4). Programs see a
  reset, never a normal end, so half a download does not look complete.

The origin serves up to 64 clients at once on each relay (`--max-connections`). Further clients
wait at the relay until one leaves, or until they give up after `--attempt-timeout-secs`
(default 8).

On first run the origin makes a private key for each relay in `--key-dir` (default:
`gyre-origin-keys` in the current directory) and reuses it after a restart. **Back this
directory up and keep it private**, and never put it inside a folder that your service shows to
clients. If a key is lost, the origin gets a new fingerprint and
every client needs the new address. The files are readable only by their owner on Linux and
macOS; on Windows they get the permissions of the folder, so choose a private one.

Traffic is encrypted from the client to the origin with TLS 1.3, so the relay cannot read
it. The client refuses to start without a fingerprint, because without one the relay could
pose as the origin. **Update the relay, the origin and the clients together**: older versions
cannot talk to newer ones.

Verify the gate refuses a flood (no proof-of-work):
```bash
./target/release/gyre-reach --rendezvous <relay-host>:9500 --flood 50
# → all 50 refused; the relay's --stats-secs heartbeat shows parked stays bounded.
```

## 7 · Operational posture — the honest knobs

- **The cookie is the clients' password.** Anyone who learns it can reach the origin. Use a long
  random value (`openssl rand -hex 32`), share it out-of-band, rotate it. Both programs refuse to
  start without one. The relay never receives it, but the
  relay and anyone on the network path can test guesses offline, so a short one is not safe. Changing the cookie also changes the
  fingerprints, so give clients the new address too.
- **The key directory is the origin's identity.** Whoever copies it can pose as the origin. They
  cannot decrypt traffic recorded earlier.
- **The relay still sees metadata.** Both IP addresses, timing and sizes. It cannot read content.
- **SHA-256 is the default puzzle.** It's ASIC/GPU-friendly, so a hardware attacker clears it faster than
  an honest phone. Use `--pow equix` (memory-hard) if that matters for your threat model.
- **No volumetric defense.** A flood that saturates the link wins before the puzzle is read. Front it
  with a scrubber if you need that; Gyre's job is removing the target and pricing L7.
- **The Sphinx mix relay is separate** and remains ungated — this doc is only about the inbound Shield.

## 8 · Abuse & legal — decide your posture before you publish

Running infrastructure that hides origins and relays traffic has real-world and legal implications. Have
a clear, written stance *before* you invite others:
- **State the intended use** (defensive origin-hiding / your own services / authorized research) and what
  you will not knowingly host.
- **Relay operators forward opaque bytes** — know your jurisdiction's posture on that (Tor's relay
  legal-FAQ precedents are a useful reference point).
- Add an **abuse contact** and a takedown/response process. Your `SECURITY.md` already covers vuln
  reporting; add an abuse path too.

## 9 · Smoke-test checklist

- [ ] `curl -6 -s https://ifconfig.co` (or your public IPv4/tunnel) confirms the host is reachable.
- [ ] Relay starts; banner shows the algorithm + `capacity`.
- [ ] `gyre-origin` parks (relay heartbeat shows parked ≥ 1; normally 4 for each origin).
- [ ] `gyre-reach --message ping` gets an answer **across the public internet** (not localhost).
- [ ] With `--listen`, your service opens in its usual program through the local address.
- [ ] `gyre-reach --flood 50` is fully refused and parked stays bounded.
- [ ] (If used) `--pow equix` refuses to start on a non-`--features equix` build.
