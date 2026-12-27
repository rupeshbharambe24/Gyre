# Gyre — DoS / DDoS defense plan

![status: L7 gate deployable](https://img.shields.io/badge/L7%20gate-deployable%20daemon-brightgreen.svg)
![layer: L7 admission](https://img.shields.io/badge/layer-L7%20admission-informational.svg)
![volumetric: out of scope](https://img.shields.io/badge/volumetric%20L3%2FL4-out%20of%20scope%20(D22)-red.svg)

This document says, layer by layer, exactly what Gyre does and does not do against denial of
service — grounded in the code, with every mechanism tagged, and the one boundary that must
never be blurred stated first.

> [!CAUTION]
> **Gyre does not, and cannot, defend against a volumetric L3/L4 flood.** A UDP/ICMP/SYN or
> amplification flood (memcached amplifies ~51,000×) saturates the link, NIC, or kernel
> packet path **before any Gyre code runs** — the CPU spent dropping junk *is* the denial of
> service. Absorbing that is capacity: anycast scrubbing measured in Tbps and PoPs. Gyre
> neither has it nor claims it (decision **D22**). Anything that says otherwise is wrong.
>
> **What Gyre is** is the onion-service model: it **removes the origin as a target** and
> **prices application-layer admission**. It sits *behind* a scrubber and makes that scrubber
> un-bypassable; it never *replaces* one. Read the whole of §1 before pitching this to anyone.

---

## Contents

- [The one-paragraph answer](#the-one-paragraph-answer)
- [1 · L3/L4 volumetric — the hard boundary](#1--l3l4-volumetric--the-hard-boundary)
- [2 · L4 state-exhaustion — SYN flood & slowloris](#2--l4-state-exhaustion--syn-flood--slowloris)
- [3 · L7 application floods — Gyre's strongest layer](#3--l7-application-floods--gyres-strongest-layer)
- [4 · Origin-hiding & target removal](#4--origin-hiding--target-removal)
- [5 · Sybil / registration floods](#5--sybil--registration-floods)
- [6 · Internal amplification & fairness](#6--internal-amplification--fairness)
- [Status legend](#status-legend)
- [Prioritized build roadmap](#prioritized-build-roadmap)
- [How it compares](#how-it-compares)

---

## The one-paragraph answer

> Gyre is an onion-service-style overlay. It removes the origin as a target — the protected
> server dials out and publishes no inbound address, so the most common kill, resolving and
> flooding the origin IP, has nothing to aim at — and it prices application-layer admission
> with a stateless, single-use, load-scaled proof-of-work that the attacker pays and the
> server verifies in one hash. That genuinely defeats L7 connection floods, slowloris on the
> guarded handshake, issue-endpoint and reflection abuse, and replay. What it does **not** do,
> and cannot by physics, is absorb a volumetric L3/L4 flood — that lives behind an anycast
> scrubber and kernel SYN cookies, which are a **prerequisite**, not an add-on. These L7
> defenses now run as a real daemon (`gyre-rendezvous`), not just a demo. Gyre **complements**
> a scrubber and makes it un-bypassable; it never replaces one.

> [!IMPORTANT]
> **Maturity, stated precisely.** The guarded **rendezvous** relay — the L7 admission path all
> of §2–§3 rests on — now ships as a deployable daemon, **`gyre-rendezvous`**, with
> `gyre-origin` and `gyre-reach` as its origin and client. Run `./scripts/rendezvous.sh` to
> see the gate refuse a flood across separate OS processes (observed: a legitimate client
> admitted, 40/40 no-proof connections refused). This is no longer demo-only.
> What remains ungated is a *different* component: the Sphinx **mix** relay (`gyre-relay`),
> which carries the outbound anonymity path, not this inbound DoS one. Gating it is an
> anonymity-path matter, out of scope here.

---

## 1 · L3/L4 volumetric — the hard boundary

**Verdict: `gyre-cannot` — physics (D22).** Attacks: UDP/ICMP flood, SYN flood (bandwidth
variant), reflection/amplification (DNS, NTP, SSDP, CLDAP, memcached).

Gyre's *only* contribution at this layer is topological, not capacity: **origin removal**
(`crates/gyre-shield/src/rendezvous.rs`, BUILT). Because the origin binds no listener and only
dials out, there is no origin IP anywhere in DNS, certs, or routing to flood — which
eliminates the origin-IP-leak / CDN-bypass attack class and makes a front scrubber
**un-bypassable**. That is a *targeting* win. It adds **zero bits of absorption**: the flood
simply lands on the relay instead, which is a real socket on a real link.

**Required pairing (a prerequisite, not an add-on):**

| Layer | Mechanism | Owner |
|---|---|---|
| Transit edge | Anycast scrubbing / DDoS-protected transit (Cloudflare Magic Transit, Akamai Prolexic, AWS Shield Advanced class) | provider |
| Transit edge | Upstream ACLs (block unused reflection vectors), BGP RTBH, Flowspec | transit/ISP |
| Relay host | Kernel SYN cookies — `net.ipv4.tcp_syncookies=1` | one sysctl |
| Source networks | BCP38 source-address validation (out of everyone's hands here) | third parties |

> Gyre's own stateless challenge issue is the **L7 analogue** of a SYN cookie — but it is
> **not a substitute** for the kernel one, because Gyre's code runs one layer above the
> half-open queue.

---

## 2 · L4 state-exhaustion — SYN flood & slowloris

**Verdict: `partial`.** The classic half-open SYN flood is the kernel's job (SYN cookies,
above). The **slowloris** variant — a completed TCP connection that then stalls Gyre's
application-level admission handshake — is squarely Gyre's, and is defended today on the
guarded path.

| Mechanism | Status | Evidence |
|---|---|---|
| Admission handshake timeout (slowloris deadline) | **BUILT** | `RelayConfig.handshake_timeout`; whole `admit()` future wrapped in `tokio::time::timeout`; test `a_guarded_relay_drops_a_slowloris_that_never_finishes_the_handshake` |
| In-flight handshake **count** cap (Semaphore) | **BUILT** | `RelayConfig.max_inflight`; permit taken before spawn, dropped after handshake; test `a_guarded_relay_bounds_concurrent_handshakes` |
| Global cap on **parked** connections | **BUILT** | `RelayConfig.capacity`; `Error::AtCapacity`; test `a_guarded_relay_never_parks_beyond_capacity` |
| Cookie length cap (memory-amplification guard) | **BUILT** | `RelayConfig.max_cookie_len`; test `a_guarded_relay_refuses_an_oversized_cookie` |
| Stateless self-authenticating challenge (SYN-cookie analogue) | **BUILT** | `admission.rs` `issue()` stores nothing; test `issuing_stores_nothing` (10k issues → 0 stored) |
| Spent set bounded by TTL, not traffic | **BUILT** | `admission.rs` prunes on `redeem`; test `the_spent_set_is_bounded_by_ttl_not_by_traffic` |
| Per-frame allocation bound (`MAX_FRAME` = 1 MiB) | **BUILT** | `gyre-net` `read_frame` rejects before allocating |
| Parked-stream **TTL reaper** (evict idle parks by age) | **BUILT** | `RelayConfig.parked_ttl`; background sweep at half-TTL; test `a_guarded_relay_reaps_a_parked_stream_that_is_never_met` |
| Splice lifetime timeout | ✅ done | `RelayConfig.splice_timeout` caps a spliced pair's total lifetime (`--splice-timeout-secs`); a stuck splice can't hold the slot forever. It also cuts honest long connections, so raise it for those |
| Cap on **sessions** carried at once | **BUILT** | `RelayConfig.max_splices` (`--max-splices`, default 1024); `Error::TooManySplices`; tests `a_flood_of_long_sessions_is_bounded`, `whoever_waits_keeps_their_place_while_the_relay_is_full` |
| Clients joined only to origins | **BUILT** | Each peer states its `Side`; same sides wait in line instead of being joined to each other; test `clients_wait_in_line_and_never_meet_each_other` |
| Peers that gave up waiting | **BUILT** | Skipped, and not counted when the relay is full. They stay silent until the relay says they are joined, so that it can tell; tests `a_peer_that_hung_up_while_waiting_is_skipped`, `peers_that_hung_up_do_not_fill_the_relay` |
| Accept errors (too many open files, a peer that resets at once) | **BUILT** | The relay carries on. It used to stop, which cut every session; test `errors_while_accepting_do_not_stop_the_relay` |
| Kernel SYN cookies (half-open flood) | **NEVER** (host) | below `accept()`; OS config |
| Volumetric SYN / link saturation | **NEVER** (D22) | scrubber territory |

> Closed so far: the slowloris **duration** bound, the in-flight **count** bound, the cookie
> length cap, the **parked-TTL reaper**, the **splice lifetime timeout**, and the **session
> count** bound. What remains at
> this layer is host/scrubber territory (kernel SYN cookies, volumetric floods) — outside a
> userland relay's reach by construction.

---

## 3 · L7 application floods — Gyre's strongest layer

**Verdict: `gyre-can-help`.** This is where origin-removal and admission-pricing are genuinely
built, wired, and demonstrated (`cargo run -p gyre-shield` refuses a live 50-connection flood
while admitting a client that solves the puzzle).

**Built:** load-scaled PoW admission (server verifies in one HMAC + one hash while the
attacker pays ~2^bits work); the stateless issue (SYN-cookie) property; anti-replay
single-use; authenticated difficulty (a client cannot downgrade a flood-level puzzle); and the
connection-exhaustion bounds from §2.

**The honest weakness — SHA-256 is not memory-hard.** A GPU/ASIC out-computes an honest mobile
CPU, so under flood the attacker clears the 20-bit puzzle cheaply while real clients suffer —
the asymmetry runs *backwards* against your own users. The fix mirrors **Tor proposal 327**:
a memory-hard function with cheap asymmetric verify (**Equi-X**).

> **Now implemented, opt-in (`gyre-shield::pow`).** The puzzle is behind a `PowAlgorithm` trait
> with two implementations: `Sha256Pow` (the pure-MIT default) and `EquixPow`, built on Tor's
> pure-Rust [`equix`](https://crates.io/crates/equix)/[`hashx`](https://crates.io/crates/hashx)
> crates. Equi-X is a *fixed-cost* memory-hard function, so tunable difficulty is layered on
> exactly as Tor does it — keep solving with a fresh nonce until a solution's hash clears an
> effort target — which keeps the solve→verify asymmetry (verify is one cheap Equi-X check plus
> a hash). Because `equix`/`hashx` are **LGPL-3.0**, it ships behind an opt-in `--features equix`:
> the default build is untouched pure-MIT and never links LGPL; a build that wants memory-hard
> admission enables the feature and accepts LGPL for that build. Both algorithms round-trip under
> test, and an operator selects it on the live gate with `gyre-rendezvous --pow equix` (the
> default gate still issues SHA-256). Even memory-hard PoW only denies *hardware*
> amplification — it does not stop a large enough botnet of ordinary CPUs, and nothing at L7
> touches L3/L4.

The rate-aware **AIMD effort controller is now built** (`gyre-shield::effort`): difficulty is
priced by `max(parking occupancy, session occupancy, admission-attempt rate)`, so a flood that
never successfully parks still raises it — the occupancy-only signal used to leave it at the
floor.

**What the session cap does not do.** It protects the relay and the sessions it already
carries. It does not keep places free for honest clients: whoever takes every place keeps new
clients out until `splice_timeout` ends those sessions, and can then do it again. Pricing by
session occupancy makes that about 170 times dearer, but with the default 1,024 places it is still
only about 90 million SHA-256 hashes, a second or two on one core. What helps is more relays
(`--rendezvous` × k), a higher `--max-splices` where the machine allows it, a shorter
`--splice-timeout-secs`, and the Equi-X puzzle. The cap is global, not per source address: all of
an origin's sessions come from one address, and an attacker can have many.

**Still needed:** per-source/per-identity rate limiting (Tor prop-305 analogue, keyed on the
capability token, not raw IP).

**A genuine boundary, not a bug:** the relay splices **opaque bytes** and never parses
requests, so expensive-query abuse *inside* an admitted session is the origin's job (per-request
PoW, quotas, a WAF), not the relay's. Gyre prices *admission*, the same scope as Tor prop-327.

---

## 4 · Origin-hiding & target removal

**Verdict: `gyre-can-help`** — the real structural win a CDN cannot match.

- **BUILT — origin dial-out:** the origin publishes no inbound address, so the single most
  common kill (resolve the origin IP, flood it directly) has no target. A reverse-proxy CDN's
  origin IP routinely leaks (historical DNS, cert SANs, direct-route misconfig) and is flooded
  *around* the scrubber — that is how most "protected" sites actually die. A dial-out origin
  has no back-door address to leak.
- **BUILT — fungible relay:** the relay only pumps opaque bytes, so flooding one leaks nothing
  and takes out only a commodity meeting point. Its *operator* does see the address
  the origin dials from.
- **BUILT (closed set) — MTD ingress hopping:** the ingress is `HMAC(key, window)`, so even the
  relay address can't be pre-aimed by a party without the key.
- **BUILT — multi-relay pool + client failover:** the origin parks on *k* relays under
  distinct per-relay rendezvous IDs; the client fails over to a survivor (`gyre-origin` /
  `gyre-reach` with repeated `--rendezvous`). Flooding one drops it from the pool; denying the
  service requires flooding all *k*, dividing the attacker's per-target volume by *k*. Honest
  limit: dilution is **linear** — each relay still must survive its 1/k share (D22 per relay).
- **BUILT — encrypted, authenticated meetings:** the relay matches on a one-way
  `HMAC(cookie, relay)` and never gets the cookie. The client and origin then run TLS 1.3
  through it: the client checks the origin's pinned key, and proves it knows the cookie with a
  value tied to that connection. A leaked cookie lets a thief in as a client, so rotate it.
- **Not solved — getting in the way:** someone who learns only the relay-visible ID cannot
  read, alter or impersonate, but can stand between clients and the origin. The ID crosses the
  network unencrypted, so anyone on the path can learn it. A pool helps, because clients use
  another relay.
  - *As a client that says nothing:* it holds one of the origin's places on **that relay** (64 by
    default) for 10 seconds. Holding all of them takes about 6 admission puzzles a second.
  - *As a false origin:* a client that is joined to one refuses its key and gives up on that
    relay. Each client turned away costs the attacker one puzzle.
- **What the relay itself learns:** both IP addresses (the origin's too, since it dials in),
  timing, sizes, and the per-relay ID. It can drop or delay connections. It can also test
  guesses at the cookie offline, as can anyone on the path who sees the ID, and a right guess
  lets them in as a client. Use a long random one.

> **Quantified honestly:** origin-hiding takes the cost to hit the *origin* from ~free to
> *impossible — no address exists*, and takes the cost to deny the *service* from flooding one
> known IP to flooding every relay in a *k*-sized, per-window-hopping pool, each still needing
> its own scrubber. A bounded constant-factor targeting win **plus** an absolute origin-survival
> guarantee — a complement to a scrubber, never a replacement.

---

## 5 · Sybil / registration floods

**Verdict: `partial`.** Pricing an identity with a scarce resource (PoW / stake) and the
anonymous capability token both exist and are tested — but two honest points:

- Credentials **authorize**; they do not make identities **scarce**. Only a scarce resource
  does. PoW gives *relative* pricing, not *absolute* scarcity — a big enough botnet still pays.
- **Finding F14 — FIXED: issuance is bound to a solved, single-use puzzle.** `Issuer::issue`
  now redeems an issuance challenge before minting (`issuance_challenge` → solve → `issue`), so
  **one solved puzzle authorizes at most one token** and token-count conserves with work-count.
  Before this it was a free, unlimited skip-the-PoW oracle — a Sybil *bypass*. The difficulty is
  the tunable, the binding is the fix. **Library-only today:** the token→skip-PoW branch is built
  and tested (`RendezvousRelay::guarded_with_tokens`), but the `gyre-rendezvous` daemon does not
  enable it, so every client of a deployed relay pays the PoW.

---

## 6 · Internal amplification & fairness

**Verdict: the amplification/reflection surface is genuinely closed; fairness is not.**

- **Closed:** the asymmetry points at the attacker (client pays ~2^bits, server verifies in one
  hash); the issue endpoint is stateless over TCP so it cannot be a reflector; per-frame
  allocation is capped before allocation (`MAX_FRAME`); the spent set is TTL-bounded.
- **Open — no per-source fairness.** The peer address is discarded at `accept()`, so one solver
  can monopolize every slot. This is the per-source rate limiter from §3, and it is the main
  fairness gap.

---

## Status legend

| Tag | Meaning |
|---|---|
| **BUILT** | Implemented, tested, and exercised end-to-end (in the `gyre-shield` demo/test harness) |
| **PARTIAL** | Library exists or works for a closed set, but not fully wired / not deployed |
| **NEEDED** | Design only — not in the code; effort estimated below |
| **NEVER** | Out of scope by physics or by layer (kernel/scrubber territory), D22 |

---

## Prioritized build roadmap

Ordered by what actually unblocks real-world defense, with rough effort. Items marked ✅ were
completed this session.

| # | Item | Effort | Why it matters |
|---|---|---|---|
| 0 | Contract anycast scrubbing + `net.ipv4.tcp_syncookies=1` | ops, ~0 code | The only volumetric answer. A prerequisite; Gyre's origin-hiding makes it un-bypassable |
| ✅ | **Productionize the guarded relay as a deployable daemon** | done | `gyre-rendezvous` + `gyre-origin` + `gyre-reach`; `./scripts/rendezvous.sh` refuses a flood across real processes |
| ✅ | In-flight handshake cap (Semaphore) | done | Bounds the *count* of concurrent handshakes, not just each one's duration |
| ✅ | Slowloris handshake timeout | done | Bounds each handshake's *duration* |
| ✅ | Cookie length cap | done | Removes the `capacity × 1 MiB` parked-map amplification |
| ✅ | Parked-TTL reaper | done | `RelayConfig.parked_ttl` + background sweep; test confirmed to discriminate |
| 3 | Per-source rate limiting | moderate | Deprioritized: blunt per-IP is defeated by spoofing/NAT; F14 delivers the correctly token-keyed version |
| ✅ | Fix **F14** — bind token issuance to a spent admission | done | One solved puzzle → ≤1 token; `Error::Unauthorized` otherwise; test confirmed to discriminate |
| ✅ | Concurrent-splice count cap | done | `RelayConfig.max_splices` bounds how *many* spliced pairs exist at once, as `splice_timeout` bounds how *long* each lives; session occupancy also raises the puzzle. Not an availability guarantee (§3) |
| ✅ | Rate-aware AIMD difficulty controller (prop-327) | done | `gyre-shield::effort`; difficulty = max(parked occupancy, session occupancy, attempt-rate); test confirmed to discriminate |
| ✅ | Memory-hard PoW via pure-Rust `equix`/`hashx` | done, operator-selectable | `gyre-shield::pow`: pluggable `PowAlgorithm` trait, `EquixPow` behind `--features equix` (LGPL isolated); SHA-256 stays the MIT default. Threaded through the live gate **and the daemon** — `gyre-rendezvous --pow equix` runs a memory-hard gate, demonstrated across real processes (a client solves Equi-X and is admitted). Algorithm bound into the challenge tag, fail-closed on unsupported (refuses `--pow equix` loudly if not built with the feature). Adversarially reviewed (0 findings) |
| ✅ | Authenticated cookies | done | Relay matches on `HMAC(cookie, relay)`; TLS 1.3 with a pinned origin key and a per-connection client proof closes the hijack race. Always on |
| ✅ | Multi-relay pool | done | Origin parks on k relays, client fails over; dilutes a relay flood ~linearly by *k* (`--rendezvous` × k) |
| ✅ | Splice lifetime timeout | done | `RelayConfig.splice_timeout` bounds a spliced pair's total lifetime; a stuck splice can't hold a slot forever (`--splice-timeout-secs`) |
| ✅ | Client difficulty cap | done | A client refuses an absurd difficulty from a malicious relay (≤24 bits) instead of spinning forever; origin park dial is time-bounded with backoff |

---

## How it compares

**vs. Cloudflare (Magic Transit / Shield-class).** Gyre loses, unambiguously, on volumetric
absorption (multi-Tbps of scrubbing vs Gyre's zero bits and never), on L7 rate intelligence,
managed rules, bot scoring, and per-request WAF — and it can't even *see* expensive-query abuse
inside an admitted session (it splices opaque bytes). Where Gyre does **not** lose: the
origin-IP-leak / CDN-bypass class. A CDN origin IP routinely leaks and gets flooded around the
scrubber; a dial-out origin has no inbound address to leak. So the honest pitch is not "instead
of Cloudflare" — it is "**Gyre behind Cloudflare makes the scrubber un-bypassable** in a way a
CDN origin can't be." Complement, not replacement.

**vs. Tor onion services.** This is the fair comparison — Gyre is a re-implementation of the
same model (rendezvous, no origin address, PoW admission = prop-327, per-source edge limiting =
prop-305). Gyre now has **Equi-X memory-hard PoW implemented** too (`gyre-shield::pow`, behind an
opt-in feature) **and wired through the live gate** — a relay can be built for Equi-X and admits
Equi-X-solving clients over real sockets. The remaining gap is that Tor runs it *in production* as
the live default, whereas Gyre's default gate issues SHA-256 (Equi-X is opt-in) and only a demo/test
relay selects it so far; Tor also has a *deployed* gated service. Gyre is **at parity or better** on the
stateless-issue / SYN-cookie property, the TTL-bounded spent set, and the VOPRF capability-token
construction — clean and tested, and F14 is now fixed. Bluntly: Gyre is prop-327 / onion-services
minus the production deployment, with the memory-hard puzzle opt-in rather than the default.

---

<sub>Every code claim here is grounded in `crates/gyre-shield` and `crates/gyre-net`; run
`cargo test -p gyre-shield`, `cargo run -p gyre-shield`, and `./scripts/rendezvous.sh` (the
guarded relay refusing a flood across real processes) to reproduce. External figures:
[memcached amplification](https://www.cloudflare.com/learning/ddos/memcached-ddos-attack/),
[Tor onion-service PoW / Equi-X](https://spec.torproject.org/hspow-spec/),
[`equix`](https://crates.io/crates/equix).</sub>
