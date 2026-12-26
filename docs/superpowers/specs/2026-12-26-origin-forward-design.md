# Carrying a real service through the rendezvous relay

Status: **in progress, 2026-12-26**. Builds on the encrypted tunnel (issue #23).

## Why

The Shield is the half of Gyre that is useful to one person today, but `gyre-origin` can only
answer with a test reply. To protect anything, it has to carry a real service's connections.

## Goal

```text
gyre-origin --rendezvous R --cookie C --forward 127.0.0.1:8080      # next to the service
gyre-reach  --rendezvous R/<fingerprint> --cookie C --listen 127.0.0.1:8000
```

Any TCP program that connects to `127.0.0.1:8000` on the client's machine reaches the service
on the origin's machine. The service opens no public port, and the relay cannot read it.

## What has to change first

Two things that a test reply never exposed:

1. **The relay joins any two connections with the same ID.** Two clients that arrive together
   are joined to each other, and both fail. A browser opens several connections at once.
2. **The origin serves one client at a time on each relay.** One open connection would block
   everyone else.

## How it works

### Meeting

- A peer tells the relay which side it is, **origin** or **client**, when it is admitted. The
  relay only joins opposite sides. It could already tell them apart from the TLS handshake,
  so it learns nothing new.
- Several peers of one side may wait under one ID. The longest-waiting one is met first. All
  of them count towards the relay's existing capacity limit.
- The relay sends one byte to both when it joins them. Until then they send nothing, so the relay
  can see when a waiting peer has hung up, and skips it. Without this, an origin that returns
  after an outage would first have to work through every client that had given up.
- That byte also tells the origin when somebody is there, so a stranger who says nothing can be
  dropped after 10 seconds rather than 2 minutes.
- The origin keeps up to 4 connections waiting on each relay, and replaces each one as soon as
  a client arrives. `--max-connections` (default 64) limits how many it serves at once on each
  relay; further clients wait at the relay.

### Carrying a connection

One local connection is one tunnel: its own admission puzzle, TLS session and client proof.

1. After its proof, the client sends an opening frame that asks for a connection.
2. The origin connects to the service, and answers with a one-byte frame: ready, or service
   unreachable. It contacts the service only after the client has proved itself.
3. From then on both programs copy bytes in both directions. When one direction ends, the
   other keeps going, as with an ordinary connection.
4. **If the tunnel is cut, the local connection is reset rather than closed.** A relay can
   always cut a connection. It must not be able to make half a download look complete.

An origin with `--forward` answers an ordinary `--message` with a short explanation. A client
with `--listen` that meets an origin without `--forward` says so.

### Command line

| Program | Flag | Meaning |
|---|---|---|
| origin | `--forward host:port` | Connect clients to this service. Not with `--reply` |
| origin | `--max-connections N` | Clients served at once on each relay. Default 64 |
| client | `--listen ip:port` | Accept local connections here. Not with `--message` or `--flood` |

Both need TLS, so neither works with `--insecure-no-tls`. The client warns if `--listen` is
not a loopback address, because anyone who can reach it uses the client's cookie.

## Limits to state in the docs

- **The relay's time limit applies to each connection.** It is 5 minutes in total by default,
  which cuts long downloads and SSH sessions. The relay's operator can raise it with
  `--splice-timeout-secs`.
- **The service sees every client as coming from the origin's machine.** Anything that trusts
  local connections will trust everyone who has the cookie.
- **TCP only.** Each new connection costs one puzzle and a few extra round trips.
- Someone who learns the relay ID can still get in the way, as a silent client or a false origin.
  Holding all of the origin's places takes about 6 puzzles a second. It used to take one puzzle
  every 2 minutes.
- Relays must be updated too: an old relay refuses peers that state their side.

## Approaches considered

- **State the side to the relay (chosen).** Clients can never be joined to each other, and
  waiting clients form a queue. Changes the relay's wire format by one value and one byte, and
  costs clients up to one more round trip to the relay.
- **Let clients retry.** No relay change. But when many arrive together most of them fail each
  round, and every retry costs a puzzle and raises the relay's difficulty for everyone.
- **One tunnel per client, shared by all its connections.** Fewer puzzles and faster
  connections, but it needs another library, one cut drops everything, and different clients
  would still collide. It could be added later on top of this.

## Tests

Each must fail when its protection is removed.

1. Two clients under one ID are never joined; each gets its own origin, in order of arrival.
2. Several origins wait under one ID. Capacity counts them all. A dead one is skipped.
3. A real TCP service answers through the real programs and relay: large transfers both ways,
   20 connections at once, a service that speaks first, and one direction ending early.
4. The recorder at the relay never sees what was carried.
5. A cut tunnel resets the local connection.
6. An open connection does not block the next. `--max-connections` holds.
7. A client that fails its proof never causes a connection to the service.
8. A stopped service is reported to the client, and works once it is back.
9. Mismatched programs and contradictory flags give a clear error.

## Changed after review

An independent review (another AI, reading the code) found that clients which had given up still
looked alive, because they had already started TLS. The byte that says "joined" was added for
that. It also led to: refilling the waiting connections side by side, keepalive at the relay,
pauses that grow when a relay refuses the origin, and a relay that survives accept errors.

Known and left alone:

- A client that has finished sending, whose service then neither answers nor closes, keeps its
  place even if the relay cuts it. The same happens to a service that is reached directly.
- A relay that lies about clients being there can make the origin solve puzzles without a pause.
  A relay that is chosen by the operator gains nothing from it.
- An origin that loses power, rather than stopping, leaves up to 4 dead connections at the relay
  for up to 90 seconds. Clients that meet them wait in vain.

## Not included

UDP, sharing one tunnel between connections, passing the client's address to the service,
stable relay names for IDs (#22), and a limit on joined pairs at the relay (#21).
