//! Who is waiting at a rendezvous relay, and who may meet whom.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::rendezvous::Cookie;

/// Which side of a meeting a peer is. The relay joins an origin only to a client, so that two
/// clients arriving together are not joined to each other.
///
/// Stating a side tells the relay nothing new: it could already see which end opens the
/// conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// Offers a service, and waits for clients.
    Origin,
    /// Wants to reach the service.
    Client,
    /// Did not say. Meets anyone, including another of its own kind.
    Unstated,
}

impl Side {
    fn meets(self, other: Side) -> bool {
        self != other || self == Side::Unstated
    }

    /// The part of the mode byte that carries the side.
    const MASK: u8 = 0xF0;

    /// Add the side to a mode byte that says how the peer was admitted.
    pub(crate) fn add_to(self, mode: u8) -> u8 {
        mode | match self {
            Side::Unstated => 0x00,
            Side::Origin => 0x10,
            Side::Client => 0x20,
        }
    }

    /// Split a mode byte into the side and the rest. `None` if the side is unknown.
    pub(crate) fn split_from(byte: u8) -> Option<(Side, u8)> {
        let side = match byte & Self::MASK {
            0x00 => Side::Unstated,
            0x10 => Side::Origin,
            0x20 => Side::Client,
            _ => return None,
        };
        Some((side, byte & !Self::MASK))
    }
}

/// One admitted connection, waiting to be met.
struct Parked<S> {
    side: Side,
    stream: S,
    since: Instant,
}

/// Every admitted connection that is waiting to be met. Several can wait under one cookie, in
/// order of arrival.
pub(crate) struct Waiting<S> {
    by_cookie: HashMap<Cookie, VecDeque<Parked<S>>>,
    count: usize,
}

impl<S> Default for Waiting<S> {
    fn default() -> Self {
        Self {
            by_cookie: HashMap::new(),
            count: 0,
        }
    }
}

impl<S> Waiting<S> {
    /// How many connections are waiting, under all cookies together.
    pub(crate) fn len(&self) -> usize {
        self.count
    }

    /// Add a connection to the end of the line for `cookie`. The caller enforces the limit.
    pub(crate) fn park(&mut self, cookie: Cookie, side: Side, stream: S) {
        self.by_cookie.entry(cookie).or_default().push_back(Parked {
            side,
            stream,
            since: Instant::now(),
        });
        self.count += 1;
    }

    /// Remove and return the connection that has waited longest under `cookie` among those that
    /// may meet `side`, and its own side. Any found closed on the way are dropped.
    pub(crate) fn take(
        &mut self,
        cookie: &Cookie,
        side: Side,
        is_open: impl Fn(&S) -> bool,
    ) -> Option<(S, Side)> {
        let line = self.by_cookie.get_mut(cookie)?;
        let mut met = None;
        while let Some(next) = line.iter().position(|parked| side.meets(parked.side)) {
            let parked = line.remove(next).expect("the position was just found");
            self.count -= 1;
            if is_open(&parked.stream) {
                met = Some((parked.stream, parked.side));
                break;
            }
        }
        if line.is_empty() {
            self.by_cookie.remove(cookie);
        }
        met
    }

    /// Whether [`take`](Self::take) would find somebody.
    pub(crate) fn has_someone_for(
        &self,
        cookie: &Cookie,
        side: Side,
        is_open: impl Fn(&S) -> bool,
    ) -> bool {
        self.by_cookie.get(cookie).is_some_and(|line| {
            line.iter()
                .any(|parked| side.meets(parked.side) && is_open(&parked.stream))
        })
    }

    /// Drop every connection that has waited for `limit` or longer, or is closed. Returns how
    /// many.
    pub(crate) fn sweep(&mut self, limit: Duration, is_open: impl Fn(&S) -> bool) -> usize {
        let before = self.count;
        self.by_cookie.retain(|_, line| {
            line.retain(|parked| parked.since.elapsed() < limit && is_open(&parked.stream));
            !line.is_empty()
        });
        self.count = self.by_cookie.values().map(VecDeque::len).sum();
        before - self.count
    }
}
