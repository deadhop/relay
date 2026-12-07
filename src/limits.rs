//! Rate limits and per-address connection accounting.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::networks::Network;

/// A token bucket: `rate` tokens a second, holding at most `burst`.
#[derive(Debug, Clone)]
pub struct Bucket {
    tokens: f64,
    rate: f64,
    burst: f64,
    last: Instant,
}

impl Bucket {
    pub fn new(rate_per_sec: f64, burst: f64, now: Instant) -> Bucket {
        Bucket {
            tokens: burst,
            rate: rate_per_sec,
            burst,
            last: now,
        }
    }

    /// A bucket for `n` a minute that may burst to `n`.
    pub fn per_minute(n: u32, now: Instant) -> Bucket {
        Bucket::new(f64::from(n) / 60.0, f64::from(n), now)
    }

    fn refill(&mut self, now: Instant) {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * self.rate).min(self.burst);
        self.last = now;
    }

    /// Take one token if there is one.
    pub fn take(&mut self, now: Instant) -> bool {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Whether a token is there to take, without taking it.
    pub fn has(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens >= 1.0
    }

    /// Whether the bucket has refilled completely by `now`.
    pub fn is_full(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens >= self.burst
    }
}

/// Where connections come from, for limits: on clearnet an IPv4 address, or
/// the /64 an IPv6 address sits in (one host usually holds a whole /64); on
/// an overlay network, what its adapter tells clients apart by. Each is its
/// own kind, so clients of different networks never share a budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Origin {
    V4(u32),
    V6(u64),
    /// A Tor circuit.
    Tor(u32),
    /// An I2P destination (hashed).
    I2p(u128),
    /// A FIPS node's address.
    Fips(u128),
}

impl Origin {
    pub fn of(ip: IpAddr) -> Origin {
        match ip {
            IpAddr::V4(v4) => Origin::V4(u32::from(v4)),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Origin::V4(u32::from(v4)),
                None => Origin::V6((u128::from(v6) >> 64) as u64),
            },
        }
    }

    /// The block of addresses this origin sits in, for the per-prefix caps:
    /// an IPv4 /24 or an IPv6 /48. Overlays have none.
    pub fn prefix(self) -> Option<Prefix> {
        match self {
            Origin::V4(a) => Some(Prefix::V4(a >> 8)),
            Origin::V6(p) => Some(Prefix::V6(p >> 16)),
            _ => None,
        }
    }

    pub fn network(self) -> Network {
        match self {
            Origin::V4(_) | Origin::V6(_) => Network::Clearnet,
            Origin::Tor(_) => Network::Tor,
            Origin::I2p(_) => Network::I2p,
            Origin::Fips(_) => Network::Fips,
        }
    }
}

/// A block of clearnet addresses: an IPv4 /24 or an IPv6 /48.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Prefix {
    V4(u32),
    V6(u64),
}

/// Probation slots one address may hold at once, so no single address can
/// fill the slots kept for whitelisted keys.
pub const PROBATION_PER_ADDRESS: usize = 2;

/// How many open connections an origin, and the block it sits in, may hold
/// before the next one goes on probation. A prefix cap of 0 is off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    pub per_origin: usize,
    pub per_v4_prefix: usize,
    pub per_v6_prefix: usize,
}

struct PerOrigin {
    conns: usize,
    probation: usize,
    events: Bucket,
    /// Connections this origin's newcomers may evict: the churn guard.
    evictions: Bucket,
}

/// Open connections, and the write and eviction budgets, of each origin.
pub struct Origins {
    map: HashMap<Origin, PerOrigin>,
    prefixes: HashMap<Prefix, usize>,
    events_per_min: u32,
    evictions_per_min: u32,
}

/// What [`Origins::connect`] decided.
#[derive(Debug, PartialEq, Eq)]
pub enum Admit {
    /// Within the limits.
    Open,
    /// Over a limit: kept only if it authenticates as a whitelisted key.
    Probation,
}

impl Origins {
    /// `evictions_per_min` of 0 turns eviction off: the bucket never fills.
    pub fn new(events_per_min: u32, evictions_per_min: u32) -> Origins {
        Origins {
            map: HashMap::new(),
            prefixes: HashMap::new(),
            events_per_min,
            evictions_per_min,
        }
    }

    fn entry(&mut self, o: Origin, now: Instant) -> &mut PerOrigin {
        let (events, evictions) = (self.events_per_min, self.evictions_per_min);
        self.map.entry(o).or_insert_with(|| PerOrigin {
            conns: 0,
            probation: 0,
            events: Bucket::per_minute(events, now),
            evictions: Bucket::per_minute(evictions, now),
        })
    }

    /// Count a new connection from `o`, against its own cap and its block's.
    pub fn connect(&mut self, o: Origin, caps: &Caps, now: Instant) -> Admit {
        let e = self.entry(o, now);
        e.conns += 1;
        let over = e.conns > caps.per_origin;
        let block = o.prefix().map(|p| {
            let n = self.prefixes.entry(p).or_insert(0);
            *n += 1;
            let cap = match p {
                Prefix::V4(_) => caps.per_v4_prefix,
                Prefix::V6(_) => caps.per_v6_prefix,
            };
            cap > 0 && *n > cap
        });
        if over || block == Some(true) {
            Admit::Probation
        } else {
            Admit::Open
        }
    }

    /// Open connections from `o` now.
    pub fn conns(&self, o: Origin) -> usize {
        self.map.get(&o).map_or(0, |e| e.conns)
    }

    /// Open connections from the block `p` now.
    pub fn in_prefix(&self, p: Prefix) -> usize {
        self.prefixes.get(&p).copied().unwrap_or(0)
    }

    /// Whether a newcomer from `o` (already counted) may evict someone now.
    pub fn may_evict(&mut self, o: Origin, now: Instant) -> bool {
        self.entry(o, now).evictions.has(now)
    }

    /// Spend one of `o`'s evictions.
    pub fn evicted(&mut self, o: Origin, now: Instant) {
        self.entry(o, now).evictions.take(now);
    }

    /// Take one of `o`'s probation slots, if it has one left.
    pub fn take_probation(&mut self, o: Origin) -> bool {
        match self.map.get_mut(&o) {
            Some(e) if e.probation < PROBATION_PER_ADDRESS => {
                e.probation += 1;
                true
            }
            _ => false,
        }
    }

    pub fn end_probation(&mut self, o: Origin) {
        if let Some(e) = self.map.get_mut(&o) {
            e.probation = e.probation.saturating_sub(1);
        }
    }

    pub fn disconnect(&mut self, o: Origin) {
        if let Some(e) = self.map.get_mut(&o) {
            e.conns = e.conns.saturating_sub(1);
        }
        if let Some(p) = o.prefix() {
            if let Some(n) = self.prefixes.get_mut(&p) {
                *n -= 1;
                if *n == 0 {
                    self.prefixes.remove(&p);
                }
            }
        }
    }

    /// Take one public write from `o`'s budget.
    pub fn take_event(&mut self, o: Origin, now: Instant) -> bool {
        self.entry(o, now).events.take(now)
    }

    /// Forget origins with no connection whose budgets have refilled. The
    /// eviction budget counts too: an origin that evicts and then lets go of
    /// every connection must not come back with a fresh one.
    pub fn purge(&mut self, now: Instant) {
        self.map
            .retain(|_, e| e.conns > 0 || !e.events.is_full(now) || !e.evictions.is_full(now));
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Clients on `n` with a connection open now.
    pub fn connected(&self, n: Network) -> usize {
        self.map.iter().filter(|(o, e)| o.network() == n && e.conns > 0).count()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// Request heads being waited for, per TCP peer: on a direct deployment one
/// peer may hold only a few of the shared handshake slots.
#[derive(Default)]
pub struct Handshakes(HashMap<IpAddr, usize>);

impl Handshakes {
    /// Take one of `ip`'s `cap` slots, if it has one left.
    pub fn enter(&mut self, ip: IpAddr, cap: usize) -> bool {
        let n = self.0.entry(ip).or_insert(0);
        *n += 1;
        if *n > cap {
            self.leave(ip);
            return false;
        }
        true
    }

    pub fn leave(&mut self, ip: IpAddr) {
        if let Some(n) = self.0.get_mut(&ip) {
            *n -= 1;
            if *n == 0 {
                self.0.remove(&ip);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Seconds since the Unix epoch.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(per_origin: usize) -> Caps {
        Caps {
            per_origin,
            per_v4_prefix: 0,
            per_v6_prefix: 0,
        }
    }

    #[test]
    fn prefix_caps_count_a_whole_block() {
        let t = Instant::now();
        let mut o = Origins::new(2, 6);
        let caps = Caps {
            per_origin: 8,
            per_v4_prefix: 3,
            per_v6_prefix: 2,
        };
        let v4 = |s: &str| Origin::of(s.parse().unwrap());
        // Three addresses of one /24 fill it; a fourth is on probation, and
        // the next /24 is not touched.
        for a in ["10.1.2.1", "10.1.2.2", "10.1.2.3"] {
            assert_eq!(o.connect(v4(a), &caps, t), Admit::Open);
        }
        assert_eq!(o.connect(v4("10.1.2.200"), &caps, t), Admit::Probation);
        assert_eq!(o.connect(v4("10.1.3.1"), &caps, t), Admit::Open);
        let block = v4("10.1.2.9").prefix().unwrap();
        assert_eq!(block, Prefix::V4(0x000a_0102));
        assert_eq!(o.in_prefix(block), 4);
        // IPv6: /64s of one /48.
        let a = v4("2001:db8:1:1::1");
        let b = v4("2001:db8:1:2::1");
        let c = v4("2001:db8:1:3::1");
        assert_eq!(o.connect(a, &caps, t), Admit::Open);
        assert_eq!(o.connect(b, &caps, t), Admit::Open);
        assert_eq!(o.connect(c, &caps, t), Admit::Probation);
        assert_eq!(o.connect(v4("2001:db8:2::1"), &caps, t), Admit::Open);
        // Overlays have no block.
        assert_eq!(Origin::Tor(1).prefix(), None);
        assert_eq!(o.connect(Origin::Tor(1), &caps, t), Admit::Open);
        o.disconnect(Origin::Tor(1));
        // Leaving frees the block's count, down to nothing.
        for x in ["10.1.2.1", "10.1.2.2", "10.1.2.3", "10.1.2.200"] {
            o.disconnect(v4(x));
        }
        assert_eq!(o.in_prefix(block), 0);
        o.disconnect(v4("10.1.2.1"));
        assert_eq!(o.in_prefix(block), 0, "never below zero");
        // A cap of 0 is off.
        let off = Caps {
            per_origin: 100,
            per_v4_prefix: 0,
            per_v6_prefix: 0,
        };
        let mut o = Origins::new(2, 6);
        for i in 0..50 {
            assert_eq!(o.connect(v4(&format!("10.7.7.{i}")), &off, t), Admit::Open);
        }
    }

    #[test]
    fn evictions_have_a_budget_that_outlives_the_connections() {
        let t = Instant::now();
        let mut o = Origins::new(600, 2);
        let x = Origin::V4(7);
        o.connect(x, &caps(8), t);
        assert_eq!(o.conns(x), 1);
        assert_eq!(o.conns(Origin::V4(8)), 0);
        assert!(o.may_evict(x, t));
        o.evicted(x, t);
        assert!(o.may_evict(x, t), "may_evict takes nothing");
        o.evicted(x, t);
        assert!(!o.may_evict(x, t));
        // Gone, with its events budget full: kept until evictions refill,
        // so reconnecting does not reset the guard.
        o.disconnect(x);
        o.purge(t + Duration::from_secs(10));
        assert_eq!(o.len(), 1);
        assert!(!o.may_evict(x, t + Duration::from_secs(10)));
        assert!(o.may_evict(x, t + Duration::from_secs(30)));
        o.purge(t + Duration::from_secs(61));
        assert!(o.is_empty());
        // 0 a minute: eviction is off.
        let mut off = Origins::new(600, 0);
        off.connect(x, &caps(8), t);
        assert!(!off.may_evict(x, t + Duration::from_secs(600)));
    }

    #[test]
    fn handshakes_per_peer() {
        let mut h = Handshakes::default();
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        assert!(h.enter(a, 2) && h.enter(a, 2) && !h.enter(a, 2));
        assert!(h.enter(b, 2));
        assert_eq!(h.len(), 2);
        h.leave(a);
        assert!(h.enter(a, 2));
        for _ in 0..2 {
            h.leave(a);
        }
        h.leave(b);
        h.leave(b);
        assert!(h.is_empty());
    }

    #[test]
    fn buckets_refill_over_time() {
        let t = Instant::now();
        let mut b = Bucket::new(2.0, 2.0, t);
        assert!(b.has(t));
        assert!(b.take(t) && b.take(t) && !b.take(t));
        assert!(!b.has(t) && !b.is_full(t));
        assert!(b.take(t + Duration::from_millis(500)));
        assert!(b.is_full(t + Duration::from_secs(10)));
        let mut m = Bucket::per_minute(60, t);
        for _ in 0..60 {
            assert!(m.take(t));
        }
        assert!(!m.take(t));
        assert!(m.take(t + Duration::from_secs(1)));
    }

    #[test]
    fn ipv6_counts_by_64_and_mapped_v4_as_v4() {
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let b: IpAddr = "2001:db8::ffff:2".parse().unwrap();
        let c: IpAddr = "2001:db8:0:1::1".parse().unwrap();
        assert_eq!(Origin::of(a), Origin::of(b));
        assert_ne!(Origin::of(a), Origin::of(c));
        assert_eq!(
            Origin::of("::ffff:10.0.0.1".parse().unwrap()),
            Origin::of("10.0.0.1".parse().unwrap())
        );
    }

    #[test]
    fn origins_by_network() {
        let t = Instant::now();
        let mut o = Origins::new(2, 6);
        let clear = Origin::of("10.0.0.1".parse().unwrap());
        assert_eq!(clear.network(), Network::Clearnet);
        assert_eq!(Origin::of("2001:db8::1".parse().unwrap()).network(), Network::Clearnet);
        assert_eq!(Origin::Tor(1).network(), Network::Tor);
        assert_eq!(Origin::I2p(1).network(), Network::I2p);
        assert_eq!(Origin::Fips(1).network(), Network::Fips);
        o.connect(clear, &caps(8), t);
        o.connect(Origin::Tor(1), &caps(8), t);
        o.connect(Origin::Tor(2), &caps(8), t);
        o.take_event(Origin::Tor(3), t);
        assert_eq!(
            (
                o.connected(Network::Tor),
                o.connected(Network::Clearnet),
                o.connected(Network::Fips)
            ),
            (2, 1, 0)
        );
    }

    #[test]
    fn origins_put_extra_connections_on_probation() {
        let t = Instant::now();
        let mut o = Origins::new(2, 6);
        let x = Origin::of("10.0.0.1".parse().unwrap());
        assert_eq!(o.connect(x, &caps(2), t), Admit::Open);
        assert_eq!(o.connect(x, &caps(2), t), Admit::Open);
        assert_eq!(o.connect(x, &caps(2), t), Admit::Probation);
        assert!(o.take_event(x, t) && o.take_event(x, t) && !o.take_event(x, t));
        // Two probation slots per address, then none until one is given back.
        assert!(o.take_probation(x) && o.take_probation(x) && !o.take_probation(x));
        o.end_probation(x);
        assert!(o.take_probation(x));
        assert!(!o.take_probation(Origin::V4(12345)), "unknown address");
        o.end_probation(Origin::V4(12345));
        for _ in 0..3 {
            o.disconnect(x);
        }
        o.disconnect(Origin::V4(7));
        o.purge(t);
        assert_eq!(o.len(), 1, "kept while its budget refills");
        o.purge(t + Duration::from_secs(120));
        assert!(o.is_empty());
        // A write from an address with no connection still counts.
        assert!(o.take_event(Origin::V4(9), t));
        assert!(unix_now() > 1_700_000_000);
    }
}
