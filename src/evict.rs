//! Making room when the relay is full.
//!
//! When a clearnet newcomer within its limits finds every ordinary slot
//! taken, the relay closes the weakest evictable connection and lets the
//! newcomer in, instead of refusing it. Only when nothing is evictable does
//! the newcomer go on probation (and, past the reserved slots, get 503).
//!
//! Never evictable: connections authenticated as a whitelisted key, those on
//! probation (they expire on their own), those on an overlay network (each
//! keeps its own cap), and those younger than `EVICT_MIN_AGE_SECS`, so a
//! newcomer has time to authenticate and subscribe before anyone can push it
//! out. Only the evictable ones are listed here.
//!
//! A connection that authenticated or subscribed is also left alone unless
//! its origin holds at least `EVICT_ACTIVE_MIN_CROWD` connections, so that
//! newcomers spread over many addresses cannot push out customers who share
//! one. Quiet connections have no such protection.
//!
//! The weakest, worst first, each rule breaking the ties of the one before:
//! 1. quiet: it has not authenticated or subscribed, and either never sent a
//!    message or has had `QUIET_SECS` to do so;
//! 2. from the origin holding the most connections. A victim's origin must
//!    hold more connections than the newcomer's will once admitted, so a
//!    newcomer never evicts anyone from an origin no bigger than its own
//!    (max-min fairness);
//! 3. longest since its last message.
//!
//! Choosing must stay cheap when the relay is full and newcomers arrive at
//! line rate, so it does not scan every connection. The listed connections
//! are kept in two tiers, those that have not authenticated or subscribed
//! (where every quiet one is) and the rest, and up to [`SAMPLE`] of each are
//! looked at (all of a tier that holds no more), as Redis approximates LRU.
//! The order above is therefore exact while a tier holds at most [`SAMPLE`]
//! connections, and approximate above that: a quiet connection that exists
//! is passed over only if the sample misses every eligible one.
//!
//! Each origin may evict at most `EVICTIONS_PER_MIN` connections a minute
//! (the churn guard), and at most [`MAX_IN_FLIGHT`] evicted connections may
//! still be closing at once. A victim's slot is freed when its session ends,
//! which for a peer that stops reading can take up to the flush timeout. At
//! every instant the open connections stay within `MAX_CONNECTIONS +
//! RESERVED_CONNECTIONS` plus the evictions in flight, so never above
//! `MAX_CONNECTIONS + RESERVED_CONNECTIONS + MAX_IN_FLIGHT`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::hub::Conn;
use crate::limits::{Origin, Origins};

/// Connections looked at in each tier when choosing whom to evict.
pub const SAMPLE: usize = 16;
/// Evicted connections that may still be closing at once.
pub const MAX_IN_FLIGHT: usize = 64;

/// What makes a connection evictable and quiet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    pub min_age: Duration,
    pub quiet_after: Duration,
    /// Connections an origin must hold before an engaged one of them may be
    /// evicted; 0 is no such floor.
    pub active_min_crowd: usize,
}

/// One connection, as the ranking sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cand {
    pub age: Duration,
    pub idle: Duration,
    /// It has sent nothing but control frames.
    pub silent: bool,
    /// It authenticated or holds a subscription.
    pub engaged: bool,
    /// Open connections from its origin.
    pub crowd: usize,
}

impl Cand {
    pub fn is_quiet(&self, r: &Rules) -> bool {
        !self.engaged && (self.silent || self.age >= r.quiet_after)
    }
}

/// The candidate to evict for a newcomer whose origin will hold `newcomer`
/// connections once admitted, if any may be.
pub fn best(cands: &[Cand], newcomer: usize, r: &Rules) -> Option<usize> {
    cands
        .iter()
        .enumerate()
        .filter(|(_, c)| c.age >= r.min_age && c.crowd > newcomer)
        .filter(|(_, c)| !c.engaged || c.crowd >= r.active_min_crowd)
        .max_by_key(|(_, c)| (c.is_quiet(r), c.crowd, c.idle))
        .map(|(i, _)| i)
}

struct Slot {
    conn: Arc<Conn>,
    origin: Origin,
}

/// The evictable connections, in two tiers: 0, not authenticated or
/// subscribed; 1, the rest.
pub struct Registry {
    tiers: [Vec<Slot>; 2],
    at: HashMap<u64, (usize, usize)>,
    rng: u64,
}

impl Registry {
    /// `seed` makes the sampling repeatable in tests.
    pub fn new(seed: u64) -> Registry {
        Registry {
            tiers: [vec![], vec![]],
            at: HashMap::new(),
            rng: seed | 1,
        }
    }

    fn push(&mut self, tier: usize, s: Slot) {
        self.at.insert(s.conn.id, (tier, self.tiers[tier].len()));
        self.tiers[tier].push(s);
    }

    /// List a newly admitted connection.
    pub fn add(&mut self, conn: Arc<Conn>, origin: Origin) {
        self.push(0, Slot { conn, origin });
    }

    fn take(&mut self, id: u64) -> Option<Slot> {
        let (t, i) = self.at.remove(&id)?;
        let s = self.tiers[t].swap_remove(i);
        if let Some(moved) = self.tiers[t].get(i) {
            self.at.insert(moved.conn.id, (t, i));
        }
        Some(s)
    }

    /// Stop listing a connection: it closed, or became whitelisted.
    pub fn remove(&mut self, id: u64) {
        self.take(id);
    }

    /// A listed connection authenticated or subscribed (or no longer does).
    pub fn engage(&mut self, id: u64, engaged: bool) {
        let tier = usize::from(engaged);
        if self.at.get(&id).is_some_and(|&(t, _)| t != tier) {
            let s = self.take(id).expect("listed");
            self.push(tier, s);
        }
    }

    pub fn len(&self) -> usize {
        self.at.len()
    }

    pub fn is_empty(&self) -> bool {
        self.at.is_empty()
    }

    /// The listed connections in tier `t`.
    pub fn tier_len(&self, t: usize) -> usize {
        self.tiers[t].len()
    }

    fn next(&mut self) -> u64 {
        // xorshift64: plenty for picking a sample.
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        x
    }

    /// Positions to look at in tier `t`: all of them, or [`SAMPLE`] at random.
    fn sample(&mut self, t: usize) -> Vec<usize> {
        let n = self.tiers[t].len();
        if n <= SAMPLE {
            return (0..n).collect();
        }
        (0..SAMPLE).map(|_| (self.next() % n as u64) as usize).collect()
    }

    /// Choose a victim for a newcomer whose origin will hold `newcomer`
    /// connections, and stop listing it. Gives its origin, and whether it
    /// was quiet.
    pub fn pick(
        &mut self,
        origins: &Origins,
        newcomer: usize,
        now: Instant,
        r: &Rules,
    ) -> Option<(Arc<Conn>, Origin, bool)> {
        let mut at = self.sample(0);
        let engaged = at.len();
        at.extend(self.sample(1));
        let cands: Vec<Cand> = at
            .iter()
            .enumerate()
            .map(|(k, &i)| {
                let s = &self.tiers[usize::from(k >= engaged)][i];
                Cand {
                    age: now.saturating_duration_since(s.conn.opened),
                    idle: s.conn.idle(now),
                    silent: s.conn.is_silent(),
                    engaged: k >= engaged,
                    crowd: origins.conns(s.origin),
                }
            })
            .collect();
        let k = best(&cands, newcomer, r)?;
        let s = self
            .take(self.tiers[usize::from(k >= engaged)][at[k]].conn.id)
            .expect("listed");
        Some((s.conn, s.origin, cands[k].is_quiet(r)))
    }
}

/// Everything admission decides on, under one lock, so that the decision
/// and the counts it rests on cannot drift apart.
pub struct Gate {
    pub origins: Origins,
    pub registry: Registry,
    /// Evicted connections whose sessions have not ended yet.
    pub evicting: usize,
}

impl Gate {
    pub fn new(origins: Origins, seed: u64) -> Gate {
        Gate {
            origins,
            registry: Registry::new(seed),
            evicting: 0,
        }
    }

    /// Evict someone for a newcomer from `o` (already counted), if the
    /// rules allow it. Says whether the victim was quiet.
    ///
    /// The victim stops counting for its origin (and its block) at once, so
    /// the next newcomer, perhaps a moment later, ranks by what will remain;
    /// its session does not count it again when it ends. It does keep its
    /// place in the open connections until then (see the bound above).
    pub fn make_room(&mut self, o: Origin, now: Instant, r: &Rules) -> Option<bool> {
        if self.evicting >= MAX_IN_FLIGHT || !self.origins.may_evict(o, now) {
            return None;
        }
        let newcomer = self.origins.conns(o);
        let (victim, from, quiet) = self.registry.pick(&self.origins, newcomer, now, r)?;
        victim.evict();
        self.origins.disconnect(from);
        self.origins.evicted(o, now);
        self.evicting += 1;
        Some(quiet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Caps;

    const S: Duration = Duration::from_secs(1);

    fn rules() -> Rules {
        Rules {
            min_age: 10 * S,
            quiet_after: 10 * S,
            active_min_crowd: 0,
        }
    }

    fn cand(age: u64, idle: u64, silent: bool, engaged: bool, crowd: usize) -> Cand {
        Cand {
            age: Duration::from_secs(age),
            idle: Duration::from_secs(idle),
            silent,
            engaged,
            crowd,
        }
    }

    #[test]
    fn ranking() {
        let r = rules();
        // Quiet: silent, or unengaged long enough; never when engaged.
        assert!(cand(1, 1, true, false, 1).is_quiet(&r));
        assert!(cand(10, 1, false, false, 1).is_quiet(&r));
        assert!(!cand(9, 1, false, false, 1).is_quiet(&r));
        assert!(!cand(99, 99, false, true, 1).is_quiet(&r));

        // Quiet beats a more crowded origin and a longer idle time.
        let c = [cand(60, 60, false, true, 9), cand(20, 1, true, false, 2)];
        assert_eq!(best(&c, 1, &r), Some(1));
        // Then the most crowded origin.
        let c = [cand(60, 60, true, false, 3), cand(20, 1, true, false, 5)];
        assert_eq!(best(&c, 1, &r), Some(1));
        // Then the longest idle.
        let c = [cand(60, 5, false, true, 4), cand(60, 50, false, true, 4)];
        assert_eq!(best(&c, 1, &r), Some(1));
        // Too young: never, however weak.
        let c = [cand(9, 9, true, false, 30), cand(60, 1, false, true, 2)];
        assert_eq!(best(&c, 1, &r), Some(1));
        // Fairness: the victim's origin must hold more than the newcomer's will.
        let c = [cand(60, 60, true, false, 3)];
        assert_eq!(best(&c, 3, &r), None);
        assert_eq!(best(&c, 2, &r), Some(0));
        assert_eq!(best(&[], 0, &r), None);
    }

    #[test]
    fn engaged_connections_need_a_crowded_origin() {
        let floor = |active_min_crowd| Rules {
            active_min_crowd,
            ..rules()
        };
        let shared = [cand(60, 60, false, true, 8)];
        // No floor: fairness alone decides.
        assert_eq!(best(&shared, 1, &floor(0)), Some(0));
        // The default spares a small shared address, up to its edge.
        assert_eq!(best(&shared, 1, &floor(16)), None);
        assert_eq!(best(&[cand(60, 60, false, true, 15)], 1, &floor(16)), None);
        assert_eq!(best(&[cand(60, 60, false, true, 16)], 1, &floor(16)), Some(0));
        // Fairness still applies above the floor.
        assert_eq!(best(&[cand(60, 60, false, true, 16)], 16, &floor(16)), None);
        // Unengaged connections have no floor, quiet or not yet.
        assert_eq!(best(&[cand(60, 60, true, false, 2)], 1, &floor(16)), Some(0));
        let late = Rules {
            quiet_after: 99 * S,
            ..floor(16)
        };
        assert_eq!(best(&[cand(60, 60, false, false, 2)], 1, &late), Some(0));
        // A floor no origin reaches: only unengaged ones are ever evicted.
        let c = [cand(60, 60, false, true, 900), cand(60, 1, true, false, 2)];
        assert_eq!(best(&c, 1, &floor(100_000)), Some(1));
        assert_eq!(best(&c[..1], 1, &floor(100_000)), None);
    }

    fn conns(n: u64, from: u64) -> Vec<Arc<Conn>> {
        (from..from + n).map(|i| Conn::new(i, 100, 100).0).collect()
    }

    fn origins(counts: &[(Origin, usize)]) -> Origins {
        let mut o = Origins::new(600, 600);
        let caps = Caps {
            per_origin: 1000,
            per_v4_prefix: 0,
            per_v6_prefix: 0,
        };
        for &(x, n) in counts {
            for _ in 0..n {
                o.connect(x, &caps, Instant::now());
            }
        }
        o
    }

    #[test]
    fn the_registry_keeps_two_tiers_and_removes_in_place() {
        let mut g = Registry::new(7);
        assert!(g.is_empty());
        let cs = conns(4, 1);
        for c in &cs {
            g.add(c.clone(), Origin::V4(1));
        }
        g.engage(2, true);
        g.engage(2, true);
        g.engage(9, true);
        assert_eq!((g.tier_len(0), g.tier_len(1), g.len()), (3, 1, 4));
        g.remove(1);
        g.remove(1);
        assert_eq!((g.tier_len(0), g.len()), (2, 3));
        g.engage(2, false);
        assert_eq!((g.tier_len(0), g.tier_len(1)), (3, 0));
        // The last one moved into the freed place is still found.
        for id in [4, 3, 2] {
            g.remove(id);
        }
        assert!(g.is_empty());
    }

    #[test]
    fn picks_from_both_tiers_and_samples_big_ones() {
        let t = Instant::now() + 60 * S;
        let r = rules();
        let busy = Origin::V4(1);
        let o = origins(&[(busy, 40)]);
        // Small tiers are read whole: the one quiet connection is found
        // among engaged ones.
        let mut g = Registry::new(1);
        let cs = conns(10, 1);
        for c in &cs {
            g.add(c.clone(), busy);
            c.heard(c.opened);
        }
        for id in 1..=9 {
            g.engage(id, true);
        }
        let (v, from, quiet) = g.pick(&o, 1, t, &r).unwrap();
        assert_eq!((v.id, from, quiet), (10, busy, true));
        assert_eq!(g.len(), 9);
        // Then an engaged one; none for a newcomer as crowded.
        let (v, _, quiet) = g.pick(&o, 1, t, &r).unwrap();
        assert!(v.id <= 9 && !quiet);
        assert!(g.pick(&o, 40, t, &r).is_none());

        // A big tier is sampled: SAMPLE at random, repeatably for a seed.
        let mut g = Registry::new(3);
        for c in conns(100, 100) {
            g.add(c, busy);
        }
        assert_eq!(g.sample(0).len(), SAMPLE);
        assert!(g.sample(0).iter().all(|&i| i < 100));
        let mut a = Registry::new(5);
        let mut b = Registry::new(5);
        for c in conns(40, 1) {
            a.add(c.clone(), busy);
            b.add(c, busy);
        }
        assert_eq!(a.sample(0), b.sample(0));
        assert!(a.pick(&o, 1, t, &r).unwrap().2);
    }

    #[test]
    fn make_room_respects_the_churn_guard_and_the_flight_cap() {
        let t = Instant::now() + 60 * S;
        let r = rules();
        let (busy, newcomer) = (Origin::V4(1), Origin::V4(2));
        // Two evictions a minute for everyone in this test.
        let mut o = Origins::new(600, 2);
        let caps = Caps {
            per_origin: 100,
            per_v4_prefix: 0,
            per_v6_prefix: 0,
        };
        for _ in 0..5 {
            o.connect(busy, &caps, t);
        }
        o.connect(newcomer, &caps, t);
        let mut g = Gate::new(o, 9);
        let cs = conns(5, 1);
        for c in &cs {
            g.registry.add(c.clone(), busy);
        }
        assert_eq!(g.make_room(newcomer, t, &r), Some(true));
        assert_eq!(g.make_room(newcomer, t, &r), Some(true));
        assert_eq!(g.evicting, 2);
        assert_eq!(g.origins.conns(busy), 3, "victims stop counting at once");
        assert_eq!(cs.iter().filter(|c| c.is_evicted()).count(), 2);
        assert_eq!(g.make_room(newcomer, t, &r), None, "out of evictions");
        // Another origin still may, until too many are in flight.
        let other = Origin::V4(3);
        assert_eq!(g.make_room(other, t, &r), Some(true));
        g.evicting = MAX_IN_FLIGHT;
        assert_eq!(g.make_room(Origin::V4(4), t, &r), None);
        g.evicting = 0;
        // Nobody evictable: the newcomer's origin keeps its budget.
        let lone = Origin::V4(5);
        let mut g = Gate::new(origins(&[(lone, 1)]), 1);
        assert_eq!(g.make_room(lone, t, &r), None);
        assert!(g.origins.may_evict(lone, t));
    }
}
