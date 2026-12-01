//! Graceful Restart, receiving side (RFC 4724 Section 4.2, RFC 8538).
//!
//! Without it, the rules learned from the peer are removed the moment the
//! session ends, leaving a gap in filtering until the peer is back and has
//! announced them again. With it, when the session ends in a way that
//! allows it, the rules stay installed, marked stale, while the peer
//! reconnects. They are then confirmed one by one as the peer announces
//! them again, and whatever is still stale when the peer signals the end of
//! its initial update (End-of-RIB) is removed.
//!
//! [`Retention`] decides what happens to the rule table at each of those
//! moments and tracks the timers that bound how long stale rules live. It
//! does no I/O: the caller commits the table when a method reports a change.

use std::time::Duration;

use tokio::time::Instant;

use crate::bgp::fsm::SessionDown;
use crate::bgp::{Afi, PeerCapabilities, Safi};
use crate::rib::Rib;

const FAMILIES: [Afi; 2] = [Afi::Ipv4, Afi::Ipv6];

pub struct Retention {
    /// Graceful Restart is switched on locally
    enabled: bool,
    /// Longest stale rules are kept, whatever the peer does
    stale_time: Duration,
    /// When the stale rules have to go unless something happens first
    deadline: Option<Instant>,
    /// The `stale_time` bound for the rules that are stale now
    stale_until: Option<Instant>,
}

impl Retention {
    pub fn new(enabled: bool, stale_time: Duration) -> Self {
        Self {
            enabled,
            stale_time,
            deadline: None,
            stale_until: None,
        }
    }

    /// When [`Retention::expire`] should be called, if a timer is running
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    fn stop_timers(&mut self) {
        self.deadline = None;
        self.stale_until = None;
    }

    /// An established session has ended. Returns true if the rule table
    /// changed.
    ///
    /// If it ended gracefully with a peer that does Graceful Restart, the
    /// rules of the families the peer listed are kept as stale until the
    /// peer's Restart Time runs out. Everything else is removed.
    ///
    /// Only call this for a session that was established: a connection
    /// attempt that fails part way says nothing about the retained rules,
    /// which stay until the peer's Restart Time is up.
    pub fn session_ended(&mut self, rib: &mut Rib, down: &SessionDown, now: Instant) -> bool {
        let retained = Some(down)
            .filter(|down| self.enabled && down.graceful)
            .and_then(|down| down.peer.graceful_restart.as_ref());

        let Some(peer) = retained else {
            let changed = !rib.is_empty();
            rib.clear();
            self.stop_timers();
            return changed;
        };

        let mut removed = 0;
        // A second failure before the first was resolved: rules that were
        // already stale go, so they cannot be carried along indefinitely.
        // Not when NOTIFICATIONs are graceful (RFC 8538 Section 4.1).
        if !down.notification_graceful {
            removed += rib.remove_stale(|_| true);
            self.stale_until = None;
        }
        removed += rib.mark_stale(|afi| peer.covers(afi, Safi::FlowSpec));

        if rib.stale_count(None) == 0 {
            self.stop_timers();
        } else {
            // Rules that were stale already keep their bound: a peer that
            // keeps flapping must not push it out each time (RFC 8538
            // Section 4.1, "an upper bound on the amount of time")
            let stale_until = *self.stale_until.get_or_insert(now + self.stale_time);
            let restart_by = now + Duration::from_secs(peer.restart_time as u64);
            self.deadline = Some(restart_by.min(stale_until));
        }
        removed > 0
    }

    /// A session has been established. Returns true if the rule table
    /// changed.
    ///
    /// Stale rules of a family survive only if the peer's new OPEN says it
    /// preserved its state for that family; otherwise they are removed at
    /// once. Survivors then wait for End-of-RIB, bounded by the stale time.
    pub fn session_established(&mut self, rib: &mut Rib, peer: &PeerCapabilities) -> bool {
        let mut removed = 0;
        for afi in FAMILIES {
            let preserved = peer
                .graceful_restart
                .as_ref()
                .is_some_and(|gr| gr.preserved(afi, Safi::FlowSpec));
            if !preserved {
                removed += rib.remove_stale(|a| a == afi);
            }
        }

        if rib.stale_count(None) == 0 {
            self.stop_timers();
        } else {
            // The Restart Time no longer applies; the stale time still does
            self.deadline = self.stale_until;
        }
        removed > 0
    }

    /// The peer has finished its initial update for `afi`. Rules it did not
    /// announce again are removed. Returns true if the rule table changed.
    pub fn end_of_rib(&mut self, rib: &mut Rib, afi: Afi) -> bool {
        let removed = rib.remove_stale(|a| a == afi);
        if rib.stale_count(None) == 0 {
            self.stop_timers();
        }
        removed > 0
    }

    /// Remove all stale rules if their time is up. Returns true if the rule
    /// table changed.
    pub fn expire(&mut self, rib: &mut Rib, now: Instant) -> bool {
        if !self.deadline.is_some_and(|deadline| now >= deadline) {
            return false;
        }
        self.stop_timers();
        rib.remove_stale(|_| true) > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::flowspec::FlowSpecNlri;
    use crate::bgp::GracefulRestart;
    use crate::rule::Rule;

    const DISCARD: [u8; 8] = [0x80, 0x06, 0, 0, 0, 0, 0, 0];
    const STALE_TIME: Duration = Duration::from_secs(180);

    fn nlri(afi: Afi, port: u8) -> FlowSpecNlri {
        // destination-port =<port>
        FlowSpecNlri::parse(&[0x03, 0x05, 0x81, port], afi)
            .unwrap()
            .0
    }

    fn rib_with(routes: &[(Afi, u8)]) -> Rib {
        let mut rib = Rib::new();
        for (afi, port) in routes {
            announce(&mut rib, *afi, *port);
        }
        rib
    }

    fn announce(rib: &mut Rib, afi: Afi, port: u8) {
        let n = nlri(afi, port);
        rib.announce(&n, Some(Rule::compile(&n, &DISCARD).unwrap()));
    }

    /// Peer capabilities with Graceful Restart for the given families
    fn peer(restart_time: u16, families: &[(Afi, bool)]) -> PeerCapabilities {
        PeerCapabilities {
            graceful_restart: Some(GracefulRestart {
                restarted: false,
                notification: false,
                restart_time,
                families: families
                    .iter()
                    .map(|(afi, forwarding)| (*afi as u16, Safi::FlowSpec as u8, *forwarding))
                    .collect(),
            }),
            ..PeerCapabilities::default()
        }
    }

    fn both(forwarding: bool) -> PeerCapabilities {
        peer(120, &[(Afi::Ipv4, forwarding), (Afi::Ipv6, forwarding)])
    }

    fn down(peer: PeerCapabilities, graceful: bool) -> SessionDown {
        SessionDown {
            peer,
            graceful,
            notification_graceful: false,
        }
    }

    fn retention() -> Retention {
        Retention::new(true, STALE_TIME)
    }

    #[test]
    fn test_non_graceful_end_removes_everything() {
        let now = Instant::now();
        // The session ended in a way that does not allow retention
        let mut rib = rib_with(&[(Afi::Ipv4, 80)]);
        let mut r = retention();
        assert!(r.session_ended(&mut rib, &down(both(true), false), now));
        assert!(rib.is_empty());
        assert_eq!(r.deadline(), None);

        // The peer does not do Graceful Restart
        let mut rib = rib_with(&[(Afi::Ipv4, 80)]);
        let plain = down(PeerCapabilities::default(), true);
        assert!(retention().session_ended(&mut rib, &plain, now));
        assert!(rib.is_empty());

        // It is switched off here
        let mut rib = rib_with(&[(Afi::Ipv4, 80)]);
        let mut off = Retention::new(false, STALE_TIME);
        assert!(off.session_ended(&mut rib, &down(both(true), true), now));
        assert!(rib.is_empty());

        // An empty table does not change
        assert!(!retention().session_ended(&mut Rib::new(), &down(both(true), false), now));
    }

    #[test]
    fn test_graceful_end_keeps_rules_until_restart_time() {
        let now = Instant::now();
        let mut rib = rib_with(&[(Afi::Ipv4, 80), (Afi::Ipv6, 80)]);
        let mut r = retention();

        // Nothing is removed: the data plane is untouched
        assert!(!r.session_ended(&mut rib, &down(both(true), true), now));
        assert_eq!(rib.len(), 2);
        assert_eq!(rib.stale_count(None), 2);
        // The peer said it needs 120 s, less than the stale time
        assert_eq!(r.deadline(), Some(now + Duration::from_secs(120)));

        // Not yet...
        assert!(!r.expire(&mut rib, now + Duration::from_secs(119)));
        assert_eq!(rib.len(), 2);
        // ...and the peer did not come back in time
        assert!(r.expire(&mut rib, now + Duration::from_secs(120)));
        assert!(rib.is_empty());
        assert_eq!(r.deadline(), None);
    }

    #[test]
    fn test_stale_time_caps_a_long_restart_time() {
        let now = Instant::now();
        let mut rib = rib_with(&[(Afi::Ipv4, 80)]);
        let mut r = retention();
        let slow = peer(4095, &[(Afi::Ipv4, true)]);
        r.session_ended(&mut rib, &down(slow, true), now);
        assert_eq!(r.deadline(), Some(now + STALE_TIME));
    }

    #[test]
    fn test_only_listed_families_are_retained() {
        let now = Instant::now();
        let mut rib = rib_with(&[(Afi::Ipv4, 80), (Afi::Ipv6, 80)]);
        let v4_only = peer(120, &[(Afi::Ipv4, true)]);
        // The IPv6 rule goes at once
        assert!(retention().session_ended(&mut rib, &down(v4_only, true), now));
        assert_eq!(rib.len(), 1);
        assert!(rib.contains(&nlri(Afi::Ipv4, 80)));

        // A helper-only peer lists no family: nothing is retained
        let mut rib = rib_with(&[(Afi::Ipv4, 80)]);
        let mut r = retention();
        assert!(r.session_ended(&mut rib, &down(peer(120, &[]), true), now));
        assert!(rib.is_empty());
        assert_eq!(r.deadline(), None);
    }

    #[test]
    fn test_reconnect_then_end_of_rib() {
        let now = Instant::now();
        let mut rib = rib_with(&[(Afi::Ipv4, 80), (Afi::Ipv4, 81), (Afi::Ipv6, 80)]);
        let mut r = retention();
        r.session_ended(&mut rib, &down(both(true), true), now);

        // The peer is back and preserved its state: nothing changes yet,
        // and the wait for End-of-RIB is bounded by the stale time
        assert!(!r.session_established(&mut rib, &both(true)));
        assert_eq!(rib.stale_count(None), 3);
        assert_eq!(r.deadline(), Some(now + STALE_TIME));

        // It announces one IPv4 rule again, then ends its IPv4 update
        announce(&mut rib, Afi::Ipv4, 80);
        assert!(r.end_of_rib(&mut rib, Afi::Ipv4));
        assert!(rib.contains(&nlri(Afi::Ipv4, 80)));
        assert!(!rib.contains(&nlri(Afi::Ipv4, 81)));
        // IPv6 is still waiting, so the timer is still running
        assert_eq!(rib.stale_count(Some(Afi::Ipv6)), 1);
        assert!(r.deadline().is_some());

        announce(&mut rib, Afi::Ipv6, 80);
        assert!(!r.end_of_rib(&mut rib, Afi::Ipv6));
        assert_eq!(rib.len(), 2);
        assert_eq!(r.deadline(), None);
    }

    #[test]
    fn test_reconnect_without_preserved_state_drops_stale_rules() {
        let now = Instant::now();
        for new_open in [
            // The forwarding bit is not set
            both(false),
            // The family is not listed any more
            peer(120, &[]),
            // No Graceful Restart capability at all
            PeerCapabilities::default(),
        ] {
            let mut rib = rib_with(&[(Afi::Ipv4, 80), (Afi::Ipv6, 80)]);
            let mut r = retention();
            r.session_ended(&mut rib, &down(both(true), true), now);
            assert!(r.session_established(&mut rib, &new_open));
            assert!(rib.is_empty());
            assert_eq!(r.deadline(), None);
        }

        // Per family: only IPv4 was preserved
        let mut rib = rib_with(&[(Afi::Ipv4, 80), (Afi::Ipv6, 80)]);
        let mut r = retention();
        r.session_ended(&mut rib, &down(both(true), true), now);
        let mixed = peer(120, &[(Afi::Ipv4, true), (Afi::Ipv6, false)]);
        assert!(r.session_established(&mut rib, &mixed));
        assert_eq!(rib.len(), 1);
        assert!(rib.contains(&nlri(Afi::Ipv4, 80)));
    }

    #[test]
    fn test_end_of_rib_never_arrives() {
        let now = Instant::now();
        let mut rib = rib_with(&[(Afi::Ipv4, 80)]);
        let mut r = retention();
        r.session_ended(&mut rib, &down(both(true), true), now);
        r.session_established(&mut rib, &both(true));

        // Past the Restart Time the rules stay, since the peer is back...
        assert!(!r.expire(&mut rib, now + Duration::from_secs(150)));
        assert_eq!(rib.len(), 1);
        // ...but not past the stale time
        assert!(r.expire(&mut rib, now + STALE_TIME));
        assert!(rib.is_empty());
    }

    #[test]
    fn test_consecutive_failures() {
        let now = Instant::now();
        let later = now + Duration::from_secs(10);

        // Fails, comes back, announces one new rule, fails again before
        // End-of-RIB: the rule that was already stale goes
        let mut rib = rib_with(&[(Afi::Ipv4, 80)]);
        let mut r = retention();
        r.session_ended(&mut rib, &down(both(true), true), now);
        r.session_established(&mut rib, &both(true));
        announce(&mut rib, Afi::Ipv4, 81);
        assert!(r.session_ended(&mut rib, &down(both(true), true), later));
        assert!(!rib.contains(&nlri(Afi::Ipv4, 80)));
        assert!(rib.contains(&nlri(Afi::Ipv4, 81)));
        assert_eq!(rib.stale_count(None), 1);
        assert_eq!(r.deadline(), Some(later + Duration::from_secs(120)));

        // With graceful NOTIFICATIONs both are kept
        let mut rib = rib_with(&[(Afi::Ipv4, 80)]);
        let mut r = retention();
        let graceful_notifications = SessionDown {
            notification_graceful: true,
            ..down(both(true), true)
        };
        r.session_ended(&mut rib, &graceful_notifications, now);
        r.session_established(&mut rib, &both(true));
        announce(&mut rib, Afi::Ipv4, 81);
        assert!(!r.session_ended(&mut rib, &graceful_notifications, later));
        assert_eq!(rib.stale_count(None), 2);
        // ...but the first failure still bounds how long: the stale time is
        // not restarted, so a flapping peer cannot keep rules forever
        r.session_established(&mut rib, &both(true));
        assert_eq!(r.deadline(), Some(now + STALE_TIME));
        assert!(r.expire(&mut rib, now + STALE_TIME));
        assert!(rib.is_empty());
    }

    #[test]
    fn test_stale_bound_restarts_once_nothing_is_stale() {
        let now = Instant::now();
        let later = now + Duration::from_secs(100);
        let mut rib = rib_with(&[(Afi::Ipv4, 80)]);
        let mut r = retention();
        r.session_ended(&mut rib, &down(both(true), true), now);
        r.session_established(&mut rib, &both(true));
        announce(&mut rib, Afi::Ipv4, 80);
        r.end_of_rib(&mut rib, Afi::Ipv4);
        assert_eq!(r.deadline(), None);

        // A later, unrelated failure gets a full stale time of its own
        let slow = peer(4095, &[(Afi::Ipv4, true)]);
        r.session_ended(&mut rib, &down(slow, true), later);
        assert_eq!(r.deadline(), Some(later + STALE_TIME));
    }

    #[test]
    fn test_end_of_rib_without_stale_rules_is_harmless() {
        // The normal first session: End-of-RIB arrives, nothing is stale
        let mut rib = rib_with(&[(Afi::Ipv4, 80)]);
        let mut r = retention();
        assert!(!r.session_established(&mut rib, &both(false)));
        assert!(!r.end_of_rib(&mut rib, Afi::Ipv4));
        assert!(!r.expire(&mut rib, Instant::now()));
        assert_eq!(rib.len(), 1);
    }
}
