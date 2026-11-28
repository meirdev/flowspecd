//! Table of the FlowSpec rules currently installed, keyed by NLRI.
//!
//! BGP identifies a route by its NLRI: announcing an NLRI again replaces the
//! earlier route, and a withdrawal names the NLRI only. The [`Rib`] applies
//! those semantics and hands out the resulting ruleset in evaluation order.

use std::collections::HashMap;

use crate::bgp::flowspec::{precedence, FlowSpecNlri};
use crate::rule::Rule;

/// How an announcement changed the table
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RibChange {
    /// Rule that was replaced or dropped
    pub removed: Option<Rule>,
    /// Rule that was added
    pub installed: Option<Rule>,
}

impl RibChange {
    pub fn is_noop(&self) -> bool {
        self.removed.is_none() && self.installed.is_none()
    }
}

#[derive(Debug, Default)]
pub struct Rib {
    routes: HashMap<FlowSpecNlri, Rule>,
}

impl Rib {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an announcement. `rule` is `None` when the route could not be
    /// compiled; it then replaces any earlier rule for the NLRI with nothing,
    /// so a stale rule never outlives the route that superseded it.
    pub fn announce(&mut self, nlri: &FlowSpecNlri, rule: Option<Rule>) -> RibChange {
        let previous = match &rule {
            Some(rule) => self.routes.insert(nlri.clone(), rule.clone()),
            None => self.routes.remove(nlri),
        };

        if previous == rule {
            return RibChange::default();
        }
        RibChange {
            removed: previous,
            installed: rule,
        }
    }

    /// Record a withdrawal, returning the rule to remove if one was installed
    pub fn withdraw(&mut self, nlri: &FlowSpecNlri) -> Option<Rule> {
        self.routes.remove(nlri)
    }

    pub fn len(&self) -> usize {
        self.routes.len()
    }

    pub fn contains(&self, nlri: &FlowSpecNlri) -> bool {
        self.routes.contains_key(nlri)
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Forget every route, as when the session that announced them ends
    pub fn clear(&mut self) {
        self.routes.clear();
    }

    /// All rules in evaluation order: the first one that matches a packet
    /// decides (RFC 8955 Section 5.1)
    pub fn ordered(&self) -> Vec<Rule> {
        let mut routes: Vec<(&FlowSpecNlri, &Rule)> = self.routes.iter().collect();
        routes.sort_by(|a, b| precedence(a.0, b.0));
        routes.into_iter().map(|(_, rule)| rule.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::flowspec::{Component, NumericMatch, NumericOp};
    use crate::bgp::Afi;
    use crate::rule::Verdict;

    const DISCARD: [u8; 8] = [0x80, 0x06, 0, 0, 0, 0, 0, 0];

    fn nlri(port: u64) -> FlowSpecNlri {
        FlowSpecNlri {
            afi: Afi::Ipv4,
            components: vec![Component::DestinationPort(vec![NumericMatch {
                op: NumericOp {
                    end: true,
                    and: false,
                    len: 0,
                    reserved: false,
                    lt: false,
                    gt: false,
                    eq: true,
                },
                value: port,
            }])],
        }
    }

    fn rule(port: u64, communities: &[u8]) -> Option<Rule> {
        Some(Rule::compile(&nlri(port), communities).unwrap())
    }

    #[test]
    fn test_announce_installs() {
        let mut rib = Rib::new();
        let change = rib.announce(&nlri(80), rule(80, &DISCARD));
        assert_eq!(change.removed, None);
        assert_eq!(change.installed, rule(80, &DISCARD));
        assert_eq!(rib.len(), 1);
    }

    #[test]
    fn test_identical_reannounce_is_noop() {
        let mut rib = Rib::new();
        rib.announce(&nlri(80), rule(80, &DISCARD));
        assert!(rib.announce(&nlri(80), rule(80, &DISCARD)).is_noop());
        assert_eq!(rib.len(), 1);
    }

    #[test]
    fn test_reannounce_with_new_action_replaces() {
        let mut rib = Rib::new();
        rib.announce(&nlri(80), rule(80, &DISCARD));
        // Same NLRI, now with no action community (accept)
        let change = rib.announce(&nlri(80), rule(80, &[]));
        assert_eq!(change.removed, rule(80, &DISCARD));
        assert_eq!(change.installed.unwrap().action.verdict, Verdict::Accept);
        assert_eq!(rib.len(), 1);
    }

    #[test]
    fn test_uncompilable_reannounce_removes_old_rule() {
        let mut rib = Rib::new();
        rib.announce(&nlri(80), rule(80, &DISCARD));
        let change = rib.announce(&nlri(80), None);
        assert_eq!(change.removed, rule(80, &DISCARD));
        assert_eq!(change.installed, None);
        assert_eq!(rib.len(), 0);
        // ...and an uncompilable route for an unknown NLRI changes nothing
        assert!(rib.announce(&nlri(81), None).is_noop());
    }

    #[test]
    fn test_ordered_by_precedence_not_arrival() {
        let prefix = |len: u8, bytes: &[u8]| FlowSpecNlri {
            afi: Afi::Ipv4,
            components: vec![Component::DestinationPrefix(crate::bgp::Prefix {
                length: len,
                prefix: bytes.to_vec(),
            })],
        };
        let net = prefix(8, &[10]);
        let host = prefix(32, &[10, 0, 0, 1]);

        let mut rib = Rib::new();
        // The broad rule arrives first...
        for n in [&nlri(80), &net, &host] {
            rib.announce(n, Some(Rule::compile(n, &DISCARD).unwrap()));
        }
        // ...but the host route is evaluated first, the port-only rule last
        let ids: Vec<_> = rib.ordered().iter().map(|r| r.id).collect();
        let id = |n: &FlowSpecNlri| Rule::compile(n, &DISCARD).unwrap().id;
        assert_eq!(ids, vec![id(&host), id(&net), id(&nlri(80))]);
    }

    #[test]
    fn test_withdraw() {
        let mut rib = Rib::new();
        rib.announce(&nlri(80), rule(80, &DISCARD));
        rib.announce(&nlri(443), rule(443, &DISCARD));
        assert_eq!(rib.withdraw(&nlri(80)), rule(80, &DISCARD));
        assert_eq!(rib.withdraw(&nlri(80)), None);
        assert_eq!(rib.len(), 1);
    }
}
