//! The rules in force.
//!
//! [`Enforcer`] owns the rule table and the backend and keeps the second in
//! step with the first: every event that can change which rules apply (an
//! UPDATE, a session starting or ending, a timer) goes through it, changes
//! the table, and has the backend commit the result.
//!
//! The table is the desired state. If the backend refuses a commit, the
//! table stays as it is and the commit is tried again (see
//! [`Enforcer::retry`]), so a failure never loses a rule or a withdrawal.

use log::{error, info, warn};
use tokio::time::Instant;

use crate::backend::{Backend, BackendError};
use crate::bgp::attributes::PathAttribute;
use crate::bgp::flowspec::FlowSpecNlri;
use crate::bgp::fsm::SessionDown;
use crate::bgp::session::{extract_flowspec, extract_flowspec_withdrawals};
use crate::bgp::validate::{check_attributes, AttrCheck, AttrContext};
use crate::bgp::{Afi, PeerCapabilities, Safi, Update};
use crate::graceful::Retention;
use crate::rib::Rib;
use crate::rule::{CompileError, Rule};

/// Attribute type of IPv6-Address-Specific Extended Communities (RFC 5701)
const ATTR_IPV6_EXTENDED_COMMUNITIES: u8 = 25;

pub struct Enforcer {
    rib: Rib,
    backend: Box<dyn Backend>,
    retention: Retention,
    /// The backend is behind the rule table: its last commit failed
    behind: bool,
}

/// What one UPDATE says about FlowSpec rules
struct Routes {
    announced: Vec<FlowSpecNlri>,
    withdrawn: Vec<FlowSpecNlri>,
    /// The UPDATE is the End-of-RIB marker of this family
    end_of_rib: Option<Afi>,
    /// The extended communities, which hold the actions of every rule
    /// announced
    communities: Vec<u8>,
    /// The UPDATE carries an rt-redirect-ipv6 action
    redirect_ipv6: bool,
}

impl Enforcer {
    /// Start from an empty ruleset. This also clears rules left behind by
    /// a previous run, and fails if the backend cannot be programmed.
    pub fn new(mut backend: Box<dyn Backend>, retention: Retention) -> Result<Self, BackendError> {
        backend.commit(&[])?;
        Ok(Self {
            rib: Rib::new(),
            backend,
            retention,
            behind: false,
        })
    }

    /// Have the backend enforce exactly the rules in the table
    fn commit(&mut self) -> Result<(), BackendError> {
        let result = self.backend.commit(&self.rib.ordered());
        self.behind = result.is_err();
        result
    }

    /// [`Self::commit`], where a failure has nothing to add but its report
    fn commit_or_report(&mut self) {
        if let Err(e) = self.commit() {
            error!("Failed to update the installed rules: {}", e);
        }
    }

    /// Commit again if the last commit failed
    pub fn retry(&mut self) {
        if self.behind {
            self.commit_or_report();
        }
    }

    /// When [`Self::expire_stale`] next has something to do
    pub fn stale_deadline(&self) -> Option<Instant> {
        self.retention.deadline()
    }

    /// A session is up. Rules kept from the previous one survive only if
    /// the peer says its state for them was preserved.
    pub fn session_established(&mut self, peer: &PeerCapabilities) {
        let stale = self.rib.stale_count(None);
        if self.retention.session_established(&mut self.rib, peer) {
            info!(
                "  Removing {} of {} retained rules: the peer did not preserve them",
                stale - self.rib.stale_count(None),
                stale
            );
            self.commit_or_report();
        }
        if self.rib.stale_count(None) > 0 {
            info!(
                "  {} retained rules wait for the peer to announce them again",
                self.rib.stale_count(None)
            );
        }
    }

    /// An established session has ended: remove its rules (the routes are
    /// gone, RFC 4271 Section 8.2.2), or keep them as stale while the peer
    /// restarts.
    pub fn session_ended(&mut self, down: &SessionDown) {
        let before = self.rib.len();
        let changed = self
            .retention
            .session_ended(&mut self.rib, down, Instant::now());
        if self.rib.is_empty() {
            if before > 0 {
                info!("Session ended, removing {} rules", before);
            }
        } else {
            info!(
                "Session ended, keeping {} rules while the peer restarts ({} removed)",
                self.rib.len(),
                before - self.rib.len()
            );
        }
        if changed {
            self.commit_or_report();
        }
    }

    /// Remove retained rules whose time is up
    pub fn expire_stale(&mut self) {
        let before = self.rib.len();
        if !self.retention.expire(&mut self.rib, Instant::now()) {
            return;
        }
        warn!(
            "The peer did not confirm {} retained rules in time; removing them",
            before - self.rib.len()
        );
        self.commit_or_report();
    }

    /// Remove every rule: the daemon is going away, and must not leave
    /// filtering behind that nothing maintains any more
    pub fn clear(&mut self) {
        self.rib.clear();
        self.commit_or_report();
    }

    /// Apply a received UPDATE to the rule table and commit the result
    pub fn apply_update(&mut self, update: &Update, ctx: &AttrContext, peer: &PeerCapabilities) {
        info!("Received UPDATE");
        let Some(routes) = read_routes(update, ctx, peer) else {
            return;
        };
        let mut changed = false;

        if let Some(afi) = routes.end_of_rib {
            let stale = self.rib.stale_count(Some(afi));
            info!("  End-of-RIB for {:?} FlowSpec", afi);
            if self.retention.end_of_rib(&mut self.rib, afi) {
                info!(
                    "  Removing {} retained rules the peer did not announce again",
                    stale
                );
                changed = true;
            }
        }

        for nlri in &routes.withdrawn {
            info!("  FlowSpec WITHDRAW: {}", nlri);
            match self.rib.withdraw(nlri) {
                Some(rule) => {
                    info!("  Removing rule {}", rule.id);
                    changed = true;
                }
                None => info!("  No rule installed for this NLRI"),
            }
        }

        for nlri in &routes.announced {
            info!("  FlowSpec ADD: {}", nlri);
            // A route whose rule cannot be installed is treated as absent,
            // which also removes the rule an earlier announcement of the
            // same NLRI installed
            let rule = self.admit(nlri, &routes);
            if !self.rib.announce(nlri, rule).is_noop() {
                changed = true;
            }
        }

        if !changed {
            info!("  No change");
            return;
        }
        match self.commit() {
            Ok(()) => info!("  Committed {} rules", self.rib.len()),
            // The rule table stays as the desired state and is committed
            // again later
            Err(e) => error!("  Commit failed, installed rules are unchanged: {}", e),
        }
    }

    /// The rule for an announced NLRI, if it can be installed: it has to
    /// compile, the backend has to be able to enforce it exactly, and
    /// there has to be room for it.
    fn admit(&self, nlri: &FlowSpecNlri, routes: &Routes) -> Option<Rule> {
        let compiled = if routes.redirect_ipv6 {
            Err(CompileError::Unsupported("redirect action".to_string()))
        } else {
            Rule::compile(nlri, &routes.communities)
        };
        let rule = match compiled {
            Ok(rule) => rule,
            Err(e) => {
                warn!("  Not installing: {}", e);
                return None;
            }
        };
        if let Err(e) = self.backend.check(&rule) {
            warn!("  Not installing {}: {}", rule.id, e);
            return None;
        }
        info!("  Rule {}: {:?}", rule.id, rule.action);

        // A backend with a fixed capacity cannot take one more new rule
        match self.backend.max_rules() {
            Some(max) if !self.rib.contains(nlri) && self.rib.len() >= max => {
                warn!(
                    "  Not installing {}: the backend holds at most {} rules",
                    rule.id, max
                );
                None
            }
            _ => Some(rule),
        }
    }
}

/// Read the FlowSpec routes out of an UPDATE. `None` if nothing in it can
/// be used.
fn read_routes(update: &Update, ctx: &AttrContext, peer: &PeerCapabilities) -> Option<Routes> {
    // The FSM has already reset the session for errors that call for it.
    // What is left is either sound, or bad in a way that costs only the
    // routes this UPDATE announces (RFC 7606 treat-as-withdraw).
    let (attrs, withdraw_reason) = match check_attributes(&update.path_attributes, ctx) {
        AttrCheck::Accept(attrs) => (attrs, None),
        AttrCheck::TreatAsWithdraw { attrs, reason } => (attrs, Some(reason)),
        AttrCheck::Reset { reason, .. } => {
            warn!("  Ignoring UPDATE: {}", reason);
            return None;
        }
    };
    // Syntax was checked with the attributes, so these cannot fail
    let (Ok(announced), Ok(withdrawn)) = (
        extract_flowspec(&attrs),
        extract_flowspec_withdrawals(&attrs),
    ) else {
        warn!("  Ignoring UPDATE: FlowSpec NLRI could not be read");
        return None;
    };

    // End-of-RIB: an UPDATE holding nothing but an MP_UNREACH_NLRI with no
    // routes (RFC 4724 Section 2). The peer has finished its initial update
    // for that family, so rules it has not announced again are gone.
    let end_of_rib = match attrs.as_slice() {
        [PathAttribute::MpUnreachNlri(unreach)]
            if unreach.is_flowspec()
                && unreach.withdrawn.is_empty()
                && update.withdrawn_routes.is_empty()
                && update.nlri.is_empty() =>
        {
            Some(unreach.afi)
        }
        _ => None,
    };

    for reason in announced.malformed.iter().chain(&withdrawn.malformed) {
        warn!("  Skipping malformed FlowSpec NLRI: {}", reason);
    }
    let (mut announced, mut withdrawn) = (announced.nlris, withdrawn.nlris);

    // Treat-as-withdraw: the routes this UPDATE announces are handled as
    // if it had withdrawn them, so a rule never stays in force on the
    // strength of an UPDATE that could not be trusted
    if let Some(reason) = withdraw_reason {
        warn!(
            "  Malformed UPDATE ({}): treating its {} announced rule(s) as withdrawn",
            reason,
            announced.len()
        );
        withdrawn.append(&mut announced);
    }

    // A family the peer did not advertise cannot be used in either
    // direction (RFC 5492 Section 3)
    announced.retain(|nlri| {
        let negotiated = peer.supports(nlri.afi, Safi::FlowSpec);
        if !negotiated {
            warn!(
                "  Ignoring {:?} FlowSpec rule, the peer did not advertise that family: {}",
                nlri.afi, nlri
            );
        }
        negotiated
    });

    // rt-redirect-ipv6 travels in the IPv6-Address-Specific Extended
    // Communities attribute (25): 20-octet communities, type 0x00 sub-type
    // 0x0d (RFC 8956 Section 6.1). Like the other redirects it cannot be
    // enforced here.
    let redirect_ipv6 = attrs.iter().any(|attr| match attr {
        PathAttribute::Unknown {
            type_code: ATTR_IPV6_EXTENDED_COMMUNITIES,
            data,
        } => data
            .as_chunks::<20>()
            .0
            .iter()
            .any(|community| community[0] & 0x3f == 0x00 && community[1] == 0x0d),
        _ => false,
    });

    // The actions travel in the extended communities shared by every NLRI
    // announced in this UPDATE
    let communities: Vec<u8> = attrs
        .iter()
        .filter_map(|attr| match attr {
            PathAttribute::ExtendedCommunities(data) => Some(data.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect();

    Some(Routes {
        announced,
        withdrawn,
        end_of_rib,
        communities,
        redirect_ipv6,
    })
}
