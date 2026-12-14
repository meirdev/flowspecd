//! Backend-independent representation of a FlowSpec rule.
//!
//! A [`Rule`] is a FlowSpec NLRI plus its traffic actions, compiled out of
//! the wire encoding (operator bytes, AND/OR chains) into plain match data:
//! address/mask pairs, sets of numeric ranges and `(mask, value)` bit tests.
//! Backends translate a `Rule` to their own format and never see wire-level
//! operators.
//!
//! Compilation is strict: a rule that cannot be represented exactly is
//! rejected with a [`CompileError`] rather than approximated, so a backend
//! never matches more traffic than the peer asked for.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use deku::DekuContainerRead;
use thiserror::Error;

use crate::bgp::flowspec::{
    BitmaskMatch, Component, FlowSpecNlri, NumericMatch, NumericOp, PrefixV6, TrafficAction,
};
use crate::bgp::update_builder::encode_flowspec_nlri;
use crate::bgp::{Afi, Prefix};

/// Largest value of each numeric field
const MAX_PROTOCOL: u32 = 0xFF;
const MAX_PORT: u32 = 0xFFFF;
const MAX_ICMP: u32 = 0xFF;
const MAX_PACKET_LEN: u32 = 0xFFFF;
const MAX_DSCP: u32 = 0x3F;
const MAX_FLOW_LABEL: u32 = 0xF_FFFF;

/// TCP flags: the 12 header bits after the data offset (RFC 8955 Section 4.2.2.9)
const TCP_FLAGS_BITS: u16 = 0x0FFF;

/// Fragment component bits (RFC 8955 Section 4.2.2.12)
pub const FRAG_DONT_FRAGMENT: u16 = 0x01;
pub const FRAG_IS_FRAGMENT: u16 = 0x02;
pub const FRAG_FIRST_FRAGMENT: u16 = 0x04;
pub const FRAG_LAST_FRAGMENT: u16 = 0x08;
/// IPv6 has no DF bit; it is ignored on decoding (RFC 8956 Section 3.6)
const FRAG_BITS_V4: u16 = 0x0F;
const FRAG_BITS_V6: u16 = 0x0E;

/// Upper bound on OR-alternatives a bitmask component may expand to
const MAX_BIT_ALTERNATIVES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CompileError {
    /// The component can never be true, so the rule can never match
    #[error("{0} can never match")]
    Unsatisfiable(&'static str),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("{0} expression is too complex")]
    TooComplex(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Ipv4,
    Ipv6,
}

/// Address match. `None` in [`FlowMatch`] means "any address".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrMatch {
    /// IPv4 prefix; host bits of `addr` are zero
    V4 { addr: Ipv4Addr, len: u8 },
    /// IPv6 `(address & mask) == value`. The mask is a plain prefix unless the
    /// NLRI used a non-zero offset (RFC 8956 Section 3.1).
    V6 { value: Ipv6Addr, mask: Ipv6Addr },
}

/// Set of unsigned values as sorted, disjoint, non-adjacent inclusive ranges
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeSet(Vec<(u32, u32)>);

impl RangeSet {
    fn normalized(mut ranges: Vec<(u32, u32)>) -> Self {
        ranges.sort_unstable();
        let mut out: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
        for (lo, hi) in ranges {
            match out.last_mut() {
                Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
                _ => out.push((lo, hi)),
            }
        }
        Self(out)
    }

    /// Values in `0..=max` selected by one `{lt, gt, eq} value` term
    fn from_term(op: &NumericOp, value: u64, max: u32) -> Self {
        let max64 = max as u64;
        let mut ranges = Vec::new();
        if op.lt && value > 0 {
            ranges.push((0, (value - 1).min(max64) as u32));
        }
        if op.eq && value <= max64 {
            ranges.push((value as u32, value as u32));
        }
        if op.gt && value < max64 {
            ranges.push((value as u32 + 1, max));
        }
        Self::normalized(ranges)
    }

    /// Set holding exactly the given values
    pub fn of(values: &[u32]) -> Self {
        Self::normalized(values.iter().map(|&v| (v, v)).collect())
    }

    pub fn intersect(&self, other: &Self) -> Self {
        let (mut i, mut j) = (0, 0);
        let mut out = Vec::new();
        while i < self.0.len() && j < other.0.len() {
            let (a, b) = (self.0[i], other.0[j]);
            let (lo, hi) = (a.0.max(b.0), a.1.min(b.1));
            if lo <= hi {
                out.push((lo, hi));
            }
            if a.1 < b.1 {
                i += 1;
            } else {
                j += 1;
            }
        }
        Self(out)
    }

    fn union(&self, other: &Self) -> Self {
        Self::normalized(self.0.iter().chain(&other.0).copied().collect())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Inclusive `(low, high)` ranges in ascending order
    pub fn ranges(&self) -> &[(u32, u32)] {
        &self.0
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, value: u32) -> bool {
        self.0.iter().any(|&(lo, hi)| (lo..=hi).contains(&value))
    }
}

/// One bit test: `(field & mask) == value`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitMatch {
    pub mask: u16,
    pub value: u16,
}

/// What a packet must look like to match a rule. Every `Some` field must
/// match (logical AND); `None` places no constraint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowMatch {
    pub family: Family,
    pub dst: Option<AddrMatch>,
    pub src: Option<AddrMatch>,
    /// IPv4 protocol, or IPv6 upper-layer protocol (last next-header)
    pub protocol: Option<RangeSet>,
    /// Source OR destination port. Port fields only match TCP and UDP.
    pub port: Option<RangeSet>,
    pub dst_port: Option<RangeSet>,
    pub src_port: Option<RangeSet>,
    /// ICMP (IPv4) or ICMPv6 (IPv6) type and code
    pub icmp_type: Option<RangeSet>,
    pub icmp_code: Option<RangeSet>,
    /// Total IP packet length including the IP header
    pub packet_len: Option<RangeSet>,
    pub dscp: Option<RangeSet>,
    /// IPv6 only
    pub flow_label: Option<RangeSet>,
    /// TCP flags: any one of these tests (logical OR). Implies TCP.
    pub tcp_flags: Option<Vec<BitMatch>>,
    /// Fragment state, as tests over the `FRAG_*` bits: any one (logical OR)
    pub fragment: Option<Vec<BitMatch>>,
}

impl FlowMatch {
    fn any(family: Family) -> Self {
        Self {
            family,
            dst: None,
            src: None,
            protocol: None,
            port: None,
            dst_port: None,
            src_port: None,
            icmp_type: None,
            icmp_code: None,
            packet_len: None,
            dscp: None,
            flow_label: None,
            tcp_flags: None,
            fragment: None,
        }
    }
}

/// What happens to matching traffic
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Drop,
    /// Drop traffic above this many bytes per second
    LimitBytes(u64),
    /// Drop traffic above this many packets per second
    LimitPackets(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Action {
    pub verdict: Verdict,
    /// Rewrite DSCP of traffic that is not dropped
    pub dscp: Option<u8>,
    /// The T bit of the traffic-action community (RFC 8955 Section 7.3):
    /// after this rule has been applied to a packet it did not drop,
    /// evaluation goes on with the rules that follow, whose actions apply
    /// as well. When false, this rule's decision is final.
    pub continues: bool,
    /// The S bit of the traffic-action community: report a sample of the
    /// packets this rule matches, whatever it then does with them
    pub sample: bool,
}

/// Stable identifier of a rule, derived from its NLRI. The same NLRI gives
/// the same id across restarts, so backends can use it to find their state.
/// It is spelled `fs_<16 hex digits>`, a valid identifier in most backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RuleId(u64);

impl RuleId {
    fn of(nlri: &FlowSpecNlri) -> Self {
        // FNV-1a: std's hasher is not guaranteed stable between releases
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        let afi = (nlri.afi as u16).to_be_bytes();
        for byte in afi.iter().chain(&encode_flowspec_nlri(nlri)) {
            hash ^= *byte as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        Self(hash)
    }
}

#[cfg(feature = "xdp")]
impl RuleId {
    /// The id as a number, for backends that key state by it
    pub fn as_u64(self) -> u64 {
        self.0
    }

    /// Rebuild an id from [`RuleId::as_u64`]
    pub fn from_u64(raw: u64) -> Self {
        Self(raw)
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fs_{:016x}", self.0)
    }
}

/// A compiled FlowSpec rule ready for a backend
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: RuleId,
    pub matches: FlowMatch,
    pub action: Action,
}

impl Rule {
    /// Compile an NLRI and the raw EXTENDED_COMMUNITIES value announced with it
    pub fn compile(nlri: &FlowSpecNlri, ext_communities: &[u8]) -> Result<Self, CompileError> {
        Ok(Self {
            id: RuleId::of(nlri),
            matches: compile_match(nlri)?,
            action: compile_action(ext_communities)?,
        })
    }
}

fn compile_match(nlri: &FlowSpecNlri) -> Result<FlowMatch, CompileError> {
    let family = match nlri.afi {
        Afi::Ipv4 => Family::Ipv4,
        Afi::Ipv6 => Family::Ipv6,
    };
    let frag_bits = match family {
        Family::Ipv4 => FRAG_BITS_V4,
        Family::Ipv6 => FRAG_BITS_V6,
    };
    let mut m = FlowMatch::any(family);
    let mut seen = 0u16;

    for component in &nlri.components {
        let type_bit = 1u16 << component.type_code();
        if seen & type_bit != 0 {
            return Err(CompileError::Unsupported(format!(
                "component type {} given twice",
                component.type_code()
            )));
        }
        seen |= type_bit;

        match (component, family) {
            (Component::DestinationPrefix(p), Family::Ipv4) => m.dst = addr_v4(p),
            (Component::SourcePrefix(p), Family::Ipv4) => m.src = addr_v4(p),
            (Component::DestinationPrefixV6(p), Family::Ipv6) => m.dst = addr_v6(p),
            (Component::SourcePrefixV6(p), Family::Ipv6) => m.src = addr_v6(p),
            (Component::FlowLabel(v), Family::Ipv6) => {
                m.flow_label = Some(numeric("flow-label", v, MAX_FLOW_LABEL)?)
            }
            (
                Component::DestinationPrefix(_)
                | Component::SourcePrefix(_)
                | Component::DestinationPrefixV6(_)
                | Component::SourcePrefixV6(_)
                | Component::FlowLabel(_),
                _,
            ) => {
                return Err(CompileError::Unsupported(format!(
                    "component type {} does not belong to this address family",
                    component.type_code()
                )))
            }
            (Component::IpProtocol(v), _) => {
                m.protocol = Some(numeric("protocol", v, MAX_PROTOCOL)?)
            }
            (Component::Port(v), _) => m.port = Some(numeric("port", v, MAX_PORT)?),
            (Component::DestinationPort(v), _) => {
                m.dst_port = Some(numeric("destination-port", v, MAX_PORT)?)
            }
            (Component::SourcePort(v), _) => {
                m.src_port = Some(numeric("source-port", v, MAX_PORT)?)
            }
            (Component::IcmpType(v), _) => m.icmp_type = Some(numeric("icmp-type", v, MAX_ICMP)?),
            (Component::IcmpCode(v), _) => m.icmp_code = Some(numeric("icmp-code", v, MAX_ICMP)?),
            (Component::PacketLength(v), _) => {
                m.packet_len = Some(numeric("packet-length", v, MAX_PACKET_LEN)?)
            }
            (Component::Dscp(v), _) => {
                // "The six least significant bits contain the DSCP value.
                // All other bits SHOULD be treated as 0." (Section 4.2.2.11)
                let six_bits: Vec<NumericMatch> = v
                    .iter()
                    .map(|m| NumericMatch {
                        op: m.op,
                        value: m.value & MAX_DSCP as u64,
                    })
                    .collect();
                m.dscp = Some(numeric("dscp", &six_bits, MAX_DSCP)?)
            }
            (Component::TcpFlags(v), _) => {
                m.tcp_flags = Some(bitmask("tcp-flags", v, TCP_FLAGS_BITS, !TCP_FLAGS_BITS)?)
            }
            (Component::Fragment(v), _) => m.fragment = Some(bitmask("fragment", v, frag_bits, 0)?),
        }
    }

    Ok(m)
}

fn addr_v4(prefix: &Prefix) -> Option<AddrMatch> {
    if prefix.length == 0 {
        return None;
    }
    let len = prefix.length.min(32);
    let mut octets = [0u8; 4];
    for (dst, src) in octets.iter_mut().zip(&prefix.prefix) {
        *dst = *src;
    }
    let addr = u32::from_be_bytes(octets) & (u32::MAX << (32 - len as u32));
    Some(AddrMatch::V4 {
        addr: Ipv4Addr::from(addr),
        len,
    })
}

fn addr_v6(prefix: &PrefixV6) -> Option<AddrMatch> {
    let length = prefix.length.min(128) as u32;
    let offset = (prefix.offset as u32).min(length);
    let bits = length - offset;
    if bits == 0 {
        return None;
    }

    // The pattern holds address bits offset..length, left-aligned
    let mut octets = [0u8; 16];
    for (dst, src) in octets.iter_mut().zip(&prefix.pattern) {
        *dst = *src;
    }
    let aligned_mask = u128::MAX << (128 - bits);
    let mask = aligned_mask >> offset;
    let value = (u128::from_be_bytes(octets) & aligned_mask) >> offset;

    Some(AddrMatch::V6 {
        value: Ipv6Addr::from(value),
        mask: Ipv6Addr::from(mask),
    })
}

/// Evaluate a numeric operator list: terms chained with the AND bit are
/// intersected, and the resulting groups are ORed together.
fn numeric(
    name: &'static str,
    matches: &[NumericMatch],
    max: u32,
) -> Result<RangeSet, CompileError> {
    let mut result = RangeSet(Vec::new());
    let mut group: Option<RangeSet> = None;

    for m in matches {
        let term = RangeSet::from_term(&m.op, m.value, max);
        group = Some(match group {
            Some(current) if m.op.and => current.intersect(&term),
            Some(current) => {
                result = result.union(&current);
                term
            }
            None => term,
        });
    }
    if let Some(current) = group {
        result = result.union(&current);
    }

    if result.is_empty() {
        return Err(CompileError::Unsatisfiable(name));
    }
    Ok(result)
}

/// One bitmask term as alternatives. With `m` the match bit and `not` the
/// negation (RFC 8955 Section 4.2.1.2):
/// - `m`:      all bits of the value are set
/// - neither:  at least one bit of the value is set
/// - `not`:    no bit of the value is set
/// - both:     at least one bit of the value is clear
///
/// `zero_bits` are positions the packet field never has set (the TCP data
/// offset nibble, "always treated as 0"): a value asking for one of them
/// can never be all-set.
fn bit_term(m: &BitmaskMatch, field_bits: u16, zero_bits: u16) -> Vec<BitMatch> {
    if m.op.match_ && (m.value as u16) & zero_bits != 0 {
        return match m.op.not {
            // "all set" is never true
            false => vec![],
            // ...so "not all set" always is
            true => vec![BitMatch { mask: 0, value: 0 }],
        };
    }
    let value = (m.value as u16) & field_bits;
    let each_bit = (0..16).map(|i| 1u16 << i).filter(|bit| value & bit != 0);

    match (m.op.match_, m.op.not) {
        (true, false) => vec![BitMatch { mask: value, value }],
        (false, true) => vec![BitMatch {
            mask: value,
            value: 0,
        }],
        (false, false) => each_bit
            .map(|bit| BitMatch {
                mask: bit,
                value: bit,
            })
            .collect(),
        (true, true) => each_bit
            .map(|bit| BitMatch {
                mask: bit,
                value: 0,
            })
            .collect(),
    }
}

/// Evaluate a bitmask operator list into OR-alternatives of `(mask, value)`
fn bitmask(
    name: &'static str,
    matches: &[BitmaskMatch],
    field_bits: u16,
    zero_bits: u16,
) -> Result<Vec<BitMatch>, CompileError> {
    let mut result: Vec<BitMatch> = Vec::new();
    let mut group: Option<Vec<BitMatch>> = None;

    let add = |result: &mut Vec<BitMatch>, alternatives: Vec<BitMatch>| {
        for alt in alternatives {
            if !result.contains(&alt) {
                result.push(alt);
            }
        }
        if result.len() > MAX_BIT_ALTERNATIVES {
            return Err(CompileError::TooComplex(name));
        }
        Ok(())
    };

    for m in matches {
        let term = bit_term(m, field_bits, zero_bits);
        group = Some(match group {
            Some(current) if m.op.and => {
                // AND of two alternative lists: every compatible pairing
                let mut product = Vec::new();
                for a in &current {
                    for b in &term {
                        let shared = a.mask & b.mask;
                        if (a.value ^ b.value) & shared != 0 {
                            continue; // requires a bit to be both set and clear
                        }
                        let merged = BitMatch {
                            mask: a.mask | b.mask,
                            value: a.value | b.value,
                        };
                        if !product.contains(&merged) {
                            product.push(merged);
                        }
                    }
                }
                if product.len() > MAX_BIT_ALTERNATIVES {
                    return Err(CompileError::TooComplex(name));
                }
                product
            }
            Some(current) => {
                add(&mut result, current)?;
                term
            }
            None => term,
        });
    }
    if let Some(current) = group {
        add(&mut result, current)?;
    }

    if result.is_empty() {
        return Err(CompileError::Unsatisfiable(name));
    }
    // An alternative with an empty mask is always true and absorbs the rest
    if let Some(always) = result.iter().find(|alt| alt.mask == 0).copied() {
        result = vec![always];
    }
    Ok(result)
}

/// Convert a traffic-rate float into a verdict (RFC 8955 Section 7.1)
fn rate_verdict(rate: f32, limit: fn(u64) -> Verdict) -> Result<Verdict, CompileError> {
    if rate.is_nan() {
        return Err(CompileError::Unsupported("traffic-rate is NaN".to_string()));
    }
    if rate <= 0.0 {
        // Zero means discard; negative values are treated as zero
        return Ok(Verdict::Drop);
    }
    if rate.is_infinite() {
        return Ok(Verdict::Accept);
    }
    // Round up so a fractional rate does not become "drop everything"
    Ok(limit(rate.ceil() as u64))
}

/// Derive the action from FlowSpec extended communities (RFC 8955 Section 7).
/// With no traffic-rate community, matching traffic is accepted.
fn compile_action(ext_communities: &[u8]) -> Result<Action, CompileError> {
    let mut bytes_rate = None;
    let mut packets_rate = None;
    let mut dscp = None;
    // The S and T bits of the traffic-action community
    let mut traffic_action = None;

    for chunk in ext_communities.as_chunks::<8>().0 {
        // Communities that are not FlowSpec actions (route targets, ...) fail
        // to decode and are not ours to interpret
        let Ok((_, community)) = TrafficAction::from_bytes((chunk, 0)) else {
            continue;
        };
        match community {
            TrafficAction::RateBytes { rate, .. } => {
                bytes_rate.get_or_insert(rate_verdict(rate, Verdict::LimitBytes)?);
            }
            TrafficAction::RatePackets { rate, .. } => {
                packets_rate.get_or_insert(rate_verdict(rate, Verdict::LimitPackets)?);
            }
            TrafficAction::TrafficMarking { dscp: value, .. } => {
                dscp.get_or_insert(value);
            }
            // If the community is given twice, the first one counts
            TrafficAction::Action {
                sample,
                non_terminal,
                ..
            } => {
                traffic_action.get_or_insert((sample, non_terminal));
            }
            TrafficAction::RedirectAs2 { .. }
            | TrafficAction::RedirectIpv4 { .. }
            | TrafficAction::RedirectAs4 { .. } => {
                return Err(CompileError::Unsupported("redirect action".to_string()))
            }
        }
    }

    let verdict = match (bytes_rate, packets_rate) {
        (None, None) => Verdict::Accept,
        (Some(v), None) | (None, Some(v)) => v,
        // Either one discarding discards the flow
        (Some(Verdict::Drop), Some(_)) | (Some(_), Some(Verdict::Drop)) => Verdict::Drop,
        (Some(Verdict::Accept), Some(v)) | (Some(v), Some(Verdict::Accept)) => v,
        (Some(_), Some(_)) => {
            return Err(CompileError::Unsupported(
                "byte and packet rate limits on the same rule".to_string(),
            ))
        }
    };

    let (sample, continues) = traffic_action.unwrap_or((false, false));
    Ok(Action {
        verdict,
        dscp,
        continues,
        sample,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::flowspec::BitmaskOp;

    fn num(lt: bool, gt: bool, eq: bool, and: bool, value: u64) -> NumericMatch {
        NumericMatch {
            op: NumericOp {
                end: false,
                and,
                len: 0,
                reserved: false,
                lt,
                gt,
                eq,
            },
            value,
        }
    }

    fn bits(match_: bool, not: bool, and: bool, value: u64) -> BitmaskMatch {
        BitmaskMatch {
            op: BitmaskOp {
                end: false,
                and,
                len: 0,
                reserved: 0,
                not,
                match_,
            },
            value,
        }
    }

    fn v4(components: Vec<Component>) -> FlowSpecNlri {
        FlowSpecNlri {
            afi: Afi::Ipv4,
            components,
        }
    }

    const DISCARD: [u8; 8] = [0x80, 0x06, 0, 0, 0, 0, 0, 0];

    #[test]
    fn test_numeric_single_value_and_or_list() {
        let set = numeric("p", &[num(false, false, true, false, 80)], MAX_PORT).unwrap();
        assert_eq!(set.ranges(), &[(80, 80)]);

        // =80 OR =443 OR =81 -> adjacent values merge
        let set = numeric(
            "p",
            &[
                num(false, false, true, false, 80),
                num(false, false, true, false, 443),
                num(false, false, true, false, 81),
            ],
            MAX_PORT,
        )
        .unwrap();
        assert_eq!(set.ranges(), &[(80, 81), (443, 443)]);
    }

    #[test]
    fn test_numeric_and_makes_a_range() {
        // >=1024 AND <=2000
        let set = numeric(
            "p",
            &[
                num(false, true, true, false, 1024),
                num(true, false, true, true, 2000),
            ],
            MAX_PORT,
        )
        .unwrap();
        assert_eq!(set.ranges(), &[(1024, 2000)]);
        assert!(set.contains(1500) && !set.contains(2001));
    }

    #[test]
    fn test_numeric_and_binds_tighter_than_or() {
        // =22 OR (>=8000 AND <=8080) OR >60000
        let set = numeric(
            "p",
            &[
                num(false, false, true, false, 22),
                num(false, true, true, false, 8000),
                num(true, false, true, true, 8080),
                num(false, true, false, false, 60000),
            ],
            MAX_PORT,
        )
        .unwrap();
        assert_eq!(set.ranges(), &[(22, 22), (8000, 8080), (60001, 65535)]);
    }

    #[test]
    fn test_numeric_not_equal_true_and_false() {
        // lt+gt is "not equal"
        let set = numeric("p", &[num(true, true, false, false, 6)], MAX_PROTOCOL).unwrap();
        assert_eq!(set.ranges(), &[(0, 5), (7, 255)]);
        // lt+gt+eq is always true
        let set = numeric("p", &[num(true, true, true, false, 6)], MAX_PROTOCOL).unwrap();
        assert_eq!(set.ranges(), &[(0, 255)]);
        // no bits is always false
        assert_eq!(
            numeric(
                "protocol",
                &[num(false, false, false, false, 6)],
                MAX_PROTOCOL
            ),
            Err(CompileError::Unsatisfiable("protocol"))
        );
    }

    #[test]
    fn test_numeric_out_of_domain_and_contradiction() {
        // Port 70000 does not exist
        assert!(numeric("p", &[num(false, false, true, false, 70000)], MAX_PORT).is_err());
        // <10 AND >20
        assert!(numeric(
            "p",
            &[
                num(true, false, false, false, 10),
                num(false, true, false, true, 20)
            ],
            MAX_PORT
        )
        .is_err());
        // >65535 is empty, <=70000 is everything
        assert!(numeric("p", &[num(false, true, false, false, 65535)], MAX_PORT).is_err());
        let set = numeric("p", &[num(true, false, true, false, 70000)], MAX_PORT).unwrap();
        assert_eq!(set.ranges(), &[(0, 65535)]);
    }

    #[test]
    fn test_bitmask_terms() {
        const SYN: u64 = 0x02;
        const ACK: u64 = 0x10;
        let one = |m| bitmask("f", &[m], TCP_FLAGS_BITS, !TCP_FLAGS_BITS).unwrap();

        // match: SYN and ACK both set
        assert_eq!(
            one(bits(true, false, false, SYN | ACK)),
            vec![BitMatch {
                mask: 0x12,
                value: 0x12
            }]
        );
        // plain: SYN or ACK set
        assert_eq!(
            one(bits(false, false, false, SYN | ACK)),
            vec![
                BitMatch {
                    mask: 0x02,
                    value: 0x02
                },
                BitMatch {
                    mask: 0x10,
                    value: 0x10
                }
            ]
        );
        // not: neither set
        assert_eq!(
            one(bits(false, true, false, SYN | ACK)),
            vec![BitMatch {
                mask: 0x12,
                value: 0
            }]
        );
        // not+match: at least one clear
        assert_eq!(one(bits(true, true, false, SYN | ACK)).len(), 2);
    }

    #[test]
    fn test_bitmask_and_or() {
        // SYN set AND ACK clear -> one test: (flags & 0x12) == 0x02
        let tests = bitmask(
            "f",
            &[
                bits(true, false, false, 0x02),
                bits(false, true, true, 0x10),
            ],
            TCP_FLAGS_BITS,
            !TCP_FLAGS_BITS,
        )
        .unwrap();
        assert_eq!(
            tests,
            vec![BitMatch {
                mask: 0x12,
                value: 0x02
            }]
        );

        // SYN set AND SYN clear can never match
        assert_eq!(
            bitmask(
                "tcp-flags",
                &[
                    bits(true, false, false, 0x02),
                    bits(false, true, true, 0x02)
                ],
                TCP_FLAGS_BITS,
                !TCP_FLAGS_BITS
            ),
            Err(CompileError::Unsatisfiable("tcp-flags"))
        );

        // "any of no bits" is false
        assert!(bitmask(
            "f",
            &[bits(false, false, false, 0)],
            TCP_FLAGS_BITS,
            !TCP_FLAGS_BITS
        )
        .is_err());
    }

    #[test]
    fn test_tcp_flag_bits_in_the_data_offset_never_match() {
        // A 2-octet value with a bit in the data offset nibble, which the
        // packet field never has set
        let all = |not| {
            bitmask(
                "f",
                &[bits(true, not, false, 0x1002)],
                TCP_FLAGS_BITS,
                !TCP_FLAGS_BITS,
            )
        };
        // "all of these set" can never be true...
        assert_eq!(all(false), Err(CompileError::Unsatisfiable("f")));
        // ...and "not all set" always is
        assert_eq!(all(true).unwrap(), vec![BitMatch { mask: 0, value: 0 }]);
        // "any set" just loses the impossible bit
        let any = bitmask(
            "f",
            &[bits(false, false, false, 0x1002)],
            TCP_FLAGS_BITS,
            !TCP_FLAGS_BITS,
        );
        assert_eq!(
            any.unwrap(),
            vec![BitMatch {
                mask: 0x02,
                value: 0x02
            }]
        );
    }

    #[test]
    fn test_dscp_uses_six_bits() {
        // 0xEE with the two upper bits ignored is 46
        let nlri = v4(vec![Component::Dscp(vec![num(
            false, false, true, false, 0xEE,
        )])]);
        let rule = Rule::compile(&nlri, &DISCARD).unwrap();
        assert_eq!(rule.matches.dscp.unwrap().ranges(), &[(46, 46)]);
    }

    #[test]
    fn test_ipv6_fragment_ignores_dont_fragment() {
        let nlri = FlowSpecNlri {
            afi: Afi::Ipv6,
            components: vec![Component::Fragment(vec![bits(true, false, false, 0x03)])],
        };
        let rule = Rule::compile(&nlri, &DISCARD).unwrap();
        assert_eq!(
            rule.matches.fragment,
            Some(vec![BitMatch {
                mask: FRAG_IS_FRAGMENT,
                value: FRAG_IS_FRAGMENT
            }])
        );
    }

    #[test]
    fn test_addr_v4_masks_host_bits() {
        let p = Prefix {
            length: 20,
            prefix: vec![10, 1, 0xFF],
        };
        assert_eq!(
            addr_v4(&p),
            Some(AddrMatch::V4 {
                addr: Ipv4Addr::new(10, 1, 0xF0, 0),
                len: 20
            })
        );
        let any = Prefix {
            length: 0,
            prefix: vec![],
        };
        assert_eq!(addr_v4(&any), None);
    }

    #[test]
    fn test_addr_v6_prefix_and_offset() {
        let p = PrefixV6 {
            length: 32,
            offset: 0,
            pattern: vec![0x20, 0x01, 0x0d, 0xb8],
        };
        assert_eq!(
            addr_v6(&p),
            Some(AddrMatch::V6 {
                value: "2001:db8::".parse().unwrap(),
                mask: "ffff:ffff::".parse().unwrap(),
            })
        );

        // Bits 64..104 of the address
        let p = PrefixV6 {
            length: 104,
            offset: 64,
            pattern: vec![0x12, 0x34, 0x56, 0x78, 0x9a],
        };
        assert_eq!(
            addr_v6(&p),
            Some(AddrMatch::V6 {
                value: "::1234:5678:9a00:0".parse().unwrap(),
                mask: "::ffff:ffff:ff00:0".parse().unwrap(),
            })
        );
    }

    #[test]
    fn test_action_defaults_to_accept() {
        let rule = Rule::compile(&v4(vec![]), &[]).unwrap();
        assert_eq!(
            rule.action,
            Action {
                verdict: Verdict::Accept,
                dscp: None,
                continues: false,
                sample: false,
            }
        );
        // A route target is not a FlowSpec action
        let rt = [0x00, 0x02, 0xFD, 0xE9, 0, 0, 0, 100];
        assert_eq!(compile_action(&rt).unwrap().verdict, Verdict::Accept);
    }

    #[test]
    fn test_action_rates() {
        let rate = |type_low: u8, rate: f32| {
            let mut c = vec![0x80, type_low, 0, 0];
            c.extend_from_slice(&rate.to_be_bytes());
            compile_action(&c)
        };
        assert_eq!(rate(0x06, 0.0).unwrap().verdict, Verdict::Drop);
        assert_eq!(rate(0x06, -5.0).unwrap().verdict, Verdict::Drop);
        assert_eq!(
            rate(0x06, 1000.0).unwrap().verdict,
            Verdict::LimitBytes(1000)
        );
        assert_eq!(rate(0x06, 0.25).unwrap().verdict, Verdict::LimitBytes(1));
        assert_eq!(rate(0x0c, 50.0).unwrap().verdict, Verdict::LimitPackets(50));
        assert_eq!(rate(0x06, f32::INFINITY).unwrap().verdict, Verdict::Accept);
        assert!(rate(0x06, f32::NAN).is_err());
    }

    #[test]
    fn test_action_mark_combines_with_rate() {
        let mut c = vec![0x80, 0x09, 0, 0, 0, 0, 0, 46];
        c.extend_from_slice(&[0x80, 0x06, 0, 0]);
        c.extend_from_slice(&1000.0f32.to_be_bytes());
        assert_eq!(
            compile_action(&c).unwrap(),
            Action {
                verdict: Verdict::LimitBytes(1000),
                dscp: Some(46),
                continues: false,
                sample: false,
            }
        );
    }

    #[test]
    fn test_action_t_bit() {
        // traffic-action with the T bit (the last bit) set, then clear
        let continues = [0x80, 0x07, 0, 0, 0, 0, 0, 0x01];
        let stops = [0x80, 0x07, 0, 0, 0, 0, 0, 0x00];
        assert!(compile_action(&continues).unwrap().continues);
        assert!(!compile_action(&stops).unwrap().continues);
        // No traffic-action community: evaluation stops
        assert!(!compile_action(&DISCARD).unwrap().continues);
        // The S bit alone does not make a rule continue
        assert!(
            !compile_action(&[0x80, 0x07, 0, 0, 0, 0, 0, 0x02])
                .unwrap()
                .continues
        );

        // It combines with the other actions
        let mut marked = vec![0x80, 0x09, 0, 0, 0, 0, 0, 46];
        marked.extend_from_slice(&continues);
        assert_eq!(
            compile_action(&marked).unwrap(),
            Action {
                verdict: Verdict::Accept,
                dscp: Some(46),
                continues: true,
                sample: false,
            }
        );
        // The first traffic-action community counts
        let mut both = stops.to_vec();
        both.extend_from_slice(&continues);
        assert!(!compile_action(&both).unwrap().continues);
    }

    #[test]
    fn test_action_s_bit() {
        let sample = [0x80, 0x07, 0, 0, 0, 0, 0, 0x02];
        let sample_and_continue = [0x80, 0x07, 0, 0, 0, 0, 0, 0x03];
        let plain = [0x80, 0x07, 0, 0, 0, 0, 0, 0x00];

        let action = compile_action(&sample).unwrap();
        assert!(action.sample && !action.continues);
        let action = compile_action(&sample_and_continue).unwrap();
        assert!(action.sample && action.continues);
        assert!(!compile_action(&plain).unwrap().sample);
        assert!(!compile_action(&DISCARD).unwrap().sample);

        // A sampled rule still does what its other actions say
        let mut discard = DISCARD.to_vec();
        discard.extend_from_slice(&sample);
        assert_eq!(
            compile_action(&discard).unwrap(),
            Action {
                verdict: Verdict::Drop,
                dscp: None,
                continues: false,
                sample: true,
            }
        );
    }

    #[test]
    fn test_action_redirect_is_rejected() {
        let redirect = [0x80, 0x08, 0xFD, 0xE9, 0, 0, 0, 100];
        assert!(matches!(
            compile_action(&redirect),
            Err(CompileError::Unsupported(_))
        ));
    }

    #[test]
    fn test_rule_id_is_stable_and_distinct() {
        let port = |v| {
            v4(vec![Component::DestinationPort(vec![num(
                false, false, true, false, v,
            )])])
        };
        let a = Rule::compile(&port(80), &DISCARD).unwrap();
        let b = Rule::compile(&port(80), &[]).unwrap();
        let c = Rule::compile(&port(81), &DISCARD).unwrap();
        // The id follows the NLRI, not the action
        assert_eq!(a.id, b.id);
        assert_ne!(a.id, c.id);
        assert_eq!(a.id.to_string().len(), "fs_".len() + 16);

        // Same components in the other address family are a different rule
        let mut v6 = port(80);
        v6.afi = Afi::Ipv6;
        assert_ne!(a.id, Rule::compile(&v6, &DISCARD).unwrap().id);
    }

    #[test]
    fn test_family_mismatch_is_rejected() {
        let nlri = FlowSpecNlri {
            afi: Afi::Ipv6,
            components: vec![Component::DestinationPrefix(Prefix {
                length: 8,
                prefix: vec![10],
            })],
        };
        assert!(Rule::compile(&nlri, &DISCARD).is_err());
    }
}
