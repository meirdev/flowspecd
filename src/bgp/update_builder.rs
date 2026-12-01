//! BGP UPDATE message builder for FlowSpec
//!
//! Builds binary UPDATE messages with MP_REACH_NLRI/MP_UNREACH_NLRI
//! containing FlowSpec NLRIs and Extended Communities for traffic actions.

use deku::DekuContainerWrite;

use super::flowspec::{
    BitmaskMatch, Component, ComponentType, FlowSpecNlri, NumericMatch, PrefixV6, TrafficAction,
};
use super::{Afi, Prefix, AS_TRANS};

/// Path attribute type codes
const ATTR_ORIGIN: u8 = 1;
const ATTR_AS_PATH: u8 = 2;
const ATTR_LOCAL_PREF: u8 = 5;
const ATTR_MP_REACH_NLRI: u8 = 14;
const ATTR_MP_UNREACH_NLRI: u8 = 15;
const ATTR_EXTENDED_COMMUNITIES: u8 = 16;
const ATTR_AS4_PATH: u8 = 17;

/// AS_PATH segment type: ordered list of AS numbers
const AS_SEQUENCE: u8 = 2;

/// SAFI for FlowSpec
const SAFI_FLOWSPEC: u8 = 133;

/// AFI of the NLRIs carried in one MP attribute (they must all share it)
fn afi_of(nlris: &[&FlowSpecNlri]) -> u16 {
    let afi = nlris.first().map(|n| n.afi).unwrap_or(Afi::Ipv4);
    debug_assert!(nlris.iter().all(|n| n.afi == afi));
    afi as u16
}

/// Properties of the session that decide how routes we originate are
/// described in their path attributes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathContext {
    pub local_as: u32,
    /// The peer is in another AS
    pub ebgp: bool,
    /// The peer understands 4-octet AS numbers in AS_PATH (RFC 6793)
    pub peer_four_octet_as: bool,
}

impl Default for PathContext {
    /// An iBGP session between 4-octet capable speakers
    fn default() -> Self {
        Self {
            local_as: 65001,
            ebgp: false,
            peer_four_octet_as: true,
        }
    }
}

/// UPDATE message builder
pub struct UpdateBuilder {
    context: PathContext,
    announces: Vec<(FlowSpecNlri, Vec<TrafficAction>)>,
    withdraws: Vec<FlowSpecNlri>,
}

impl UpdateBuilder {
    pub fn new() -> Self {
        Self::with_context(PathContext::default())
    }

    pub fn with_context(context: PathContext) -> Self {
        Self {
            context,
            announces: Vec::new(),
            withdraws: Vec::new(),
        }
    }

    /// Add a FlowSpec announcement with its traffic actions
    pub fn announce(&mut self, nlri: FlowSpecNlri, actions: Vec<TrafficAction>) {
        self.announces.push((nlri, actions));
    }

    /// Add a FlowSpec withdrawal
    pub fn withdraw(&mut self, nlri: FlowSpecNlri) {
        self.withdraws.push(nlri);
    }

    /// Build the complete UPDATE message body (without header)
    pub fn build(&self) -> Vec<u8> {
        let mut update = Vec::new();

        // Withdrawn routes length (2 bytes) - always 0 for FlowSpec
        update.extend_from_slice(&[0x00, 0x00]);

        // Build path attributes
        let mut path_attrs = Vec::new();

        // For announcements: MP_REACH_NLRI, ORIGIN, AS_PATH, LOCAL_PREF (iBGP
        // only), EXTENDED_COMMUNITIES. MP_REACH_NLRI goes first so that a
        // receiver that finds a later attribute malformed already knows
        // which routes the UPDATE is about (RFC 7606 Section 5.1).
        if !self.announces.is_empty() {
            let nlris: Vec<&FlowSpecNlri> = self.announces.iter().map(|(n, _)| n).collect();
            path_attrs.extend(build_mp_reach_nlri(&nlris));

            path_attrs.extend(build_origin_attr());
            path_attrs.extend(build_as_path_attrs(&self.context));
            if !self.context.ebgp {
                // LOCAL_PREF must not be sent to an external peer
                path_attrs.extend(build_local_pref_attr());
            }

            let actions: Vec<&TrafficAction> = self.announces.iter().flat_map(|(_, a)| a).collect();
            path_attrs.extend(build_extended_communities(&actions));
        }

        // For withdrawals, we need: MP_UNREACH_NLRI
        if !self.withdraws.is_empty() {
            let nlris: Vec<&FlowSpecNlri> = self.withdraws.iter().collect();
            path_attrs.extend(build_mp_unreach_nlri(&nlris));
        }

        // Path attributes length (2 bytes)
        let attr_len = path_attrs.len() as u16;
        update.extend_from_slice(&attr_len.to_be_bytes());

        // Path attributes
        update.extend(path_attrs);

        // NLRI (empty for FlowSpec - uses MP_REACH_NLRI instead)
        update
    }
}

impl Default for UpdateBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Body of the End-of-RIB marker for a FlowSpec family: an UPDATE holding
/// only an MP_UNREACH_NLRI with no withdrawn routes (RFC 4724 Section 2)
pub fn end_of_rib(afi: Afi) -> Vec<u8> {
    let [afi_hi, afi_lo] = (afi as u16).to_be_bytes();
    vec![
        0x00,
        0x00, // no withdrawn routes
        0x00,
        0x06, // path attribute length
        0x80,
        ATTR_MP_UNREACH_NLRI,
        0x03, // optional, three octets
        afi_hi,
        afi_lo,
        SAFI_FLOWSPEC,
    ]
}

/// Build ORIGIN attribute (IGP = 0)
fn build_origin_attr() -> Vec<u8> {
    vec![
        0x40, // Flags: Transitive, Well-known
        ATTR_ORIGIN,
        0x01, // Length: 1 byte
        0x00, // Value: IGP
    ]
}

/// Build AS_PATH (and AS4_PATH when needed) for a route we originate.
///
/// To an internal peer the path is empty. To an external peer it holds our
/// own AS (RFC 4271 Section 5.1.2). A peer without 4-octet AS support gets
/// 2-octet AS numbers, with AS_TRANS standing in for a large one and the
/// real path in AS4_PATH (RFC 6793 Section 4.2.2).
fn build_as_path_attrs(context: &PathContext) -> Vec<u8> {
    if !context.ebgp {
        return vec![
            0x40, // Flags: Transitive, Well-known
            ATTR_AS_PATH,
            0x00, // Length: 0 bytes (empty AS_PATH)
        ];
    }

    let segment_header = [AS_SEQUENCE, 1]; // one AS number follows
    let four_octet = context.local_as.to_be_bytes();

    if context.peer_four_octet_as {
        let mut attr = vec![0x40, ATTR_AS_PATH, 6];
        attr.extend_from_slice(&segment_header);
        attr.extend_from_slice(&four_octet);
        return attr;
    }

    let two_octet = u16::try_from(context.local_as).unwrap_or(AS_TRANS);
    let mut attrs = vec![0x40, ATTR_AS_PATH, 4];
    attrs.extend_from_slice(&segment_header);
    attrs.extend_from_slice(&two_octet.to_be_bytes());
    if two_octet == AS_TRANS {
        // Optional transitive
        attrs.extend_from_slice(&[0xC0, ATTR_AS4_PATH, 6]);
        attrs.extend_from_slice(&segment_header);
        attrs.extend_from_slice(&four_octet);
    }
    attrs
}

/// Build LOCAL_PREF attribute (default 100)
fn build_local_pref_attr() -> Vec<u8> {
    vec![
        0x40, // Flags: Transitive, Well-known
        ATTR_LOCAL_PREF,
        0x04, // Length: 4 bytes
        0x00,
        0x00,
        0x00,
        0x64, // Value: 100
    ]
}

/// Build MP_REACH_NLRI attribute with FlowSpec NLRIs
fn build_mp_reach_nlri(nlris: &[&FlowSpecNlri]) -> Vec<u8> {
    let mut value = Vec::new();

    // AFI (2 bytes)
    value.extend_from_slice(&afi_of(nlris).to_be_bytes());

    // SAFI (1 byte): FlowSpec = 133
    value.push(SAFI_FLOWSPEC);

    // Next hop length (1 byte): 0 for FlowSpec
    value.push(0x00);

    // Reserved (1 byte)
    value.push(0x00);

    // NLRI(s)
    for nlri in nlris {
        value.extend(encode_flowspec_nlri(nlri));
    }

    // Build attribute header
    let mut attr = Vec::new();

    // Flags: Optional (0x80), Extended length if > 255 bytes
    if value.len() > 255 {
        attr.push(0x90); // Optional, Extended length
        attr.push(ATTR_MP_REACH_NLRI);
        let len = value.len() as u16;
        attr.extend_from_slice(&len.to_be_bytes());
    } else {
        attr.push(0x80); // Optional
        attr.push(ATTR_MP_REACH_NLRI);
        attr.push(value.len() as u8);
    }

    attr.extend(value);
    attr
}

/// Build MP_UNREACH_NLRI attribute for withdrawals
fn build_mp_unreach_nlri(nlris: &[&FlowSpecNlri]) -> Vec<u8> {
    let mut value = Vec::new();

    // AFI (2 bytes)
    value.extend_from_slice(&afi_of(nlris).to_be_bytes());

    // SAFI (1 byte): FlowSpec = 133
    value.push(SAFI_FLOWSPEC);

    // NLRI(s) - no next hop for withdrawals
    for nlri in nlris {
        value.extend(encode_flowspec_nlri(nlri));
    }

    // Build attribute header
    let mut attr = Vec::new();

    if value.len() > 255 {
        attr.push(0x90); // Optional, Extended length
        attr.push(ATTR_MP_UNREACH_NLRI);
        let len = value.len() as u16;
        attr.extend_from_slice(&len.to_be_bytes());
    } else {
        attr.push(0x80); // Optional
        attr.push(ATTR_MP_UNREACH_NLRI);
        attr.push(value.len() as u8);
    }

    attr.extend(value);
    attr
}

/// Build EXTENDED_COMMUNITIES attribute with traffic actions
fn build_extended_communities(actions: &[&TrafficAction]) -> Vec<u8> {
    let mut value = Vec::new();

    for action in actions {
        value.extend(encode_traffic_action(action));
    }

    if value.is_empty() {
        return Vec::new();
    }

    // Build attribute header
    let mut attr = Vec::new();

    // Flags: Optional (0x80), Transitive (0x40)
    if value.len() > 255 {
        attr.push(0xD0); // Optional, Transitive, Extended length
        attr.push(ATTR_EXTENDED_COMMUNITIES);
        let len = value.len() as u16;
        attr.extend_from_slice(&len.to_be_bytes());
    } else {
        attr.push(0xC0); // Optional, Transitive
        attr.push(ATTR_EXTENDED_COMMUNITIES);
        attr.push(value.len() as u8);
    }

    attr.extend(value);
    attr
}

/// Encode a FlowSpec NLRI to bytes (length + components)
pub fn encode_flowspec_nlri(nlri: &FlowSpecNlri) -> Vec<u8> {
    let mut components_bytes = Vec::new();

    // Sort components by type number (RFC 5575 requirement)
    let mut sorted_components: Vec<&Component> = nlri.components.iter().collect();
    sorted_components.sort_by_key(|c| c.type_code());

    for component in sorted_components {
        components_bytes.extend(encode_component(component));
    }

    // Encode length (1 or 2 bytes)
    let len = components_bytes.len();
    let mut result = Vec::new();

    if len >= 240 {
        // Extended length: 2 bytes
        result.push(0xF0 | ((len >> 8) as u8 & 0x0F));
        result.push(len as u8);
    } else {
        result.push(len as u8);
    }

    result.extend(components_bytes);
    result
}

/// Encode a single FlowSpec component
pub fn encode_component(component: &Component) -> Vec<u8> {
    match component {
        Component::DestinationPrefix(prefix) => {
            encode_prefix_component(ComponentType::DestinationPrefix, prefix)
        }
        Component::SourcePrefix(prefix) => {
            encode_prefix_component(ComponentType::SourcePrefix, prefix)
        }
        Component::DestinationPrefixV6(prefix) => {
            encode_prefix_v6_component(ComponentType::DestinationPrefix, prefix)
        }
        Component::SourcePrefixV6(prefix) => {
            encode_prefix_v6_component(ComponentType::SourcePrefix, prefix)
        }
        Component::IpProtocol(matches) => {
            encode_numeric_component(ComponentType::IpProtocol, matches)
        }
        Component::Port(matches) => encode_numeric_component(ComponentType::Port, matches),
        Component::DestinationPort(matches) => {
            encode_numeric_component(ComponentType::DestinationPort, matches)
        }
        Component::SourcePort(matches) => {
            encode_numeric_component(ComponentType::SourcePort, matches)
        }
        Component::IcmpType(matches) => encode_numeric_component(ComponentType::IcmpType, matches),
        Component::IcmpCode(matches) => encode_numeric_component(ComponentType::IcmpCode, matches),
        Component::TcpFlags(matches) => encode_bitmask_component(ComponentType::TcpFlags, matches),
        Component::PacketLength(matches) => {
            encode_numeric_component(ComponentType::PacketLength, matches)
        }
        Component::Dscp(matches) => encode_numeric_component(ComponentType::Dscp, matches),
        Component::Fragment(matches) => encode_bitmask_component(ComponentType::Fragment, matches),
        Component::FlowLabel(matches) => {
            encode_numeric_component(ComponentType::FlowLabel, matches)
        }
    }
}

/// Encode a prefix component (destination or source)
fn encode_prefix_component(ctype: ComponentType, prefix: &Prefix) -> Vec<u8> {
    let mut bytes = vec![ctype as u8];
    bytes.push(prefix.length);
    bytes.extend(&prefix.prefix);
    bytes
}

/// Encode an IPv6 prefix component: type, length, offset, pattern
fn encode_prefix_v6_component(ctype: ComponentType, prefix: &PrefixV6) -> Vec<u8> {
    let mut bytes = vec![ctype as u8, prefix.length, prefix.offset];
    bytes.extend(&prefix.pattern);
    bytes
}

/// Encode a numeric component (port, protocol, etc.)
/// The end bit is set ONLY on the last match regardless of what the struct says
fn encode_numeric_component(ctype: ComponentType, matches: &[NumericMatch]) -> Vec<u8> {
    let mut bytes = vec![ctype as u8];

    for (i, m) in matches.iter().enumerate() {
        let is_last = i == matches.len() - 1;
        // Override the end bit - only set on last match
        let mut op = m.op;
        op.end = is_last;
        bytes.push(encode_numeric_op(&op, is_last));
        bytes.extend(encode_numeric_value(m.value, m.op.len));
    }

    bytes
}

/// Encode a bitmask component (tcp-flags, fragment)
/// The end bit is set ONLY on the last match regardless of what the struct says
fn encode_bitmask_component(ctype: ComponentType, matches: &[BitmaskMatch]) -> Vec<u8> {
    let mut bytes = vec![ctype as u8];

    for (i, m) in matches.iter().enumerate() {
        let is_last = i == matches.len() - 1;
        // Override the end bit - only set on last match
        let mut op = m.op;
        op.end = is_last;
        bytes.push(encode_bitmask_op(&op, is_last));
        bytes.extend(encode_numeric_value(m.value, m.op.len));
    }

    bytes
}

/// Encode a NumericOp to a single byte
fn encode_numeric_op(op: &super::flowspec::NumericOp, is_last: bool) -> u8 {
    let mut byte: u8 = 0;
    if is_last {
        byte |= 0x80; // end bit
    }
    if op.and {
        byte |= 0x40;
    }
    byte |= (op.len & 0x03) << 4;
    if op.lt {
        byte |= 0x04;
    }
    if op.gt {
        byte |= 0x02;
    }
    if op.eq {
        byte |= 0x01;
    }
    byte
}

/// Encode a BitmaskOp to a single byte
fn encode_bitmask_op(op: &super::flowspec::BitmaskOp, is_last: bool) -> u8 {
    let mut byte: u8 = 0;
    if is_last {
        byte |= 0x80; // end bit
    }
    if op.and {
        byte |= 0x40;
    }
    byte |= (op.len & 0x03) << 4;
    if op.not {
        byte |= 0x02;
    }
    if op.match_ {
        byte |= 0x01;
    }
    byte
}

/// Encode a numeric value based on length field
fn encode_numeric_value(value: u64, len: u8) -> Vec<u8> {
    match len {
        0 => vec![value as u8],                     // 1 byte
        1 => (value as u16).to_be_bytes().to_vec(), // 2 bytes
        2 => (value as u32).to_be_bytes().to_vec(), // 4 bytes
        _ => value.to_be_bytes().to_vec(),          // 8 bytes
    }
}

/// Encode a TrafficAction to 8-byte extended community
fn encode_traffic_action(action: &TrafficAction) -> Vec<u8> {
    // Use deku's to_bytes for serialization
    action.to_bytes().unwrap_or_else(|_| vec![0; 8])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::flowspec::{BitmaskOp, NumericOp};

    #[test]
    fn test_encode_destination_prefix() {
        let prefix = Prefix {
            length: 24,
            prefix: vec![192, 168, 1],
        };
        let bytes = encode_prefix_component(ComponentType::DestinationPrefix, &prefix);
        assert_eq!(bytes, vec![0x01, 0x18, 0xC0, 0xA8, 0x01]);
    }

    #[test]
    fn test_encode_destination_port() {
        let matches = vec![NumericMatch {
            op: NumericOp {
                end: true,
                and: false,
                len: 0,
                reserved: false,
                lt: false,
                gt: false,
                eq: true,
            },
            value: 80,
        }];
        let bytes = encode_numeric_component(ComponentType::DestinationPort, &matches);
        // Type=5, Op=0x81 (end, eq), Value=80
        assert_eq!(bytes, vec![0x05, 0x81, 0x50]);
    }

    #[test]
    fn test_encode_tcp_flags() {
        let matches = vec![BitmaskMatch {
            op: BitmaskOp {
                end: true,
                and: false,
                len: 0,
                reserved: 0,
                not: false,
                match_: true,
            },
            value: 0x02, // SYN
        }];
        let bytes = encode_bitmask_component(ComponentType::TcpFlags, &matches);
        // Type=9, Op=0x81 (end, match), Value=0x02
        assert_eq!(bytes, vec![0x09, 0x81, 0x02]);
    }

    #[test]
    fn test_encode_flowspec_nlri() {
        let nlri = FlowSpecNlri {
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
                value: 80,
            }])],
        };
        let bytes = encode_flowspec_nlri(&nlri);
        // Length=3, Type=5, Op=0x81, Value=80
        assert_eq!(bytes, vec![0x03, 0x05, 0x81, 0x50]);
    }

    #[test]
    fn test_build_update_announce() {
        let nlri = FlowSpecNlri {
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
                value: 80,
            }])],
        };
        let action = TrafficAction::RateBytes {
            as_number: 0,
            rate: 0.0,
        };

        let mut builder = UpdateBuilder::new();
        builder.announce(nlri, vec![action]);
        let bytes = builder.build();

        // Should have: withdrawn_len(2) + attr_len(2) + attrs(variable)
        assert!(bytes.len() > 4);
        // Withdrawn length should be 0
        assert_eq!(&bytes[0..2], &[0x00, 0x00]);
    }

    #[test]
    fn test_build_update_withdraw() {
        let nlri = FlowSpecNlri {
            afi: Afi::Ipv4,
            components: vec![Component::SourcePrefix(Prefix {
                length: 24,
                prefix: vec![10, 0, 0],
            })],
        };

        let mut builder = UpdateBuilder::new();
        builder.withdraw(nlri);
        let bytes = builder.build();

        // Should have MP_UNREACH_NLRI
        assert!(bytes.len() > 4);
    }

    fn announce_attrs(context: PathContext) -> Vec<crate::bgp::attributes::PathAttribute> {
        use crate::bgp::command::parse_command;
        let cmd = parse_command("announce flowspec destination-port =80 then discard").unwrap();
        let mut builder = UpdateBuilder::with_context(context);
        builder.announce(cmd.flowspec, cmd.actions);
        let body = builder.build();
        let attr_len = u16::from_be_bytes([body[2], body[3]]) as usize;
        assert_eq!(body.len(), 4 + attr_len);
        crate::bgp::attributes::parse_path_attributes(&body[4..]).unwrap()
    }

    #[test]
    fn test_mp_reach_nlri_is_the_first_attribute() {
        use crate::bgp::attributes::PathAttribute;
        for context in [
            PathContext::default(),
            PathContext {
                local_as: 4_200_000_001,
                ebgp: true,
                peer_four_octet_as: false,
            },
        ] {
            let attrs = announce_attrs(context);
            assert!(matches!(attrs[0], PathAttribute::MpReachNlri(_)));
        }
    }

    #[test]
    fn test_ibgp_path_attributes() {
        use crate::bgp::attributes::PathAttribute;
        let attrs = announce_attrs(PathContext::default());
        assert!(attrs.contains(&PathAttribute::AsPath(vec![])));
        assert!(attrs.contains(&PathAttribute::LocalPref(100)));
    }

    #[test]
    fn test_ebgp_path_attributes() {
        use crate::bgp::attributes::PathAttribute;
        let attrs = announce_attrs(PathContext {
            local_as: 65001,
            ebgp: true,
            peer_four_octet_as: true,
        });
        // AS_SEQUENCE of one 4-octet AS, and no LOCAL_PREF
        assert!(attrs.contains(&PathAttribute::AsPath(vec![2, 1, 0, 0, 0xFD, 0xE9])));
        assert!(!attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::LocalPref(_))));
    }

    #[test]
    fn test_ebgp_to_two_octet_peer() {
        use crate::bgp::attributes::PathAttribute;
        let old_peer = |local_as| {
            announce_attrs(PathContext {
                local_as,
                ebgp: true,
                peer_four_octet_as: false,
            })
        };

        // A small AS fits the 2-octet path; no AS4_PATH needed
        let attrs = old_peer(65001);
        assert!(attrs.contains(&PathAttribute::AsPath(vec![2, 1, 0xFD, 0xE9])));
        assert!(!attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::Unknown { type_code: 17, .. })));

        // A large AS: AS_TRANS in AS_PATH, the real number in AS4_PATH
        let attrs = old_peer(4_200_000_001);
        assert!(attrs.contains(&PathAttribute::AsPath(vec![2, 1, 0x5B, 0xA0])));
        assert!(attrs.contains(&PathAttribute::Unknown {
            type_code: 17,
            data: vec![2, 1, 0xFA, 0x56, 0xEA, 0x01],
        }));
    }

    #[test]
    fn test_end_of_rib_marker() {
        use crate::bgp::attributes::{parse_path_attributes, PathAttribute};
        use crate::bgp::Safi;

        let body = end_of_rib(Afi::Ipv6);
        assert_eq!(&body[..4], &[0, 0, 0, 6]);
        let attrs = parse_path_attributes(&body[4..]).unwrap();
        assert_eq!(attrs.len(), 1);
        let PathAttribute::MpUnreachNlri(unreach) = &attrs[0] else {
            panic!("expected MP_UNREACH_NLRI");
        };
        assert_eq!((unreach.afi, unreach.safi), (Afi::Ipv6, Safi::FlowSpec));
        assert!(unreach.withdrawn.is_empty());
    }

    #[test]
    fn test_ipv6_nlri_roundtrip_and_afi() {
        let nlri = FlowSpecNlri {
            afi: Afi::Ipv6,
            components: vec![Component::DestinationPrefixV6(PrefixV6 {
                length: 32,
                offset: 0,
                pattern: vec![0x20, 0x01, 0x0d, 0xb8],
            })],
        };
        let bytes = encode_flowspec_nlri(&nlri);
        assert_eq!(bytes, vec![0x07, 0x01, 0x20, 0x00, 0x20, 0x01, 0x0d, 0xb8]);
        assert_eq!(FlowSpecNlri::parse(&bytes, Afi::Ipv6).unwrap().0, nlri);

        let mut builder = UpdateBuilder::new();
        builder.withdraw(nlri);
        let update = builder.build();
        // withdrawn_len(2) attr_len(2) flags type len, then AFI = 2
        assert_eq!(&update[7..10], &[0x00, 0x02, 0x85]);
    }

    #[test]
    fn test_encode_traffic_action_discard() {
        let action = TrafficAction::RateBytes {
            as_number: 0,
            rate: 0.0,
        };
        let bytes = encode_traffic_action(&action);
        // Type=0x8006, AS=0, Rate=0.0
        assert_eq!(bytes, vec![0x80, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn test_debug_full_update() {
        use crate::bgp::command::parse_command;

        let cmd =
            parse_command("announce flowspec destination-port =80 protocol =tcp then discard")
                .unwrap();

        let mut builder = UpdateBuilder::new();
        builder.announce(cmd.flowspec, cmd.actions);
        let bytes = builder.build();

        eprintln!("Full UPDATE bytes ({} bytes): {:02X?}", bytes.len(), bytes);

        // The test itself just verifies we can build without panicking
        assert!(!bytes.is_empty());
    }
}
