//! Validation of the path attributes of a received UPDATE.
//!
//! RFC 4271 Section 6.3 says what has to be checked. RFC 7606 revises what
//! to do when a check fails: resetting the session over one bad route takes
//! every other route down with it, so most errors now only cost the routes
//! of that UPDATE ("treat-as-withdraw") or just the offending attribute
//! ("attribute discard"). A reset remains where the routes the UPDATE
//! carries cannot be identified reliably.
//!
//! [`check_attributes`] applies those rules and reports one of the three
//! outcomes as an [`AttrCheck`].

use num_traits::FromPrimitive;

use super::attributes::{AttrTypeCode, MpReachNlri, MpUnreachNlri, PathAttribute};
use super::{Afi, Safi};

/// UPDATE Message Error subcodes (RFC 4271 Section 6.3)
const MALFORMED_ATTRIBUTE_LIST: u8 = 1;
const UNRECOGNIZED_WELL_KNOWN: u8 = 2;
const ATTRIBUTE_FLAGS_ERROR: u8 = 4;
const OPTIONAL_ATTRIBUTE_ERROR: u8 = 9;

const FLAG_OPTIONAL: u8 = 0x80;
const FLAG_TRANSITIVE: u8 = 0x40;
const FLAG_EXTENDED_LENGTH: u8 = 0x10;

/// Attribute types without a variant in [`AttrTypeCode`]
const ATTR_AS4_PATH: u8 = 17;
const ATTR_AS4_AGGREGATOR: u8 = 18;
const ATTR_IPV6_EXT_COMMUNITIES: u8 = 25;

/// AS_PATH segment types (RFC 4271 Section 4.3, RFC 5065)
const AS_SET: u8 = 1;
const AS_SEQUENCE: u8 = 2;
const AS_CONFED_SEQUENCE: u8 = 3;
const AS_CONFED_SET: u8 = 4;

/// What is known about the session an UPDATE arrived on
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttrContext {
    pub local_as: u32,
    pub peer_as: u32,
    /// The peer advertised the 4-octet AS capability, so AS numbers in
    /// AS_PATH are four octets wide (RFC 6793 Section 4.1)
    pub four_octet_as: bool,
}

impl AttrContext {
    fn ebgp(&self) -> bool {
        self.local_as != self.peer_as
    }
}

/// Outcome of validating an UPDATE's path attributes
#[derive(Debug, PartialEq)]
pub enum AttrCheck {
    /// Use the UPDATE as it is
    Accept(Vec<PathAttribute>),
    /// The routes this UPDATE announces must be treated as withdrawn
    /// (RFC 7606 Section 2). Withdrawals it carries are still valid.
    TreatAsWithdraw {
        attrs: Vec<PathAttribute>,
        reason: String,
    },
    /// The session has to be reset with this UPDATE Message Error
    Reset {
        subcode: u8,
        /// The erroneous attribute, for the NOTIFICATION's data field
        data: Vec<u8>,
        reason: String,
    },
}

/// The Optional and Transitive flags a recognised attribute must carry
fn expected_flags(type_code: u8) -> Option<u8> {
    let well_known = FLAG_TRANSITIVE;
    let optional_transitive = FLAG_OPTIONAL | FLAG_TRANSITIVE;
    let optional_non_transitive = FLAG_OPTIONAL;

    match AttrTypeCode::from_u8(type_code) {
        Some(AttrTypeCode::Origin)
        | Some(AttrTypeCode::AsPath)
        | Some(AttrTypeCode::NextHop)
        | Some(AttrTypeCode::LocalPref)
        | Some(AttrTypeCode::AtomicAggregate) => Some(well_known),
        Some(AttrTypeCode::Med)
        | Some(AttrTypeCode::MpReachNlri)
        | Some(AttrTypeCode::MpUnreachNlri) => Some(optional_non_transitive),
        Some(AttrTypeCode::Aggregator)
        | Some(AttrTypeCode::Communities)
        | Some(AttrTypeCode::ExtendedCommunities)
        | Some(AttrTypeCode::LargeCommunities) => Some(optional_transitive),
        None => match type_code {
            ATTR_AS4_PATH | ATTR_AS4_AGGREGATOR | ATTR_IPV6_EXT_COMMUNITIES => {
                Some(optional_transitive)
            }
            _ => None,
        },
    }
}

/// The AS numbers of an AS_PATH, per segment, or `None` if it is malformed:
/// an unknown segment type, an empty segment, or a length that does not
/// come out even (RFC 7606 Section 7.2)
fn parse_as_path(value: &[u8], four_octet: bool) -> Option<Vec<(u8, Vec<u32>)>> {
    let width = if four_octet { 4 } else { 2 };
    let mut segments = Vec::new();
    let mut rest = value;

    while let [segment_type, count, tail @ ..] = rest {
        let known = matches!(
            *segment_type,
            AS_SET | AS_SEQUENCE | AS_CONFED_SEQUENCE | AS_CONFED_SET
        );
        let bytes = *count as usize * width;
        if !known || *count == 0 || tail.len() < bytes {
            return None;
        }
        let numbers = tail[..bytes]
            .chunks_exact(width)
            .map(|n| match n {
                [a, b] => u16::from_be_bytes([*a, *b]) as u32,
                [a, b, c, d] => u32::from_be_bytes([*a, *b, *c, *d]),
                _ => unreachable!("chunks are 2 or 4 octets"),
            })
            .collect();
        segments.push((*segment_type, numbers));
        rest = &tail[bytes..];
    }

    // A trailing octet that does not start a segment
    rest.is_empty().then_some(segments)
}

/// A session reset decided while checking the attributes
struct Reset {
    subcode: u8,
    data: Vec<u8>,
    reason: String,
}

/// One path attribute as it is in the UPDATE
struct RawAttribute<'a> {
    /// The whole attribute, header included
    raw: &'a [u8],
    flags: u8,
    type_code: u8,
    value: &'a [u8],
}

impl<'a> RawAttribute<'a> {
    /// Split the first attribute off `data`. `None` if its header or its
    /// value runs past the end.
    fn split(data: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let (flags, type_code) = match data {
            [flags, type_code, ..] => (*flags, *type_code),
            _ => return None,
        };
        let (header_len, length) = if flags & FLAG_EXTENDED_LENGTH != 0 {
            (
                4,
                usize::from(u16::from_be_bytes([*data.get(2)?, *data.get(3)?])),
            )
        } else {
            (3, usize::from(*data.get(2)?))
        };
        let (raw, rest) = data.split_at_checked(header_len + length)?;
        let attribute = Self {
            raw,
            flags,
            type_code,
            value: &raw[header_len..],
        };
        Some((attribute, rest))
    }

    fn kind(&self) -> Option<AttrTypeCode> {
        AttrTypeCode::from_u8(self.type_code)
    }

    /// MP_REACH_NLRI or MP_UNREACH_NLRI. They say which routes the UPDATE
    /// is about, so an error in one cannot be answered by withdrawing those
    /// routes and resets the session instead (RFC 7606 Section 5.3).
    fn is_mp(&self) -> bool {
        matches!(
            self.kind(),
            Some(AttrTypeCode::MpReachNlri) | Some(AttrTypeCode::MpUnreachNlri)
        )
    }
}

/// The state of one pass over the attributes of an UPDATE
struct Checker<'a> {
    ctx: &'a AttrContext,
    /// The attributes that passed
    attrs: Vec<PathAttribute>,
    /// Attribute types met so far
    seen: [bool; 256],
    /// The first reason found for withdrawing the announced routes
    withdraw: Option<String>,
    /// The AS_PATH, per segment
    as_path: Option<Vec<(u8, Vec<u32>)>>,
    /// The UPDATE announces FlowSpec routes
    has_reach: bool,
}

impl<'a> Checker<'a> {
    fn new(ctx: &'a AttrContext) -> Self {
        Self {
            ctx,
            attrs: Vec::new(),
            seen: [false; 256],
            withdraw: None,
            as_path: None,
            has_reach: false,
        }
    }

    /// Note a reason to treat the UPDATE as a withdrawal; the first counts
    fn withdraw(&mut self, reason: String) {
        self.withdraw.get_or_insert(reason);
    }

    fn bad_length(&mut self, what: &str, value: &[u8]) {
        self.withdraw(format!("{} has length {}", what, value.len()));
    }

    /// Check every attribute in `data`
    fn check_all(&mut self, data: &[u8]) -> Result<(), Reset> {
        let mut rest = data;
        while !rest.is_empty() {
            let Some((attr, tail)) = RawAttribute::split(rest) else {
                // The attributes after this point cannot be located. That
                // only costs this UPDATE's routes if they are already in
                // hand, which is why MP_REACH_NLRI is to be sent first
                // (RFC 7606 Section 5.1); otherwise it is not known what
                // to withdraw.
                let reason = "path attribute runs past the end of the attributes".to_string();
                if self.has_reach {
                    self.withdraw(reason);
                    return Ok(());
                }
                return Err(Reset {
                    subcode: MALFORMED_ATTRIBUTE_LIST,
                    data: vec![],
                    reason,
                });
            };
            rest = tail;

            if self.check_flags(&attr)? && self.check_first(&attr)? {
                self.check_value(&attr)?;
            }
        }
        Ok(())
    }

    /// Flags (RFC 4271 Section 6.3, RFC 7606 Section 3 c). `false` if the
    /// attribute is to be left out.
    fn check_flags(&mut self, attr: &RawAttribute) -> Result<bool, Reset> {
        match expected_flags(attr.type_code) {
            Some(expected) if attr.flags & (FLAG_OPTIONAL | FLAG_TRANSITIVE) != expected => {
                let reason = format!("attribute {} has flags {:#04x}", attr.type_code, attr.flags);
                if attr.is_mp() {
                    return Err(Reset {
                        subcode: ATTRIBUTE_FLAGS_ERROR,
                        data: attr.raw.to_vec(),
                        reason,
                    });
                }
                self.withdraw(reason);
                Ok(false)
            }
            // Not recognised and not optional: a well-known attribute this
            // speaker does not know
            None if attr.flags & FLAG_OPTIONAL == 0 => Err(Reset {
                subcode: UNRECOGNIZED_WELL_KNOWN,
                data: attr.raw.to_vec(),
                reason: format!("unrecognized well-known attribute {}", attr.type_code),
            }),
            _ => Ok(true),
        }
    }

    /// Duplicates (RFC 7606 Section 3 g): all but the first of a type are
    /// discarded. `false` if this is not the first.
    fn check_first(&mut self, attr: &RawAttribute) -> Result<bool, Reset> {
        let repeated = std::mem::replace(&mut self.seen[attr.type_code as usize], true);
        if repeated && attr.is_mp() {
            return Err(Reset {
                subcode: MALFORMED_ATTRIBUTE_LIST,
                data: vec![],
                reason: format!("attribute {} appears twice", attr.type_code),
            });
        }
        Ok(!repeated)
    }

    /// The value (RFC 7606 Section 7)
    fn check_value(&mut self, attr: &RawAttribute) -> Result<(), Reset> {
        let value = attr.value;
        let fixed = |n: usize| value.len() == n;
        let be32 = || u32::from_be_bytes([value[0], value[1], value[2], value[3]]);

        match attr.kind() {
            Some(AttrTypeCode::Origin) => {
                if !fixed(1) {
                    self.bad_length("ORIGIN", value);
                } else if value[0] > 2 {
                    self.withdraw(format!("ORIGIN has undefined value {}", value[0]));
                } else {
                    self.attrs.push(PathAttribute::Origin(value[0]));
                }
            }
            Some(AttrTypeCode::AsPath) => match parse_as_path(value, self.ctx.four_octet_as) {
                Some(segments) => {
                    self.as_path = Some(segments);
                    self.attrs.push(PathAttribute::AsPath(value.to_vec()));
                }
                None => {
                    self.withdraw("malformed AS_PATH".to_string());
                }
            },
            Some(AttrTypeCode::NextHop) => match fixed(4) {
                true => self.attrs.push(PathAttribute::NextHop(be32())),
                false => self.bad_length("NEXT_HOP", value),
            },
            Some(AttrTypeCode::Med) => match fixed(4) {
                true => self.attrs.push(PathAttribute::Med(be32())),
                false => self.bad_length("MULTI_EXIT_DISC", value),
            },
            Some(AttrTypeCode::LocalPref) => {
                // From an external peer it is discarded, valid or not
                if !self.ctx.ebgp() {
                    match fixed(4) {
                        true => self.attrs.push(PathAttribute::LocalPref(be32())),
                        false => self.bad_length("LOCAL_PREF", value),
                    }
                }
            }
            // A bad length only costs the attribute itself
            Some(AttrTypeCode::AtomicAggregate) => {
                if fixed(0) {
                    self.attrs.push(PathAttribute::AtomicAggregate);
                }
            }
            Some(AttrTypeCode::Communities) => {
                if value.is_empty() || !value.len().is_multiple_of(4) {
                    self.bad_length("COMMUNITIES", value);
                } else {
                    self.attrs.push(PathAttribute::Communities(
                        value
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                            .collect(),
                    ));
                }
            }
            Some(AttrTypeCode::ExtendedCommunities) => {
                if value.is_empty() || !value.len().is_multiple_of(8) {
                    self.bad_length("EXTENDED_COMMUNITIES", value);
                } else {
                    self.attrs
                        .push(PathAttribute::ExtendedCommunities(value.to_vec()));
                }
            }
            Some(AttrTypeCode::MpReachNlri) | Some(AttrTypeCode::MpUnreachNlri) => {
                self.check_mp(attr)?;
            }
            Some(AttrTypeCode::Aggregator) | Some(AttrTypeCode::LargeCommunities) | None => {
                self.attrs.push(PathAttribute::Unknown {
                    type_code: attr.type_code,
                    data: value.to_vec(),
                });
            }
        }
        Ok(())
    }

    /// MP_REACH_NLRI and MP_UNREACH_NLRI
    fn check_mp(&mut self, attr: &RawAttribute) -> Result<(), Reset> {
        let value = attr.value;
        let family = match value {
            [afi_hi, afi_lo, safi, ..] => Some((
                Afi::from_u16(u16::from_be_bytes([*afi_hi, *afi_lo])),
                Safi::from_u8(*safi),
            )),
            _ => None,
        };
        let reset = |reason: String| Reset {
            subcode: OPTIONAL_ATTRIBUTE_ERROR,
            data: attr.raw.to_vec(),
            reason,
        };
        match family {
            None => return Err(reset(format!("attribute {} is truncated", attr.type_code))),
            // A family this speaker does not model is carried along
            Some((None, _)) | Some((_, None)) => self.attrs.push(PathAttribute::Unknown {
                type_code: attr.type_code,
                data: value.to_vec(),
            }),
            Some(_) if attr.type_code == AttrTypeCode::MpReachNlri as u8 => {
                let reach = match MpReachNlri::from_bytes(value) {
                    Ok(reach) => reach,
                    Err(e) => return Err(reset(e.to_string())),
                };
                if reach.is_flowspec() {
                    if let Err(e) = reach.parse_flowspec() {
                        return Err(reset(format!("malformed FlowSpec NLRI: {}", e)));
                    }
                    self.has_reach = true;
                }
                self.attrs.push(PathAttribute::MpReachNlri(reach));
            }
            Some(_) => {
                let unreach = match MpUnreachNlri::from_bytes(value) {
                    Ok(unreach) => unreach,
                    Err(e) => return Err(reset(e.to_string())),
                };
                if unreach.is_flowspec() {
                    if let Err(e) = unreach.parse_flowspec() {
                        return Err(reset(format!("malformed FlowSpec NLRI: {}", e)));
                    }
                }
                self.attrs.push(PathAttribute::MpUnreachNlri(unreach));
            }
        }
        Ok(())
    }

    /// What is wrong with the UPDATE as an announcement, if anything: a
    /// mandatory attribute missing (RFC 4271 Section 5, RFC 7606 Section
    /// 3 d) or an AS_PATH that cannot be accepted
    fn announcement_fault(&self) -> Option<String> {
        let has = |code: AttrTypeCode| self.seen[code as usize];
        if !has(AttrTypeCode::Origin) {
            return Some("ORIGIN is missing".to_string());
        }
        if !has(AttrTypeCode::AsPath) {
            return Some("AS_PATH is missing".to_string());
        }
        if !self.ctx.ebgp() && !has(AttrTypeCode::LocalPref) {
            return Some("LOCAL_PREF is missing on an internal session".to_string());
        }

        let segments = self.as_path.as_ref()?;
        if self.ctx.ebgp() {
            // The neighbour's AS must be the left-most one (RFC 4271
            // Section 6.3; required for FlowSpec by RFC 8955 Section 6)
            let leftmost = segments
                .first()
                .filter(|(segment_type, _)| *segment_type == AS_SEQUENCE)
                .and_then(|(_, numbers)| numbers.first().copied());
            if leftmost != Some(self.ctx.peer_as) {
                return Some(format!(
                    "AS_PATH does not start with the peer's AS {}",
                    self.ctx.peer_as
                ));
            }
        }
        // Our own AS in the path is a loop (RFC 4271 Section 9.1.2)
        let looped = segments
            .iter()
            .flat_map(|(_, numbers)| numbers)
            .any(|asn| *asn == self.ctx.local_as);
        looped.then(|| format!("AS_PATH contains our own AS {}", self.ctx.local_as))
    }
}

/// Validate the path attributes of an UPDATE received on a session
/// described by `ctx`.
pub fn check_attributes(data: &[u8], ctx: &AttrContext) -> AttrCheck {
    let mut checker = Checker::new(ctx);
    if let Err(reset) = checker.check_all(data) {
        return AttrCheck::Reset {
            subcode: reset.subcode,
            data: reset.data,
            reason: reset.reason,
        };
    }
    // An UPDATE that only withdraws needs no attributes at all
    if checker.has_reach && checker.withdraw.is_none() {
        checker.withdraw = checker.announcement_fault();
    }

    match checker.withdraw {
        Some(reason) => AttrCheck::TreatAsWithdraw {
            attrs: checker.attrs,
            reason,
        },
        None => AttrCheck::Accept(checker.attrs),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EBGP: AttrContext = AttrContext {
        local_as: 65001,
        peer_as: 65002,
        four_octet_as: true,
    };
    const IBGP: AttrContext = AttrContext {
        local_as: 65001,
        peer_as: 65001,
        four_octet_as: true,
    };

    const ORIGIN: &[u8] = &[0x40, 1, 1, 0];
    /// AS_SEQUENCE [65002], 4-octet
    const AS_PATH: &[u8] = &[0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xEA];
    const EMPTY_AS_PATH: &[u8] = &[0x40, 2, 0];
    const LOCAL_PREF: &[u8] = &[0x40, 5, 4, 0, 0, 0, 100];
    /// IPv4 FlowSpec, destination-port =80
    const REACH: &[u8] = &[0x80, 14, 9, 0, 1, 133, 0, 0, 3, 5, 0x81, 80];
    const UNREACH: &[u8] = &[0x80, 15, 7, 0, 1, 133, 3, 5, 0x81, 80];
    const DISCARD: &[u8] = &[0xC0, 16, 8, 0x80, 6, 0, 0, 0, 0, 0, 0];

    fn check(ctx: &AttrContext, parts: &[&[u8]]) -> AttrCheck {
        check_attributes(&parts.concat(), ctx)
    }

    fn accepted(result: &AttrCheck) -> bool {
        matches!(result, AttrCheck::Accept(_))
    }

    fn withdrawn(result: &AttrCheck) -> bool {
        matches!(result, AttrCheck::TreatAsWithdraw { .. })
    }

    fn reset_subcode(result: &AttrCheck) -> Option<u8> {
        match result {
            AttrCheck::Reset { subcode, .. } => Some(*subcode),
            _ => None,
        }
    }

    #[test]
    fn test_well_formed_updates() {
        assert!(accepted(&check(&EBGP, &[REACH, ORIGIN, AS_PATH, DISCARD])));
        // Attribute order does not matter on receipt
        assert!(accepted(&check(&EBGP, &[ORIGIN, AS_PATH, REACH, DISCARD])));
        assert!(accepted(&check(
            &IBGP,
            &[REACH, ORIGIN, EMPTY_AS_PATH, LOCAL_PREF]
        )));
        // A withdrawal needs nothing else, and End-of-RIB is one attribute
        assert!(accepted(&check(&EBGP, &[UNREACH])));
        assert!(accepted(&check(&EBGP, &[&[0x80, 15, 3, 0, 1, 133]])));
        assert!(accepted(&check(&EBGP, &[])));
    }

    #[test]
    fn test_missing_mandatory_attributes() {
        assert!(withdrawn(&check(&EBGP, &[REACH, AS_PATH])));
        assert!(withdrawn(&check(&EBGP, &[REACH, ORIGIN])));
        // LOCAL_PREF is mandatory on an internal session only
        assert!(withdrawn(&check(&IBGP, &[REACH, ORIGIN, EMPTY_AS_PATH])));
        assert!(accepted(&check(&EBGP, &[REACH, ORIGIN, AS_PATH])));
    }

    #[test]
    fn test_the_parsed_attributes_survive_treat_as_withdraw() {
        // The caller needs MP_REACH_NLRI to know which routes to withdraw
        let AttrCheck::TreatAsWithdraw { attrs, reason } = check(&EBGP, &[REACH, AS_PATH]) else {
            panic!("expected treat-as-withdraw");
        };
        assert!(attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::MpReachNlri(_))));
        assert_eq!(reason, "ORIGIN is missing");
    }

    #[test]
    fn test_attribute_flags() {
        // ORIGIN flagged optional
        assert!(withdrawn(&check(
            &EBGP,
            &[REACH, &[0xC0, 1, 1, 0], AS_PATH]
        )));
        // Extended communities flagged well-known
        assert!(withdrawn(&check(
            &EBGP,
            &[
                REACH,
                ORIGIN,
                AS_PATH,
                &[0x40, 16, 8, 0x80, 6, 0, 0, 0, 0, 0, 0]
            ]
        )));
        // The partial bit and extended length are not part of the check
        assert!(accepted(&check(
            &EBGP,
            &[
                REACH,
                ORIGIN,
                AS_PATH,
                &[0xF0, 16, 0, 8, 0x80, 6, 0, 0, 0, 0, 0, 0]
            ]
        )));

        // MP_REACH_NLRI flagged transitive: the routes cannot be trusted
        let result = check(
            &EBGP,
            &[
                &[0xC0, 14, 9, 0, 1, 133, 0, 0, 3, 5, 0x81, 80],
                ORIGIN,
                AS_PATH,
            ],
        );
        assert_eq!(reset_subcode(&result), Some(ATTRIBUTE_FLAGS_ERROR));
        // ...and the NOTIFICATION carries the attribute
        assert!(matches!(result, AttrCheck::Reset { data, .. } if data.len() == 12));
    }

    #[test]
    fn test_unrecognized_attributes() {
        // Optional and unknown: carried along
        assert!(accepted(&check(
            &EBGP,
            &[REACH, ORIGIN, AS_PATH, &[0xC0, 99, 2, 1, 2]]
        )));
        // Well-known and unknown
        let result = check(&EBGP, &[REACH, ORIGIN, AS_PATH, &[0x40, 99, 2, 1, 2]]);
        assert_eq!(reset_subcode(&result), Some(UNRECOGNIZED_WELL_KNOWN));
    }

    #[test]
    fn test_duplicate_attributes() {
        // The second set of actions is discarded, not merged
        let rate: &[u8] = &[0xC0, 16, 8, 0x80, 6, 0, 0, 0x44, 0x7A, 0, 0];
        let AttrCheck::Accept(attrs) = check(&EBGP, &[REACH, ORIGIN, AS_PATH, DISCARD, rate])
        else {
            panic!("expected accept");
        };
        let communities: Vec<_> = attrs
            .iter()
            .filter(|a| matches!(a, PathAttribute::ExtendedCommunities(_)))
            .collect();
        assert_eq!(communities.len(), 1);
        assert!(
            matches!(communities[0], PathAttribute::ExtendedCommunities(c) if c[4..] == [0; 4])
        );

        // A second MP_REACH_NLRI makes it unclear which routes are meant
        let result = check(&EBGP, &[REACH, REACH, ORIGIN, AS_PATH]);
        assert_eq!(reset_subcode(&result), Some(MALFORMED_ATTRIBUTE_LIST));
        let result = check(&EBGP, &[UNREACH, UNREACH]);
        assert_eq!(reset_subcode(&result), Some(MALFORMED_ATTRIBUTE_LIST));
    }

    #[test]
    fn test_malformed_values_withdraw_the_routes() {
        let cases: &[&[u8]] = &[
            &[0x40, 1, 2, 0, 0],           // ORIGIN of two octets
            &[0x40, 1, 1, 3],              // ORIGIN value 3
            &[0x40, 3, 3, 10, 0, 0],       // NEXT_HOP of three octets
            &[0x80, 4, 2, 0, 1],           // MED of two octets
            &[0xC0, 8, 3, 0, 0, 1],        // COMMUNITIES not a multiple of 4
            &[0xC0, 8, 0],                 // empty COMMUNITIES
            &[0xC0, 16, 4, 0x80, 6, 0, 0], // EXTENDED_COMMUNITIES of four octets
            &[0xC0, 16, 0],                // empty EXTENDED_COMMUNITIES
        ];
        for bad in cases {
            let result = check(&EBGP, &[REACH, ORIGIN, AS_PATH, bad]);
            // The first two replace ORIGIN rather than add to it
            let result = if bad[1] == 1 {
                check(&EBGP, &[REACH, bad, AS_PATH])
            } else {
                result
            };
            assert!(withdrawn(&result), "{:02x?} gave {:?}", bad, result);
        }

        // A bad ATOMIC_AGGREGATE only loses the attribute
        assert!(accepted(&check(
            &EBGP,
            &[REACH, ORIGIN, AS_PATH, &[0x40, 6, 1, 0]]
        )));
    }

    #[test]
    fn test_local_pref_from_an_external_peer_is_discarded() {
        // Well-formed or not, it is not an error and not kept
        for local_pref in [LOCAL_PREF, &[0x40, 5, 2, 0, 1]] {
            let AttrCheck::Accept(attrs) = check(&EBGP, &[REACH, ORIGIN, AS_PATH, local_pref])
            else {
                panic!("expected accept");
            };
            assert!(!attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::LocalPref(_))));
        }
        // On an internal session a bad one withdraws the routes
        assert!(withdrawn(&check(
            &IBGP,
            &[REACH, ORIGIN, EMPTY_AS_PATH, &[0x40, 5, 2, 0, 1]]
        )));
    }

    #[test]
    fn test_as_path_syntax() {
        let with_path = |path: &[u8]| {
            let mut attr = vec![0x40, 2, path.len() as u8];
            attr.extend_from_slice(path);
            check(&EBGP, &[REACH, ORIGIN, &attr])
        };
        // Unknown segment type, empty segment, truncated, trailing octet
        assert!(withdrawn(&with_path(&[9, 1, 0, 0, 0xFD, 0xEA])));
        assert!(withdrawn(&with_path(&[2, 0])));
        assert!(withdrawn(&with_path(&[2, 2, 0, 0, 0xFD, 0xEA])));
        assert!(withdrawn(&with_path(&[2, 1, 0, 0, 0xFD, 0xEA, 7])));
        // Two segments, both sound
        assert!(accepted(&with_path(&[
            2, 1, 0, 0, 0xFD, 0xEA, 1, 2, 0, 0, 0, 5, 0, 0, 0, 6
        ])));
    }

    #[test]
    fn test_as_path_width_follows_the_capability() {
        let old_speaker = AttrContext {
            four_octet_as: false,
            ..EBGP
        };
        // AS_SEQUENCE [65002] in two octets
        let two_octet: &[u8] = &[0x40, 2, 4, 2, 1, 0xFD, 0xEA];
        assert!(accepted(&check(&old_speaker, &[REACH, ORIGIN, two_octet])));
        // Read with the wrong width, each form is malformed
        assert!(withdrawn(&check(&EBGP, &[REACH, ORIGIN, two_octet])));
        assert!(withdrawn(&check(&old_speaker, &[REACH, ORIGIN, AS_PATH])));
    }

    #[test]
    fn test_ebgp_as_path_must_start_with_the_peer() {
        let path = |asns: &[u32]| {
            let mut attr = vec![0x40, 2, 2 + 4 * asns.len() as u8, 2, asns.len() as u8];
            for asn in asns {
                attr.extend_from_slice(&asn.to_be_bytes());
            }
            attr
        };
        assert!(accepted(&check(
            &EBGP,
            &[REACH, ORIGIN, &path(&[65002, 64999])]
        )));
        // Someone else's AS first, or no path at all
        assert!(withdrawn(&check(
            &EBGP,
            &[REACH, ORIGIN, &path(&[64999, 65002])]
        )));
        assert!(withdrawn(&check(&EBGP, &[REACH, ORIGIN, EMPTY_AS_PATH])));
        // An AS_SET first is not a left-most AS
        assert!(withdrawn(&check(
            &EBGP,
            &[REACH, ORIGIN, &[0x40, 2, 6, 1, 1, 0, 0, 0xFD, 0xEA]]
        )));

        // Our own AS anywhere in the path is a loop, on either session type
        assert!(withdrawn(&check(
            &EBGP,
            &[REACH, ORIGIN, &path(&[65002, 65001])]
        )));
        assert!(withdrawn(&check(
            &IBGP,
            &[REACH, ORIGIN, &path(&[64999, 65001]), LOCAL_PREF]
        )));
        // An internal peer may send a path that starts anywhere
        assert!(accepted(&check(
            &IBGP,
            &[REACH, ORIGIN, &path(&[64999]), LOCAL_PREF]
        )));
    }

    #[test]
    fn test_unreadable_mp_attributes_reset_the_session() {
        // Too short for AFI and SAFI
        let result = check(&EBGP, &[&[0x80, 14, 2, 0, 1]]);
        assert_eq!(reset_subcode(&result), Some(OPTIONAL_ATTRIBUTE_ERROR));
        // Next hop length runs past the attribute
        let result = check(&EBGP, &[&[0x80, 14, 4, 0, 1, 133, 9]]);
        assert_eq!(reset_subcode(&result), Some(OPTIONAL_ATTRIBUTE_ERROR));
        // FlowSpec NLRI claims 9 octets and has 3
        let result = check(&EBGP, &[&[0x80, 14, 9, 0, 1, 133, 0, 0, 9, 5, 0x81, 80]]);
        assert_eq!(reset_subcode(&result), Some(OPTIONAL_ATTRIBUTE_ERROR));
        let result = check(&EBGP, &[&[0x80, 15, 7, 0, 1, 133, 9, 5, 0x81, 80]]);
        assert_eq!(reset_subcode(&result), Some(OPTIONAL_ATTRIBUTE_ERROR));

        // A family that is not modelled is not an error
        assert!(accepted(&check(&EBGP, &[&[0x80, 14, 5, 0, 25, 70, 0, 0]])));
    }

    #[test]
    fn test_attribute_overrun() {
        // ORIGIN claims five octets and has one. With the routes not yet
        // seen there is nothing to withdraw selectively
        let result = check(&EBGP, &[&[0x40, 1, 5, 0]]);
        assert_eq!(reset_subcode(&result), Some(MALFORMED_ATTRIBUTE_LIST));
        let result = check(&EBGP, &[ORIGIN, &[0x40]]);
        assert_eq!(reset_subcode(&result), Some(MALFORMED_ATTRIBUTE_LIST));

        // With MP_REACH_NLRI first, as RFC 7606 asks, only its routes go
        assert!(withdrawn(&check(
            &EBGP,
            &[REACH, ORIGIN, &[0x40, 2, 60, 2, 1]]
        )));
        assert!(withdrawn(&check(
            &EBGP,
            &[REACH, ORIGIN, AS_PATH, &[0xD0, 16, 0]]
        )));
    }
}
